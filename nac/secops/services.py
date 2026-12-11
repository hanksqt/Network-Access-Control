"""The secops HTTP services (PROJECT_SPEC.md 2.12.7): useridd :8080, mockpan :8081, playbook :8082.

Each service is a table of routes, `(method, path) -> handler(query, body) -> (status, payload)`,
served by one small ThreadingHTTPServer handler. A dict or list payload is sent as JSON, a str
as XML. Bodies are capped at 64 KB; bad JSON or XML is a 400, never a stack trace.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nac.radius import packet as rp
from nac.secops import playbook as pb
from nac.secops import useridd

MAX_BODY = 64 * 1024
DRAIN_LIMIT = 1024 * 1024
POLL = 0.5

Handler = Callable[[dict, bytes], tuple[int, object]]
Routes = dict[tuple[str, str], Handler]


# HTTP plumbing.


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    timeout = 10

    def _serve(self, method: str) -> None:
        url = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(url.query)
        key = self.headers.get("X-PAN-KEY")
        if key and "key" not in query:
            query["key"] = [key]
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            if 0 < length <= DRAIN_LIMIT:
                self.rfile.read(length)  # read it, so the client sees the answer instead of a reset
            self.close_connection = True
            self._send(413, {"error": f"body over {MAX_BODY} bytes"})
            return
        body = self.rfile.read(length) if length else b""
        handler = self.server.routes.get((method, url.path))
        if handler is None:
            self._send(404, {"error": f"no {method} {url.path}"})
            return
        try:
            status, payload = handler(query, body)
        except Exception as exc:  # noqa: BLE001  one bad request must not take the service down
            self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        self._send(status, payload)

    def _send(self, status: int, payload: object) -> None:
        if isinstance(payload, str):
            data, ctype = payload.encode(), "application/xml"
        else:
            data, ctype = json.dumps(payload, indent=2).encode(), "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802  http.server's name
        self._serve("GET")

    def do_POST(self):  # noqa: N802
        self._serve("POST")

    def log_message(self, format, *args):  # noqa: A002  http.server's signature
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    routes: Routes


def serve(routes: Routes, host: str, port: int) -> _Server:
    """Start serving the routes in a background thread."""
    server = _Server((host, port), _Handler)
    server.routes = routes
    threading.Thread(target=server.serve_forever, name=f"http-{port}", daemon=True).start()
    return server


def http_json(method: str, url: str, obj: object = None, *, raw: bytes | None = None,
              timeout: float = 5) -> tuple[int, object]:
    """(status, decoded JSON or text). Connection failures raise OSError."""
    data = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else None)
    req = urllib.request.Request(useridd.http_url(url), data=data, method=method,  # noqa: S310  checked
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  checked by http_url
            status, body = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, body = exc.code, exc.read()
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body.decode("utf-8", errors="replace")


def _json_body(body: bytes) -> object:
    try:
        return json.loads(body)
    except ValueError:
        return None


def _bad_json() -> tuple[int, dict]:
    return 400, {"error": "body must be JSON"}


# mockpan.


def _pan_error(code: int, msg: str) -> str:
    root = ET.Element("response", {"status": "error", "code": str(code)})
    ET.SubElement(ET.SubElement(root, "result"), "msg").text = msg
    return ET.tostring(root, encoding="unicode")


def _parse_uid(body: bytes) -> tuple[list[tuple[str, str, int]], list[tuple[str, str]]]:
    """(logins with timeouts in minutes, logouts) from a uid-message; ValueError if it isn't one."""
    if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
        raise ValueError("DTDs are not accepted")
    try:
        root = ET.fromstring(body)  # noqa: S314  64 KB cap, no DTDs (checked above)
    except ET.ParseError as exc:
        raise ValueError(str(exc)) from None
    if root.tag != "uid-message":
        raise ValueError("not a uid-message")
    logins, logouts = [], []
    for kind in ("login", "logout"):
        for e in root.iterfind(f"payload/{kind}/entry"):
            name, ip = e.get("name"), e.get("ip")
            if not name or not ip:
                raise ValueError("entry without name or ip")
            ipaddress.IPv4Address(ip)
            if kind == "login":
                logins.append((name, ip, int(e.get("timeout", useridd.LOGIN_TIMEOUT_MIN))))
            else:
                logouts.append((name, ip))
    return logins, logouts


class MockPan:
    """The User-ID part of the PAN-OS XML API: login and logout entries, an IP to user table."""

    def __init__(self, key: str, clock: Callable[[], float] = time.time):
        self.key = key
        self.clock = clock
        self.lock = threading.Lock()
        self.table: dict[str, tuple[str, float | None]] = {}  # ip -> (user, expiry)
        self.stats = {"requests": 0, "refused": 0}

    def api(self, query: dict, body: bytes) -> tuple[int, str]:
        self.stats["requests"] += 1
        if query.get("key", [""])[0] != self.key:
            self.stats["refused"] += 1
            return 403, _pan_error(403, "Invalid Credential")
        if query.get("type", [""])[0] != "user-id":
            return 400, _pan_error(400, "only type=user-id is supported")
        try:
            logins, logouts = _parse_uid(body)
        except ValueError as exc:
            return 400, _pan_error(400, f"bad uid-message: {exc}")
        now = self.clock()
        with self.lock:
            for name, ip in logouts:
                if self.table.get(ip, (None,))[0] == name:
                    del self.table[ip]
            for name, ip, minutes in logins:
                self.table[ip] = (name, now + minutes * 60 if minutes > 0 else None)
        return 200, '<response status="success"/>'

    def mappings(self) -> dict[str, str]:
        now = self.clock()
        with self.lock:
            for ip in [ip for ip, (_, exp) in self.table.items() if exp is not None and exp <= now]:
                del self.table[ip]
            return {ip: user for ip, (user, _) in sorted(self.table.items())}


def mockpan_routes(pan: MockPan) -> Routes:
    return {
        ("POST", "/api/"): pan.api,
        ("POST", "/api"): pan.api,
        ("GET", "/mappings"): lambda q, b: (200, pan.mappings()),
        ("GET", "/health"): lambda q, b: (200, {"ok": True}),
    }


# useridd.


def useridd_routes(tracker: useridd.Tracker, pusher: useridd.Pusher, lock: threading.Lock) -> Routes:
    def sessions(query: dict, _body: bytes) -> tuple[int, object]:
        ip = query.get("ip", [None])[0]
        mac = query.get("mac", [None])[0]
        try:
            mac = rp.mac_ietf(mac) if mac else None
        except ValueError:
            return 400, {"error": "mac must be a MAC address"}
        with lock:
            return 200, tracker.sessions(ip=ip, mac=mac)

    def stats(_q: dict, _b: bytes) -> tuple[int, object]:
        with lock:
            return 200, {**tracker.stats, **pusher.stats}

    def auth(_q: dict, _b: bytes) -> tuple[int, object]:
        with lock:
            return 200, tracker.auth()

    return {("GET", "/sessions"): sessions, ("GET", "/stats"): stats, ("GET", "/auth"): auth,
            ("GET", "/health"): lambda q, b: (200, {"ok": True})}


# playbook.


def playbook_routes(book: pb.Playbook) -> Routes:
    def call(fn: Callable[[object], tuple[int, dict]]) -> Handler:
        def handler(_query: dict, body: bytes) -> tuple[int, object]:
            data = _json_body(body)
            return _bad_json() if data is None else fn(data)
        return handler

    return {("POST", "/alert"): call(book.alert), ("POST", "/release"): call(book.release),
            ("GET", "/health"): lambda q, b: (200, {"ok": True})}


# Entry points.


def _secret(path: str) -> str:
    value = Path(path).read_text().strip()
    if not value:
        raise ValueError(f"{path} is empty")
    return value


def _forever() -> int:
    stop = threading.Event()
    try:
        stop.wait()
    except KeyboardInterrupt:
        return 130
    return 0


def run_mockpan(args: argparse.Namespace) -> int:
    serve(mockpan_routes(MockPan(_secret(args.key_file))), "0.0.0.0", args.port)  # noqa: S104  lab mgmt and secops
    print(f"mockpan on :{args.port}", flush=True)
    return _forever()


def run_useridd(args: argparse.Namespace) -> int:
    tracker = useridd.Tracker()
    pusher = useridd.Pusher(args.firewall, _secret(args.key_file))
    lock = threading.Lock()
    serve(useridd_routes(tracker, pusher, lock), "0.0.0.0", args.port)  # noqa: S104
    tailer = useridd.Tailer(args.logs)
    print(f"useridd on :{args.port}, tailing {' '.join(args.logs)}", flush=True)
    while True:
        events: list[useridd.UidEvent] = []
        with lock:
            for line in useridd.by_time(tailer.poll()):
                events += tracker.feed(line)
        for e in events:
            print(json.dumps({"event": e.kind, "user": e.user, "ip": e.ip}), flush=True)
        pusher.push(events)  # outside the lock: the API stays answerable while the firewall is slow
        time.sleep(POLL)


def run_playbook(args: argparse.Namespace) -> int:
    secret = _secret(args.coa_secret_file).encode()
    base = args.useridd.rstrip("/")

    def lookup(**query: str) -> list[dict]:
        status, body = http_json("GET", f"{base}/sessions?{urllib.parse.urlencode(query)}")
        if status != 200 or not isinstance(body, list):
            raise OSError(f"useridd answered {status}")
        return body

    def coa(**kw) -> dict:
        pkt, data = pb.build_coa(secret, **kw)
        return pb.send_coa(data, pkt, kw["nas_ip"], args.coa_port, secret)

    book = pb.Playbook(lookup, coa, pb.QuarantineList(args.quarantine), args.incidents)
    serve(playbook_routes(book), "0.0.0.0", args.port)  # noqa: S104
    print(f"playbook on :{args.port}", flush=True)
    return _forever()
