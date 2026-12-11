"""nacd: the switch authenticator on sw1 (PROJECT_SPEC.md phase 9, 2.12.5).

`Nacd` wires the pure parts together (PortSession per access port, RadiusClient, CoA handling,
Enforcer) and runs their actions; every socket and file it touches is injected, so tests drive it
with fakes. `run()` supplies the real ones: one AF_PACKET socket per access port (W10, W11), RADIUS
and CoA sockets bound to the NAS IP (W7), carrier polling, a selector loop with a 0.2 s tick, and
the read-only status API on :9200.
"""

from __future__ import annotations

import collections
import itertools
import json
import selectors
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import yaml

from nac.authn import coa, dhcpsnoop
from nac.authn.enforce import Enforcer
from nac.authn.session import (
    CRITICAL,
    Apply,
    Bounce,
    Clear,
    Log,
    NasInfo,
    PortConfig,
    PortSession,
    RadiusAcct,
    RadiusAuth,
    SendFrame,
)
from nac.radius import packet as rp
from nac.radius.client import RadiusClient, Reply, ServerEvent

TICK = 0.2
API_PORT = 9200
MAX_EVENTS = 500
ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
EAPOL_TYPE = b"\x88\x8e"


class Nacd:
    def __init__(
        self,
        cfg: dict,
        *,
        enforcer,
        send_frame: Callable[[str, bytes], object],
        radius_send: Callable[[bytes, tuple[str, int]], object],
        coa_send: Callable[[bytes, tuple[str, int]], object],
        port_mac: Callable[[str], str],
        counters: Callable[[str], tuple[int, int, int, int]],
        carrier: Callable[[str], bool],
        wall: Callable[[], float] = time.time,
        mono: Callable[[], float] = time.monotonic,
        emit: Callable[[str], object] = lambda line: print(line, flush=True),
        warn: Callable[[str], object] = lambda line: print(line, file=sys.stderr, flush=True),
        first_session_id: int | None = None,
    ):
        self.cfg = cfg
        self.nas = NasInfo.from_nacd(cfg)
        self.ports = list(cfg["ports"])
        self.enforcer = enforcer
        self.send_frame = send_frame
        self.coa_send = coa_send
        self.carrier = carrier
        self.wall = wall
        self.mono = mono
        self.emit = emit
        self.warn = warn
        self.lock = threading.RLock()
        self.events: collections.deque[dict] = collections.deque(maxlen=MAX_EVENTS)
        self.coa_cfg = coa.CoaConfig.from_nacd(cfg)
        self.coa_cache: dict = {}
        self.client = RadiusClient.from_nacd(cfg, radius_send, clock=mono)
        prefix = self.nas.name.upper()
        if first_session_id is None:
            first_session_id = (int(wall()) & 0xFFFFF) << 12  # moves on across restarts
        ids = itertools.count(first_session_id)
        self.session_id = lambda: f"{prefix}-{next(ids) & 0xFFFFFFFF:08X}"
        self.sessions = {
            port: PortSession(PortConfig.from_nacd(cfg, port), self.nas, port_mac(port), self.session_id, wall,
                              lambda port=port: counters(port))
            for port in self.ports
        }
        self.link: dict[str, bool] = dict.fromkeys(self.ports, False)
        self.bouncing: dict[str, float] = {}  # port -> monotonic time to bring it back up

    # Events in.

    def start(self) -> None:
        with self.lock:
            self.enforcer.init(self.ports, self.cfg["acls"])
            self.warn(f"nacd: NAS {self.nas.ip}, ports {' '.join(self.ports)}")
            # W46: forget every session this NAS had before.
            acct_on = rp.Packet(0)
            acct_on.add(rp.NAS_IP_ADDRESS, self.nas.ip).add(rp.NAS_IDENTIFIER, self.nas.identifier)
            acct_on.add(rp.ACCT_STATUS_TYPE, rp.AcctStatusType.ACCOUNTING_ON)
            acct_on.add(rp.ACCT_SESSION_ID, f"{self.nas.name.upper()}-00000000")
            acct_on.add(rp.EVENT_TIMESTAMP, int(self.wall()))
            self._client_results(self.client.send_acct(acct_on.attrs))
            self._poll_carrier()  # W50: an identity request on every port that is up

    def on_packet(self, port: str, frame: bytes, outgoing: bool) -> None:
        """A frame seen on an access port. Outgoing ones only feed DHCP snooping (W10)."""
        with self.lock:
            session = self.sessions[port]
            if outgoing:
                ack = dhcpsnoop.parse_ack(frame)
                if ack is not None:
                    self.execute(port, session.on_dhcp(*ack))
                return
            if frame[12:14] == EAPOL_TYPE:
                self.execute(port, session.on_eapol(frame))
            else:
                self.execute(port, session.on_frame(frame))

    def on_radius_datagram(self, data: bytes, src: tuple[str, int]) -> None:
        with self.lock:
            self._client_results(self.client.on_datagram(data, src))

    def on_coa_datagram(self, data: bytes, src: tuple[str, int]) -> None:
        with self.lock:
            result = coa.handle(data, src, self.sessions, self.coa_cfg, self.coa_cache, self.wall())
            if result.port is not None:
                self.execute(result.port, result.actions)
            if result.reply is not None:
                try:
                    self.coa_send(result.reply, src)
                except OSError as exc:
                    result.record["send_error"] = str(exc)
            record = dict(result.record)
            record.pop("event", None)
            self._log(result.port, "coa", record)

    def tick(self) -> None:
        with self.lock:
            now, wall = self.mono(), self.wall()
            self._poll_carrier()
            for port, session in self.sessions.items():
                self.execute(port, session.tick(wall))
            self._client_results(self.client.tick(now))
            for port, at in list(self.bouncing.items()):
                if now >= at:
                    del self.bouncing[port]
                    self._enforce(port, self.enforcer.bounce, port, False)

    # Actions out.

    def execute(self, port: str, actions: list) -> None:
        for act in actions:
            if isinstance(act, SendFrame):
                try:
                    self.send_frame(port, act.frame)
                except OSError:
                    pass  # the port went down; the session hears about it from the carrier poll
            elif isinstance(act, RadiusAuth):
                self._client_results(self.client.send_auth(act.tag, act.attrs, act.password))
            elif isinstance(act, RadiusAcct):
                self._client_results(self.client.send_acct(act.attrs))
            elif isinstance(act, Apply):
                self._enforce(port, self.enforcer.apply, port, act.vlan, act.acl, act.mac)
            elif isinstance(act, Clear):
                self._enforce(port, self.enforcer.clear, port)
            elif isinstance(act, Bounce):
                self.link[port] = False  # the next poll after the bounce sees the link come up
                self.bouncing[port] = self.mono() + act.seconds
                self._enforce(port, self.enforcer.bounce, port, True)
            elif isinstance(act, Log):
                self._log(port, act.event, act.detail)

    def _enforce(self, port: str, fn: Callable, *args) -> None:
        try:
            fn(*args)
        except (OSError, RuntimeError, ValueError) as exc:
            self.warn(f"nacd: {port}: enforcement failed: {exc}")

    def _client_results(self, results: list) -> None:
        for r in results:
            if isinstance(r, Reply):
                port = r.tag.rsplit("#", 1)[0]
                if port in self.sessions:
                    self.execute(port, self.sessions[port].on_radius(r.tag, r.packet))
            elif isinstance(r, ServerEvent):
                self._log(None, r.event, {"server": r.server, **r.detail})
                if r.event == "server-alive":
                    # Like `authentication event server alive action reinitialize`.
                    for port, session in self.sessions.items():
                        if session.method == CRITICAL:
                            self.execute(port, session.reauthenticate("server-alive"))

    def _poll_carrier(self) -> None:
        for port, session in self.sessions.items():
            if port in self.bouncing:
                continue
            up = bool(self.carrier(port))
            if up == self.link[port]:
                continue
            self.link[port] = up
            self.execute(port, session.link_up() if up else session.link_down())

    def _log(self, port: str | None, event: str, detail: dict) -> None:
        record = {"ts": round(self.wall(), 3), "port": port, "event": event, **detail}
        self.events.append(record)
        self.emit(json.dumps(record, default=str))

    # Status API (2.12.5).

    def snapshot(self, path: str):
        with self.lock:
            sessions = [self.sessions[p].status() for p in self.ports]
            servers = self.client.status(self.mono())
            events = list(self.events)
            nas = {"name": self.nas.name, "ip": self.nas.ip, "identifier": self.nas.identifier}
        views = {"/sessions": sessions, "/servers": servers, "/events": events,
                 "/state": {"nas": nas, "sessions": sessions, "servers": servers, "events": events}}
        return views.get(path)


class _Handler(BaseHTTPRequestHandler):
    server: _StatusServer
    timeout = 5

    def do_GET(self):  # noqa: N802  http.server's name
        body = self.server.nacd.snapshot(urlparse(self.path).path.rstrip("/") or "/")
        if body is None:
            self.send_error(404, "unknown path: try /sessions, /servers, /events or /state")
            return
        data = json.dumps(body, indent=2, default=str).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):  # noqa: A002  http.server's signature
        pass


class _StatusServer(ThreadingHTTPServer):
    daemon_threads = True
    nacd: Nacd


def status_server(nacd: Nacd, host: str, port: int) -> _StatusServer:
    server = _StatusServer((host, port), _Handler)
    server.nacd = nacd
    return server


# Real I/O.


def _run_cmd(cmd: list[str], stdin: str | None = None) -> str:
    proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=10, check=False)  # noqa: S603
    if proc.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {proc.stderr.strip() or f'exit {proc.returncode}'}")
    return proc.stdout


def _sys(port: str, name: str) -> str:
    return Path(f"/sys/class/net/{port}/{name}").read_text().strip()


def _carrier(port: str) -> bool:
    try:
        return _sys(port, "carrier") == "1"
    except OSError:  # admin down reads as EINVAL
        return False


def _counters(port: str) -> tuple[int, int, int, int]:
    try:
        return tuple(int(_sys(port, f"statistics/{n}")) for n in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"))
    except (OSError, ValueError):
        return (0, 0, 0, 0)


def _packet_socket(port: str) -> socket.socket:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((port, ETH_P_ALL))
    sock.setblocking(False)
    return sock


def _udp(address: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))
    sock.setblocking(False)
    return sock


def run(config_path: str) -> int:
    cfg = yaml.safe_load(Path(config_path).read_text())
    ports = list(cfg["ports"])
    nas_ip = cfg["nas"]["ip"]
    pkt = {p: _packet_socket(p) for p in ports}
    radius_sock = _udp(nas_ip, 0)  # W7: from the address clients.conf knows
    coa_sock = _udp(nas_ip, int(cfg["coa"]["port"]))
    nacd = Nacd(cfg, enforcer=Enforcer(_run_cmd), send_frame=lambda port, frame: pkt[port].send(frame),
                radius_send=radius_sock.sendto, coa_send=coa_sock.sendto, port_mac=lambda p: _sys(p, "address"),
                counters=_counters, carrier=_carrier)
    api = status_server(nacd, "0.0.0.0", API_PORT)  # noqa: S104  the management network only reaches it
    threading.Thread(target=api.serve_forever, name="api", daemon=True).start()

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    sel = selectors.DefaultSelector()
    for port, sock in pkt.items():
        sel.register(sock, selectors.EVENT_READ, ("pkt", port))
    sel.register(radius_sock, selectors.EVENT_READ, ("radius", None))
    sel.register(coa_sock, selectors.EVENT_READ, ("coa", None))

    nacd.start()
    next_tick = time.monotonic() + TICK
    while not stop.is_set():
        for key, _ in sel.select(max(0.0, next_tick - time.monotonic())):
            kind, port = key.data
            for _ in range(256):  # drain, but let the tick run under load
                try:
                    data, addr = key.fileobj.recvfrom(65535)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    break  # the interface went down under us
                if kind == "pkt":
                    nacd.on_packet(port, data, outgoing=addr[2] == PACKET_OUTGOING)
                elif kind == "radius":
                    nacd.on_radius_datagram(data, addr)
                else:
                    nacd.on_coa_datagram(data, addr)
        if time.monotonic() >= next_tick:
            nacd.tick()
            next_tick = time.monotonic() + TICK
    api.shutdown()
    return 0
