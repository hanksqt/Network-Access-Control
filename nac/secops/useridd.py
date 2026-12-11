"""useridd: RADIUS accounting lines to PAN-OS User-ID (PROJECT_SPEC.md phase 10, 2.7 I, 2.12.6, 2.12.7).

`Tracker` is pure: it reads the event log lines FreeRADIUS writes and turns them into login and
logout events. `Tailer` follows the log files and `Pusher` posts uid-message XML to the firewall.
Every line is untrusted input (W44): a wrong field count or a malformed field drops it.
"""

from __future__ import annotations

import ipaddress
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass

DOMAIN = "nac"
LOGIN_TIMEOUT_MIN = 60  # minutes; a mapping is refreshed on an Interim-Update after half of it
FIELDS = 11
ACCT_STATUS = {"Start", "Stop", "Interim-Update", "Accounting-On", "Accounting-Off"}
AUTH_RESULTS = {"Access-Accept", "Access-Reject"}
MAX_QUEUE = 1000

_MAC_IETF = re.compile(r"[0-9A-F]{2}(-[0-9A-F]{2}){5}")
_MAC_ANY = re.compile(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}|([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}")
_SESSION_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_TOKEN = re.compile(r"[A-Za-z0-9_.-]{0,64}")
_CLASS = re.compile(r"(0x([0-9a-fA-F]{2})+)?")
_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
_HOST = re.compile(r"host/([A-Za-z0-9-]{1,63})(\.[A-Za-z0-9.-]+)?")


@dataclass(frozen=True)
class UidEvent:
    kind: str  # login, logout
    user: str
    ip: str


def userid_name(user: str, klass: str = "") -> str | None:
    """`host/laptop1.corp.nac.test` -> `nac\\laptop1$`, `alice` -> `nac\\alice`; None for MAB (W47) and
    for anything else (an outer anonymous@realm identity, odd characters)."""
    if klass.startswith("mab:") or _MAC_ANY.fullmatch(user):
        return None
    host = _HOST.fullmatch(user)
    if host:
        return f"{DOMAIN}\\{host.group(1)}$"
    if _NAME.fullmatch(user):
        return f"{DOMAIN}\\{user}"
    return None


def uid_message(logins: list[tuple[str, str, int]], logouts: list[tuple[str, str]]) -> str:
    """PAN-OS User-ID XML API payload."""
    root = ET.Element("uid-message")
    ET.SubElement(root, "version").text = "1.0"
    ET.SubElement(root, "type").text = "update"
    payload = ET.SubElement(root, "payload")
    if logins:
        section = ET.SubElement(payload, "login")
        for name, ip, timeout in logins:
            ET.SubElement(section, "entry", {"name": name, "ip": ip, "timeout": str(timeout)})
    if logouts:
        section = ET.SubElement(payload, "logout")
        for name, ip in logouts:
            ET.SubElement(section, "entry", {"name": name, "ip": ip})
    return ET.tostring(root, encoding="unicode")


def _ip(text: str, required: bool) -> bool:
    if not text:
        return not required
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _user_ok(text: str) -> bool:
    return len(text) <= 253 and text.isprintable()


def _parse(line: str) -> dict | None:
    """The fields of one valid line, or None (W44)."""
    f = line.rstrip("\r\n").split("|")
    if len(f) != FIELDS or not f[-1].isdigit():
        return None
    if f[0] == "auth":
        _, result, user, csi, nas_ip, port, eap, vlan, filter_id, klass, ts = f
        ok = (result in AUTH_RESULTS and _user_ok(user) and (not csi or _MAC_IETF.fullmatch(csi))
              and _ip(nas_ip, True) and all(_TOKEN.fullmatch(x) for x in (port, eap, vlan, filter_id))
              and _CLASS.fullmatch(klass))
        return {"kind": "auth", "result": result, "user": user, "mac": csi, "nas_ip": nas_ip, "port": port,
                "eap_type": eap, "vlan": vlan, "filter_id": filter_id, "klass": _class(klass), "ts": int(ts)} \
            if ok else None
    if f[0] == "acct":
        _, status, user, csi, ip, nas_ip, port, sid, klass, cause, ts = f
        ok = (status in ACCT_STATUS and _user_ok(user) and (not csi or _MAC_IETF.fullmatch(csi)) and _ip(ip, False)
              and _ip(nas_ip, True) and _TOKEN.fullmatch(port) and _SESSION_ID.fullmatch(sid)
              and _CLASS.fullmatch(klass) and _TOKEN.fullmatch(cause))
        return {"kind": "acct", "status": status, "user": user, "mac": csi, "ip": ip, "nas_ip": nas_ip, "port": port,
                "session_id": sid, "klass": _class(klass), "cause": cause, "ts": int(ts)} if ok else None
    return None


def _class(hexed: str) -> str:
    return bytes.fromhex(hexed[2:]).decode("utf-8", errors="replace") if hexed else ""


def by_time(lines: list[str]) -> list[str]:
    """Lines from both servers' logs in event-time order (a session can move between servers)."""
    def epoch(line: str) -> int:
        last = line.rsplit("|", 1)[-1]
        return int(last) if last.isdigit() else 0
    return sorted(lines, key=epoch)


class Tracker:
    """RADIUS sessions by Acct-Session-Id, and the User-ID mapping each one has."""

    def __init__(self, timeout_min: int = LOGIN_TIMEOUT_MIN):
        self.timeout_min = timeout_min
        self._sessions: dict[str, dict] = {}
        self._auth: dict[str, dict] = {}
        self.stats = {"dropped": 0}

    def feed(self, line: str) -> list[UidEvent]:
        rec = _parse(line)
        if rec is None:
            self.stats["dropped"] += 1
            return []
        if rec["kind"] == "auth":
            if rec["mac"]:
                self._auth[rec["mac"]] = {k: v for k, v in rec.items() if k not in ("kind", "mac")}
            return []
        if rec["status"] in ("Accounting-On", "Accounting-Off"):
            # W46: the NAS (re)started; everything it had is gone.
            events: list[UidEvent] = []
            for sid in [sid for sid, s in self._sessions.items() if s["nas_ip"] == rec["nas_ip"]]:
                events += self._logout(self._sessions.pop(sid))
            return events
        sid = rec["session_id"]
        if rec["status"] == "Stop":
            session = self._sessions.pop(sid, None)
            return self._logout(session) if session else []
        session = self._sessions.setdefault(sid, {"session_id": sid, "logged_in": None, "login_ts": 0})
        for key in ("user", "mac", "nas_ip", "port", "klass"):
            session[key] = rec[key]
        if rec["ip"]:
            session["ip"] = rec["ip"]
        session.setdefault("ip", None)
        session["last_seen"] = rec["ts"]
        session["userid"] = userid_name(rec["user"], rec["klass"])
        return self._sync(session, rec["ts"])

    def _sync(self, s: dict, ts: int) -> list[UidEvent]:
        want = (s["userid"], s["ip"]) if s["userid"] and s["ip"] else None
        have = s["logged_in"]
        events: list[UidEvent] = []
        if have and have != want:
            events += self._logout(s)
        if want and (have != want or ts - s["login_ts"] >= self.timeout_min * 30):
            s["logged_in"], s["login_ts"] = want, ts
            events.append(UidEvent("login", *want))
        return events

    @staticmethod
    def _logout(s: dict) -> list[UidEvent]:
        have, s["logged_in"] = s["logged_in"], None
        return [UidEvent("logout", *have)] if have else []

    def sessions(self, ip: str | None = None, mac: str | None = None) -> list[dict]:
        out = []
        for s in self._sessions.values():
            if (ip is None or s["ip"] == ip) and (mac is None or s["mac"] == mac):
                out.append({k: s[k] for k in ("session_id", "user", "mac", "nas_ip", "port", "ip", "klass",
                                              "last_seen", "userid")})
        return out

    def auth(self) -> dict:
        return {mac: dict(rec) for mac, rec in self._auth.items()}


HEAD_BYTES = 64


class Tailer:
    """Follows log files: keeps offsets, holds back a partial last line, starts over on rotation.

    A file counts as new when its device or inode changed, it shrank, or its first bytes differ
    from the ones already read: an inode number can be reused by the next file (seen on CI).
    """

    def __init__(self, paths: list[str]):
        # path -> ((device, inode), offset, partial line, first bytes read)
        self.state: dict[str, tuple[tuple[int, int], int, str, bytes]] = {p: ((-1, -1), 0, "", b"") for p in paths}

    def poll(self) -> list[str]:
        lines: list[str] = []
        for path, (ident, offset, partial, head) in self.state.items():
            try:
                with open(path, "rb") as fh:
                    st = os.fstat(fh.fileno())
                    if (st.st_dev, st.st_ino) != ident or st.st_size < offset or fh.read(len(head)) != head:
                        ident, offset, partial, head = (st.st_dev, st.st_ino), 0, "", b""
                    if st.st_size > offset:
                        fh.seek(offset)
                        data = fh.read(st.st_size - offset)
                        if len(head) < HEAD_BYTES:
                            fh.seek(0)
                            head = fh.read(min(HEAD_BYTES, offset + len(data)))
                        offset += len(data)
                        text = partial + data.decode("utf-8", errors="replace")
                        *complete, partial = text.split("\n")
                        lines += [line for line in complete if line]
            except OSError:
                continue
            self.state[path] = (ident, offset, partial, head)
        return lines


def http_url(url: str) -> str:
    """Only http and https URLs reach urlopen (no file: or custom schemes)."""
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"{url!r} is not an http or https URL")
    return url


class Pusher:
    """Posts uid-message XML to the firewall, in event order; keeps failed messages for the next try."""

    def __init__(self, url: str, key: str, timeout_min: int = LOGIN_TIMEOUT_MIN):
        query = urllib.parse.urlencode({"type": "user-id", "key": key})
        self.url = f"{http_url(url)}{'&' if '?' in url else '?'}{query}"
        self.timeout_min = timeout_min
        self.queue: list[bytes] = []
        self.stats = {"pushed": 0, "push_errors": 0}

    def push(self, events: list[UidEvent]) -> None:
        run: list[UidEvent] = []
        for event in events:
            if run and run[-1].kind != event.kind:
                self._enqueue(run)
                run = []
            run.append(event)
        if run:
            self._enqueue(run)
        while self.queue:
            if not self.push_xml(self.queue[0]):
                self.stats["push_errors"] += 1
                return
            self.queue.pop(0)
            self.stats["pushed"] += 1

    def _enqueue(self, run: list[UidEvent]) -> None:
        if run[0].kind == "login":
            xml = uid_message([(e.user, e.ip, self.timeout_min) for e in run], [])
        else:
            xml = uid_message([], [(e.user, e.ip) for e in run])
        self.queue.append(xml.encode())
        del self.queue[:-MAX_QUEUE]

    def push_xml(self, body: bytes) -> bool:
        req = urllib.request.Request(self.url, data=body, method="POST",  # noqa: S310  checked by http_url
                                     headers={"Content-Type": "application/xml"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310  checked by http_url
                return resp.status == 200 and b'status="success"' in resp.read(65536)
        except (OSError, urllib.error.URLError):
            return False
