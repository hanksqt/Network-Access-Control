"""Quarantine playbook and the CoA sender (PROJECT_SPEC.md phase 10, 2.7 H, W34, W35, W36).

An alert names an IP; useridd says which RADIUS session has it; the MAC goes on the quarantine
list FreeRADIUS checks on every Accept (W36), and a CoA puts the QUARANTINE ACL on the live session.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import socket
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from nac.radius import packet as rp

QUARANTINE_ACL = "QUARANTINE"
COA_PORT = 3799
MAX_REASON = 200
_INCIDENT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


# CoA.


def build_coa(secret: bytes, *, nas_ip: str, mac: str | None = None, session_id: str | None = None,
              filter_id: str | None = None, command: str | None = None, disconnect: bool = False,
              now: float | None = None) -> tuple[rp.Packet, bytes]:
    """A signed CoA-Request (Filter-Id or one Cisco command) or Disconnect-Request, with Message-Authenticator."""
    if not mac and not session_id:
        raise ValueError("a CoA needs --mac or --session-id")
    if sum((filter_id is not None, command is not None, disconnect)) != 1:
        raise ValueError("a CoA needs exactly one of filter_id, command or disconnect")
    pkt = rp.Packet(rp.DISCONNECT_REQUEST if disconnect else rp.COA_REQUEST, secrets.randbelow(256))
    pkt.add(rp.NAS_IP_ADDRESS, nas_ip)
    if mac:
        pkt.add(rp.CALLING_STATION_ID, rp.mac_ietf(mac))
    if session_id:
        pkt.add(rp.ACCT_SESSION_ID, session_id)
    pkt.add(rp.EVENT_TIMESTAMP, int(time.time() if now is None else now))
    if filter_id is not None:
        pkt.add(rp.FILTER_ID, filter_id)
    if command is not None:
        rp.add_cisco_avpair(pkt, f"subscriber:command={command}")
    return pkt, rp.sign_request(pkt, secret)


def send_coa(data: bytes, pkt: rp.Packet, host: str, port: int, secret: bytes, *, timeout: float = 2.0,
             tries: int = 3) -> dict:
    """Send (retransmitting the same bytes) and wait for a verified reply from host:port."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _ in range(tries):
            sock.sendto(data, (host, port))
            deadline = time.monotonic() + timeout
            while (left := deadline - time.monotonic()) > 0:
                sock.settimeout(left)
                try:
                    reply, src = sock.recvfrom(4096)
                except TimeoutError:
                    break
                if src != (host, port) or len(reply) < rp.HEADER_LEN or reply[1] != pkt.identifier:
                    continue
                if not rp.verify_response(reply, pkt.authenticator, secret, require_ma=True, request_code=pkt.code):
                    continue
                answer = rp.Packet.decode(reply)
                if answer.code in (rp.COA_NAK, rp.DISCONNECT_NAK):
                    return {"result": answer.name, "error": answer.get_int(rp.ERROR_CAUSE)}
                return {"result": answer.name}
    return {"result": "no reply"}


def result_text(result: dict) -> str:
    if result.get("error") is not None:
        return f"{result['result']} error {result['error']}"
    return result["result"]


def run_coa(args: argparse.Namespace) -> int:
    """`nac coa`: prints the reply (`CoA-ACK`, `CoA-NAK error 503`, `Disconnect-ACK`) or `no reply`."""
    secret = Path(args.secret_file).read_text().strip().encode()
    pkt, data = build_coa(secret, nas_ip=args.nas, mac=args.mac, session_id=args.session_id,
                          filter_id=args.filter_id, command=args.command, disconnect=args.disconnect)
    result = send_coa(data, pkt, args.nas, args.port, secret)
    print(result_text(result))
    return 0 if result["result"] != "no reply" else 1


# Files.


def _write_atomic(path: Path, text: str, mode: int = 0o644) -> None:
    """Replace the file in one rename; readable by FreeRADIUS (freerad) through the bind mount, and owned
    like the file it replaces (or its directory), so secops running as root leaves no root files in build/."""
    owner = path if path.exists() else path.parent
    st = owner.stat()
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass  # not root and a different owner: keep our own
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class QuarantineList:
    """One MAC per line, AA-BB-CC-DD-EE-FF, read by quarantine-check on the RADIUS servers."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def macs(self) -> list[str]:
        try:
            lines = self.path.read_text().split()
        except FileNotFoundError:
            return []
        out = []
        for line in lines:
            try:
                mac = rp.mac_ietf(line)
            except ValueError:
                continue
            if mac not in out:
                out.append(mac)
        return out

    def contains(self, mac: str) -> bool:
        return rp.mac_ietf(mac) in self.macs()

    def add(self, mac: str) -> bool:
        mac = rp.mac_ietf(mac)
        with self.lock:
            macs = self.macs()
            if mac in macs:
                return False
            _write_atomic(self.path, "".join(f"{m}\n" for m in [*macs, mac]))
            return True

    def remove(self, mac: str) -> bool:
        mac = rp.mac_ietf(mac)
        with self.lock:
            macs = self.macs()
            if mac not in macs:
                return False
            _write_atomic(self.path, "".join(f"{m}\n" for m in macs if m != mac))
            return True


def record(incidents_dir: str | Path, incident: dict) -> Path:
    if not _INCIDENT_ID.fullmatch(str(incident.get("id", ""))):
        raise ValueError(f"bad incident id {incident.get('id')!r}")
    path = Path(incidents_dir) / f"{incident['id']}.json"
    _write_atomic(path, json.dumps(incident, indent=2) + "\n")
    return path


# The playbook.


class Playbook:
    """`lookup(ip=...)` or `lookup(mac=...)` returns useridd sessions; `coa(**kw)` sends one CoA."""

    def __init__(self, lookup: Callable[..., list[dict]], coa: Callable[..., dict], quarantine: QuarantineList,
                 incidents: str | Path, clock: Callable[[], float] = time.time):
        self.lookup = lookup
        self.coa = coa
        self.quarantine = quarantine
        self.incidents = Path(incidents)
        self.clock = clock

    def _step(self, incident: dict, step: str, **detail) -> None:
        incident["timeline"].append({"step": step, "ts": round(self.clock(), 3), **detail})

    def _session(self, **query) -> dict | None:
        found = self.lookup(**query)
        return max(found, key=lambda s: s.get("last_seen") or 0) if found else None

    def alert(self, body: object) -> tuple[int, dict]:
        if not isinstance(body, dict):
            return 400, {"error": "expected a JSON object"}
        ip, reason = body.get("ip"), body.get("reason", "")
        try:
            ip = str(ipaddress.IPv4Address(ip)) if isinstance(ip, str) else None
        except ValueError:
            ip = None
        if ip is None:
            return 400, {"error": "ip must be an IPv4 address"}
        if not isinstance(reason, str) or len(reason) > MAX_REASON:
            return 400, {"error": f"reason must be a string of at most {MAX_REASON} characters"}

        incident = {"id": f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime(self.clock()))}-{secrets.token_hex(3)}",
                    "type": "quarantine", "ip": ip, "reason": reason, "timeline": []}
        self._step(incident, "alert", ip=ip, reason=reason)
        session = self._session(ip=ip)
        if session is None:
            return 404, {"error": f"no RADIUS session has {ip}"}
        incident.update(user=session.get("userid") or session.get("user"), mac=session["mac"],
                        nas_ip=session["nas_ip"], port=session.get("port"), session_id=session["session_id"])
        self._step(incident, "session", session=session)
        added = self.quarantine.add(session["mac"])
        self._step(incident, "quarantine-list", mac=session["mac"], added=added)
        result = self.coa(nas_ip=session["nas_ip"], mac=session["mac"], session_id=session["session_id"],
                          filter_id=QUARANTINE_ACL)
        self._step(incident, "coa", **result)
        incident["coa"] = result
        record(self.incidents, incident)
        return (200 if result.get("result") == "CoA-ACK" else 502), incident

    def release(self, body: object) -> tuple[int, dict]:
        if not isinstance(body, dict) or not isinstance(body.get("mac"), str):
            return 400, {"error": "expected {\"mac\": \"...\"}"}
        try:
            mac = rp.mac_ietf(body["mac"])
        except ValueError:
            return 400, {"error": "mac must be a MAC address"}
        removed = self.quarantine.remove(mac)
        session = self._session(mac=mac)
        if session is None:
            return 404, {"mac": mac, "removed": removed, "error": f"no RADIUS session for {mac}"}
        result = self.coa(nas_ip=session["nas_ip"], mac=mac, session_id=session["session_id"],
                          command="reauthenticate")
        incident = {"id": f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime(self.clock()))}-{secrets.token_hex(3)}",
                    "type": "release", "mac": mac, "removed": removed, "session_id": session["session_id"],
                    "coa": result, "timeline": []}
        self._step(incident, "release", mac=mac, removed=removed)
        self._step(incident, "coa", **result)
        record(self.incidents, incident)
        return (200 if result.get("result") == "CoA-ACK" else 502), incident
