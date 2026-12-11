"""RADIUS self-test, run from secops against one server (PROJECT_SPEC.md phase 6, scenario S01, S16).

Cases: BlastRADIUS (an Access-Request without Message-Authenticator must be dropped, W37),
Status-Server, eapol_test for every EAP identity, and MAB probes. EAP results are read back from
the server's event log line (2.12.6), matched by a Calling-Station-Id unique to each case, so the
log format is tested too and a reject is only a pass if the server really rejected.
"""

from __future__ import annotations

import argparse
import pathlib
import socket
import subprocess
import time
from dataclasses import dataclass

from nac.radius import packet as rp

AUTH_PORT = 1812
TESTER_DIR = "/lab/tester"
NAS_IP = "10.80.100.40"


@dataclass
class Expect:
    accept: bool
    vlan: str = ""
    filter_id: str = ""


# identity -> expected result (section 2.9 policy).
EAP_CASES = {
    "laptop1.corp.nac.test": Expect(True, "20"),
    "laptop2.corp.nac.test": Expect(False),  # revoked
    "laptop3.corp.nac.test": Expect(False),  # expired
    "laptop4.corp.nac.test": Expect(False),  # wrong EKU
    "rogue.corp.nac.test": Expect(False),  # signed by the Rogue CA
    "alice": Expect(True, "20"),
    "bob": Expect(True, "20", "CONTRACTOR"),
    "eve": Expect(False),  # no such user
}
MAB_CASES = {
    "02-00-00-00-00-33": Expect(True, "40", "IOT"),  # the lobby printer
    "02-00-00-00-00-99": Expect(False),  # unknown
}


class Server:
    def __init__(self, address: str, secret: bytes, timeout: float = 3.0):
        self.address, self.secret, self.timeout = address, secret, timeout

    def exchange(self, data: bytes) -> bytes | None:
        """Send one datagram and return the first reply with the same identifier, or None."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(data, (self.address, AUTH_PORT))
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                try:
                    reply, _ = sock.recvfrom(4096)
                except TimeoutError:
                    return None
                if len(reply) >= 20 and reply[1] == data[1]:
                    return reply
        return None


def _mab_request(mac: str, ident: int) -> rp.Packet:
    pkt = rp.Packet(rp.ACCESS_REQUEST, ident)
    pkt.add(rp.USER_NAME, mac).add(rp.NAS_IP_ADDRESS, NAS_IP).add(rp.SERVICE_TYPE, rp.ServiceType.CALL_CHECK)
    pkt.add(rp.CALLING_STATION_ID, mac).add(rp.NAS_PORT_TYPE, rp.NasPortType.ETHERNET)
    return pkt


def case_blastradius(server: Server) -> tuple[bool, str]:
    pkt = _mab_request("02-00-00-00-00-33", 201)
    pkt.authenticator = rp.new_authenticator()
    pkt.add(rp.USER_PASSWORD, rp.hide_password("02-00-00-00-00-33", server.secret, pkt.authenticator))
    reply = server.exchange(pkt.encode())
    if reply is None:
        return True, "Access-Request without Message-Authenticator DROPPED"
    return False, f"answered with {rp.CODE_NAMES.get(reply[0], reply[0])}, should have been dropped (W37)"


def case_status_server(server: Server) -> tuple[bool, str]:
    pkt = rp.Packet(rp.STATUS_SERVER, 202).add(rp.NAS_IDENTIFIER, "secops-selftest")
    raw = rp.sign_request(pkt, server.secret)
    reply = server.exchange(raw)
    if reply is None:
        return False, "no answer"
    if not rp.verify_response(reply, pkt.authenticator, server.secret, request_code=rp.STATUS_SERVER):
        return False, "answer failed authenticator or Message-Authenticator checks"
    return True, f"answered {rp.CODE_NAMES.get(reply[0], reply[0])}"


def case_mab(server: Server, mac: str, expect: Expect, ident: int) -> tuple[bool, str]:
    pkt = _mab_request(mac, ident)
    raw = rp.sign_request(pkt, server.secret, password=mac)
    reply = server.exchange(raw)
    if reply is None:
        return False, "no answer"
    if not rp.verify_response(reply, pkt.authenticator, server.secret):
        return False, "reply failed authenticator or Message-Authenticator checks"
    dec = rp.Packet.decode(reply)
    vlan = dec.get(rp.TUNNEL_PRIVATE_GROUP_ID)
    got = Expect(dec.code == rp.ACCESS_ACCEPT, rp.tagged_str(vlan)[1].decode() if vlan else "",
                 dec.get_str(rp.FILTER_ID) or "")
    return got == expect, f"{dec.name} vlan={got.vlan or '-'} filter={got.filter_id or '-'}"


class EventLog:
    """Reads the server's event log lines written after `mark()`."""

    def __init__(self, path: str | None):
        self.path = pathlib.Path(path) if path else None
        self.offset = 0

    def mark(self) -> None:
        self.offset = self.path.stat().st_size if self.path and self.path.exists() else 0

    def find_auth(self, csi: str, wait: float = 3.0) -> list[str] | None:
        """The fields of the first auth line for this Calling-Station-Id since mark()."""
        if not self.path:
            return None
        deadline = time.monotonic() + wait
        while True:
            if self.path.exists():
                with self.path.open("rb") as fh:
                    fh.seek(self.offset)
                    for raw in fh.read().decode("utf-8", errors="replace").splitlines():
                        fields = raw.split("|")
                        if len(fields) == 11 and fields[0] == "auth" and fields[3] == csi:
                            return fields
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.2)


def accept_user_names(eapol_output: str) -> list[str]:
    """User-Name values in the last Access-Accept eapol_test printed."""
    section = eapol_output.rsplit("code=2 (Access-Accept)", 1)
    if len(section) != 2:
        return []
    names, lines = [], section[1].splitlines()
    for i, line in enumerate(lines):
        if line.strip().startswith("RADIUS message:"):
            break
        if line.strip().startswith("Attribute 1 (User-Name)") and i + 1 < len(lines):
            value = lines[i + 1].strip()
            if value.startswith("Value: '") and value.endswith("'"):
                names.append(value[len("Value: '"):-1])
    return names


def case_eap(server: Server, events: EventLog, identity: str, expect: Expect, mac: str) -> tuple[bool, str]:
    csi = rp.mac_ietf(mac)
    events.mark()
    cmd = ["eapol_test", "-c", f"{TESTER_DIR}/{identity}.conf", "-a", server.address,
           "-s", server.secret.decode(), "-M", mac, "-t", "15", "-r", "0"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"eapol_test failed to run: {exc}"
    accepted = proc.returncode == 0
    if events.path is None:
        return accepted == expect.accept, "SUCCESS" if accepted else "FAILURE"
    line = events.find_auth(csi)
    if line is None:
        return False, f"eapol_test {'SUCCESS' if accepted else 'FAILURE'}, no event log line for {csi}"
    got = Expect(line[1] == "Access-Accept", line[7], line[8])
    detail = f"{line[1]} user={line[2]} vlan={got.vlan or '-'} filter={got.filter_id or '-'}"
    if accepted != got.accept:
        return False, f"eapol_test and the event log disagree: {detail}"
    if accepted and "." not in identity:
        # PEAP: the Accept must carry the inner user name only, not the anonymous one (W19).
        names = accept_user_names(proc.stdout)
        if names != [identity]:
            return False, f"Access-Accept User-Name {names}, expected [{identity!r}] (W19)"
        detail += f" reply-user={identity}"
    return got == expect, detail


def run(args: argparse.Namespace) -> int:
    secret = pathlib.Path(args.secret_file).read_text().strip().encode()
    server = Server(args.server, secret)
    cases: list[tuple[str, object]] = [("blastradius", lambda: case_blastradius(server))]
    if args.only != "blastradius":
        events = EventLog(args.events)
        cases.append(("status-server", lambda: case_status_server(server)))
        for i, (identity, expect) in enumerate(EAP_CASES.items()):
            mac = f"02:00:00:00:a0:{i + 1:02x}"
            cases.append((f"eap {identity}", lambda i=identity, e=expect, m=mac: case_eap(server, events, i, e, m)))
        for i, (mac, expect) in enumerate(MAB_CASES.items()):
            cases.append((f"mab {mac}", lambda m=mac, e=expect, n=i: case_mab(server, m, e, 210 + n)))
    failed = 0
    for name, case in cases:
        ok, detail = case()
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:28s} {detail}", flush=True)
    if failed:
        print(f"SELFTEST FAIL ({failed} of {len(cases)} failed)")
        return 1
    print("SELFTEST PASS")
    return 0
