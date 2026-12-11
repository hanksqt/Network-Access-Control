"""nacd wiring with fake sockets, a fake enforcer and fake clocks (phase 9)."""

import copy
import json
import threading
import urllib.request

from nac import eapol
from nac.authn import daemon
from nac.radius import packet as rp
from tests.test_enforce_dhcp import dhcp
from tests.test_session import LAPTOP, NACD, SUPP, eap_response, eapol_from, ether

RADIUS_SECRET = b"Testradiussw1Secret0001"
COA_SECRET = b"TestcoasecopsSecret0001"
R1, R2 = ("10.80.100.11", 1812), ("10.80.100.12", 1812)


def config():
    cfg = copy.deepcopy(NACD)
    cfg["uplink"] = "eth24"
    cfg["acls"] = {"IOT": [{"action": "permit", "proto": "dhcp"}, {"action": "deny", "proto": "ip"}],
                   "QUARANTINE": [{"action": "permit", "proto": "dhcp"}, {"action": "deny", "proto": "ip"}],
                   "CONTRACTOR": [{"action": "permit", "proto": "dhcp"}, {"action": "deny", "proto": "ip"}]}
    cfg["ports"]["eth2"] = dict(cfg["ports"]["eth1"], nas_port=2)
    cfg["radius"] = {"servers": [{"name": "radius1", "address": R1[0]}, {"name": "radius2", "address": R2[0]}],
                     "secret": RADIUS_SECRET.decode(), "timeout_s": 2, "retries": 2, "dead_tries": 1,
                     "deadtime_s": 60, "probe_interval_s": 10}
    cfg["coa"] = {"port": 3799, "clients": [{"address": "10.80.100.40", "secret": COA_SECRET.decode()}]}
    return cfg


class FakeEnforcer:
    def __init__(self):
        self.calls = []

    def init(self, ports, acls):
        self.calls.append(("init", tuple(ports), tuple(sorted(acls))))

    def apply(self, port, vlan, acl, mac):
        self.calls.append(("apply", port, vlan, acl, mac))

    def clear(self, port):
        self.calls.append(("clear", port))

    def bounce(self, port, down):
        self.calls.append(("bounce", port, down))


class Lab:
    def __init__(self, carrier=("eth1",)):
        self.frames = []
        self.radius = []
        self.coa = []
        self.lines = []
        self.warnings = []
        self.enforcer = FakeEnforcer()
        self.carrier = {p: p in carrier for p in ("eth1", "eth2")}
        self.wall = 1_800_000_000.0
        self.mono = 50.0
        self.nacd = daemon.Nacd(
            config(), enforcer=self.enforcer, send_frame=lambda port, frame: self.frames.append((port, frame)),
            radius_send=lambda data, addr: self.radius.append((data, addr)),
            coa_send=lambda data, addr: self.coa.append((data, addr)),
            port_mac=lambda port: f"02:aa:00:00:00:0{port[-1]}", counters=lambda port: (0, 0, 0, 0),
            carrier=lambda port: self.carrier[port], wall=lambda: self.wall, mono=lambda: self.mono,
            emit=self.lines.append, warn=self.warnings.append, first_session_id=10)

    def advance(self, seconds):
        self.wall += seconds
        self.mono += seconds
        self.nacd.tick()

    def events(self):
        return [json.loads(line)["event"] for line in self.lines]

    def answer(self, request, code=rp.ACCESS_ACCEPT, attrs=()):
        req = rp.Packet.decode(request)
        out = rp.Packet(code, req.identifier, attrs=list(attrs))
        return rp.sign_response(out, req.authenticator, RADIUS_SECRET, request_code=req.code)


def identity_frames(lab, port):
    out = []
    for p, frame in lab.frames:
        f = eapol.parse_frame(frame)
        if p == port and f and f.eap and f.eap.type == eapol.IDENTITY and f.eap.code == eapol.REQUEST:
            out.append(f.eap.ident)
    return out


def authorize_eth1(lab):
    lab.nacd.start()
    ident = identity_frames(lab, "eth1")[-1]
    lab.nacd.on_packet("eth1", eap_response(SUPP, ident, eapol.IDENTITY, LAPTOP), outgoing=False)
    data, addr = lab.radius[-1]
    assert addr == R1
    vlan = [(rp.TUNNEL_TYPE, rp.tag_int(13)), (rp.TUNNEL_MEDIUM_TYPE, rp.tag_int(6)),
            (rp.TUNNEL_PRIVATE_GROUP_ID, b"20")]
    lab.nacd.on_radius_datagram(lab.answer(data, attrs=vlan), R1)


def test_start_loads_enforcement_sends_accounting_on_and_asks_up_ports_for_an_identity():
    lab = Lab(carrier=("eth1",))
    lab.nacd.start()
    assert lab.enforcer.calls[0] == ("init", ("eth1", "eth2"), ("CONTRACTOR", "IOT", "QUARANTINE"))
    data, addr = lab.radius[0]
    on = rp.Packet.decode(data)
    assert addr == ("10.80.100.11", 1813) and on.code == rp.ACCOUNTING_REQUEST
    assert on.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.ACCOUNTING_ON
    assert on.get_ip(rp.NAS_IP_ADDRESS) == "10.80.10.2" and rp.verify_request_acct(data, RADIUS_SECRET)
    assert len(identity_frames(lab, "eth1")) == 1 and identity_frames(lab, "eth2") == []
    assert lab.nacd.snapshot("/sessions")[1]["state"] == "down"


def test_eapol_start_becomes_an_identity_request_on_that_port():
    lab = Lab(carrier=("eth1", "eth2"))
    lab.nacd.start()
    lab.frames.clear()
    lab.nacd.on_packet("eth2", eapol_from("02:00:00:00:00:22", eapol.START), outgoing=False)
    assert [p for p, _ in lab.frames] == ["eth2"] and len(identity_frames(lab, "eth2")) == 1
    assert "eapol-start" in lab.events()


def test_carrier_changes_drive_link_up_and_down():
    lab = Lab(carrier=())
    lab.nacd.start()
    assert lab.frames == []
    lab.carrier["eth2"] = True
    lab.advance(0.2)
    assert identity_frames(lab, "eth2")
    lab.carrier["eth2"] = False
    lab.advance(0.2)
    assert lab.events()[-1] == "link-down"
    assert lab.nacd.snapshot("/sessions")[1]["state"] == "down"


def test_outgoing_frames_only_feed_dhcp_snooping():
    lab = Lab()
    authorize_eth1(lab)
    before = len(lab.lines)
    lab.nacd.on_packet("eth1", eapol_from(SUPP, eapol.START), outgoing=True)  # our own EAPOL, or a forwarded one
    lab.nacd.on_packet("eth1", ether("02:00:00:00:66:66"), outgoing=True)  # a frame the bridge forwards out
    assert len(lab.lines) == before
    lab.nacd.on_packet("eth1", dhcp(), outgoing=False)  # an inbound "ACK" is just a frame from the host
    assert lab.nacd.snapshot("/sessions")[0]["ip"] is None
    sent = len(lab.radius)
    lab.nacd.on_packet("eth1", dhcp(), outgoing=True)
    assert lab.nacd.snapshot("/sessions")[0]["ip"] == "10.80.20.150"
    interim = rp.Packet.decode(lab.radius[sent][0])
    assert interim.get_ip(rp.FRAMED_IP_ADDRESS) == "10.80.20.150"


def test_every_action_kind_is_executed():
    lab = Lab()
    authorize_eth1(lab)
    # SendFrame: the identity request; RadiusAuth: the Access-Request; then the Accept gives
    # SendFrame (EAP-Success), Apply, RadiusAcct (Start) and Log.
    assert ("apply", "eth1", 20, None, SUPP) in lab.enforcer.calls
    success = eapol.parse_frame(lab.frames[-1][1]).eap
    assert success.code == eapol.SUCCESS
    start = rp.Packet.decode(lab.radius[-1][0])
    assert start.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.START and lab.radius[-1][1] == ("10.80.100.11",
                                                                                                   1813)
    assert "authorized" in lab.events()
    assert all(json.loads(line)["port"] in ("eth1", "eth2", None) for line in lab.lines)

    # Bounce through CoA: the port goes down now and up after 3 s; the reply goes back to the client.
    coa = rp.Packet(rp.COA_REQUEST, 3).add(rp.CALLING_STATION_ID, "02-00-00-00-00-11")
    coa.add(rp.EVENT_TIMESTAMP, int(lab.wall))
    rp.add_cisco_avpair(coa, "subscriber:command=bounce-host-port")
    data = rp.sign_request(coa, COA_SECRET)
    lab.nacd.on_coa_datagram(data, ("10.80.100.40", 40000))
    (reply, to), = lab.coa
    assert to == ("10.80.100.40", 40000) and rp.Packet.decode(reply).code == rp.COA_ACK
    assert lab.enforcer.calls[-2:] == [("clear", "eth1"), ("bounce", "eth1", True)]
    assert "coa" in lab.events()
    lab.advance(2.5)
    assert lab.enforcer.calls[-1] == ("bounce", "eth1", True)
    lab.advance(0.5)
    assert lab.enforcer.calls[-1] == ("bounce", "eth1", False)


def test_link_down_clears_the_port():
    lab = Lab()
    authorize_eth1(lab)
    lab.carrier["eth1"] = False
    lab.advance(0.2)
    assert lab.enforcer.calls[-1] == ("clear", "eth1")
    stop = rp.Packet.decode(lab.radius[-1][0])
    assert stop.get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.LOST_CARRIER


def test_server_alive_reauthenticates_critical_sessions():
    lab = Lab()
    lab.nacd.start()
    ident = identity_frames(lab, "eth1")[-1]
    lab.nacd.on_packet("eth1", eap_response(SUPP, ident, eapol.IDENTITY, LAPTOP), outgoing=False)
    for _ in range(30):
        lab.advance(0.5)
    assert [s["alive"] for s in lab.nacd.snapshot("/servers")] == [False, False]
    assert lab.nacd.snapshot("/sessions")[0]["method"] == "critical"
    assert ("apply", "eth1", 50, None, SUPP) in lab.enforcer.calls
    for _ in range(3):  # radius1 was marked dead at 56 s: its first probe goes at 66 s, answered within 2 s
        lab.advance(0.5)
    probes = [(d, a) for d, a in lab.radius if rp.Packet.decode(d).code == rp.STATUS_SERVER and a == R1]
    assert probes
    lab.frames.clear()
    lab.nacd.on_radius_datagram(lab.answer(probes[-1][0]), R1)
    assert "server-alive" in lab.events()
    assert lab.enforcer.calls[-1] == ("clear", "eth1")
    assert identity_frames(lab, "eth1") and lab.nacd.snapshot("/sessions")[0]["state"] == "connecting"


def test_stale_and_unknown_datagrams_are_harmless():
    lab = Lab()
    lab.nacd.start()
    lab.nacd.on_radius_datagram(b"\x02\x00\x00\x14" + bytes(16), R1)
    lab.nacd.on_coa_datagram(b"junk", ("10.80.100.99", 1))
    assert lab.coa == []
    assert lab.events()[-1] == "coa"


def test_snapshots():
    lab = Lab()
    authorize_eth1(lab)
    sessions = lab.nacd.snapshot("/sessions")
    assert [s["port"] for s in sessions] == ["eth1", "eth2"]
    assert sessions[0]["acct_session_id"] == "SW1-0000000A"
    servers = lab.nacd.snapshot("/servers")
    assert servers[0] == {"name": "radius1", "address": "10.80.100.11", "alive": True, "dead_for_s": None}
    events = lab.nacd.snapshot("/events")
    assert {"ts", "port", "event"} <= set(events[-1])
    state = lab.nacd.snapshot("/state")
    assert set(state) == {"nas", "sessions", "servers", "events"} and state["nas"]["ip"] == "10.80.10.2"
    assert lab.nacd.snapshot("/nope") is None


def test_status_api_over_http():
    lab = Lab()
    lab.nacd.start()
    server = daemon.status_server(lab.nacd, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        with urllib.request.urlopen(base + "/sessions", timeout=5) as resp:  # noqa: S310  http to loopback
            assert resp.headers["Content-Type"] == "application/json"
            assert [s["port"] for s in json.load(resp)] == ["eth1", "eth2"]
        try:
            urllib.request.urlopen(base + "/missing", timeout=5)  # noqa: S310  http to loopback
            raise AssertionError("expected 404")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
    finally:
        server.shutdown()
        server.server_close()


def test_enforcement_failures_are_reported_and_do_not_stop_nacd():
    lab = Lab()

    def broken(*args):
        raise RuntimeError("nft: Could not process rule")

    lab.enforcer.apply = broken
    authorize_eth1(lab)
    assert any("enforcement failed: nft: Could not process rule" in w for w in lab.warnings)
    assert lab.nacd.snapshot("/sessions")[0]["state"] == "authorized"
    lab.advance(0.2)
    assert "enforce" not in " ".join(lab.events())
