"""RADIUS client: retransmission, failover, dead servers and Status-Server revival (phase 8)."""

import socket
import threading

from nac.radius import packet as rp
from nac.radius.client import RadiusClient, Reply, ServerConfig, ServerEvent

SECRET = b"Testradiussw1Secret0001"
R1, R2 = ("10.80.100.11", 1812), ("10.80.100.12", 1812)
ATTRS = ((rp.USER_NAME, b"host/laptop1.corp.nac.test"), (rp.EAP_MESSAGE, b"\x02\x01\x00\x05\x01"))


class Net:
    """Fake send, plus a clock."""

    def __init__(self):
        self.sent = []
        self.t = 100.0

    def send(self, data, addr):
        self.sent.append((data, addr))

    def clock(self):
        return self.t


def make(net, **kw):
    servers = [ServerConfig("radius1", R1[0], SECRET), ServerConfig("radius2", R2[0], SECRET)]
    args = {"timeout": 2, "retries": 2, "dead_tries": 1, "deadtime": 60, "probe_interval": 10,
            "nas_ip": "10.80.10.2", "require_ma": True} | kw
    return RadiusClient(servers, net.send, clock=net.clock, **args)


def advance(net, client, seconds):
    net.t += seconds
    return client.tick(net.t)


def answer(request, code=rp.ACCESS_ACCEPT, secret=SECRET, ma=True, attrs=()):
    req = rp.Packet.decode(request)
    reply = rp.Packet(code, req.identifier, attrs=list(attrs))
    return rp.sign_response(reply, req.authenticator, secret, ma=ma, request_code=req.code)


def replies(results):
    return [r for r in results if isinstance(r, Reply)]


def events(results):
    return [(r.event, r.server) for r in results if isinstance(r, ServerEvent)]


# 1


def test_a_valid_reply_completes_the_request():
    net = Net()
    c = make(net)
    assert c.send_auth("eth1#1", ATTRS) == []
    data, addr = net.sent[0]
    assert addr == R1
    req = rp.Packet.decode(data)
    assert req.code == rp.ACCESS_REQUEST and req.attrs[0][0] == rp.MESSAGE_AUTHENTICATOR
    assert rp.verify_request_access(data, SECRET)
    (r,) = c.on_datagram(answer(data, attrs=[(rp.FILTER_ID, b"IOT")]), R1)
    assert r.tag == "eth1#1" and r.packet.code == rp.ACCESS_ACCEPT and r.packet.get_str(rp.FILTER_ID) == "IOT"
    assert c.on_datagram(answer(data), R1) == []  # already completed


def test_a_reply_without_message_authenticator_is_dropped():
    net = Net()
    c = make(net)
    c.send_auth("eth1#1", ATTRS)
    data = net.sent[0][0]
    assert replies(c.on_datagram(answer(data, ma=False), R1)) == []
    assert c.stats["dropped"] == 1
    (r,) = replies(c.on_datagram(answer(data), R1))  # the request is still pending
    assert r.tag == "eth1#1"


def test_challenge_and_reject_complete_too():
    net = Net()
    c = make(net)
    c.send_auth("a", ATTRS)
    c.send_auth("b", ATTRS)
    (ra,) = c.on_datagram(answer(net.sent[0][0], rp.ACCESS_CHALLENGE), R1)
    (rb,) = c.on_datagram(answer(net.sent[1][0], rp.ACCESS_REJECT), R1)
    assert (ra.tag, ra.packet.code, rb.tag, rb.packet.code) == ("a", rp.ACCESS_CHALLENGE, "b", rp.ACCESS_REJECT)
    assert rp.Packet.decode(net.sent[0][0]).identifier != rp.Packet.decode(net.sent[1][0]).identifier


# 2


def test_a_reply_signed_with_the_wrong_secret_is_ignored():
    net = Net()
    c = make(net)
    c.send_auth("eth1#1", ATTRS)
    assert c.on_datagram(answer(net.sent[0][0], secret=b"wrong-secret"), R1) == []


def test_replies_from_the_wrong_address_or_port_or_junk_are_ignored():
    net = Net()
    c = make(net)
    c.send_auth("eth1#1", ATTRS)
    good = answer(net.sent[0][0])
    assert c.on_datagram(good, R2) == []
    assert c.on_datagram(good, (R1[0], 1813)) == []
    assert c.on_datagram(b"\x02\x00", R1) == []
    assert c.on_datagram(good[:1] + bytes([(good[1] + 1) & 0xFF]) + good[2:], R1) == []
    assert replies(c.on_datagram(good, R1))


# 3


def test_timeouts_retransmit_the_same_bytes_then_fail_over_and_mark_dead():
    net = Net()
    c = make(net)
    c.send_auth("eth1#1", ATTRS)
    first = net.sent[0]
    assert advance(net, c, 1.5) == [] and len(net.sent) == 1
    for n in (2, 3):
        advance(net, c, 2)
        assert net.sent[-1] == first and len(net.sent) == n  # identical bytes: same id and authenticator
    results = advance(net, c, 2)
    assert events(results) == [("server-dead", "radius1")]
    data, addr = net.sent[-1]
    assert addr == R2 and data != first[0]
    assert rp.Packet.decode(data).authenticator != rp.Packet.decode(first[0]).authenticator
    assert [s["alive"] for s in c.status(net.t)] == [False, True]
    (r,) = replies(c.on_datagram(answer(data), R2))
    assert r.tag == "eth1#1"
    # radius1 is skipped while dead.
    c.send_auth("eth1#2", ATTRS)
    assert net.sent[-1][1] == R2


def test_dead_tries_counts_consecutive_failures():
    net = Net()
    c = make(net, dead_tries=2)
    c.send_auth("a", ATTRS)
    for _ in range(3):
        advance(net, c, 2)
    assert net.sent[-1][1] == R2
    assert all(s["alive"] for s in c.status(net.t))


def test_marking_a_server_dead_fails_over_its_other_requests_at_once():
    net = Net()
    c = make(net)
    c.send_auth("a", ATTRS)
    advance(net, c, 1)
    c.send_auth("b", ATTRS)
    for _ in range(3):
        advance(net, c, 2)
    assert sorted(addr for _, addr in net.sent[-2:]) == [R2, R2]


# 4


def test_all_dead_completes_pending_with_no_server_and_fails_new_ones_at_once():
    net = Net()
    c = make(net)
    c.send_auth("eth1#1", ATTRS)
    results = []
    for _ in range(6):
        results += advance(net, c, 2)
    assert events(results) == [("server-dead", "radius1"), ("server-dead", "radius2")]
    assert [(r.tag, r.packet) for r in replies(results)] == [("eth1#1", None)]
    assert c.all_dead()
    sent = len(net.sent)
    assert c.send_auth("eth1#2", ATTRS) == [Reply("eth1#2", None)]
    assert len(net.sent) == sent


# 5


def test_status_server_answer_revives_a_dead_server():
    net = Net()
    c = make(net)
    c.send_auth("a", ATTRS)
    for _ in range(6):
        advance(net, c, 2)
    assert c.all_dead()
    assert advance(net, c, 3) == []
    assert not any(rp.Packet.decode(d).code == rp.STATUS_SERVER for d, _ in net.sent)
    advance(net, c, 1)  # probe_interval after radius1 was marked dead (radius2's comes 6 s later)
    probes = [(d, a) for d, a in net.sent if rp.Packet.decode(d).code == rp.STATUS_SERVER]
    assert [a for _, a in probes] == [R1]
    probe = rp.Packet.decode(probes[0][0])
    assert probe.attrs[0][0] == rp.MESSAGE_AUTHENTICATOR and rp.verify_request_access(probes[0][0], SECRET)
    assert probe.get_ip(rp.NAS_IP_ADDRESS) == "10.80.10.2"
    assert c.on_datagram(answer(probes[0][0], ma=False), R1) == []  # W39: no Message-Authenticator, no revival
    assert events(c.on_datagram(answer(probes[0][0]), R1)) == [("server-alive", "radius1")]
    assert not c.all_dead()
    c.send_auth("b", ATTRS)
    assert net.sent[-1][1] == R1


def test_unanswered_probes_keep_the_server_dead_past_deadtime():
    net = Net()
    c = make(net)
    c.send_auth("a", ATTRS)
    for _ in range(6):
        advance(net, c, 2)
    for _ in range(10):
        assert events(advance(net, c, 10)) == []
    assert c.all_dead()
    assert c.status(net.t)[0]["dead_for_s"] >= 100


def test_without_probing_deadtime_ends_the_dead_state():
    net = Net()
    c = make(net, probe_interval=0)
    c.send_auth("a", ATTRS)
    for _ in range(6):
        advance(net, c, 2)
    assert events(advance(net, c, 60)) == [("server-alive", "radius1"), ("server-alive", "radius2")]
    assert not any(rp.Packet.decode(d).code == rp.STATUS_SERVER for d, _ in net.sent)


# 6


def test_mab_password_is_hidden_with_the_request_authenticator():
    net = Net()
    c = make(net)
    c.send_auth("eth3#1", ((rp.USER_NAME, b"02-00-00-00-00-33"),), password="02-00-00-00-00-33")
    data = net.sent[0][0]
    req = rp.Packet.decode(data)
    assert rp.unhide_password(req.get(rp.USER_PASSWORD), SECRET, req.authenticator) == b"02-00-00-00-00-33"
    assert req.attrs[0][0] == rp.MESSAGE_AUTHENTICATOR and rp.verify_request_access(data, SECRET)


# 7


def test_accounting_uses_the_md5_request_authenticator():
    net = Net()
    c = make(net)
    assert c.send_acct(((rp.ACCT_STATUS_TYPE, rp.tag_int(1)), (rp.ACCT_SESSION_ID, b"SW1-0000000A"))) == []
    data, addr = net.sent[0]
    assert addr == ("10.80.100.11", 1813)
    assert rp.Packet.decode(data).code == rp.ACCOUNTING_REQUEST
    assert rp.verify_request_acct(data, SECRET)
    assert c.on_datagram(answer(data, rp.ACCOUNTING_RESPONSE, ma=False), ("10.80.100.11", 1813)) == []
    assert c.pending_count() == 0


def test_lost_accounting_fails_over_and_is_dropped_when_all_are_dead():
    net = Net()
    c = make(net)
    c.send_acct(((rp.ACCT_SESSION_ID, b"SW1-0000000A"),))
    results = []
    for _ in range(6):
        results += advance(net, c, 2)
    assert ("10.80.100.12", 1813) in [a for _, a in net.sent]
    assert replies(results) == [] and c.pending_count() == 0 and c.stats["acct_lost"] == 1


def test_send_errors_are_treated_as_lost_packets():
    net = Net()
    c = make(net)

    def broken(data, addr):
        raise OSError("network unreachable")

    c.send = broken
    assert c.send_auth("a", ATTRS) == []
    c.send = net.send
    advance(net, c, 2)
    assert len(net.sent) == 1


# 8


def test_real_udp_round_trip_on_loopback():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(5)
    port = srv.getsockname()[1]

    def serve():
        data, addr = srv.recvfrom(4096)
        if rp.verify_request_access(data, SECRET):
            srv.sendto(answer(data, attrs=[(rp.FILTER_ID, b"IOT")]), addr)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.bind(("127.0.0.1", 0))
    cli.settimeout(5)
    try:
        client = RadiusClient([ServerConfig("lo", "127.0.0.1", SECRET, auth_port=port)], cli.sendto, timeout=2,
                              retries=2, dead_tries=1, deadtime=60, probe_interval=10, nas_ip="127.0.0.1",
                              require_ma=True)
        client.send_auth("lo#1", ATTRS, password="pw")
        data, src = cli.recvfrom(4096)
        (r,) = client.on_datagram(data, src)
        assert r.tag == "lo#1" and r.packet.get_str(rp.FILTER_ID) == "IOT"
    finally:
        thread.join(5)
        srv.close()
        cli.close()


def test_from_nacd():
    cfg = {"nas": {"ip": "10.80.10.2"}, "radius": {
        "servers": [{"name": "radius1", "address": "10.80.100.11"}, {"name": "radius2", "address": "10.80.100.12"}],
        "secret": "Testradiussw1Secret0001", "timeout_s": 2, "retries": 2, "dead_tries": 1, "deadtime_s": 60,
        "probe_interval_s": 10}}
    net = Net()
    c = RadiusClient.from_nacd(cfg, net.send, clock=net.clock)
    c.send_auth("a", ATTRS)
    assert net.sent[0][1] == R1 and rp.verify_request_access(net.sent[0][0], SECRET)
    assert [s["name"] for s in c.status(net.t)] == ["radius1", "radius2"]
