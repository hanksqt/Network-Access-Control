"""CoA and Disconnect handling on the switch, RFC 5176 (phase 8, 2.7 H, W34, W35)."""

import copy
import itertools

import pytest

from nac import eapol
from nac.authn import coa
from nac.authn.session import Apply, Bounce, Clear, Log, NasInfo, PortConfig, PortSession, RadiusAcct, RadiusAuth
from nac.radius import packet as rp
from tests.test_session import LAPTOP, NACD, PRINTER, SUPP, eap_response, ether, identity_id, one, pkt, reply

SECRET = b"TestcoasecopsSecret0001"
SECOPS = ("10.80.100.40", 40123)
NOW = 1_800_000_000
CFG = coa.CoaConfig("10.80.10.2", "sw1.nac.test", {"10.80.100.40": SECRET})


def build():
    """eth1: laptop1 by 802.1X with an IP (SW1-0000000A); eth3: the printer by MAB (SW1-0000000B)."""
    cfg = copy.deepcopy(NACD)
    cfg["ports"]["eth3"] = dict(cfg["ports"]["eth1"], nas_port=3)
    ids = itertools.count(10)
    clock = [1000.0]
    sessions = {
        port: PortSession(PortConfig.from_nacd(cfg, port), NasInfo.from_nacd(cfg), f"02:aa:00:00:00:0{port[-1]}",
                          lambda: f"SW1-{next(ids):08X}", lambda: clock[0], lambda: (0, 0, 0, 0))
        for port in ("eth1", "eth3")
    }
    s = sessions["eth1"]
    auth = one(s.on_eapol(eap_response(SUPP, identity_id(s.link_up()), eapol.IDENTITY, LAPTOP)), RadiusAuth)
    s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="20"))
    s.on_dhcp(SUPP, "10.80.20.150")
    s = sessions["eth3"]
    s.link_up()
    s.on_frame(ether(PRINTER))
    for _ in range(3):
        clock[0] += 5
        acts = s.tick(clock[0])
    s.on_radius(one(acts, RadiusAuth).tag, reply(rp.ACCESS_ACCEPT, vlan="40", filter_id="IOT"))
    assert [sessions[p].status()["acct_session_id"] for p in ("eth1", "eth3")] == ["SW1-0000000A", "SW1-0000000B"]
    return sessions


def request(code=rp.COA_REQUEST, *attrs, ts=NOW, secret=SECRET, ma=True, ident=7, cisco=()):
    p = rp.Packet(code, ident)
    for typ, value in attrs:
        p.add(typ, value)
    for text in cisco:
        rp.add_cisco_avpair(p, text)
    if ts is not None:
        p.add(rp.EVENT_TIMESTAMP, ts)
    return rp.sign_request(p, secret, ma=ma)


def run(data, sessions, cache=None, src=SECOPS, now=NOW):
    return coa.handle(data, src, sessions, CFG, {} if cache is None else cache, now)


def answer(result, data):
    """The reply, checked against the request: (code name, Error-Cause)."""
    req = rp.Packet.decode(data)
    assert rp.verify_response(result.reply, req.authenticator, SECRET, require_ma=True, request_code=req.code)
    r = rp.Packet.decode(result.reply)
    assert r.identifier == req.identifier
    return r.name, r.get_int(rp.ERROR_CAUSE)


BY_MAC = (rp.CALLING_STATION_ID, "02-00-00-00-00-11")


# 1


def test_filter_id_quarantine_acks_and_changes_the_acl():
    sessions = build()
    data = request(rp.COA_REQUEST, (rp.NAS_IP_ADDRESS, "10.80.10.2"), BY_MAC, (rp.ACCT_SESSION_ID, "SW1-0000000A"),
                   (rp.FILTER_ID, "QUARANTINE"))
    result = run(data, sessions)
    assert answer(result, data) == ("CoA-ACK", None)
    assert result.port == "eth1"
    assert one(result.actions, Apply) == Apply(20, "QUARANTINE", SUPP)
    assert pkt(one(result.actions, RadiusAcct).attrs).get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.INTERIM_UPDATE
    assert sessions["eth1"].status()["acl"] == "QUARANTINE"
    assert sessions["eth3"].status()["acl"] == "IOT"
    assert result.record["event"] == "coa" and result.record["result"] == "CoA-ACK"


def test_vlan_change_with_tagged_tunnel_attributes():
    sessions = build()
    data = request(rp.COA_REQUEST, BY_MAC, (rp.TUNNEL_TYPE, rp.tag_int(rp.TUNNEL_TYPE_VLAN, 1)),
                   (rp.TUNNEL_MEDIUM_TYPE, rp.tag_int(rp.TUNNEL_MEDIUM_IEEE_802, 1)),
                   (rp.TUNNEL_PRIVATE_GROUP_ID, rp.tag_str("GUEST", 1)))
    result = run(data, sessions)
    assert answer(result, data) == ("CoA-ACK", None)
    assert one(result.actions, Apply) == Apply(30, None, SUPP)


def test_proxy_state_is_echoed():
    sessions = build()
    data = request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), (rp.PROXY_STATE, b"ps-1"))
    assert rp.Packet.decode(run(data, sessions).reply).get_all(rp.PROXY_STATE) == [b"ps-1"]


# 2


@pytest.mark.parametrize("ident, port", [((rp.FRAMED_IP_ADDRESS, "10.80.20.150"), "eth1"),
                                         ((rp.ACCT_SESSION_ID, "SW1-0000000B"), "eth3"),
                                         ((rp.CALLING_STATION_ID, "02:00:00:00:00:33"), "eth3")])
def test_session_found_by_framed_ip_acct_session_id_or_mac(ident, port):
    sessions = build()
    data = request(rp.COA_REQUEST, ident, (rp.FILTER_ID, "QUARANTINE"))
    result = run(data, sessions)
    assert answer(result, data) == ("CoA-ACK", None) and result.port == port
    assert sessions[port].status()["acl"] == "QUARANTINE"


# 3


@pytest.mark.parametrize("attrs, cisco, cause", [
    ([(rp.CALLING_STATION_ID, "02-00-00-00-99-99"), (rp.FILTER_ID, "QUARANTINE")], (), 503),
    ([BY_MAC, (rp.ACCT_SESSION_ID, "SW1-0000000B"), (rp.FILTER_ID, "QUARANTINE")], (), 503),
    ([(rp.NAS_IP_ADDRESS, "10.80.10.99"), BY_MAC, (rp.FILTER_ID, "QUARANTINE")], (), 403),
    ([(rp.NAS_IDENTIFIER, "sw9.nac.test"), BY_MAC, (rp.FILTER_ID, "QUARANTINE")], (), 403),
    ([(rp.FILTER_ID, "QUARANTINE")], (), 402),
    ([BY_MAC, (rp.FILTER_ID, "QUARANTINE"), (rp.SESSION_TIMEOUT, 60)], (), 401),
    ([BY_MAC, (rp.FILTER_ID, "NOPE")], (), 407),
    ([BY_MAC, (rp.TUNNEL_TYPE, rp.tag_int(13)), (rp.TUNNEL_MEDIUM_TYPE, rp.tag_int(6)),
      (rp.TUNNEL_PRIVATE_GROUP_ID, "777")], (), 407),
    ([(rp.CALLING_STATION_ID, "not-a-mac"), (rp.FILTER_ID, "QUARANTINE")], (), 407),
    ([BY_MAC], ("subscriber:command=disable-host-port",), 405),
    ([BY_MAC], ("subscriber:reauthenticate-type=last",), 405),
    ([BY_MAC], (), 404),
    ([BY_MAC, (rp.FILTER_ID, "QUARANTINE")], ("subscriber:command=reauthenticate",), 404),
])
def test_naks(attrs, cisco, cause):
    sessions = build()
    before = {p: s.status() for p, s in sessions.items()}
    data = request(rp.COA_REQUEST, *attrs, cisco=cisco)
    result = run(data, sessions)
    assert answer(result, data) == ("CoA-NAK", cause)
    assert result.actions == []
    assert {p: s.status() for p, s in sessions.items()} == before
    assert result.record["result"] == "CoA-NAK" and result.record["error"] == cause


# 4


def test_disconnect_acks_and_clears():
    sessions = build()
    data = request(rp.DISCONNECT_REQUEST, (rp.ACCT_SESSION_ID, "SW1-0000000A"))
    result = run(data, sessions)
    assert answer(result, data) == ("Disconnect-ACK", None)
    assert any(isinstance(a, Clear) for a in result.actions)
    stop = pkt(one(result.actions, RadiusAcct).attrs)
    assert stop.get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.ADMIN_RESET
    assert sessions["eth1"].status()["state"] == "connecting"


def test_disconnect_naks():
    sessions = build()
    data = request(rp.DISCONNECT_REQUEST, (rp.ACCT_SESSION_ID, "SW1-00000099"))
    assert answer(run(data, sessions), data) == ("Disconnect-NAK", 503)
    data = request(rp.DISCONNECT_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"))
    assert answer(run(data, sessions), data) == ("Disconnect-NAK", 401)


def test_reauthenticate_command():
    sessions = build()
    data = request(rp.COA_REQUEST, BY_MAC, cisco=("subscriber:command=reauthenticate",))
    result = run(data, sessions)
    assert answer(result, data) == ("CoA-ACK", None)
    assert "reauth" in [a.event for a in result.actions if isinstance(a, Log)]
    assert sessions["eth1"].status()["state"] == "authorized" and sessions["eth1"].status()["conv"] == "dot1x"


def test_bounce_host_port_command():
    sessions = build()
    data = request(rp.COA_REQUEST, (rp.ACCT_SESSION_ID, "SW1-0000000B"), cisco=("subscriber:command=bounce-host-port",))
    result = run(data, sessions)
    assert answer(result, data) == ("CoA-ACK", None)
    assert one(result.actions, Bounce) == Bounce(3) and result.port == "eth3"
    assert sessions["eth3"].status()["state"] == "down"


# 5


@pytest.mark.parametrize("make, src", [
    (lambda: request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE")), ("10.80.100.99", 40123)),
    (lambda: request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), secret=b"wrong-secret"), SECOPS),
    (lambda: request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), ma=False), SECOPS),
    (lambda: request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), ts=NOW - 301), SECOPS),
    (lambda: request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), ts=NOW + 301), SECOPS),
    (lambda: request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), ts=None), SECOPS),
    (lambda: request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"))[:-3], SECOPS),
    (lambda: rp.sign_request(rp.Packet(rp.ACCOUNTING_REQUEST, 1).add(rp.EVENT_TIMESTAMP, NOW), SECRET, ma=True),
     SECOPS),
    (lambda: b"\x2b\x01\x00", SECOPS),
])
def test_silent_discards(make, src):
    sessions = build()
    before = {p: s.status() for p, s in sessions.items()}
    result = run(make(), sessions, src=src)
    assert result.reply is None and result.actions == []
    assert result.record["result"] == "discard" and result.record["reason"]
    assert {p: s.status() for p, s in sessions.items()} == before


def test_timestamp_window_edge_is_accepted():
    sessions = build()
    data = request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), ts=NOW - 300)
    assert answer(run(data, sessions), data) == ("CoA-ACK", None)


# 6


def test_a_duplicate_gets_the_same_reply_and_is_applied_once():
    sessions = build()
    cache = {}
    data = request(rp.COA_REQUEST, BY_MAC, cisco=("subscriber:command=reauthenticate",))
    first = run(data, sessions, cache)
    second = run(data, sessions, cache, now=NOW + 5)
    assert second.reply == first.reply and second.actions == [] and second.record["duplicate"] is True
    data8 = request(rp.COA_REQUEST, BY_MAC, cisco=("subscriber:command=reauthenticate",), ident=8)
    other = run(data8, sessions, cache)
    assert other.actions and answer(other, data8) == ("CoA-ACK", None)


def test_the_duplicate_cache_forgets_old_entries():
    sessions = build()
    cache = {}
    data = request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"))
    run(data, sessions, cache)
    run(request(rp.COA_REQUEST, BY_MAC, (rp.FILTER_ID, "QUARANTINE"), ts=NOW + 400, ident=9), sessions, cache,
        now=NOW + 400)
    assert len(cache) == 1


def test_from_nacd():
    cfg = coa.CoaConfig.from_nacd({"nas": {"ip": "10.80.10.2", "identifier": "sw1.nac.test"},
                                   "coa": {"port": 3799, "clients": [{"address": "10.80.100.40",
                                                                      "secret": SECRET.decode()}]}})
    assert cfg == CFG
