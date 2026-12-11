"""Port state machine (PROJECT_SPEC.md 2.8, 2.9, phase 7), driven with a fake clock and fake RADIUS replies."""

import copy
import itertools

import pytest

from nac import eapol
from nac.authn import session as ss
from nac.authn.session import (
    Apply,
    AuthzError,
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

NACD = {
    "nas": {"name": "sw1", "ip": "10.80.10.2", "identifier": "sw1.nac.test"},
    "vlans": {"MGMT": 10, "CORP": 20, "GUEST": 30, "IOT": 40, "CRITICAL": 50, "QUARANTINE": 99},
    "acls": {"IOT": [], "CONTRACTOR": [], "QUARANTINE": []},
    "timers": {"tx_period": 5, "max_reauth_req": 2, "supp_timeout": 10, "max_req": 2, "quiet_period": 15,
               "interim": 300},
    "ports": {"eth1": {"nas_port": 1, "order": ["dot1x", "mab"], "access_vlan": 20, "guest_vlan": 30,
                       "critical_vlan": 50, "auth_fail_vlan": None, "mab_format": "ietf"}},
}
PORT_MAC = "02:aa:00:00:00:01"
SUPP = "02:00:00:00:00:11"
PRINTER = "02:00:00:00:00:33"
OTHER = "02:00:00:00:66:66"
LAPTOP = b"host/laptop1.corp.nac.test"


class Port:
    """One PortSession with a fake clock, fake session ids and fake port counters."""

    def __init__(self, **port_settings):
        cfg = copy.deepcopy(NACD)
        cfg["ports"]["eth1"].update(port_settings)
        self.t = 1_000_000.0
        self.counters = (1000, 2000, 10, 20)
        ids = itertools.count(10)
        self.s = PortSession(PortConfig.from_nacd(cfg, "eth1"), NasInfo.from_nacd(cfg), PORT_MAC,
                             lambda: f"SW1-{next(ids):08X}", lambda: self.t, lambda: self.counters)

    def advance(self, seconds):
        self.t += seconds
        return self.s.tick(self.t)

    @property
    def status(self):
        return self.s.status()


# Helpers.


def of(acts, kind):
    return [a for a in acts if isinstance(a, kind)]


def one(acts, kind):
    found = of(acts, kind)
    assert len(found) == 1, acts
    return found[0]


def frames(acts):
    out = [eapol.parse_frame(a.frame) for a in of(acts, SendFrame)]
    assert all(out)
    return out


def events(acts):
    return [a.event for a in of(acts, Log)]


def pkt(attrs):
    return rp.Packet(0, attrs=list(attrs))


def eapol_from(src, ptype, body=b""):
    return eapol.build_eapol(eapol.PAE_GROUP, src, ptype, body)


def eap_response(src, ident, etype, data=b""):
    return eapol_from(src, eapol.EAP_PACKET, eapol.eap_encode(eapol.RESPONSE, ident, etype, data))


def ether(src, dst="ff:ff:ff:ff:ff:ff"):
    """A non-EAPOL frame (an IPv4 broadcast, say a DHCP DISCOVER)."""
    return rp.parse_mac(dst) + rp.parse_mac(src) + b"\x08\x00" + bytes(46)


def reply(code, *, vlan=None, tag=0, filter_id=None, user=None, klass=None, eap=None, state=None,
          session_timeout=None, termination=None, interim=None):
    p = rp.Packet(code, 1)
    if user is not None:
        p.add(rp.USER_NAME, user)
    if vlan is not None:
        p.add(rp.TUNNEL_TYPE, rp.tag_int(rp.TUNNEL_TYPE_VLAN, tag))
        p.add(rp.TUNNEL_MEDIUM_TYPE, rp.tag_int(rp.TUNNEL_MEDIUM_IEEE_802, tag))
        p.add(rp.TUNNEL_PRIVATE_GROUP_ID, rp.tag_str(vlan, tag))
    if filter_id is not None:
        p.add(rp.FILTER_ID, filter_id)
    if klass is not None:
        p.add(rp.CLASS, klass)
    if session_timeout is not None:
        p.add(rp.SESSION_TIMEOUT, session_timeout)
    if termination is not None:
        p.add(rp.TERMINATION_ACTION, termination)
    if interim is not None:
        p.add(rp.ACCT_INTERIM_INTERVAL, interim)
    if state is not None:
        p.add(rp.STATE, state)
    if eap is not None:
        rp.add_eap(p, eap)
    return p


def identity_id(acts):
    reqs = [f.eap for f in frames(acts) if f.eap.code == eapol.REQUEST and f.eap.type == eapol.IDENTITY]
    assert len(reqs) == 1, acts
    return reqs[0].ident


def start_dot1x(port, identity=LAPTOP, src=SUPP):
    """Link up and answer the identity request: returns the Access-Request."""
    acts = port.s.link_up()
    return one(port.s.on_eapol(eap_response(src, identity_id(acts), eapol.IDENTITY, identity)), RadiusAuth)


def authorize_dot1x(port, identity=LAPTOP, **accept):
    auth = start_dot1x(port, identity)
    accept.setdefault("vlan", "20")
    return port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, **accept))


def start_mab(port, mac=PRINTER):
    """Link up, a frame from mac, then the 802.1X timeout: returns the MAB Access-Request."""
    port.s.link_up()
    port.s.on_frame(ether(mac))
    for _ in range(2):
        port.advance(5)
    return one(port.advance(5), RadiusAuth)


def authorize_mab(port, mac=PRINTER):
    auth = start_mab(port, mac)
    return port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="40", filter_id="IOT", klass=b"mab:printer-lobby"))


def reauth(port):
    """Start a reauthentication and answer its identity request: returns the Access-Request."""
    acts = port.s.reauthenticate()
    return one(port.s.on_eapol(eap_response(SUPP, identity_id(acts), eapol.IDENTITY, LAPTOP)), RadiusAuth)


# 1


def test_link_up_sends_identity_request_to_pae_group():
    port = Port()
    acts = port.s.link_up()
    (f,) = frames(acts)
    assert f.dst == "01:80:c2:00:00:03" and f.src == PORT_MAC
    assert f.ptype == eapol.EAP_PACKET
    assert (f.eap.code, f.eap.type) == (eapol.REQUEST, eapol.IDENTITY)
    assert len(of(acts, SendFrame)[0].frame) == 60
    assert "link-up" in events(acts)
    assert port.status["state"] == "connecting"
    assert port.s.link_up() == []


# 2


def test_full_dot1x_exchange_authorizes_and_starts_accounting():
    port = Port()
    auth = start_dot1x(port)
    req = pkt(auth.attrs)
    assert auth.password is None
    assert req.get(rp.MESSAGE_AUTHENTICATOR) is None  # the client adds it, first
    assert req.attrs[0] == (rp.USER_NAME, LAPTOP)
    assert req.get_ip(rp.NAS_IP_ADDRESS) == "10.80.10.2"
    assert req.get_str(rp.NAS_IDENTIFIER) == "sw1.nac.test"
    assert req.get_int(rp.NAS_PORT) == 1 and req.get_str(rp.NAS_PORT_ID) == "eth1"
    assert req.get_int(rp.NAS_PORT_TYPE) == rp.NasPortType.ETHERNET
    assert req.get_str(rp.CALLING_STATION_ID) == "02-00-00-00-00-11"
    assert req.get_str(rp.CALLED_STATION_ID) == "02-AA-00-00-00-01"
    assert req.get_int(rp.SERVICE_TYPE) == rp.ServiceType.FRAMED
    assert req.get_int(rp.FRAMED_MTU) == 1400
    assert req.get(rp.STATE) is None
    eap_identity = eapol.eap_parse(rp.join_eap(req))
    assert (eap_identity.code, eap_identity.type, eap_identity.data) == (eapol.RESPONSE, eapol.IDENTITY, LAPTOP)
    assert port.status["state"] == "authenticating" and port.status["conv"] == "dot1x"

    # Challenge: relay the EAP-Request, keep State.
    tls_start = eapol.eap_encode(eapol.REQUEST, 7, eapol.TLS, b"\x20")
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_CHALLENGE, eap=tls_start, state=b"state-1"))
    (f,) = frames(acts)
    assert f.eap.raw == tls_start and f.dst == "01:80:c2:00:00:03"

    # The supplicant's answer goes back with State, split at 253 bytes.
    client_hello = eapol.eap_encode(eapol.RESPONSE, 7, eapol.TLS, bytes(range(256)) * 2)
    auth = one(port.s.on_eapol(eapol_from(SUPP, eapol.EAP_PACKET, client_hello)), RadiusAuth)
    req = pkt(auth.attrs)
    assert req.get(rp.STATE) == b"state-1"
    assert len(req.get_all(rp.EAP_MESSAGE)) == 3 and rp.join_eap(req) == client_hello

    success = eapol.eap_encode(eapol.SUCCESS, 7)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="20", klass=b"cert:corp-device", eap=success))
    assert [type(a) for a in acts if not isinstance(a, Log)] == [SendFrame, Apply, RadiusAcct]
    assert frames(acts)[0].eap.raw == success
    assert one(acts, Apply) == Apply(20, None, SUPP)
    start = pkt(one(acts, RadiusAcct).attrs)
    assert start.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.START
    assert start.get_str(rp.ACCT_SESSION_ID) == "SW1-0000000A"
    assert start.get_all(rp.CLASS) == [b"cert:corp-device"]
    assert start.get_int(rp.ACCT_AUTHENTIC) == rp.AcctAuthentic.RADIUS
    assert start.get_int(rp.EVENT_TIMESTAMP) == 1_000_000
    assert start.get(rp.USER_NAME) == LAPTOP
    assert start.get_str(rp.CALLING_STATION_ID) == "02-00-00-00-00-11"
    assert start.get(rp.SERVICE_TYPE) is None and start.get(rp.EAP_MESSAGE) is None
    assert "authorized" in events(acts)
    st = port.status
    assert (st["state"], st["method"], st["conv"], st["vlan"], st["acl"], st["mac"]) == (
        "authorized", "dot1x", None, 20, None, SUPP)
    assert st["acct_session_id"] == "SW1-0000000A" and st["user"] == LAPTOP.decode()


def test_status_has_the_api_fields():
    assert set(Port().status) == {"port", "state", "conv", "method", "mac", "user", "vlan", "acl", "ip",
                                  "acct_session_id", "violations"}


# 3


def test_eap_response_with_wrong_id_is_dropped():
    port = Port()
    ident = identity_id(port.s.link_up())
    acts = port.s.on_eapol(eap_response(SUPP, (ident + 1) & 0xFF, eapol.IDENTITY, LAPTOP))
    assert of(acts, RadiusAuth) == [] and events(acts) == ["bad-eap"]
    assert port.status["state"] == "connecting"

    auth = one(port.s.on_eapol(eap_response(SUPP, ident, eapol.IDENTITY, LAPTOP)), RadiusAuth)
    port.s.on_radius(auth.tag, reply(rp.ACCESS_CHALLENGE, eap=eapol.eap_encode(eapol.REQUEST, 7, eapol.TLS, b"\x20")))
    acts = port.s.on_eapol(eap_response(SUPP, 8, eapol.TLS, b"\x00"))
    assert of(acts, RadiusAuth) == [] and events(acts) == ["bad-eap"]
    assert one(port.s.on_eapol(eap_response(SUPP, 7, eapol.TLS, b"\x00")), RadiusAuth)


def test_malformed_eapol_and_other_eap_codes_are_dropped():
    port = Port()
    port.s.link_up()
    assert events(port.s.on_eapol(eapol_from(SUPP, eapol.EAP_PACKET, b"\x02\x01\x00\x50\x01"))) == ["bad-eap"]
    assert events(port.s.on_eapol(eapol_from(SUPP, eapol.EAP_PACKET, eapol.eap_encode(eapol.REQUEST, 1,
                                                                                      eapol.IDENTITY)))) == ["bad-eap"]


# 4


def test_tagged_vlan_attributes_and_vlan_names():
    port = Port()
    acts = authorize_dot1x(port, vlan="40", tag=1)
    assert one(acts, Apply).vlan == 40

    port = Port()
    acts = authorize_dot1x(port, vlan="GUEST")
    assert one(acts, Apply).vlan == 30

    cfg = PortConfig.from_nacd(NACD, "eth1")
    assert ss.authz_from_accept(reply(rp.ACCESS_ACCEPT), cfg).vlan == 20  # no tunnel attributes: access VLAN
    assert ss.authz_from_accept(reply(rp.ACCESS_ACCEPT, vlan="CORP", tag=0x1F), cfg).vlan == 20


def test_authz_from_accept_reads_every_item():
    cfg = PortConfig.from_nacd(NACD, "eth1")
    p = reply(rp.ACCESS_ACCEPT, vlan="20", filter_id="CONTRACTOR", user="bob", session_timeout=60, termination=1,
              interim=30, klass=b"group:contractors")
    p.add(rp.CLASS, b"second")
    a = ss.authz_from_accept(p, cfg)
    assert (a.vlan, a.acl, a.user, a.session_timeout, a.termination_action) == (20, "CONTRACTOR", "bob", 60, 1)
    assert a.klass == (b"group:contractors", b"second")
    assert a.interim == 60  # RFC 2869: not below 60 s


def test_incomplete_or_wrong_tunnel_attributes_fail():
    cfg = PortConfig.from_nacd(NACD, "eth1")
    p = rp.Packet(rp.ACCESS_ACCEPT).add(rp.TUNNEL_PRIVATE_GROUP_ID, "20")
    with pytest.raises(AuthzError):
        ss.authz_from_accept(p, cfg)
    p = reply(rp.ACCESS_ACCEPT, vlan="20")
    p.attrs[0] = (rp.TUNNEL_TYPE, rp.tag_int(1))
    with pytest.raises(AuthzError):
        ss.authz_from_accept(p, cfg)


# 5


@pytest.mark.parametrize("accept", [{"vlan": "77"}, {"vlan": "NOPE"}, {"vlan": "20", "filter_id": "NOPE"}])
def test_unknown_vlan_or_acl_is_an_authorization_failure(accept):
    with pytest.raises(AuthzError):
        ss.authz_from_accept(reply(rp.ACCESS_ACCEPT, **accept), PortConfig.from_nacd(NACD, "eth1"))
    port = Port()
    acts = authorize_dot1x(port, eap=eapol.eap_encode(eapol.SUCCESS, 1), **accept)
    assert of(acts, Apply) == [] and of(acts, RadiusAcct) == []
    assert frames(acts)[0].eap.code == eapol.FAILURE
    assert "authz-failed" in events(acts) and port.status["state"] == "held"


# 6


def test_reject_holds_for_quiet_period_then_starts_over():
    port = Port()
    auth = start_dot1x(port)
    failure = eapol.eap_encode(eapol.FAILURE, 9)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT, eap=failure))
    assert frames(acts)[0].eap.raw == failure
    assert "held" in events(acts) and of(acts, Apply) == []
    assert port.status["state"] == "held"
    assert port.s.on_eapol(eapol_from(SUPP, eapol.START)) == []  # EAPOL-Start ignored while held
    assert port.advance(14.5) == []
    acts = port.advance(0.5)
    assert "held-expired" in events(acts)
    identity_id(acts)
    assert port.status["state"] == "connecting"


def test_reject_without_eap_message_still_sends_eap_failure():
    port = Port()
    auth = start_dot1x(port)
    ident = eapol.eap_parse(rp.join_eap(pkt(auth.attrs))).ident
    (f,) = frames(port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT)))
    assert (f.eap.code, f.eap.ident) == (eapol.FAILURE, ident)


# 7


def test_auth_fail_vlan_authorizes_a_reject_locally():
    port = Port(auth_fail_vlan=30)
    auth = start_dot1x(port)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT))
    assert frames(acts)[0].eap.code == eapol.FAILURE
    assert one(acts, Apply) == Apply(30, None, SUPP)
    assert of(acts, RadiusAcct) == []
    assert (port.status["method"], port.status["acct_session_id"]) == ("auth-fail", None)


# 8


def test_mab_starts_after_the_8021x_timeout():
    port = Port()
    port.s.link_up()
    assert port.s.on_frame(ether(PRINTER)) == []
    for _ in range(2):
        identity_id(port.advance(5))  # identity requests at 5 and 10 s
    assert port.advance(4.5) == []
    acts = port.advance(0.5)  # 15 s = tx_period x (max_reauth_req + 1)
    auth = one(acts, RadiusAuth)
    assert "mab-start" in events(acts)
    req = pkt(auth.attrs)
    assert req.get_str(rp.USER_NAME) == "02-00-00-00-00-33" and auth.password == "02-00-00-00-00-33"
    assert req.get_int(rp.SERVICE_TYPE) == rp.ServiceType.CALL_CHECK
    assert req.get_str(rp.CALLING_STATION_ID) == "02-00-00-00-00-33"
    assert req.get(rp.EAP_MESSAGE) is None and req.get(rp.FRAMED_MTU) is None
    assert (port.status["state"], port.status["conv"]) == ("authenticating", "mab")

    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="40", filter_id="IOT", klass=b"mab:printer-lobby"))
    assert one(acts, Apply) == Apply(40, "IOT", PRINTER)
    assert pkt(one(acts, RadiusAcct).attrs).get_str(rp.USER_NAME) == "02-00-00-00-00-33"
    assert of(acts, SendFrame) == []  # no EAP for MAB
    assert port.status["method"] == "mab"


def test_mab_bare_format():
    auth = start_mab(Port(mab_format="bare"))
    assert pkt(auth.attrs).get_str(rp.USER_NAME) == "020000000033" and auth.password == "020000000033"
    assert pkt(auth.attrs).get_str(rp.CALLING_STATION_ID) == "02-00-00-00-00-33"


def test_dot1x_only_port_never_starts_mab():
    port = Port(order=["dot1x"])
    port.s.link_up()
    port.s.on_frame(ether(PRINTER))
    for _ in range(6):
        assert of(port.advance(5), RadiusAuth) == []


def test_mab_only_port_starts_on_the_first_frame():
    port = Port(order=["mab"])
    assert of(port.s.link_up(), SendFrame) == []
    assert one(port.s.on_frame(ether(PRINTER)), RadiusAuth)


# 9


def test_mac_seen_after_the_timeout_starts_mab_at_once():
    port = Port()
    port.s.link_up()
    for _ in range(4):
        assert of(port.advance(5), RadiusAuth) == []
    acts = port.s.on_frame(ether(PRINTER))
    assert pkt(one(acts, RadiusAuth).attrs).get_str(rp.USER_NAME) == "02-00-00-00-00-33"


# 10


def test_mab_reject_goes_to_guest_without_accounting():
    port = Port()
    auth = start_mab(port)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT))
    assert one(acts, Apply) == Apply(30, None, PRINTER)
    assert of(acts, RadiusAcct) == [] and of(acts, SendFrame) == []
    st = port.status
    assert (st["state"], st["method"], st["vlan"], st["acct_session_id"]) == ("authorized", "guest", 30, None)


def test_mab_reject_without_guest_vlan_holds():
    port = Port(guest_vlan=None)
    auth = start_mab(port)
    port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT))
    assert port.status["state"] == "held"


# 11


def test_all_servers_dead_gives_critical_vlan_and_eap_success():
    port = Port()
    auth = start_dot1x(port)
    ident = eapol.eap_parse(rp.join_eap(pkt(auth.attrs))).ident
    acts = port.s.on_radius(auth.tag, None)
    (f,) = frames(acts)
    assert (f.eap.code, f.eap.ident) == (eapol.SUCCESS, ident)
    assert one(acts, Apply) == Apply(50, None, SUPP)
    assert of(acts, RadiusAcct) == []
    assert (port.status["method"], port.status["vlan"]) == ("critical", 50)


def test_all_servers_dead_without_critical_vlan_holds():
    port = Port(critical_vlan=None)
    auth = start_dot1x(port)
    acts = port.s.on_radius(auth.tag, None)
    assert frames(acts)[0].eap.code == eapol.FAILURE
    assert port.status["state"] == "held"


def test_mab_with_all_servers_dead_goes_critical():
    port = Port()
    auth = start_mab(port)
    acts = port.s.on_radius(auth.tag, None)
    assert one(acts, Apply) == Apply(50, None, PRINTER) and of(acts, SendFrame) == []


# 12


def test_server_alive_reinitializes_critical_sessions():
    port = Port()
    auth = start_dot1x(port)
    port.s.on_radius(auth.tag, None)
    acts = port.s.reauthenticate()
    assert of(acts, Clear) and of(acts, RadiusAcct) == []
    identity_id(acts)
    assert port.status["state"] == "connecting" and port.status["method"] is None


# 13


def test_supplicant_timeout_retransmits_max_req_times_then_fails():
    port = Port()
    auth = start_dot1x(port)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_CHALLENGE, eap=eapol.eap_encode(eapol.REQUEST, 7, eapol.TLS,
                                                                                          b"\x20")))
    sent = of(acts, SendFrame)[0].frame
    assert port.advance(9.5) == []
    for _ in range(2):
        assert of(port.advance(0.5), SendFrame) == [SendFrame(sent)]
        assert port.advance(9.5) == []
    acts = port.advance(0.5)
    assert "authz-failed" in events(acts)
    assert identity_id(acts) != 7
    assert port.status["state"] == "connecting"


# 14


def test_logoff_from_the_authorized_mac_clears_with_user_request():
    port = Port()
    authorize_dot1x(port)
    acts = port.s.on_eapol(eapol_from(OTHER, eapol.LOGOFF))
    assert of(acts, Clear) == [] and port.status["state"] == "authorized"
    acts = port.s.on_eapol(eapol_from(SUPP, eapol.LOGOFF))
    assert of(acts, Clear)
    stop = pkt(one(acts, RadiusAcct).attrs)
    assert stop.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.STOP
    assert stop.get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.USER_REQUEST
    assert "cleared" in events(acts)
    assert port.status["state"] == "connecting"


# 15


def test_link_down_sends_stop_lost_carrier():
    port = Port()
    authorize_dot1x(port)
    acts = port.s.link_down()
    assert of(acts, Clear)
    assert pkt(one(acts, RadiusAcct).attrs).get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.LOST_CARRIER
    assert "link-down" in events(acts)
    assert port.status["state"] == "down" and port.status["mac"] is None
    assert port.s.link_down() == []


def test_link_down_while_connecting_sends_no_accounting():
    port = Port()
    port.s.link_up()
    acts = port.s.link_down()
    assert of(acts, RadiusAcct) == [] and events(acts) == ["link-down"]


# 16


def test_session_timeout_with_radius_request_reauthenticates_in_place():
    port = Port()
    authorize_dot1x(port, session_timeout=60, termination=1, user="carol")
    assert port.advance(59.5) == []
    acts = port.advance(0.5)
    assert "reauth" in events(acts) and of(acts, Clear) == [] and of(acts, Apply) == []
    ident = identity_id(acts)
    assert (port.status["state"], port.status["conv"]) == ("authorized", "dot1x")

    auth = one(port.s.on_eapol(eap_response(SUPP, ident, eapol.IDENTITY, b"anonymous@nac.test")), RadiusAuth)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="20", user="carol", session_timeout=60,
                                            termination=1))
    assert of(acts, Apply) == [] and of(acts, Clear) == []
    interim = pkt(one(acts, RadiusAcct).attrs)
    assert interim.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.INTERIM_UPDATE
    assert interim.get_str(rp.ACCT_SESSION_ID) == "SW1-0000000A"
    assert port.status["conv"] is None
    assert "reauth" in events(port.advance(60))  # and again


def test_session_timeout_without_termination_action_ends_the_session():
    port = Port()
    authorize_dot1x(port, session_timeout=60)
    acts = port.advance(60)
    assert of(acts, Clear)
    assert pkt(one(acts, RadiusAcct).attrs).get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.SESSION_TIMEOUT
    assert port.status["state"] == "connecting"
    identity_id(acts)


def test_reauth_with_a_new_acl_applies_it():
    port = Port()
    authorize_dot1x(port)
    auth = reauth(port)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="20", filter_id="QUARANTINE"))
    assert one(acts, Apply) == Apply(20, "QUARANTINE", SUPP)
    auth = reauth(port)
    assert one(port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="20")), Apply) == Apply(20, None, SUPP)


def test_reauth_without_supplicant_answer_clears():
    port = Port()
    authorize_dot1x(port)
    port.s.reauthenticate()
    acts = []
    for _ in range(3):
        acts = port.advance(5)
    assert "reauth-no-response" in events(acts) and of(acts, Clear)
    assert pkt(one(acts, RadiusAcct).attrs).get_int(rp.ACCT_TERMINATE_CAUSE) == \
        rp.TerminateCause.REAUTHENTICATION_FAILURE


# 17


def test_reject_during_reauthentication_clears_with_reauthentication_failure():
    port = Port()
    authorize_dot1x(port)
    auth = reauth(port)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT))
    assert frames(acts)[0].eap.code == eapol.FAILURE
    assert of(acts, Clear)
    stop = pkt(one(acts, RadiusAcct).attrs)
    assert stop.get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.REAUTHENTICATION_FAILURE
    assert port.status["state"] == "held"


def test_mab_reauthentication_resends_mab():
    port = Port()
    authorize_mab(port)
    acts = port.s.reauthenticate()
    auth = one(acts, RadiusAuth)
    assert auth.password == "02-00-00-00-00-33"
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="40", filter_id="IOT"))
    assert pkt(one(acts, RadiusAcct).attrs).get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.INTERIM_UPDATE


# 18


def test_server_dead_during_reauthentication_keeps_the_session():
    port = Port()
    authorize_dot1x(port, session_timeout=60, termination=1)
    port.advance(60)
    auth = one(port.s.on_eapol(eap_response(SUPP, port.s.eap_id, eapol.IDENTITY, LAPTOP)), RadiusAuth)
    acts = port.s.on_radius(auth.tag, None)
    assert of(acts, Clear) == [] and of(acts, RadiusAcct) == [] and of(acts, SendFrame) == []
    st = port.status
    assert (st["state"], st["method"], st["vlan"], st["conv"]) == ("authorized", "dot1x", 20, None)
    assert "reauth" in events(port.advance(60))  # tried again later


# 19


def test_dot1x_preempts_mab_and_restarts_accounting():
    port = Port()
    authorize_mab(port)
    acts = port.s.on_eapol(eapol_from(PRINTER, eapol.START))
    ident = identity_id(acts)
    assert (port.status["method"], port.status["conv"]) == ("mab", "dot1x")
    auth = one(port.s.on_eapol(eap_response(PRINTER, ident, eapol.IDENTITY, b"host/cam1.iot.nac.test")), RadiusAuth)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="40", filter_id="IOT", klass=b"cert:iot-device"))
    stop, start = (pkt(a.attrs) for a in of(acts, RadiusAcct))
    assert stop.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.STOP
    assert stop.get_str(rp.ACCT_SESSION_ID) == "SW1-0000000A"
    assert stop.get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.PORT_REINITIALIZED
    assert start.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.START
    assert start.get_str(rp.ACCT_SESSION_ID) == "SW1-0000000B"
    assert port.status["method"] == "dot1x"


def test_failed_dot1x_over_mab_keeps_mab():
    port = Port()
    authorize_mab(port)
    ident = identity_id(port.s.on_eapol(eapol_from(PRINTER, eapol.START)))
    auth = one(port.s.on_eapol(eap_response(PRINTER, ident, eapol.IDENTITY, b"host/x")), RadiusAuth)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT))
    assert frames(acts)[0].eap.code == eapol.FAILURE
    assert of(acts, Clear) == [] and of(acts, RadiusAcct) == [] and of(acts, Apply) == []
    st = port.status
    assert (st["state"], st["method"], st["vlan"], st["acl"], st["conv"]) == ("authorized", "mab", 40, "IOT", None)


def test_dot1x_over_guest_authorizes_without_a_stop():
    port = Port()
    auth = start_mab(port, SUPP)
    port.s.on_radius(auth.tag, reply(rp.ACCESS_REJECT))
    assert port.status["method"] == "guest"
    ident = identity_id(port.s.on_eapol(eapol_from(SUPP, eapol.START)))
    auth = one(port.s.on_eapol(eap_response(SUPP, ident, eapol.IDENTITY, LAPTOP)), RadiusAuth)
    acts = port.s.on_radius(auth.tag, reply(rp.ACCESS_ACCEPT, vlan="20"))
    (start,) = (pkt(a.attrs) for a in of(acts, RadiusAcct))
    assert start.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.START
    assert one(acts, Apply) == Apply(20, None, SUPP)


# 20


def test_second_mac_on_a_single_host_port_is_a_violation():
    port = Port()
    authorize_dot1x(port)
    assert port.s.on_frame(ether(SUPP)) == []
    logged = [port.s.on_frame(ether(OTHER)) for _ in range(4)]
    assert [events(a) for a in logged] == [["violation"]] * 3 + [[]]
    assert of(sum(logged, []), Clear) == []
    assert port.status["violations"] == 4 and port.status["state"] == "authorized"
    assert events(port.s.on_eapol(eapol_from(OTHER, eapol.START))) == []
    assert port.status["violations"] == 5 and port.status["mac"] == SUPP


# 21


def test_dhcp_ack_teaches_the_ip_and_sends_an_interim():
    port = Port()
    authorize_dot1x(port)
    acts = port.s.on_dhcp(SUPP, "10.80.20.150")
    assert "ip-learned" in events(acts)
    interim = pkt(one(acts, RadiusAcct).attrs)
    assert interim.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.INTERIM_UPDATE
    assert interim.get_ip(rp.FRAMED_IP_ADDRESS) == "10.80.20.150"
    assert port.status["ip"] == "10.80.20.150"
    assert port.s.on_dhcp(SUPP, "10.80.20.150") == []
    assert port.s.on_dhcp(OTHER, "10.80.20.151") == []
    stop = pkt(one(port.s.link_down(), RadiusAcct).attrs)
    assert stop.get_ip(rp.FRAMED_IP_ADDRESS) == "10.80.20.150"


def test_dhcp_ack_before_authorization_is_ignored():
    port = Port()
    port.s.link_up()
    assert port.s.on_dhcp(SUPP, "10.80.20.150") == []


# 22


def test_coa_change_of_acl_and_vlan_with_validation():
    port = Port()
    authorize_dot1x(port)
    acts = port.s.change(None, "QUARANTINE")
    assert [type(a) for a in acts if not isinstance(a, Log)] == [Apply, RadiusAcct]
    assert one(acts, Apply) == Apply(20, "QUARANTINE", SUPP)
    assert pkt(one(acts, RadiusAcct).attrs).get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.INTERIM_UPDATE
    assert "coa-change" in events(acts)
    assert one(port.s.change("40", None), Apply) == Apply(40, "QUARANTINE", SUPP)
    assert one(port.s.change("CORP", None), Apply) == Apply(20, "QUARANTINE", SUPP)
    for bad in (("77", None), (None, "NOPE"), ("NOPE", "IOT")):
        with pytest.raises(AuthzError):
            port.s.change(*bad)
    assert (port.status["vlan"], port.status["acl"]) == (20, "QUARANTINE")


def test_coa_disconnect_clears_and_restarts():
    port = Port()
    authorize_dot1x(port)
    acts = port.s.disconnect()
    assert of(acts, Clear) and "cleared" in events(acts)
    assert pkt(one(acts, RadiusAcct).attrs).get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.ADMIN_RESET
    identity_id(acts)
    assert port.status["state"] == "connecting"


def test_coa_bounce_clears_and_bounces_the_link():
    port = Port()
    authorize_dot1x(port)
    acts = port.s.bounce()
    assert of(acts, Clear) and one(acts, Bounce) == Bounce(3)
    assert pkt(one(acts, RadiusAcct).attrs).get_int(rp.ACCT_TERMINATE_CAUSE) == rp.TerminateCause.ADMIN_RESET
    assert port.status["state"] == "down"
    assert port.s.link_down() == []
    identity_id(port.s.link_up())


def test_session_commands_need_an_authorized_port():
    port = Port()
    port.s.link_up()
    assert port.s.disconnect() == [] and port.s.reauthenticate() == [] and port.s.change(None, "IOT") == []


# 23


def test_interim_accounting_runs_on_schedule():
    port = Port()
    authorize_dot1x(port)
    port.counters = (1500, 2600, 15, 26)
    assert port.advance(299.5) == []
    interim = pkt(one(port.advance(0.5), RadiusAcct).attrs)
    assert interim.get_int(rp.ACCT_STATUS_TYPE) == rp.AcctStatusType.INTERIM_UPDATE
    assert interim.get_int(rp.ACCT_SESSION_TIME) == 300
    assert [interim.get_int(a) for a in (rp.ACCT_INPUT_OCTETS, rp.ACCT_OUTPUT_OCTETS, rp.ACCT_INPUT_PACKETS,
                                         rp.ACCT_OUTPUT_PACKETS)] == [500, 600, 5, 6]
    assert one(port.advance(300), RadiusAcct)


def test_acct_interim_interval_from_the_accept():
    port = Port()
    authorize_dot1x(port, interim=120)
    assert port.advance(119) == []
    assert one(port.advance(1), RadiusAcct)


def test_counters_wrap_at_32_bits():
    port = Port()
    port.counters = (2**32 - 10, 0, 0, 0)
    authorize_dot1x(port)
    port.counters = (5, 0, 0, 0)
    stop = pkt(one(port.s.link_down(), RadiusAcct).attrs)
    assert stop.get_int(rp.ACCT_INPUT_OCTETS) == 15


# 24


def test_stale_radius_reply_is_ignored():
    port = Port()
    old = start_dot1x(port)
    ident = identity_id(port.s.on_eapol(eapol_from(SUPP, eapol.START)))  # supplicant restarted
    acts = port.s.on_radius(old.tag, reply(rp.ACCESS_ACCEPT, vlan="20"))
    assert events(acts) == ["unexpected-reply"] and of(acts, Apply) == []
    new = one(port.s.on_eapol(eap_response(SUPP, ident, eapol.IDENTITY, LAPTOP)), RadiusAuth)
    assert new.tag != old.tag
    port.s.link_down()
    assert events(port.s.on_radius(new.tag, None)) == ["unexpected-reply"]
    assert port.status["state"] == "down"


# 25


def test_user_name_from_the_accept_replaces_the_anonymous_identity():
    port = Port()
    acts = authorize_dot1x(port, identity=b"anonymous@nac.test", user="alice", klass=b"group:employees")
    start = pkt(one(acts, RadiusAcct).attrs)
    assert start.get_str(rp.USER_NAME) == "alice"
    assert port.status["user"] == "alice"
    assert pkt(one(port.s.link_down(), RadiusAcct).attrs).get_str(rp.USER_NAME) == "alice"


def test_eapol_start_while_connecting_sends_identity_now():
    port = Port()
    first = identity_id(port.s.link_up())
    acts = port.s.on_eapol(eapol_from(SUPP, eapol.START))
    assert "eapol-start" in events(acts) and identity_id(acts) != first


# EAPOL and EAP framing (nac/eapol.py).


def test_build_and_parse_eapol_round_trip():
    eap = eapol.eap_encode(eapol.RESPONSE, 3, eapol.IDENTITY, b"alice")
    frame = eapol.build_eapol(eapol.PAE_GROUP, SUPP, eapol.EAP_PACKET, eap)
    assert len(frame) == 60 and frame[12:14] == b"\x88\x8e"
    f = eapol.parse_frame(frame)
    assert (f.dst, f.src, f.version, f.ptype, f.body) == ("01:80:c2:00:00:03", SUPP, 2, eapol.EAP_PACKET, eap)
    assert (f.eap.code, f.eap.ident, f.eap.type, f.eap.data) == (eapol.RESPONSE, 3, eapol.IDENTITY, b"alice")
    big = eapol.eap_encode(eapol.REQUEST, 4, eapol.TLS, bytes(1100))
    assert eapol.parse_frame(eapol.build_eapol(eapol.PAE_GROUP, PORT_MAC, eapol.EAP_PACKET, big)).eap.raw == big
    assert eapol.parse_frame(eapol_from(SUPP, eapol.START)).eap is None


def test_eap_success_and_failure_are_four_bytes():
    assert eapol.eap_encode(eapol.SUCCESS, 9) == b"\x03\x09\x00\x04"
    assert eapol.eap_parse(b"\x04\x09\x00\x04").type is None
    with pytest.raises(ValueError):
        eapol.eap_encode(eapol.REQUEST, 1)


@pytest.mark.parametrize("raw", [b"", b"\x01\x01\x00", b"\x01\x01\x00\x03", b"\x09\x01\x00\x05\x01",
                                 b"\x01\x01\x00\x09\x01", b"\x01\x01\x00\x04"])
def test_eap_parse_rejects_junk(raw):
    assert eapol.eap_parse(raw) is None


def test_parse_frame_rejects_junk():
    good = eapol_from(SUPP, eapol.START)
    assert eapol.parse_frame(good[:17]) is None
    assert eapol.parse_frame(good[:12] + b"\x08\x00" + good[14:]) is None
    truncated = good[:16] + b"\x00\x64" + good[18:]  # EAPOL length past the frame
    assert eapol.parse_frame(truncated) is None
    assert eapol.parse_frame(eapol_from(SUPP, eapol.EAP_PACKET, b"\x02\x01")) is None


def test_src_mac_skips_runts_multicast_and_zero():
    assert eapol.src_mac(ether(SUPP)) == SUPP
    assert eapol.src_mac(ether(SUPP)[:13]) is None
    assert eapol.src_mac(ether("01:00:5e:00:00:01")) is None
    assert eapol.src_mac(ether("00:00:00:00:00:00")) is None
