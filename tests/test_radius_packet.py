"""RADIUS codec tests (PROJECT_SPEC.md phase 3)."""

import hashlib
import hmac
import pathlib
import struct

import pytest

from nac.radius import packet as rp

SECRET = b"xyzzy5461"

# RFC 2865 section 7.1: nemo logs in on port 3 of NAS 192.168.1.16 with password "arctangent".
RFC_REQUEST = bytes.fromhex(
    "01000038" "0f403f9473978057bd83d5cb98f4227a"
    "01066e656d6f"
    "02120dbe708d93d413ce3196e43f782a0aee"
    "0406c0a80110"
    "050600000003"
)
RFC_REQ_AUTH = RFC_REQUEST[4:20]
RFC_HIDDEN = bytes.fromhex("0dbe708d93d413ce3196e43f782a0aee")
# The Access-Accept answering it: Service-Type Login, Login-Service Telnet, Login-IP-Host 192.168.1.3.
RFC_ACCEPT = bytes.fromhex(
    "02000026" "86fe220e7624ba2a1005f6bf9b55e0b2"
    "060600000001" "0f0600000000" "0e06c0a80103"
)


# 1. RFC 2865 7.1 Access-Request decodes attribute by attribute.
def test_decode_rfc2865_access_request():
    pkt = rp.Packet.decode(RFC_REQUEST)
    assert (pkt.code, pkt.identifier, pkt.authenticator) == (rp.ACCESS_REQUEST, 0, RFC_REQ_AUTH)
    assert [t for t, _ in pkt.attrs] == [rp.USER_NAME, rp.USER_PASSWORD, rp.NAS_IP_ADDRESS, rp.NAS_PORT]
    assert pkt.get_str(rp.USER_NAME) == "nemo"
    assert pkt.get(rp.USER_PASSWORD) == RFC_HIDDEN
    assert pkt.get_ip(rp.NAS_IP_ADDRESS) == "192.168.1.16"
    assert pkt.get_int(rp.NAS_PORT) == 3
    assert rp.unhide_password(pkt.get(rp.USER_PASSWORD), SECRET, pkt.authenticator) == b"arctangent"
    assert pkt.encode() == RFC_REQUEST


# 2. Password hiding matches the RFC's bytes.
def test_hide_password_matches_rfc():
    assert rp.hide_password(b"arctangent", SECRET, RFC_REQ_AUTH) == RFC_HIDDEN


# 3. Response authenticator of the RFC's Access-Accept.
def test_response_authenticator_matches_rfc():
    reply = rp.Packet(rp.ACCESS_ACCEPT, 0)
    reply.add(rp.SERVICE_TYPE, 1).add(15, 0).add(14, bytes([192, 168, 1, 3]))
    assert rp.sign_response(reply, RFC_REQ_AUTH, SECRET, ma=False) == RFC_ACCEPT
    assert rp.verify_response(RFC_ACCEPT, RFC_REQ_AUTH, SECRET, require_ma=False)
    # No Message-Authenticator: refused when it is required (BlastRADIUS, W37).
    assert not rp.verify_response(RFC_ACCEPT, RFC_REQ_AUTH, SECRET, require_ma=True)


# 4. Password round trip.
@pytest.mark.parametrize("length", [1, 16, 17, 64, 128])
def test_password_round_trip(length):
    pw = bytes((i * 7 + 1) % 256 or 1 for i in range(length))
    auth = bytes(range(16))
    hidden = rp.hide_password(pw, b"s3cret", auth)
    assert len(hidden) == ((length + 15) // 16) * 16
    assert rp.unhide_password(hidden, b"s3cret", auth) == pw


def test_password_too_long_or_bad_length():
    with pytest.raises(ValueError):
        rp.hide_password(b"x" * 129, b"s", bytes(16))
    with pytest.raises(ValueError):
        rp.unhide_password(b"x" * 15, b"s", bytes(16))


# 5. EAP-Message split and join (RFC 3579), including the 253 and 254 byte edges.
@pytest.mark.parametrize(("size", "chunks"), [(1, 1), (253, 1), (254, 2), (506, 2), (507, 3), (1400, 6)])
def test_eap_split_join(size, chunks):
    eap = bytes(i % 251 for i in range(size))
    parts = rp.split_eap(eap)
    assert len(parts) == chunks
    assert all(len(p) <= 253 for p in parts)
    pkt = rp.Packet(rp.ACCESS_REQUEST, 1)
    rp.add_eap(pkt, eap)
    assert rp.join_eap(rp.Packet.decode(pkt.encode())) == eap


def test_join_eap_absent():
    assert rp.join_eap(rp.Packet(rp.ACCESS_ACCEPT, 1)) is None


# 6. Access-Request: Message-Authenticator first, verifies, and the MAB password is hidden with the
#    same request authenticator.
def test_access_request_message_authenticator_first():
    pkt = rp.Packet(rp.ACCESS_REQUEST, 7)
    pkt.add(rp.USER_NAME, "02-00-00-00-00-33").add(rp.SERVICE_TYPE, rp.ServiceType.CALL_CHECK)
    raw = rp.sign_request(pkt, b"secret", password="02-00-00-00-00-33")
    dec = rp.Packet.decode(raw)
    assert dec.attrs[0][0] == rp.MESSAGE_AUTHENTICATOR
    assert len(dec.get_all(rp.MESSAGE_AUTHENTICATOR)) == 1
    assert dec.authenticator != bytes(16)
    assert rp.verify_request_access(raw, b"secret")
    assert not rp.verify_request_access(raw, b"wrong")
    tampered = raw[:-1] + bytes([raw[-1] ^ 1])
    assert not rp.verify_request_access(tampered, b"secret")
    assert rp.unhide_password(dec.get(rp.USER_PASSWORD), b"secret", dec.authenticator) == b"02-00-00-00-00-33"


def test_access_request_without_ma_fails_when_required():
    pkt = rp.Packet(rp.ACCESS_REQUEST, 7, authenticator=bytes(range(16)))
    pkt.add(rp.USER_NAME, "x")
    raw = pkt.encode()
    assert not rp.verify_request_access(raw, b"secret")
    assert rp.verify_request_access(raw, b"secret", require_ma=False)


def test_status_server_has_ma():
    raw = rp.sign_request(rp.Packet(rp.STATUS_SERVER, 9).add(rp.NAS_IDENTIFIER, "sw1"), b"secret")
    assert rp.Packet.decode(raw).attrs[0][0] == rp.MESSAGE_AUTHENTICATOR
    assert rp.verify_request_access(raw, b"secret")


# 7. Replies: sign and verify with Message-Authenticator; missing, wrong secret or tampering fail.
@pytest.mark.parametrize("code", [rp.ACCESS_ACCEPT, rp.ACCESS_REJECT, rp.ACCESS_CHALLENGE])
def test_reply_sign_verify(code):
    req_auth = bytes(range(16, 32))
    reply = rp.Packet(code, 42).add(rp.REPLY_MESSAGE, "hello")
    raw = rp.sign_response(reply, req_auth, b"secret")
    assert rp.Packet.decode(raw).attrs[0][0] == rp.MESSAGE_AUTHENTICATOR
    assert rp.verify_response(raw, req_auth, b"secret")
    assert not rp.verify_response(raw, req_auth, b"other")
    assert not rp.verify_response(raw, bytes(16), b"secret")
    assert not rp.verify_response(raw[:-1] + b"X", req_auth, b"secret")
    no_ma = rp.sign_response(rp.Packet(code, 42).add(rp.REPLY_MESSAGE, "hello"), req_auth, b"secret", ma=False)
    assert not rp.verify_response(no_ma, req_auth, b"secret")
    assert rp.verify_response(no_ma, req_auth, b"secret", require_ma=False)


def test_reply_with_bad_ma_but_good_authenticator_fails():
    # An attacker who can forge the MD5 response authenticator still can't fix up the HMAC.
    req_auth = bytes(range(16))
    reply = rp.Packet(rp.ACCESS_ACCEPT, 1)
    reply.attrs.append((rp.MESSAGE_AUTHENTICATOR, b"\x01" * 16))
    reply.authenticator = req_auth
    raw = reply.encode()
    good_resp_auth = hashlib.md5(raw[:4] + req_auth + raw[20:] + b"secret").digest()  # noqa: S324
    raw = raw[:4] + good_resp_auth + raw[20:]
    assert not rp.verify_response(raw, req_auth, b"secret")


# 8. CoA-Request: RFC 5176 3.3 request authenticator and Message-Authenticator over a zero authenticator.
@pytest.mark.parametrize("code", [rp.COA_REQUEST, rp.DISCONNECT_REQUEST])
def test_coa_request_authenticators(code):
    pkt = rp.Packet(code, 3)
    pkt.add(rp.NAS_IP_ADDRESS, "10.80.10.2").add(rp.CALLING_STATION_ID, "02-00-00-00-00-22")
    pkt.add(rp.EVENT_TIMESTAMP, 1765000000).add(rp.FILTER_ID, "QUARANTINE")
    raw = rp.sign_request(pkt, b"coasecret")
    dec = rp.Packet.decode(raw)
    assert dec.attrs[0][0] == rp.MESSAGE_AUTHENTICATOR
    ma = dec.get(rp.MESSAGE_AUTHENTICATOR)
    zeroed = raw[20:].replace(ma, bytes(16), 1)
    assert hmac.new(b"coasecret", raw[:4] + bytes(16) + zeroed, "md5").digest() == ma
    assert hashlib.md5(raw[:4] + bytes(16) + raw[20:] + b"coasecret").digest() == raw[4:20]  # noqa: S324
    assert rp.verify_request_acct(raw, b"coasecret", require_ma=True)
    assert not rp.verify_request_acct(raw, b"other", require_ma=True)


def test_accounting_request_has_md5_authenticator_and_no_ma():
    pkt = rp.Packet(rp.ACCOUNTING_REQUEST, 5)
    pkt.add(rp.ACCT_STATUS_TYPE, rp.AcctStatusType.START).add(rp.ACCT_SESSION_ID, "SW1-0000000A")
    raw = rp.sign_request(pkt, b"acct")
    assert rp.Packet.decode(raw).get(rp.MESSAGE_AUTHENTICATOR) is None
    assert hashlib.md5(raw[:4] + bytes(16) + raw[20:] + b"acct").digest() == raw[4:20]  # noqa: S324
    assert rp.verify_request_acct(raw, b"acct")
    assert not rp.verify_request_acct(raw, b"acct", require_ma=True)


def test_coa_reply_uses_request_authenticator():
    req = rp.Packet(rp.COA_REQUEST, 3).add(rp.FILTER_ID, "QUARANTINE")
    req_raw = rp.sign_request(req, b"k")
    ack = rp.sign_response(rp.Packet(rp.COA_NAK, 3).add(rp.ERROR_CAUSE, rp.ErrorCause.SESSION_NOT_FOUND),
                           req_raw[4:20], b"k")
    assert rp.verify_response(ack, req_raw[4:20], b"k")
    assert rp.Packet.decode(ack).get_int(rp.ERROR_CAUSE) == 503


def test_accounting_response_ma_uses_zero_vector():
    # FreeRADIUS rad_sign: Accounting-Response (not to Status-Server) computes MA over 16 zero bytes.
    req_auth = bytes(range(16))
    raw = rp.sign_response(rp.Packet(rp.ACCOUNTING_RESPONSE, 2), req_auth, b"k")
    ma = rp.Packet.decode(raw).get(rp.MESSAGE_AUTHENTICATOR)
    zeroed = raw[20:].replace(ma, bytes(16), 1)
    assert hmac.new(b"k", raw[:4] + bytes(16) + zeroed, "md5").digest() == ma
    assert rp.verify_response(raw, req_auth, b"k")


# 9. Tagged attributes (RFC 2868, W28).
def test_tagged_int():
    assert rp.tag_int(13, tag=1) == b"\x01\x00\x00\x0d"
    assert rp.tagged_int(b"\x01\x00\x00\x0d") == (1, 13)
    assert rp.tagged_int(rp.tag_int(6)) == (0, 6)
    # Read as a plain integer, a tagged VLAN Tunnel-Type is the classic 16777229.
    assert int.from_bytes(b"\x01\x00\x00\x0d", "big") == 16777229
    with pytest.raises(ValueError):
        rp.tagged_int(b"\x00\x0d")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(b"\x0120", (1, b"20")), (b"20", (0, b"20")), (b"\x1fCORP", (0x1F, b"CORP")), (b" CORP", (0, b" CORP"))],
)
def test_tagged_str(raw, expected):
    assert rp.tagged_str(raw) == expected


def test_tag_str_builds():
    assert rp.tag_str("20", tag=1) == b"\x0120"
    assert rp.tag_str("20") == b"20"
    with pytest.raises(ValueError):
        rp.tag_str("20", tag=0x20)


def test_tunnel_attributes_round_trip_through_packet():
    pkt = rp.Packet(rp.ACCESS_ACCEPT, 1)
    pkt.add(rp.TUNNEL_TYPE, rp.tag_int(rp.TUNNEL_TYPE_VLAN, 1))
    pkt.add(rp.TUNNEL_MEDIUM_TYPE, rp.tag_int(rp.TUNNEL_MEDIUM_IEEE_802, 1))
    pkt.add(rp.TUNNEL_PRIVATE_GROUP_ID, rp.tag_str("40", 1))
    dec = rp.Packet.decode(pkt.encode())
    assert rp.tagged_int(dec.get(rp.TUNNEL_TYPE)) == (1, 13)
    assert rp.tagged_int(dec.get(rp.TUNNEL_MEDIUM_TYPE)) == (1, 6)
    assert rp.tagged_str(dec.get(rp.TUNNEL_PRIVATE_GROUP_ID)) == (1, b"40")


# 10. Cisco-AVPair round trip.
def test_cisco_avpair_round_trip():
    pkt = rp.Packet(rp.COA_REQUEST, 1)
    rp.add_cisco_avpair(pkt, "subscriber:command=reauthenticate")
    pkt.add(rp.VENDOR_SPECIFIC, rp.vsa(311, 1, b"\x01\x02"))  # someone else's VSA is ignored
    rp.add_cisco_avpair(pkt, "subscriber:command=bounce-host-port")
    dec = rp.Packet.decode(pkt.encode())
    assert rp.cisco_avpairs(dec) == ["subscriber:command=reauthenticate", "subscriber:command=bounce-host-port"]
    raw = dec.get(rp.VENDOR_SPECIFIC)
    assert raw[:4] == b"\x00\x00\x00\x09" and raw[4] == 1 and raw[5] == len(raw) - 4
    assert rp.parse_vsa(raw) == [(9, 1, b"subscriber:command=reauthenticate")]


def test_parse_vsa_rejects_junk():
    with pytest.raises(ValueError):
        rp.parse_vsa(b"\x00\x00\x00\x09\x01\x09abc")  # sub-attribute overruns
    with pytest.raises(ValueError):
        rp.parse_vsa(b"\x00\x00\x00")


# 11. Malformed packets are rejected.
def _hdr(code, ident, length):
    return struct.pack("!BBH", code, ident, length) + bytes(16)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x01\x00\x00\x14" + bytes(10),  # short header
        _hdr(1, 0, 30) + b"\x01\x05abc",  # length says 30, only 25 bytes
        _hdr(1, 0, 19),  # length below the header size
        _hdr(1, 0, 24) + b"\x01\x08ab",  # attribute overruns the packet
        _hdr(1, 0, 22) + b"\x01\x00",  # zero-length attribute
        _hdr(1, 0, 22) + b"\x01\x01",  # attribute length 1
        _hdr(1, 0, 22) + b"\x01\x02",  # attribute with an empty value
        _hdr(1, 0, 21) + b"\x01",  # truncated attribute header
        _hdr(1, 0, 5000) + bytes(4980),  # over 4096
    ],
)
def test_malformed_rejected(data):
    with pytest.raises(rp.MalformedPacket):
        rp.Packet.decode(data)


def test_padding_after_length_is_ignored():
    raw = rp.Packet(rp.ACCESS_ACCEPT, 1).add(rp.USER_NAME, "a").encode()
    assert rp.Packet.decode(raw + b"\x00" * 7).encode() == raw


def test_verify_never_raises_on_junk():
    assert not rp.verify_response(b"\x02\x00", bytes(16), b"k")
    assert not rp.verify_request_access(b"junk", b"k")
    assert not rp.verify_request_acct(b"junk", b"k")


def test_add_rejects_bad_values():
    pkt = rp.Packet(rp.ACCESS_REQUEST, 1)
    with pytest.raises(ValueError):
        pkt.add(rp.USER_NAME, "x" * 254)
    with pytest.raises(ValueError):
        pkt.add(rp.USER_NAME, "")
    with pytest.raises(ValueError):
        pkt.add(rp.NAS_PORT, -1)
    with pytest.raises(ValueError):
        pkt.add(rp.NAS_IP_ADDRESS, "not-an-ip")


# 12. MAC formats (W27).
@pytest.mark.parametrize("mac", ["02:00:00:00:00:33", "02-00-00-00-00-33", "020000000033", "0200.0000.0033",
                                 "02:00:00:00:00:33".upper(), b"\x02\x00\x00\x00\x00\x33"])
def test_mac_formats(mac):
    assert rp.mac_ietf(mac) == "02-00-00-00-00-33"
    assert rp.mac_bare(mac) == "020000000033"
    assert rp.mac_colon(mac) == "02:00:00:00:00:33"


@pytest.mark.parametrize("mac", ["02:00:00:00:00", "zz:00:00:00:00:33", "02:00:00:00:00:33:44", ""])
def test_bad_macs(mac):
    with pytest.raises(ValueError):
        rp.mac_ietf(mac)


# 13. Cross-checks against pyrad 2.6.0, an independent implementation.
pyrad_packet = pytest.importorskip("pyrad.packet")
pyrad_dictionary = pytest.importorskip("pyrad.dictionary")
DICT = pyrad_dictionary.Dictionary(str(pathlib.Path(__file__).parent / "fixtures" / "pyrad.dictionary"))


def test_pyrad_verifies_our_access_request():
    pkt = rp.Packet(rp.ACCESS_REQUEST, 17)
    pkt.add(rp.USER_NAME, "host/laptop1.corp.nac.test").add(rp.NAS_IP_ADDRESS, "10.80.10.2")
    pkt.add(rp.CALLING_STATION_ID, "02-00-00-00-00-11")
    rp.add_eap(pkt, b"\x02\x01\x00\x1f\x01" + b"host/laptop1.corp.nac.test")
    raw = rp.sign_request(pkt, b"radiussecret")
    theirs = pyrad_packet.AuthPacket(packet=raw, secret=b"radiussecret", dict=DICT)
    assert theirs["User-Name"] == ["host/laptop1.corp.nac.test"]
    assert theirs.message_authenticator
    assert theirs.verify_message_authenticator()
    assert not theirs.verify_message_authenticator(secret=b"wrong")


def test_pyrad_hides_password_like_us():
    pkt = rp.Packet(rp.ACCESS_REQUEST, 18).add(rp.USER_NAME, "02-00-00-00-00-33")
    raw = rp.sign_request(pkt, b"radiussecret", password="02-00-00-00-00-33")
    theirs = pyrad_packet.AuthPacket(packet=raw, secret=b"radiussecret", dict=DICT)
    assert theirs.PwDecrypt(theirs[2][0]) == "02-00-00-00-00-33"


def test_pyrad_verifies_our_coa_request():
    pkt = rp.Packet(rp.COA_REQUEST, 19)
    pkt.add(rp.NAS_IP_ADDRESS, "10.80.10.2").add(rp.CALLING_STATION_ID, "02-00-00-00-00-22")
    pkt.add(rp.EVENT_TIMESTAMP, 1765000000).add(rp.FILTER_ID, "QUARANTINE")
    raw = rp.sign_request(pkt, b"coasecret")
    theirs = pyrad_packet.CoAPacket(packet=raw, secret=b"coasecret", dict=DICT)
    assert theirs.VerifyCoARequest()
    assert theirs.verify_message_authenticator()


def test_pyrad_verifies_our_accounting_request():
    pkt = rp.Packet(rp.ACCOUNTING_REQUEST, 20)
    pkt.add(rp.ACCT_STATUS_TYPE, rp.AcctStatusType.INTERIM_UPDATE).add(rp.ACCT_SESSION_ID, "SW1-0000000A")
    pkt.add(rp.FRAMED_IP_ADDRESS, "10.80.20.101")
    raw = rp.sign_request(pkt, b"acctsecret")
    theirs = pyrad_packet.AcctPacket(packet=raw, secret=b"acctsecret", dict=DICT)
    assert theirs.VerifyAcctRequest()
    assert theirs["Framed-IP-Address"] == ["10.80.20.101"]


def test_we_verify_a_reply_pyrad_signed():
    req = rp.Packet(rp.ACCESS_REQUEST, 21).add(rp.USER_NAME, "alice")
    raw = rp.sign_request(req, b"radiussecret")
    theirs = pyrad_packet.AuthPacket(packet=raw, secret=b"radiussecret", dict=DICT)
    reply = theirs.CreateReply()
    reply.code = pyrad_packet.AccessAccept
    reply["Filter-Id"] = "CONTRACTOR"
    reply["Tunnel-Private-Group-Id:1"] = "20"
    reply.add_message_authenticator()
    reply_raw = reply.ReplyPacket()
    assert rp.verify_response(reply_raw, req.authenticator, b"radiussecret")
    assert not rp.verify_response(reply_raw, req.authenticator, b"other")
    dec = rp.Packet.decode(reply_raw)
    assert dec.get_str(rp.FILTER_ID) == "CONTRACTOR"
    assert rp.tagged_str(dec.get(rp.TUNNEL_PRIVATE_GROUP_ID)) == (1, b"20")


def test_pyrad_verifies_our_reply():
    req = rp.Packet(rp.ACCESS_REQUEST, 22).add(rp.USER_NAME, "bob")
    req_raw = rp.sign_request(req, b"radiussecret")
    reply_raw = rp.sign_response(rp.Packet(rp.ACCESS_REJECT, 22).add(rp.REPLY_MESSAGE, "no"),
                                 req.authenticator, b"radiussecret")
    theirs_req = pyrad_packet.AuthPacket(packet=req_raw, secret=b"radiussecret", dict=DICT)
    theirs_reply = pyrad_packet.Packet(packet=reply_raw, secret=b"radiussecret", dict=DICT)
    assert theirs_req.VerifyReply(theirs_reply, reply_raw, enforce_ma=True)
