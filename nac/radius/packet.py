"""RADIUS codec: RFC 2865, 2866, 2868, 2869, 3579, 5176, 5997. Pure code, no sockets.

Authenticators and Message-Authenticator (PROJECT_SPEC.md phase 3, W28, W34, W37):

  Access-Request, Status-Server    random Request Authenticator; Message-Authenticator over it
  Accounting-, CoA-, Disconnect-   MD5(header, 16 zero bytes, attributes, secret);
    Request                        Message-Authenticator over 16 zero bytes, computed first
  Replies                          MD5(header, Request Authenticator, attributes, secret);
                                   Message-Authenticator over the Request Authenticator, except an
                                   Accounting-Response to anything but Status-Server, which uses
                                   16 zero bytes (as FreeRADIUS rad_sign and pyrad do)

Message-Authenticator always goes in as the first attribute (BlastRADIUS, CVE-2024-3596).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import struct
from dataclasses import dataclass, field
from enum import IntEnum

# Packet codes.
ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCOUNTING_REQUEST = 4
ACCOUNTING_RESPONSE = 5
ACCESS_CHALLENGE = 11
STATUS_SERVER = 12
DISCONNECT_REQUEST = 40
DISCONNECT_ACK = 41
DISCONNECT_NAK = 42
COA_REQUEST = 43
COA_ACK = 44
COA_NAK = 45

CODE_NAMES = {
    ACCESS_REQUEST: "Access-Request",
    ACCESS_ACCEPT: "Access-Accept",
    ACCESS_REJECT: "Access-Reject",
    ACCOUNTING_REQUEST: "Accounting-Request",
    ACCOUNTING_RESPONSE: "Accounting-Response",
    ACCESS_CHALLENGE: "Access-Challenge",
    STATUS_SERVER: "Status-Server",
    DISCONNECT_REQUEST: "Disconnect-Request",
    DISCONNECT_ACK: "Disconnect-ACK",
    DISCONNECT_NAK: "Disconnect-NAK",
    COA_REQUEST: "CoA-Request",
    COA_ACK: "CoA-ACK",
    COA_NAK: "CoA-NAK",
}

# Attributes (section 2.9).
USER_NAME = 1
USER_PASSWORD = 2
NAS_IP_ADDRESS = 4
NAS_PORT = 5
SERVICE_TYPE = 6
FRAMED_IP_ADDRESS = 8
FILTER_ID = 11
FRAMED_MTU = 12
REPLY_MESSAGE = 18
STATE = 24
CLASS = 25
VENDOR_SPECIFIC = 26
SESSION_TIMEOUT = 27
TERMINATION_ACTION = 29
CALLED_STATION_ID = 30
CALLING_STATION_ID = 31
NAS_IDENTIFIER = 32
PROXY_STATE = 33
ACCT_STATUS_TYPE = 40
ACCT_DELAY_TIME = 41
ACCT_INPUT_OCTETS = 42
ACCT_OUTPUT_OCTETS = 43
ACCT_SESSION_ID = 44
ACCT_AUTHENTIC = 45
ACCT_SESSION_TIME = 46
ACCT_INPUT_PACKETS = 47
ACCT_OUTPUT_PACKETS = 48
ACCT_TERMINATE_CAUSE = 49
EVENT_TIMESTAMP = 55
NAS_PORT_TYPE = 61
TUNNEL_TYPE = 64
TUNNEL_MEDIUM_TYPE = 65
EAP_MESSAGE = 79
MESSAGE_AUTHENTICATOR = 80
TUNNEL_PRIVATE_GROUP_ID = 81
ACCT_INTERIM_INTERVAL = 85
NAS_PORT_ID = 87
ERROR_CAUSE = 101

IP_ATTRS = frozenset({NAS_IP_ADDRESS, FRAMED_IP_ADDRESS})

TUNNEL_TYPE_VLAN = 13
TUNNEL_MEDIUM_IEEE_802 = 6
VENDOR_CISCO = 9
CISCO_AVPAIR = 1


class ServiceType(IntEnum):
    LOGIN = 1
    FRAMED = 2
    CALL_CHECK = 10
    AUTHORIZE_ONLY = 17


class NasPortType(IntEnum):
    ETHERNET = 15


class AcctStatusType(IntEnum):
    START = 1
    STOP = 2
    INTERIM_UPDATE = 3
    ACCOUNTING_ON = 7
    ACCOUNTING_OFF = 8


class AcctAuthentic(IntEnum):
    RADIUS = 1
    LOCAL = 2


class TerminationAction(IntEnum):
    DEFAULT = 0
    RADIUS_REQUEST = 1


class TerminateCause(IntEnum):
    USER_REQUEST = 1
    LOST_CARRIER = 2
    SESSION_TIMEOUT = 5
    ADMIN_RESET = 6
    NAS_REBOOT = 11
    REAUTHENTICATION_FAILURE = 20
    PORT_REINITIALIZED = 21


class ErrorCause(IntEnum):
    RESIDUAL_SESSION_CONTEXT_REMOVED = 201
    INVALID_EAP_PACKET = 202
    UNSUPPORTED_ATTRIBUTE = 401
    MISSING_ATTRIBUTE = 402
    NAS_IDENTIFICATION_MISMATCH = 403
    INVALID_REQUEST = 404
    UNSUPPORTED_SERVICE = 405
    UNSUPPORTED_EXTENSION = 406
    INVALID_ATTRIBUTE_VALUE = 407
    ADMINISTRATIVELY_PROHIBITED = 501
    REQUEST_NOT_ROUTABLE = 502
    SESSION_NOT_FOUND = 503
    SESSION_NOT_REMOVABLE = 504
    OTHER_PROXY_PROCESSING_ERROR = 505
    RESOURCES_UNAVAILABLE = 506
    REQUEST_INITIATED = 507
    MULTIPLE_SESSION_SELECTION_UNSUPPORTED = 508


HEADER_LEN = 20
MAX_PACKET = 4096
MAX_VALUE = 253
ZERO16 = bytes(16)

# Requests whose authenticator is MD5 over the packet with a zero authenticator.
ACCT_STYLE_REQUESTS = frozenset({ACCOUNTING_REQUEST, COA_REQUEST, DISCONNECT_REQUEST})
RANDOM_AUTH_REQUESTS = frozenset({ACCESS_REQUEST, STATUS_SERVER})


class MalformedPacket(ValueError):
    """The bytes are not a well-formed RADIUS packet."""


def _value_bytes(typ: int, value: object) -> bytes:
    if isinstance(value, bool):
        raise TypeError(f"attribute {typ}: bool is not a RADIUS value")
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, int):
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"attribute {typ}: integer {value} out of range")
        raw = value.to_bytes(4, "big")
    elif isinstance(value, ipaddress.IPv4Address):
        raw = value.packed
    elif isinstance(value, str):
        raw = ipaddress.IPv4Address(value).packed if typ in IP_ATTRS else value.encode()
    else:
        raise TypeError(f"attribute {typ}: unsupported value type {type(value).__name__}")
    if not 1 <= len(raw) <= MAX_VALUE:
        raise ValueError(f"attribute {typ}: value length {len(raw)} not in 1..{MAX_VALUE}")
    return raw


@dataclass
class Packet:
    """One RADIUS packet: code, identifier, authenticator and an ordered attribute list."""

    code: int
    identifier: int = 0
    authenticator: bytes = ZERO16
    attrs: list[tuple[int, bytes]] = field(default_factory=list)

    @property
    def name(self) -> str:
        return CODE_NAMES.get(self.code, f"code-{self.code}")

    def add(self, typ: int, value: object) -> Packet:
        """Append an attribute. ints are 4-byte integers, str is UTF-8 (IPv4 for address attributes)."""
        if not 1 <= typ <= 255:
            raise ValueError(f"attribute type {typ} out of range")
        self.attrs.append((typ, _value_bytes(typ, value)))
        return self

    def remove(self, typ: int) -> None:
        self.attrs = [(t, v) for t, v in self.attrs if t != typ]

    def get(self, typ: int) -> bytes | None:
        for t, v in self.attrs:
            if t == typ:
                return v
        return None

    def get_all(self, typ: int) -> list[bytes]:
        return [v for t, v in self.attrs if t == typ]

    def get_str(self, typ: int) -> str | None:
        v = self.get(typ)
        return None if v is None else v.decode("utf-8", errors="replace")

    def get_int(self, typ: int) -> int | None:
        v = self.get(typ)
        if v is None:
            return None
        if len(v) != 4:
            raise MalformedPacket(f"attribute {typ}: integer of length {len(v)}")
        return int.from_bytes(v, "big")

    def get_ip(self, typ: int) -> str | None:
        v = self.get(typ)
        if v is None:
            return None
        if len(v) != 4:
            raise MalformedPacket(f"attribute {typ}: address of length {len(v)}")
        return str(ipaddress.IPv4Address(v))

    def encode(self) -> bytes:
        if not 0 <= self.identifier <= 255:
            raise ValueError(f"identifier {self.identifier} out of range")
        if len(self.authenticator) != 16:
            raise ValueError("authenticator must be 16 bytes")
        body = b"".join(struct.pack("!BB", t, len(v) + 2) + v for t, v in self.attrs)
        length = HEADER_LEN + len(body)
        if length > MAX_PACKET:
            raise ValueError(f"packet length {length} exceeds {MAX_PACKET}")
        return struct.pack("!BBH", self.code, self.identifier, length) + self.authenticator + body

    @classmethod
    def decode(cls, data: bytes) -> Packet:
        """Parse a packet. Bytes after Length are padding (RFC 2865 3). Raises MalformedPacket."""
        if len(data) < HEADER_LEN:
            raise MalformedPacket(f"short packet ({len(data)} bytes)")
        code, ident, length = struct.unpack("!BBH", data[:4])
        if length < HEADER_LEN or length > MAX_PACKET:
            raise MalformedPacket(f"length field {length} out of range")
        if length > len(data):
            raise MalformedPacket(f"length field {length} but only {len(data)} bytes")
        pkt = cls(code, ident, bytes(data[4:20]))
        pos = HEADER_LEN
        while pos < length:
            if pos + 2 > length:
                raise MalformedPacket("truncated attribute header")
            typ, alen = data[pos], data[pos + 1]
            if alen < 3:
                raise MalformedPacket(f"attribute {typ} has length {alen}")
            if pos + alen > length:
                raise MalformedPacket(f"attribute {typ} overruns the packet")
            pkt.attrs.append((typ, bytes(data[pos + 2 : pos + alen])))
            pos += alen
        return pkt


# Password hiding, RFC 2865 5.2.


def hide_password(password: bytes | str, secret: bytes, authenticator: bytes) -> bytes:
    pw = password.encode() if isinstance(password, str) else password
    if len(pw) > 128:
        raise ValueError("password longer than 128 bytes")
    padded = pw + b"\0" * (-len(pw) % 16) if pw else bytes(16)
    out, last = b"", authenticator
    for i in range(0, len(padded), 16):
        key = _md5(secret + last)
        last = bytes(a ^ b for a, b in zip(padded[i : i + 16], key, strict=True))
        out += last
    return out


def unhide_password(hidden: bytes, secret: bytes, authenticator: bytes) -> bytes:
    if not hidden or len(hidden) % 16 or len(hidden) > 128:
        raise ValueError(f"hidden password length {len(hidden)} invalid")
    out, last = b"", authenticator
    for i in range(0, len(hidden), 16):
        key = _md5(secret + last)
        block = hidden[i : i + 16]
        out += bytes(a ^ b for a, b in zip(block, key, strict=True))
        last = block
    return out.rstrip(b"\0")


# Authenticators and Message-Authenticator.


def new_authenticator() -> bytes:
    return secrets.token_bytes(16)


def _md5(data: bytes) -> bytes:
    return hashlib.md5(data).digest()  # noqa: S324  RADIUS mandates MD5 (RFC 2865 3, 5.2; RFC 2866 3)


def _hmac_md5(secret: bytes, data: bytes) -> bytes:
    return hmac.new(secret, data, hashlib.md5).digest()


def _ma_vector(code: int, own_auth: bytes, request_auth: bytes | None, request_code: int | None) -> bytes:
    """The Authenticator field value the Message-Authenticator is computed over."""
    if code in ACCT_STYLE_REQUESTS:
        return ZERO16
    if code == ACCOUNTING_RESPONSE and request_code != STATUS_SERVER:
        return ZERO16
    if code in RANDOM_AUTH_REQUESTS:
        return own_auth
    if request_auth is None:
        raise ValueError("a reply's Message-Authenticator needs the request authenticator")
    return request_auth


def _zero_ma(attrs_raw: bytes) -> bytes:
    """Attribute bytes with every Message-Authenticator value zeroed (input already validated)."""
    out, pos = bytearray(attrs_raw), 0
    while pos + 2 <= len(out):
        typ, alen = out[pos], out[pos + 1]
        if alen < 2:
            break
        if typ == MESSAGE_AUTHENTICATOR:
            out[pos + 2 : pos + alen] = bytes(alen - 2)
        pos += alen
    return bytes(out)


def _put_ma(pkt: Packet, secret: bytes, vector: bytes) -> None:
    """Insert Message-Authenticator first and fill it in, computed with `vector` as the authenticator."""
    pkt.remove(MESSAGE_AUTHENTICATOR)
    pkt.attrs.insert(0, (MESSAGE_AUTHENTICATOR, ZERO16))
    saved, pkt.authenticator = pkt.authenticator, vector
    raw = pkt.encode()
    pkt.authenticator = saved
    pkt.attrs[0] = (MESSAGE_AUTHENTICATOR, _hmac_md5(secret, raw))


def _check_ma(raw: bytes, pkt: Packet, secret: bytes, vector: bytes, require: bool) -> bool:
    mas = pkt.get_all(MESSAGE_AUTHENTICATOR)
    if not mas:
        return not require
    if len(mas) != 1 or len(mas[0]) != 16:
        return False
    expected = _hmac_md5(secret, raw[:4] + vector + _zero_ma(raw[HEADER_LEN:]))
    return hmac.compare_digest(expected, mas[0])


def sign_request(pkt: Packet, secret: bytes, *, password: bytes | str | None = None, ma: bool | None = None) -> bytes:
    """Fill in the request's authenticator (and Message-Authenticator, first) and return its bytes.

    Access-Request and Status-Server get a random authenticator unless one is set; `password` is
    hidden with it before the Message-Authenticator is computed. `ma` defaults to True for every
    request except Accounting-Request.
    """
    if pkt.code in RANDOM_AUTH_REQUESTS:
        if pkt.authenticator == ZERO16:
            pkt.authenticator = new_authenticator()
        if password is not None:
            pkt.remove(USER_PASSWORD)
            pkt.attrs.append((USER_PASSWORD, hide_password(password, secret, pkt.authenticator)))
    elif pkt.code in ACCT_STYLE_REQUESTS:
        if password is not None:
            raise ValueError(f"{pkt.name} carries no User-Password")
        pkt.authenticator = ZERO16
    else:
        raise ValueError(f"{pkt.name} is not a request")
    if ma is None:
        ma = pkt.code != ACCOUNTING_REQUEST
    pkt.remove(MESSAGE_AUTHENTICATOR)
    if ma:
        _put_ma(pkt, secret, _ma_vector(pkt.code, pkt.authenticator, None, None))
    if pkt.code in ACCT_STYLE_REQUESTS:
        raw = pkt.encode()
        pkt.authenticator = _md5(raw[:4] + ZERO16 + raw[HEADER_LEN:] + secret)
    return pkt.encode()


def sign_response(
    reply: Packet, request_authenticator: bytes, secret: bytes, *, ma: bool = True, request_code: int | None = None
) -> bytes:
    """Fill in a reply's Message-Authenticator (first) and Response Authenticator; return its bytes."""
    reply.remove(MESSAGE_AUTHENTICATOR)
    if ma:
        _put_ma(reply, secret, _ma_vector(reply.code, ZERO16, request_authenticator, request_code))
    reply.authenticator = request_authenticator
    raw = reply.encode()
    reply.authenticator = _md5(raw[:4] + request_authenticator + raw[HEADER_LEN:] + secret)
    return reply.encode()


def _decode_quiet(data: bytes) -> tuple[Packet, bytes] | None:
    try:
        pkt = Packet.decode(data)
    except MalformedPacket:
        return None
    return pkt, bytes(data[: struct.unpack("!H", data[2:4])[0]])


def verify_response(
    data: bytes, request_authenticator: bytes, secret: bytes, *, require_ma: bool = True,
    request_code: int | None = None,
) -> bool:
    """Check a reply's Response Authenticator and Message-Authenticator. Never raises."""
    got = _decode_quiet(data)
    if got is None:
        return False
    pkt, raw = got
    expected = _md5(raw[:4] + request_authenticator + raw[HEADER_LEN:] + secret)
    if not hmac.compare_digest(expected, raw[4:20]):
        return False
    try:
        vector = _ma_vector(pkt.code, ZERO16, request_authenticator, request_code)
    except ValueError:
        return False
    return _check_ma(raw, pkt, secret, vector, require_ma)


def verify_request_acct(data: bytes, secret: bytes, *, require_ma: bool = False) -> bool:
    """Check an Accounting-, CoA- or Disconnect-Request (RFC 2866, RFC 5176 3.3). Never raises."""
    got = _decode_quiet(data)
    if got is None:
        return False
    pkt, raw = got
    if pkt.code not in ACCT_STYLE_REQUESTS:
        return False
    expected = _md5(raw[:4] + ZERO16 + raw[HEADER_LEN:] + secret)
    if not hmac.compare_digest(expected, raw[4:20]):
        return False
    return _check_ma(raw, pkt, secret, ZERO16, require_ma)


def verify_request_access(data: bytes, secret: bytes, *, require_ma: bool = True) -> bool:
    """Check an Access-Request or Status-Server by its Message-Authenticator. Never raises."""
    got = _decode_quiet(data)
    if got is None:
        return False
    pkt, raw = got
    if pkt.code not in RANDOM_AUTH_REQUESTS:
        return False
    return _check_ma(raw, pkt, secret, raw[4:20], require_ma)


# EAP-Message, RFC 3579 3.1.


def split_eap(eap: bytes) -> list[bytes]:
    if not eap:
        raise ValueError("empty EAP packet")
    return [eap[i : i + MAX_VALUE] for i in range(0, len(eap), MAX_VALUE)]


def add_eap(pkt: Packet, eap: bytes) -> None:
    for chunk in split_eap(eap):
        pkt.attrs.append((EAP_MESSAGE, chunk))


def join_eap(pkt: Packet) -> bytes | None:
    parts = pkt.get_all(EAP_MESSAGE)
    return b"".join(parts) if parts else None


# Tagged attributes, RFC 2868 (W28).


def tag_int(value: int, tag: int = 0) -> bytes:
    if not 0 <= tag <= 0x1F or not 0 <= value <= 0xFFFFFF:
        raise ValueError(f"tagged integer {value} with tag {tag} out of range")
    return bytes([tag]) + value.to_bytes(3, "big")


def tagged_int(raw: bytes) -> tuple[int, int]:
    """(tag, value) of a tagged integer: the tag is the high byte (0 when unused)."""
    if len(raw) != 4:
        raise MalformedPacket(f"tagged integer of length {len(raw)}")
    return raw[0], int.from_bytes(raw[1:], "big")


def tag_str(value: str | bytes, tag: int = 0) -> bytes:
    raw = value.encode() if isinstance(value, str) else value
    if not 0 <= tag <= 0x1F:
        raise ValueError(f"tag {tag} out of range")
    return bytes([tag]) + raw if tag else raw


def tagged_str(raw: bytes) -> tuple[int, bytes]:
    """(tag, value) of a tagged string: a first byte 0x01..0x1F is a tag, anything else is data."""
    if raw and 0x01 <= raw[0] <= 0x1F:
        return raw[0], raw[1:]
    return 0, raw


# Vendor-Specific, RFC 2865 5.26.


def vsa(vendor: int, vtype: int, value: bytes) -> bytes:
    if not 1 <= len(value) <= MAX_VALUE - 6:
        raise ValueError(f"vendor attribute value length {len(value)} invalid")
    return struct.pack("!IBB", vendor, vtype, len(value) + 2) + value


def parse_vsa(raw: bytes) -> list[tuple[int, int, bytes]]:
    """[(vendor, vendor type, value)] for each sub-attribute. Raises MalformedPacket."""
    if len(raw) < 7:
        raise MalformedPacket("Vendor-Specific too short")
    vendor = struct.unpack("!I", raw[:4])[0]
    out, pos = [], 4
    while pos < len(raw):
        if pos + 2 > len(raw):
            raise MalformedPacket("truncated vendor sub-attribute")
        vtype, vlen = raw[pos], raw[pos + 1]
        if vlen < 3 or pos + vlen > len(raw):
            raise MalformedPacket(f"vendor sub-attribute {vtype} has bad length {vlen}")
        out.append((vendor, vtype, raw[pos + 2 : pos + vlen]))
        pos += vlen
    return out


def add_cisco_avpair(pkt: Packet, text: str) -> None:
    pkt.attrs.append((VENDOR_SPECIFIC, vsa(VENDOR_CISCO, CISCO_AVPAIR, text.encode())))


def cisco_avpairs(pkt: Packet) -> list[str]:
    """Every Cisco-AVPair value in order; other vendors' attributes are skipped."""
    out = []
    for raw in pkt.get_all(VENDOR_SPECIFIC):
        if raw[:4] != struct.pack("!I", VENDOR_CISCO):
            continue
        for _, vtype, value in parse_vsa(raw):
            if vtype == CISCO_AVPAIR:
                out.append(value.decode("utf-8", errors="replace"))
    return out


# MAC addresses (W27).

_MAC_SEPARATORS = re.compile(r"[:.\-]")
_MAC_HEX = re.compile(r"[0-9a-fA-F]{12}")


def parse_mac(mac: str | bytes) -> bytes:
    """Six bytes from aa:bb:.., AA-BB-.., aabb.ccdd.eeff, aabbccddeeff or raw bytes. Raises ValueError."""
    if isinstance(mac, bytes):
        if len(mac) != 6:
            raise ValueError(f"MAC of {len(mac)} bytes")
        return mac
    bare = _MAC_SEPARATORS.sub("", mac)
    if not _MAC_HEX.fullmatch(bare):
        raise ValueError(f"not a MAC address: {mac!r}")
    return bytes.fromhex(bare)


def mac_ietf(mac: str | bytes) -> str:
    """RFC 3580 Calling-Station-Id format: AA-BB-CC-DD-EE-FF."""
    return "-".join(f"{b:02X}" for b in parse_mac(mac))


def mac_bare(mac: str | bytes) -> str:
    return parse_mac(mac).hex()


def mac_colon(mac: str | bytes) -> str:
    return ":".join(f"{b:02x}" for b in parse_mac(mac))
