"""EAPOL (IEEE 802.1X) and EAP (RFC 3748) framing. Pure code."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from nac.radius.packet import mac_colon, parse_mac

ETH_P_PAE = 0x888E
PAE_GROUP = bytes.fromhex("0180c2000003")
EAPOL_VERSION = 2
MIN_FRAME = 60

# EAPOL packet types.
EAP_PACKET = 0
START = 1
LOGOFF = 2
KEY = 3

# EAP codes.
REQUEST = 1
RESPONSE = 2
SUCCESS = 3
FAILURE = 4

# EAP types.
IDENTITY = 1
NOTIFICATION = 2
NAK = 3
MD5 = 4
TLS = 13
PEAP = 25
MSCHAPV2 = 26


@dataclass(frozen=True)
class Eap:
    code: int
    ident: int
    type: int | None
    data: bytes
    raw: bytes


@dataclass(frozen=True)
class EapolFrame:
    dst: str
    src: str
    version: int
    ptype: int
    body: bytes
    eap: Eap | None


def eap_encode(code: int, ident: int, etype: int | None = None, data: bytes = b"") -> bytes:
    if code in (SUCCESS, FAILURE):
        return struct.pack("!BBH", code, ident & 0xFF, 4)
    if etype is None:
        raise ValueError("EAP Request and Response need a type")
    return struct.pack("!BBHB", code, ident & 0xFF, 5 + len(data), etype) + data


def eap_parse(raw: bytes) -> Eap | None:
    """Parse one EAP packet; None if it is malformed."""
    if len(raw) < 4:
        return None
    code, ident, length = struct.unpack("!BBH", raw[:4])
    if length < 4 or length > len(raw) or code not in (REQUEST, RESPONSE, SUCCESS, FAILURE):
        return None
    raw = raw[:length]
    if code in (SUCCESS, FAILURE):
        return Eap(code, ident, None, b"", raw)
    if length < 5:
        return None
    return Eap(code, ident, raw[4], raw[5:], raw)


def build_eapol(dst: str | bytes, src: str | bytes, ptype: int, body: bytes = b"") -> bytes:
    """An Ethernet frame carrying one EAPOL packet, padded to the 60 byte minimum."""
    frame = parse_mac(dst) + parse_mac(src) + struct.pack("!HBBH", ETH_P_PAE, EAPOL_VERSION, ptype, len(body)) + body
    return frame + bytes(max(0, MIN_FRAME - len(frame)))


def parse_frame(frame: bytes) -> EapolFrame | None:
    """Ethernet + EAPOL (+ EAP for EAP-Packet). None if it isn't a well-formed EAPOL frame."""
    if len(frame) < 18 or struct.unpack("!H", frame[12:14])[0] != ETH_P_PAE:
        return None
    version, ptype, length = struct.unpack("!BBH", frame[14:18])
    if 18 + length > len(frame):
        return None
    body = frame[18 : 18 + length]
    eap = None
    if ptype == EAP_PACKET:
        eap = eap_parse(body)
        if eap is None:
            return None
    return EapolFrame(mac_colon(frame[:6]), mac_colon(frame[6:12]), version, ptype, body, eap)


def src_mac(frame: bytes) -> str | None:
    """Source MAC of any Ethernet frame, or None for runts, multicast and all-zero sources."""
    if len(frame) < 14:
        return None
    src = frame[6:12]
    if src[0] & 1 or src == bytes(6):
        return None
    return mac_colon(src)
