"""DHCP snooping: find DHCPACKs the switch sends out of an access port (PROJECT_SPEC.md phase 9). Pure."""

from __future__ import annotations

import ipaddress
import struct

from nac.radius.packet import mac_colon

ETH_IP = 0x0800
ETH_VLAN = 0x8100
BOOTREPLY = 2
MAGIC = b"\x63\x82\x53\x63"
DHCPACK = 5
OPT_PAD, OPT_END, OPT_MSG_TYPE = 0, 255, 53
BOOTP_LEN = 236


def parse_ack(frame: bytes) -> tuple[str, str] | None:
    """(client MAC, assigned IP) if the frame is a DHCPACK, else None. Never raises on junk."""
    try:
        return _parse(frame)
    except (IndexError, struct.error, ValueError):
        return None


def _parse(frame: bytes) -> tuple[str, str] | None:
    off = 12
    ethertype = struct.unpack_from("!H", frame, off)[0]
    if ethertype == ETH_VLAN:
        off += 4
        ethertype = struct.unpack_from("!H", frame, off)[0]
    if ethertype != ETH_IP:
        return None
    ip = off + 2
    ver_ihl, proto = frame[ip], frame[ip + 9]
    (total,) = struct.unpack_from("!H", frame, ip + 2)
    (frag,) = struct.unpack_from("!H", frame, ip + 6)  # flags and fragment offset: no fragments
    ihl = (ver_ihl & 0x0F) * 4
    if ver_ihl >> 4 != 4 or ihl < 20 or proto != 17 or frag & 0x3FFF or ip + total > len(frame) or total < ihl + 8:
        return None
    udp = ip + ihl
    sport, dport, ulen = struct.unpack_from("!HHH", frame, udp)
    if (sport, dport) != (67, 68) or ulen < 8 + BOOTP_LEN + len(MAGIC) or udp + ulen > ip + total:
        return None
    bootp = udp + 8
    end = udp + ulen
    op, htype, hlen = frame[bootp], frame[bootp + 1], frame[bootp + 2]
    if op != BOOTREPLY or htype != 1 or hlen != 6 or frame[bootp + BOOTP_LEN : bootp + BOOTP_LEN + 4] != MAGIC:
        return None
    if _message_type(frame, bootp + BOOTP_LEN + 4, end) != DHCPACK:
        return None
    yiaddr = ipaddress.IPv4Address(frame[bootp + 16 : bootp + 20])
    if yiaddr.is_unspecified:
        return None
    return mac_colon(frame[bootp + 28 : bootp + 34]), str(yiaddr)


def _message_type(frame: bytes, pos: int, end: int) -> int | None:
    while pos < end:
        code = frame[pos]
        if code == OPT_PAD:
            pos += 1
            continue
        if code == OPT_END:
            return None
        if pos + 2 > end:
            return None
        length = frame[pos + 1]
        if pos + 2 + length > end:
            return None
        if code == OPT_MSG_TYPE:
            return frame[pos + 2] if length == 1 else None
        pos += 2 + length
    return None
