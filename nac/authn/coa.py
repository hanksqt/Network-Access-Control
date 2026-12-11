"""CoA and Disconnect on the switch, the way RFC 5176 says a NAS must (PROJECT_SPEC.md phase 8, 2.7 H).

Pure: `handle` takes one datagram and returns the reply bytes (None for a silent discard), a log
record, and the port and actions for the daemon to run before it sends the reply.

  silent discard   unknown client, malformed, wrong code, bad Request Authenticator or
                   Message-Authenticator (W34), Event-Timestamp missing or outside the window (W35)
  duplicate        same client, identifier and authenticator: the cached reply, not applied again
  NAK Error-Cause  401 unsupported attribute, 403 NAS-IP-Address or NAS-Identifier not ours,
                   402 no session identification, 407 unknown VLAN or ACL or a bad identifier,
                   503 no such session, 508 more than one, 405 unsupported Cisco command,
                   404 nothing to change (or a command and a change together)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from nac.authn import session as ss
from nac.radius import packet as rp

WINDOW = 300
EC = rp.ErrorCause

SESSION_IDS = (rp.ACCT_SESSION_ID, rp.CALLING_STATION_ID, rp.FRAMED_IP_ADDRESS, rp.USER_NAME)
COMMON = frozenset({rp.NAS_IP_ADDRESS, rp.NAS_IDENTIFIER, rp.EVENT_TIMESTAMP, rp.MESSAGE_AUTHENTICATOR,
                    rp.PROXY_STATE, *SESSION_IDS})
CHANGE = frozenset({rp.FILTER_ID, rp.TUNNEL_TYPE, rp.TUNNEL_MEDIUM_TYPE, rp.TUNNEL_PRIVATE_GROUP_ID})
ALLOWED = {rp.COA_REQUEST: COMMON | CHANGE | {rp.VENDOR_SPECIFIC}, rp.DISCONNECT_REQUEST: COMMON}
REPLY = {rp.COA_REQUEST: (rp.COA_ACK, rp.COA_NAK), rp.DISCONNECT_REQUEST: (rp.DISCONNECT_ACK, rp.DISCONNECT_NAK)}
COMMANDS = {"subscriber:command=reauthenticate": "reauthenticate",
            "subscriber:command=bounce-host-port": "bounce-host-port"}


@dataclass(frozen=True)
class CoaConfig:
    nas_ip: str
    nas_identifier: str
    clients: dict[str, bytes]  # source address -> shared secret
    window: float = WINDOW

    @classmethod
    def from_nacd(cls, cfg: dict) -> CoaConfig:
        clients = {c["address"]: str(c["secret"]).encode() for c in cfg["coa"]["clients"]}
        return cls(cfg["nas"]["ip"], cfg["nas"]["identifier"], clients)


@dataclass
class Result:
    reply: bytes | None
    record: dict
    port: str | None = None
    actions: list = field(default_factory=list)


class _Nak(Exception):
    def __init__(self, cause: int, reason: str):
        super().__init__(reason)
        self.cause = cause


def handle(datagram: bytes, src: tuple[str, int], sessions: Mapping[str, ss.PortSession], config: CoaConfig,
           cache: dict, now: float) -> Result:
    record: dict = {"event": "coa", "client": src[0]}
    checked = _check(datagram, src, config, now, record)
    if isinstance(checked, str):
        return Result(None, {**record, "result": "discard", "reason": checked})
    pkt, secret = checked

    for key in [k for k, (_, at, _) in cache.items() if now - at > config.window]:
        del cache[key]
    key = (src[0], pkt.identifier, pkt.authenticator)
    if key in cache:
        reply, _, summary = cache[key]
        return Result(reply, {**record, **summary, "duplicate": True})

    port, actions, cause = None, [], None
    try:
        port, actions, detail = _apply(pkt, sessions, config)
    except _Nak as nak:
        cause, detail = nak.cause, {"reason": str(nak)}
    ack, nak_code = REPLY[pkt.code]
    out = rp.Packet(ack if cause is None else nak_code, pkt.identifier)
    if cause is not None:
        out.add(rp.ERROR_CAUSE, cause)
    out.attrs += [(rp.PROXY_STATE, v) for v in pkt.get_all(rp.PROXY_STATE)]
    reply = rp.sign_response(out, pkt.authenticator, secret, ma=True, request_code=pkt.code)
    summary = {"result": out.name, "error": cause, "port": port, **detail}
    cache[key] = (reply, now, summary)
    return Result(reply, {**record, **summary}, port, actions)


def _check(datagram: bytes, src: tuple[str, int], config: CoaConfig, now: float,
           record: dict) -> tuple[rp.Packet, bytes] | str:
    """The packet and secret, or why it is silently discarded."""
    secret = config.clients.get(src[0])
    if secret is None:
        return "unknown client"
    try:
        pkt = rp.Packet.decode(datagram)
    except rp.MalformedPacket as exc:
        return f"malformed: {exc}"
    record.update(code=pkt.name, id=pkt.identifier)
    if pkt.code not in REPLY:
        return "not a CoA-Request or Disconnect-Request"
    if not rp.verify_request_acct(datagram, secret, require_ma=True):
        return "bad Request Authenticator or Message-Authenticator"
    try:
        ts = pkt.get_int(rp.EVENT_TIMESTAMP)
    except rp.MalformedPacket:
        ts = None
    if ts is None:
        return "no Event-Timestamp"
    if abs(now - ts) > config.window:
        return f"Event-Timestamp {ts - now:+.0f} s from our clock"
    return pkt, secret


def _apply(pkt: rp.Packet, sessions: Mapping[str, ss.PortSession], config: CoaConfig) -> tuple[str, list, dict]:
    unsupported = sorted({t for t, _ in pkt.attrs} - ALLOWED[pkt.code])
    if unsupported:
        raise _Nak(EC.UNSUPPORTED_ATTRIBUTE, f"unsupported attributes {unsupported}")
    try:
        nas_ip = pkt.get_ip(rp.NAS_IP_ADDRESS)
    except rp.MalformedPacket as exc:
        raise _Nak(EC.INVALID_ATTRIBUTE_VALUE, str(exc)) from exc
    nas_id = pkt.get_str(rp.NAS_IDENTIFIER)
    if (nas_ip is not None and nas_ip != config.nas_ip) or (nas_id is not None and nas_id != config.nas_identifier):
        raise _Nak(EC.NAS_IDENTIFICATION_MISMATCH, f"not this NAS ({nas_ip or nas_id})")
    if all(pkt.get(t) is None for t in SESSION_IDS):
        raise _Nak(EC.MISSING_ATTRIBUTE, "no session identification")
    port, sess = _find(pkt, sessions)
    if pkt.code == rp.DISCONNECT_REQUEST:
        return port, sess.disconnect(), {"action": "disconnect"}
    actions, detail = _coa(pkt, sess)
    return port, actions, detail


def _coa(pkt: rp.Packet, sess: ss.PortSession) -> tuple[list, dict]:
    """A Cisco command or a change of VLAN and ACL."""
    try:
        commands = rp.cisco_avpairs(pkt)
    except rp.MalformedPacket as exc:
        raise _Nak(EC.INVALID_ATTRIBUTE_VALUE, str(exc)) from exc
    unknown = [c for c in commands if c not in COMMANDS]
    if unknown:
        raise _Nak(EC.UNSUPPORTED_SERVICE, f"unsupported command {unknown[0]!r}")
    wants_change = any(pkt.get(t) is not None for t in CHANGE)
    if len(commands) > 1 or (commands and wants_change):
        raise _Nak(EC.INVALID_REQUEST, "one command, or a change, per request")
    if commands:
        command = COMMANDS[commands[0]]
        actions = sess.reauthenticate("coa") if command == "reauthenticate" else sess.bounce()
        return actions, {"action": command}
    if not wants_change:
        raise _Nak(EC.INVALID_REQUEST, "nothing to change")
    raw_acl = pkt.get(rp.FILTER_ID)
    acl = raw_acl.decode("utf-8", errors="replace") if raw_acl is not None else None
    try:
        vlan = ss.vlan_from(pkt, sess.cfg)
        actions = sess.change(vlan, acl)
    except ss.AuthzError as exc:
        raise _Nak(EC.INVALID_ATTRIBUTE_VALUE, str(exc)) from exc
    return actions, {"action": "change", "vlan": sess.vlan, "acl": sess.acl}


def _find(pkt: rp.Packet, sessions: Mapping[str, ss.PortSession]) -> tuple[str, ss.PortSession]:
    """The one authorized session matching every identifier given."""
    try:
        csi = pkt.get_str(rp.CALLING_STATION_ID)
        want = {
            "acct_session_id": pkt.get_str(rp.ACCT_SESSION_ID),
            "mac": rp.mac_colon(csi) if csi is not None else None,
            "ip": pkt.get_ip(rp.FRAMED_IP_ADDRESS),
            "user": pkt.get_str(rp.USER_NAME),
        }
    except ValueError as exc:
        raise _Nak(EC.INVALID_ATTRIBUTE_VALUE, f"bad session identification: {exc}") from exc
    want = {k: v for k, v in want.items() if v is not None}
    found = []
    for port, sess in sessions.items():
        st = sess.status()
        if st["state"] == ss.AUTHORIZED and all(st[k] == v for k, v in want.items()):
            found.append((port, sess))
    if not found:
        raise _Nak(EC.SESSION_NOT_FOUND, f"no session for {want}")
    if len(found) > 1:
        raise _Nak(EC.MULTIPLE_SESSION_SELECTION_UNSUPPORTED, f"{len(found)} sessions match {want}")
    return found[0]
