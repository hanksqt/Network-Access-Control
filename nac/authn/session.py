"""Per-port 802.1X and MAB authenticator: the state machine in PROJECT_SPEC.md 2.8 with the attributes in 2.9.

Pure code. Events go in (link, frames, RADIUS replies, DHCP, time) and a list of actions comes out;
the daemon does the I/O. Every RADIUS request carries a tag, and a reply whose tag isn't the one in
flight is stale and ignored.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from nac import eapol
from nac.radius import packet as rp

DOWN, CONNECTING, AUTHENTICATING, AUTHORIZED, HELD = "down", "connecting", "authenticating", "authorized", "held"
DOT1X, MAB = "dot1x", "mab"
GUEST, CRITICAL, AUTH_FAIL = "guest", "critical", "auth-fail"
FRAMED_MTU = 1400
MIN_INTERIM = 60  # RFC 2869 5.16
LOGGED_VIOLATIONS = 3
BOUNCE_SECONDS = 3
WRAP = 2**32
TC = rp.TerminateCause


# Configuration.


@dataclass(frozen=True)
class Timers:
    tx_period: float = 5
    max_reauth_req: int = 2
    supp_timeout: float = 10
    max_req: int = 2
    quiet_period: float = 15
    interim: float = 300


@dataclass(frozen=True)
class PortConfig:
    name: str
    nas_port: int
    vlans: dict[str, int]
    acls: frozenset[str]
    timers: Timers
    order: tuple[str, ...] = (DOT1X, MAB)
    access_vlan: int = 20
    guest_vlan: int | None = None
    critical_vlan: int | None = None
    auth_fail_vlan: int | None = None
    mab_format: str = "ietf"

    @classmethod
    def from_nacd(cls, cfg: dict, port: str) -> PortConfig:
        """One port of a loaded nacd.yaml (2.12.4)."""
        p = cfg["ports"][port]
        return cls(
            name=port,
            nas_port=int(p["nas_port"]),
            vlans={str(k): int(v) for k, v in cfg["vlans"].items()},
            acls=frozenset(cfg.get("acls") or {}),
            timers=Timers(**cfg["timers"]),
            order=tuple(p.get("order") or (DOT1X, MAB)),
            access_vlan=int(p["access_vlan"]),
            guest_vlan=p.get("guest_vlan"),
            critical_vlan=p.get("critical_vlan"),
            auth_fail_vlan=p.get("auth_fail_vlan"),
            mab_format=p.get("mab_format", "ietf"),
        )


@dataclass(frozen=True)
class NasInfo:
    name: str
    ip: str
    identifier: str

    @classmethod
    def from_nacd(cls, cfg: dict) -> NasInfo:
        nas = cfg["nas"]
        return cls(nas["name"], nas["ip"], nas["identifier"])


# Actions.

Attrs = tuple[tuple[int, bytes], ...]


@dataclass(frozen=True)
class SendFrame:
    frame: bytes


@dataclass(frozen=True)
class RadiusAuth:
    """Access-Request; the client adds Message-Authenticator and hides the password (MAB)."""

    tag: str
    attrs: Attrs
    password: str | None = None


@dataclass(frozen=True)
class RadiusAcct:
    attrs: Attrs


@dataclass(frozen=True)
class Apply:
    vlan: int
    acl: str | None
    mac: str


@dataclass(frozen=True)
class Clear:
    pass


@dataclass(frozen=True)
class Bounce:
    seconds: float


@dataclass(frozen=True)
class Log:
    event: str
    detail: dict = field(default_factory=dict)


Action = SendFrame | RadiusAuth | RadiusAcct | Apply | Clear | Bounce | Log


# Authorization from an Access-Accept (or a CoA-Request).


class AuthzError(ValueError):
    """A VLAN or ACL this switch doesn't have, or unusable reply items (W29)."""


@dataclass(frozen=True)
class Authz:
    vlan: int
    acl: str | None
    user: str | None
    session_timeout: int | None
    termination_action: int
    klass: tuple[bytes, ...]
    interim: int | None


def resolve_vlan(value: str | int, vlans: dict[str, int]) -> int:
    """A VLAN number or name that exists on the switch. Raises AuthzError."""
    text = str(value).strip()
    if text.isdigit():
        if int(text) in vlans.values():
            return int(text)
    elif text in vlans:
        return vlans[text]
    raise AuthzError(f"unknown VLAN {text!r}")


def vlan_from(pkt: rp.Packet, cfg: PortConfig) -> int | None:
    """The VLAN in the tunnel attributes (tags stripped, W28), or None if there are none."""
    group = pkt.get(rp.TUNNEL_PRIVATE_GROUP_ID)
    ttype, medium = pkt.get(rp.TUNNEL_TYPE), pkt.get(rp.TUNNEL_MEDIUM_TYPE)
    if group is None and ttype is None and medium is None:
        return None
    if group is None or ttype is None or medium is None:
        raise AuthzError("incomplete tunnel attributes")
    try:
        if rp.tagged_int(ttype)[1] != rp.TUNNEL_TYPE_VLAN or rp.tagged_int(medium)[1] != rp.TUNNEL_MEDIUM_IEEE_802:
            raise AuthzError("tunnel attributes are not VLAN over IEEE-802")
    except rp.MalformedPacket as exc:
        raise AuthzError(str(exc)) from exc
    return resolve_vlan(rp.tagged_str(group)[1].decode("utf-8", errors="replace"), cfg.vlans)


def acl_from(pkt: rp.Packet, cfg: PortConfig) -> str | None:
    raw = pkt.get(rp.FILTER_ID)
    if raw is None:
        return None
    name = raw.decode("utf-8", errors="replace")
    if name not in cfg.acls:
        raise AuthzError(f"unknown ACL {name!r}")
    return name


def authz_from_accept(pkt: rp.Packet, cfg: PortConfig) -> Authz:
    """VLAN (the port's access VLAN without tunnel attributes), ACL and session items. Raises AuthzError."""
    vlan = vlan_from(pkt, cfg)
    acl = acl_from(pkt, cfg)
    try:
        session_timeout = pkt.get_int(rp.SESSION_TIMEOUT)
        termination = pkt.get_int(rp.TERMINATION_ACTION) or 0
        interim = pkt.get_int(rp.ACCT_INTERIM_INTERVAL)
    except rp.MalformedPacket as exc:
        raise AuthzError(str(exc)) from exc
    names = pkt.get_all(rp.USER_NAME)
    return Authz(
        vlan=cfg.access_vlan if vlan is None else vlan,
        acl=acl,
        user=names[-1].decode("utf-8", errors="replace") if names else None,
        session_timeout=session_timeout or None,
        termination_action=termination,
        klass=tuple(pkt.get_all(rp.CLASS)),
        interim=max(interim, MIN_INTERIM) if interim else None,
    )


def _attrs(*pairs: tuple[int, object]) -> list[tuple[int, bytes]]:
    pkt = rp.Packet(0)
    for typ, value in pairs:
        if value is not None:
            pkt.add(typ, value)
    return pkt.attrs


# The port.


class PortSession:
    """One access port. `wall()` is the clock for timers and timestamps; `counters()` returns the port's
    (input octets, output octets, input packets, output packets), input meaning from the endpoint."""

    def __init__(
        self,
        port_config: PortConfig,
        nas_info: NasInfo,
        port_mac: str,
        session_ids: Callable[[], str],
        wall: Callable[[], float],
        counters: Callable[[], tuple[int, int, int, int]],
    ):
        self.cfg = port_config
        self.nas = nas_info
        self.port_mac = rp.mac_colon(port_mac)
        self._session_ids = session_ids
        self.wall = wall
        self._counters = counters
        self._seq = 0
        self._next_eap_id = 0
        self.eap_id = 0
        self.mac_seen: str | None = None
        self.violations = 0
        self._reset(DOWN)

    # State bookkeeping.

    def _reset(self, state: str) -> None:
        """Forget the session and any conversation."""
        self.state = state
        self._forget()
        self._clear_conv()
        self.dot1x_timed_out = False
        self.held_until: float | None = None

    def _forget(self) -> None:
        self.method: str | None = None
        self.mac: str | None = None
        self.user: str | None = None
        self.vlan: int | None = None
        self.acl: str | None = None
        self.ip: str | None = None
        self.acct_session_id: str | None = None
        self.klass: tuple[bytes, ...] = ()
        self.session_timeout: int | None = None
        self.termination_action = 0
        self.interim: float = self.cfg.timers.interim
        self.started = 0.0
        self.base = (0, 0, 0, 0)
        self.reauth_at: float | None = None
        self.interim_at: float | None = None

    def _clear_conv(self) -> None:
        self.conv: str | None = None
        self.awaiting: str | None = None  # "identity" or "response" from the supplicant
        self.pending: str | None = None  # tag of the RADIUS request in flight
        self.peer: str | None = None  # the endpoint in this conversation
        self.identity: bytes | None = None
        self.state_attr: bytes | None = None
        self.tx_count = 0
        self.next_tx: float | None = None
        self.last_frame: bytes | None = None
        self.retries = 0
        self.supp_deadline: float | None = None

    def status(self) -> dict:
        return {
            "port": self.cfg.name,
            "state": self.state,
            "conv": self.conv,
            "method": self.method,
            "mac": self.mac,
            "user": self.user,
            "vlan": self.vlan,
            "acl": self.acl,
            "ip": self.ip,
            "acct_session_id": self.acct_session_id,
            "violations": self.violations,
        }

    # Events.

    def link_up(self) -> list[Action]:
        if self.state != DOWN:
            return []
        self.mac_seen = None
        self.violations = 0
        return [Log("link-up"), *self._connecting(self.wall())]

    def link_down(self) -> list[Action]:
        if self.state == DOWN:
            return []
        acts: list[Action] = [Log("link-down")]
        if self.state == AUTHORIZED:
            acts += self._end(TC.LOST_CARRIER, "link-down")
        self._reset(DOWN)
        self.mac_seen = None
        return acts

    def on_frame(self, frame: bytes) -> list[Action]:
        """Any inbound non-EAPOL frame: learns the MAC, counts violations, may start MAB."""
        src = eapol.src_mac(frame)
        if src is None or self.state == DOWN:
            return []
        if self.state == AUTHORIZED:
            return self._violation(src) if src != self.mac else []
        if self.mac_seen is None:
            self.mac_seen = src
        if self.state == CONNECTING and src == self.mac_seen and self._mab_ready():
            return self._start_mab(src, self.wall())
        return []

    def on_eapol(self, frame: bytes) -> list[Action]:
        """An inbound EAPOL frame."""
        f = eapol.parse_frame(frame)
        if f is None:
            return [Log("bad-eap", {"reason": "malformed EAPOL frame"})]
        src = eapol.src_mac(frame)
        if src is None or self.state in (DOWN, HELD) or DOT1X not in self.cfg.order:
            return []
        if self.state == AUTHORIZED and src != self.mac:
            return self._violation(src)
        if self.mac_seen is None:
            self.mac_seen = src
        now = self.wall()
        if f.ptype == eapol.START:
            return self._on_start(src, now)
        if f.ptype == eapol.LOGOFF:
            return self._on_logoff(src, now)
        if f.ptype == eapol.EAP_PACKET and f.eap is not None:
            return self._on_eap(f.eap, src, now)
        return []

    def on_radius(self, tag: str | None, reply: rp.Packet | None) -> list[Action]:
        """A verified RADIUS reply for `tag`, or None when no server answered."""
        if tag is None or tag != self.pending:
            return [Log("unexpected-reply", {"tag": tag, "code": reply.name if reply else "no server"})]
        self.pending = None
        now = self.wall()
        if reply is None:
            return self._no_server(now)
        if reply.code == rp.ACCESS_CHALLENGE and self.conv == DOT1X:
            return self._challenge(reply, now)
        if reply.code == rp.ACCESS_ACCEPT:
            return self._accept(reply, now)
        if reply.code == rp.ACCESS_REJECT:
            return self._failed(now, "Access-Reject", reply)
        return [Log("unexpected-reply", {"tag": tag, "code": reply.name}), *self._failed(now, reply.name)]

    def on_dhcp(self, mac: str, ip: str) -> list[Action]:
        """A DHCPACK sent to the endpoint (DHCP snooping)."""
        if self.state != AUTHORIZED or rp.mac_colon(mac) != self.mac or ip == self.ip:
            return []
        self.ip = ip
        acts: list[Action] = [Log("ip-learned", {"mac": self.mac, "ip": ip})]
        if self.acct_session_id:
            acts.append(self._interim(self.wall()))
        return acts

    def tick(self, now: float) -> list[Action]:
        if self.state == HELD:
            if self.held_until is not None and now >= self.held_until:
                return [Log("held-expired"), *self._connecting(now)]
            return []
        acts: list[Action] = []
        if self.awaiting == "identity" and self.next_tx is not None and now >= self.next_tx:
            acts += self._identity_timeout(now)
        elif self.awaiting == "response" and self.supp_deadline is not None and now >= self.supp_deadline:
            acts += self._supp_timeout(now)
        if self.state == AUTHORIZED and self.conv is None:
            if self.reauth_at is not None and now >= self.reauth_at:
                acts += self._session_timeout(now)
            elif self.interim_at is not None and now >= self.interim_at:
                acts.append(self._interim(now))
        return acts

    # Commands (CoA, server alive).

    def reauthenticate(self, reason: str = "coa") -> list[Action]:
        if self.state != AUTHORIZED:
            return []
        now = self.wall()
        self._clear_conv()
        self.reauth_at = None
        if self.method == DOT1X:
            self.conv = DOT1X
            return [Log("reauth", {"reason": reason}), *self._identity_cycle(now)]
        if self.method == MAB:
            return [Log("reauth", {"reason": reason}), *self._start_mab(self.mac, now)]
        # guest, critical, auth-fail: no RADIUS session to refresh, so start over.
        return [Log("reauth", {"reason": reason, "reinitialize": True}),
                *self._end(TC.PORT_REINITIALIZED, "reinitialize"), *self._connecting(now)]

    def disconnect(self) -> list[Action]:
        if self.state != AUTHORIZED:
            return []
        return [*self._end(TC.ADMIN_RESET, "disconnect"), *self._connecting(self.wall())]

    def bounce(self, seconds: float = BOUNCE_SECONDS) -> list[Action]:
        if self.state == DOWN:
            return []
        acts = self._end(TC.ADMIN_RESET, "bounce") if self.state == AUTHORIZED else []
        self._reset(DOWN)
        self.mac_seen = None
        return [*acts, Bounce(seconds)]

    def change(self, vlan: str | int | None, acl: str | None) -> list[Action]:
        """CoA: a new VLAN (number or name) and/or ACL. Raises AuthzError for ones the switch doesn't have."""
        if self.state != AUTHORIZED:
            return []
        new_vlan = self.vlan if vlan is None else resolve_vlan(vlan, self.cfg.vlans)
        if acl is not None and acl not in self.cfg.acls:
            raise AuthzError(f"unknown ACL {acl!r}")
        self.vlan = new_vlan
        if acl is not None:
            self.acl = acl
        acts: list[Action] = [Apply(self.vlan, self.acl, self.mac)]
        if self.acct_session_id:
            acts.append(self._interim(self.wall()))
        acts.append(Log("coa-change", {"vlan": self.vlan, "acl": self.acl}))
        return acts

    # EAPOL.

    def _on_start(self, src: str, now: float) -> list[Action]:
        acts: list[Action] = [Log("eapol-start", {"mac": src})]
        if self.state == AUTHORIZED:
            # Reauthentication, or 802.1X over MAB, guest, critical or auth-fail; the port stays open.
            self._clear_conv()
            self.conv = DOT1X
            self.reauth_at = None
            return acts + self._identity_cycle(now)
        if self.state == AUTHENTICATING:
            self.state = CONNECTING
            self._clear_conv()
        return acts + self._identity_cycle(now)

    def _on_logoff(self, src: str, now: float) -> list[Action]:
        if self.state == AUTHORIZED:
            return [*self._end(TC.USER_REQUEST, "logoff"), *self._connecting(now)]
        if self.state == AUTHENTICATING and self.conv == DOT1X and src == self.peer:
            return self._connecting(now)
        return []

    def _on_eap(self, eap: eapol.Eap, src: str, now: float) -> list[Action]:
        if eap.code != eapol.RESPONSE:
            return [Log("bad-eap", {"mac": src, "reason": f"EAP code {eap.code} from a supplicant"})]
        if self.awaiting is None or eap.ident != self.eap_id:
            return [Log("bad-eap", {"mac": src, "reason": f"unexpected EAP id {eap.ident}"})]
        if self.awaiting == "identity":
            if eap.type != eapol.IDENTITY:
                return [Log("bad-eap", {"mac": src, "reason": f"EAP type {eap.type} instead of Identity"})]
            self.peer = src
            self.identity = eap.data
            self.conv = DOT1X
            if self.state == CONNECTING:
                self.state = AUTHENTICATING
            return self._send_dot1x(eap.raw)
        if src != self.peer:
            return [Log("bad-eap", {"mac": src, "reason": "response from another MAC"})]
        return self._send_dot1x(eap.raw)

    def _identity_cycle(self, now: float) -> list[Action]:
        self.tx_count = 0
        return self._identity(now)

    def _identity(self, now: float) -> list[Action]:
        self._next_eap_id = (self._next_eap_id + 1) & 0xFF
        self.eap_id = self._next_eap_id
        self.awaiting = "identity"
        self.tx_count += 1
        self.next_tx = now + self.cfg.timers.tx_period
        return [self._eap_out(eapol.eap_encode(eapol.REQUEST, self.eap_id, eapol.IDENTITY))]

    def _eap_out(self, eap: bytes) -> SendFrame:
        return SendFrame(eapol.build_eapol(eapol.PAE_GROUP, self.port_mac, eapol.EAP_PACKET, eap))

    def _eap_result(self, reply: rp.Packet | None, code: int) -> SendFrame:
        """The server's EAP-Success or EAP-Failure if it sent one, else our own."""
        raw = rp.join_eap(reply) if reply is not None else None
        eap = eapol.eap_parse(raw) if raw else None
        return self._eap_out(eap.raw if eap is not None and eap.code == code else eapol.eap_encode(code, self.eap_id))

    def _identity_timeout(self, now: float) -> list[Action]:
        if self.tx_count <= self.cfg.timers.max_reauth_req:
            return self._identity(now)
        if self.state == CONNECTING:
            # 802.1X timed out (W26): MAB if a MAC was seen; keep asking for an identity either way (W50).
            self.dot1x_timed_out = True
            if self.mac_seen is not None and self._mab_ready():
                return self._start_mab(self.mac_seen, now)
            return self._identity(now)
        return self._no_response(now)

    def _supp_timeout(self, now: float) -> list[Action]:
        if self.retries < self.cfg.timers.max_req and self.last_frame is not None:
            self.retries += 1
            self.supp_deadline = now + self.cfg.timers.supp_timeout
            return [SendFrame(self.last_frame)]
        return self._no_response(now)

    def _no_response(self, now: float) -> list[Action]:
        """The supplicant stopped answering."""
        reason = "no response from the supplicant"
        if self.state == AUTHORIZED:
            if self.method == DOT1X:
                return [Log("reauth-no-response"), *self._end(TC.REAUTHENTICATION_FAILURE, reason),
                        *self._connecting(now)]
            kept = self.method
            self._clear_conv()
            return [Log("authz-failed", {"conv": DOT1X, "reason": reason, "kept": kept})]
        return [Log("authz-failed", {"conv": DOT1X, "reason": reason}), *self._connecting(now)]

    # RADIUS.

    def _tag(self) -> str:
        self._seq += 1
        self.pending = f"{self.cfg.name}#{self._seq}"
        return self.pending

    def _port_attrs(self, mac: str) -> list[tuple[int, bytes]]:
        return _attrs(
            (rp.NAS_IP_ADDRESS, self.nas.ip),
            (rp.NAS_IDENTIFIER, self.nas.identifier),
            (rp.NAS_PORT, self.cfg.nas_port),
            (rp.NAS_PORT_ID, self.cfg.name),
            (rp.NAS_PORT_TYPE, rp.NasPortType.ETHERNET),
            (rp.CALLING_STATION_ID, rp.mac_ietf(mac)),
            (rp.CALLED_STATION_ID, rp.mac_ietf(self.port_mac)),
        )

    def _send_dot1x(self, eap: bytes) -> list[Action]:
        self.awaiting = None
        self.next_tx = self.supp_deadline = None
        attrs = _attrs((rp.USER_NAME, self.identity[: rp.MAX_VALUE] or None))
        attrs += self._port_attrs(self.peer)
        attrs += _attrs((rp.SERVICE_TYPE, rp.ServiceType.FRAMED), (rp.FRAMED_MTU, FRAMED_MTU),
                        (rp.STATE, self.state_attr))
        attrs += [(rp.EAP_MESSAGE, chunk) for chunk in rp.split_eap(eap)]
        return [RadiusAuth(self._tag(), tuple(attrs))]

    def _mab_name(self, mac: str) -> str:
        return rp.mac_bare(mac) if self.cfg.mab_format == "bare" else rp.mac_ietf(mac)

    def _mab_ready(self) -> bool:
        order = self.cfg.order
        return MAB in order and (order[0] == MAB or DOT1X not in order or self.dot1x_timed_out)

    def _start_mab(self, mac: str, now: float) -> list[Action]:
        self.conv = MAB
        self.awaiting = None
        self.next_tx = None
        self.peer = mac
        if self.state == CONNECTING:
            self.state = AUTHENTICATING
        name = self._mab_name(mac)
        attrs = _attrs((rp.USER_NAME, name)) + self._port_attrs(mac) + _attrs(
            (rp.SERVICE_TYPE, rp.ServiceType.CALL_CHECK))
        return [Log("mab-start", {"mac": mac}), RadiusAuth(self._tag(), tuple(attrs), password=name)]

    def _challenge(self, reply: rp.Packet, now: float) -> list[Action]:
        raw = rp.join_eap(reply)
        eap = eapol.eap_parse(raw) if raw else None
        if eap is None or eap.code != eapol.REQUEST:
            return [Log("bad-eap", {"reason": "Access-Challenge without an EAP-Request"}),
                    *self._failed(now, "bad Access-Challenge")]
        self.state_attr = reply.get(rp.STATE)
        self.eap_id = eap.ident
        out = self._eap_out(eap.raw)
        self.last_frame = out.frame
        self.retries = 0
        self.awaiting = "response"
        self.supp_deadline = now + self.cfg.timers.supp_timeout
        return [out]

    def _accept(self, reply: rp.Packet, now: float) -> list[Action]:
        try:
            authz = authz_from_accept(reply, self.cfg)
        except AuthzError as exc:
            return self._failed(now, str(exc))
        conv, peer = self.conv, self.peer
        acts: list[Action] = [self._eap_result(reply, eapol.SUCCESS)] if conv == DOT1X else []
        if self.state == AUTHORIZED and self.method == conv:
            self._clear_conv()
            return acts + self._reauthorized(authz, now)
        if self.state == AUTHORIZED:
            # 802.1X replaces MAB, guest, critical or auth-fail: Stop the old session, Start the new one.
            acts += self._end(TC.PORT_REINITIALIZED, f"replaced by {conv}", clear=False)
        name = self.identity.decode("utf-8", errors="replace") if conv == DOT1X else self._mab_name(peer)
        self._clear_conv()
        return acts + self._authorize(conv, peer, authz, authz.user or name, now)

    def _failed(self, now: float, reason: str, reply: rp.Packet | None = None) -> list[Action]:
        """An attempt failed: Reject, unusable Accept, bad Challenge or no server without critical VLAN."""
        conv, peer = self.conv, self.peer
        acts: list[Action] = [Log("authz-failed", {"conv": conv, "reason": reason})]
        if conv == DOT1X:
            acts.append(self._eap_result(reply, eapol.FAILURE))
        self._clear_conv()
        if self.state == AUTHORIZED:
            if self.method != conv:  # a failed 802.1X attempt over MAB, guest, critical or auth-fail
                return acts
            acts += self._end(TC.REAUTHENTICATION_FAILURE, f"reauthentication failed: {reason}")
        fallback = self.cfg.auth_fail_vlan if conv == DOT1X else self.cfg.guest_vlan
        if fallback is not None and reason != "no RADIUS server":
            return acts + self._authorize_local(AUTH_FAIL if conv == DOT1X else GUEST, peer, fallback, now)
        return acts + self._hold(now, reason)

    def _no_server(self, now: float) -> list[Action]:
        conv, peer = self.conv, self.peer
        if self.state == AUTHORIZED:
            # Like `authentication event server dead action authorize`: keep what the port has.
            self._clear_conv()
            if self.method == conv:
                if self.session_timeout:
                    self.reauth_at = now + self.session_timeout
                return [Log("reauth", {"result": "no RADIUS server, session kept"})]
            return [Log("authz-failed", {"conv": conv, "reason": "no RADIUS server", "kept": self.method})]
        if self.cfg.critical_vlan is None:
            return self._failed(now, "no RADIUS server")
        acts: list[Action] = [Log("authz-failed", {"conv": conv, "reason": "no RADIUS server"})]
        if conv == DOT1X:
            acts.append(self._eap_out(eapol.eap_encode(eapol.SUCCESS, self.eap_id)))
        user = self.identity.decode("utf-8", errors="replace") if conv == DOT1X and self.identity else None
        self._clear_conv()
        return acts + self._authorize_local(CRITICAL, peer, self.cfg.critical_vlan, now, user)

    # Authorization and accounting.

    def _authorize(self, method: str, mac: str, authz: Authz, user: str, now: float) -> list[Action]:
        self._reset(AUTHORIZED)
        self.violations = 0
        self.method, self.mac, self.user = method, mac, user
        self.vlan, self.acl, self.klass = authz.vlan, authz.acl, authz.klass
        self._session_items(authz, now)
        self.acct_session_id = self._session_ids()
        self.started = now
        self.base = self._counters()
        self.interim_at = now + self.interim
        return [Apply(self.vlan, self.acl, mac), self._acct(rp.AcctStatusType.START, now),
                Log("authorized", self._summary())]

    def _authorize_local(self, method: str, mac: str, vlan: int, now: float, user: str | None = None) -> list[Action]:
        """guest, critical or auth-fail: no RADIUS session, so no accounting."""
        self._reset(AUTHORIZED)
        self.violations = 0
        self.method, self.mac, self.user, self.vlan = method, mac, user, vlan
        return [Apply(vlan, None, mac), Log("authorized", self._summary())]

    def _reauthorized(self, authz: Authz, now: float) -> list[Action]:
        acts: list[Action] = []
        if (authz.vlan, authz.acl) != (self.vlan, self.acl):
            self.vlan, self.acl = authz.vlan, authz.acl
            acts.append(Apply(self.vlan, self.acl, self.mac))
        self.user = authz.user or self.user
        self.klass = authz.klass
        self._session_items(authz, now)
        acts.append(self._interim(now))
        acts.append(Log("authorized", {**self._summary(), "reauth": True}))
        return acts

    def _session_items(self, authz: Authz, now: float) -> None:
        self.session_timeout = authz.session_timeout
        self.termination_action = authz.termination_action
        self.reauth_at = now + authz.session_timeout if authz.session_timeout else None
        self.interim = authz.interim or self.cfg.timers.interim

    def _summary(self) -> dict:
        return {k: v for k, v in self.status().items() if k in ("method", "mac", "user", "vlan", "acl",
                                                                  "acct_session_id")}

    def _end(self, cause: int, reason: str, *, clear: bool = True) -> list[Action]:
        """Close an authorized session: Clear, Stop if it has accounting, forget it."""
        acts: list[Action] = [Clear()] if clear else []
        if self.acct_session_id:
            acts.append(self._acct(rp.AcctStatusType.STOP, self.wall(), cause))
        acts.append(Log("cleared", {"reason": reason, "cause": TC(cause).name, **self._summary()}))
        self._forget()
        return acts

    def _hold(self, now: float, reason: str) -> list[Action]:
        self._reset(HELD)
        self.held_until = now + self.cfg.timers.quiet_period
        return [Log("held", {"reason": reason, "for_s": self.cfg.timers.quiet_period})]

    def _connecting(self, now: float) -> list[Action]:
        self._reset(CONNECTING)
        acts = self._identity_cycle(now) if DOT1X in self.cfg.order else []
        if self.mac_seen is not None and self._mab_ready():
            acts += self._start_mab(self.mac_seen, now)
        return acts

    def _session_timeout(self, now: float) -> list[Action]:
        if self.termination_action == rp.TerminationAction.RADIUS_REQUEST:
            return self.reauthenticate("session-timeout")
        return [*self._end(TC.SESSION_TIMEOUT, "session-timeout"), *self._connecting(now)]

    def _violation(self, src: str) -> list[Action]:
        self.violations += 1
        if self.violations <= LOGGED_VIOLATIONS:
            return [Log("violation", {"mac": src, "count": self.violations})]
        return []

    def _interim(self, now: float) -> RadiusAcct:
        self.interim_at = now + self.interim
        return self._acct(rp.AcctStatusType.INTERIM_UPDATE, now)

    def _acct(self, status: int, now: float, cause: int | None = None) -> RadiusAcct:
        attrs = _attrs((rp.USER_NAME, self.user[: rp.MAX_VALUE] if self.user else None))
        attrs += self._port_attrs(self.mac)
        attrs += _attrs((rp.ACCT_STATUS_TYPE, status), (rp.ACCT_SESSION_ID, self.acct_session_id),
                        (rp.ACCT_AUTHENTIC, rp.AcctAuthentic.RADIUS))
        attrs += [(rp.CLASS, k) for k in self.klass]  # echoed unchanged (W45)
        attrs += _attrs((rp.FRAMED_IP_ADDRESS, self.ip))
        if status != rp.AcctStatusType.START:
            delta = [(now_v - base_v) % WRAP for now_v, base_v in zip(self._counters(), self.base, strict=True)]
            attrs += _attrs((rp.ACCT_SESSION_TIME, max(0, int(now - self.started))),
                            (rp.ACCT_INPUT_OCTETS, delta[0]), (rp.ACCT_OUTPUT_OCTETS, delta[1]),
                            (rp.ACCT_INPUT_PACKETS, delta[2]), (rp.ACCT_OUTPUT_PACKETS, delta[3]),
                            (rp.ACCT_TERMINATE_CAUSE, cause))
        attrs += _attrs((rp.EVENT_TIMESTAMP, int(now)))
        return RadiusAcct(tuple(attrs))
