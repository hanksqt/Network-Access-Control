"""RADIUS client for the switch: two servers, retransmission, failover, dead servers, Status-Server probes.

Pure: datagrams go out through the injected `send(data, (address, port))`, come in through
`on_datagram`, and time moves through `tick(now)`. Results are `Reply(tag, packet)` (packet None
when no server answered) and `ServerEvent`s.

Behaviour (PROJECT_SPEC.md phase 8, 2.7 F, W30, W31, W37, W39):
  timeout          retransmit the same bytes (same identifier and authenticator) up to `retries` times
  then             count a failure on that server; `dead_tries` consecutive failures mark it dead,
                   and the request goes to the next alive server as a fresh packet
  all dead         requests complete at once with no server, so ports go critical fast
  dead servers     get a Status-Server (with Message-Authenticator) every `probe_interval` and come back
                   on the first valid answer, like IOS `automate-tester ... probe-on`; with probing off
                   (`probe_interval` 0) they come back when `deadtime` ends
  replies          need a valid Response Authenticator, and for Access and Status-Server requests a
                   valid Message-Authenticator (when `require_ma`); anything else is dropped
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from nac.radius import packet as rp

AUTH_PORT = 1812
ACCT_PORT = 1813
ACCESS_REPLIES = frozenset({rp.ACCESS_ACCEPT, rp.ACCESS_REJECT, rp.ACCESS_CHALLENGE})

Attrs = Iterable[tuple[int, bytes]]


@dataclass(frozen=True)
class ServerConfig:
    name: str
    address: str
    secret: bytes
    auth_port: int = AUTH_PORT
    acct_port: int = ACCT_PORT


@dataclass(frozen=True)
class Reply:
    tag: str
    packet: rp.Packet | None  # None: no server answered


@dataclass(frozen=True)
class ServerEvent:
    event: str  # server-dead, server-alive
    server: str
    detail: dict = field(default_factory=dict)


@dataclass
class _Server:
    cfg: ServerConfig
    failures: int = 0
    dead_since: float | None = None
    dead_until: float | None = None
    next_probe: float | None = None
    next_id: int = 0


@dataclass
class _Pending:
    kind: str  # auth, acct, probe
    tag: str | None
    attrs: tuple[tuple[int, bytes], ...]
    password: str | None
    server: int
    ident: int
    data: bytes
    authenticator: bytes
    code: int
    port: int
    sent_at: float
    tries: int = 1
    tried: set[int] = field(default_factory=set)


class RadiusClient:
    def __init__(
        self,
        servers: list[ServerConfig],
        send: Callable[[bytes, tuple[str, int]], object],
        timeout: float,
        retries: int,
        dead_tries: int,
        deadtime: float,
        probe_interval: float,
        nas_ip: str,
        require_ma: bool = True,
        *,
        clock: Callable[[], float] = time.monotonic,
    ):
        if not servers:
            raise ValueError("no RADIUS servers")
        self.servers = [_Server(s) for s in servers]
        self.send = send
        self.timeout = timeout
        self.retries = retries
        self.dead_tries = max(1, dead_tries)
        self.deadtime = deadtime
        self.probe_interval = probe_interval
        self.nas_ip = nas_ip
        self.require_ma = require_ma
        self.clock = clock
        self.pending: dict[tuple[int, int], _Pending] = {}  # (server index, identifier)
        self.stats = {"dropped": 0, "acct_lost": 0}

    @classmethod
    def from_nacd(cls, cfg: dict, send: Callable[[bytes, tuple[str, int]], object], **kw) -> RadiusClient:
        r = cfg["radius"]
        secret = str(r["secret"]).encode()
        servers = [ServerConfig(s["name"], s["address"], secret) for s in r["servers"]]
        return cls(servers, send, timeout=r["timeout_s"], retries=r["retries"], dead_tries=r["dead_tries"],
                   deadtime=r["deadtime_s"], probe_interval=r["probe_interval_s"], nas_ip=cfg["nas"]["ip"], **kw)

    # Public API.

    def send_auth(self, tag: str, attrs: Attrs, password: str | None = None) -> list[Reply | ServerEvent]:
        return self._start("auth", tag, tuple(attrs), password, set(), self.clock())

    def send_acct(self, attrs: Attrs) -> list[Reply | ServerEvent]:
        return self._start("acct", None, tuple(attrs), None, set(), self.clock())

    def all_dead(self, now: float | None = None) -> bool:
        now = self.clock() if now is None else now
        return not any(self._alive(i, now) for i in range(len(self.servers)))

    def pending_count(self) -> int:
        return sum(1 for p in self.pending.values() if p.kind != "probe")

    def status(self, now: float | None = None) -> list[dict]:
        now = self.clock() if now is None else now
        return [{"name": s.cfg.name, "address": s.cfg.address, "alive": self._alive(i, now),
                 "dead_for_s": None if s.dead_since is None else round(now - s.dead_since, 1)}
                for i, s in enumerate(self.servers)]

    def on_datagram(self, data: bytes, src: tuple[str, int]) -> list[Reply | ServerEvent]:
        """A datagram from a server: complete the request it answers, if it is a valid answer."""
        if len(data) < rp.HEADER_LEN:
            return self._drop()
        found = None
        for i, s in enumerate(self.servers):
            p = self.pending.get((i, data[1]))
            if s.cfg.address == src[0] and p is not None and p.port == src[1]:
                found = p
                break
        if found is None or not self._valid(found, data):
            return self._drop()
        del self.pending[(found.server, found.ident)]
        server = self.servers[found.server]
        server.failures = 0
        results: list[Reply | ServerEvent] = []
        if server.dead_since is not None:
            results.append(self._revive(found.server, "Status-Server answered"))
        if found.kind == "auth":
            results.append(Reply(found.tag, rp.Packet.decode(data)))
        return results

    def tick(self, now: float) -> list[Reply | ServerEvent]:
        results: list[Reply | ServerEvent] = []
        for key, p in list(self.pending.items()):
            if self.pending.get(key) is not p or now < p.sent_at + self.timeout:
                continue
            if p.kind == "probe":
                del self.pending[key]
            elif p.tries <= self.retries:
                p.tries += 1
                p.sent_at = now
                self._transmit(p.data, p)
            else:
                del self.pending[key]
                results += self._server_failed(p.server, now)
                results += self._failover(p, now)
        for i, s in enumerate(self.servers):
            if s.dead_since is None:
                continue
            if self.probe_interval > 0:
                if s.next_probe is not None and now >= s.next_probe:
                    s.next_probe = now + self.probe_interval
                    self._probe(i, now)
            elif s.dead_until is not None and now >= s.dead_until:
                results.append(self._revive(i, "deadtime over"))
        return results

    # Internals.

    def _alive(self, i: int, now: float) -> bool:
        return self.servers[i].dead_since is None

    def _drop(self) -> list[Reply | ServerEvent]:
        self.stats["dropped"] += 1
        return []

    def _valid(self, p: _Pending, data: bytes) -> bool:
        code = data[0]
        if p.kind == "auth" and code not in ACCESS_REPLIES:
            return False
        if p.kind == "acct" and code != rp.ACCOUNTING_RESPONSE:
            return False
        if p.kind == "probe" and code not in (rp.ACCESS_ACCEPT, rp.ACCOUNTING_RESPONSE):
            return False
        secret = self.servers[p.server].cfg.secret
        require = self.require_ma and p.kind != "acct"
        return rp.verify_response(data, p.authenticator, secret, require_ma=require, request_code=p.code)

    def _next_ident(self, i: int) -> int | None:
        s = self.servers[i]
        for _ in range(256):
            ident, s.next_id = s.next_id, (s.next_id + 1) & 0xFF
            if (i, ident) not in self.pending:
                return ident
        return None

    def _transmit(self, data: bytes, p: _Pending) -> None:
        try:
            self.send(data, (self.servers[p.server].cfg.address, p.port))
        except OSError:
            pass  # lost like any other datagram: the timeout handles it

    def _start(self, kind: str, tag: str | None, attrs: tuple, password: str | None, tried: set[int],
               now: float) -> list[Reply | ServerEvent]:
        """Send a fresh packet to the first alive server not tried yet, or give up."""
        for i in range(len(self.servers)):
            if i in tried or not self._alive(i, now):
                continue
            ident = self._next_ident(i)
            if ident is None:
                continue
            s = self.servers[i].cfg
            code = rp.ACCESS_REQUEST if kind == "auth" else rp.ACCOUNTING_REQUEST
            pkt = rp.Packet(code, ident, attrs=list(attrs))
            data = rp.sign_request(pkt, s.secret, password=password)
            p = _Pending(kind, tag, attrs, password, i, ident, data, pkt.authenticator, code,
                         s.auth_port if kind == "auth" else s.acct_port, now, tried=tried | {i})
            self.pending[(i, ident)] = p
            self._transmit(data, p)
            return []
        if kind == "auth":
            return [Reply(tag, None)]
        self.stats["acct_lost"] += 1
        return []

    def _failover(self, p: _Pending, now: float) -> list[Reply | ServerEvent]:
        return self._start(p.kind, p.tag, p.attrs, p.password, p.tried, now)

    def _server_failed(self, i: int, now: float) -> list[Reply | ServerEvent]:
        s = self.servers[i]
        s.failures += 1
        if s.dead_since is not None or s.failures < self.dead_tries:
            return []
        s.dead_since = now
        s.dead_until = now + self.deadtime
        s.next_probe = now + self.probe_interval
        results: list[Reply | ServerEvent] = [ServerEvent("server-dead", s.cfg.name, {"failures": s.failures})]
        # Requests still waiting on this server move on now instead of timing out one by one.
        for key, other in list(self.pending.items()):
            if other.server == i and other.kind != "probe":
                del self.pending[key]
                results += self._failover(other, now)
        return results

    def _revive(self, i: int, reason: str) -> ServerEvent:
        s = self.servers[i]
        s.dead_since = s.dead_until = s.next_probe = None
        s.failures = 0
        return ServerEvent("server-alive", s.cfg.name, {"reason": reason})

    def _probe(self, i: int, now: float) -> None:
        """Status-Server (RFC 5997) with Message-Authenticator (W39); one outstanding per server."""
        if any(p.server == i and p.kind == "probe" for p in self.pending.values()):
            return
        ident = self._next_ident(i)
        if ident is None:
            return
        s = self.servers[i].cfg
        pkt = rp.Packet(rp.STATUS_SERVER, ident).add(rp.NAS_IP_ADDRESS, self.nas_ip)
        data = rp.sign_request(pkt, s.secret)
        p = _Pending("probe", None, (), None, i, ident, data, pkt.authenticator, rp.STATUS_SERVER, s.auth_port, now)
        self.pending[(i, ident)] = p
        self._transmit(data, p)
