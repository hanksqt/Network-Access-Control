"""Port enforcement: nftables netdev chains and bridge VLAN membership (PROJECT_SPEC.md phase 9, W1).

compile_acl, base_ruleset and port_rules are pure (compile_acl is also used by `nac lint`);
Enforcer runs the commands through an injected runner.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable

from nac.radius.packet import mac_colon

ACTIONS = {"permit": "accept", "deny": "counter drop"}
PROTOS = ("dhcp", "dns", "tcp", "udp", "icmp", "ip")
RULE_KEYS = {"action", "proto", "dst", "ports"}


def _dst(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{where}: dst must be an IPv4 address or prefix")
    try:
        net = ipaddress.IPv4Network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"{where}: bad dst {value!r} ({exc})") from None
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def _ports(value: object, where: str) -> str:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{where}: ports must be a non-empty list")
    for port in value:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"{where}: bad port {port!r}")
    return str(value[0]) if len(value) == 1 else "{ " + ", ".join(str(p) for p in value) + " }"


def _validate_rule(rule: object, where: str) -> dict:
    if not isinstance(rule, dict):
        raise ValueError(f"{where}: not a mapping")
    unknown = set(rule) - RULE_KEYS
    if unknown:
        raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
    if rule.get("action") not in ACTIONS:
        raise ValueError(f"{where}: action must be permit or deny, not {rule.get('action')!r}")
    proto = rule.get("proto")
    if proto not in PROTOS:
        raise ValueError(f"{where}: proto must be one of {', '.join(PROTOS)}, not {proto!r}")
    if "ports" in rule and proto not in ("tcp", "udp"):
        raise ValueError(f"{where}: ports only apply to tcp and udp")
    if proto == "dhcp" and "dst" in rule:
        raise ValueError(f"{where}: dhcp takes no dst (it is broadcast)")
    return rule


def _l4_match(rule: dict, where: str) -> str | None:
    proto = rule["proto"]
    if proto == "dhcp":
        return "udp sport 68 udp dport 67"
    if proto == "dns":
        return "meta l4proto { tcp, udp } th dport 53"
    if proto in ("tcp", "udp"):
        return f"{proto} dport {_ports(rule['ports'], where)}" if "ports" in rule else f"meta l4proto {proto}"
    if proto == "icmp":
        return "meta l4proto icmp"
    return None


def compile_rule(rule: object, where: str = "rule") -> str:
    """One policy rule as one nft rule line. Raises ValueError on bad input."""
    rule = _validate_rule(rule, where)
    match = [f"ip daddr {_dst(rule['dst'], where)}"] if "dst" in rule else []
    l4 = _l4_match(rule, where)
    if l4:
        match.append(l4)
    elif not match:
        match.append("meta protocol ip")
    return " ".join([*match, ACTIONS[rule["action"]]])


def compile_acl(rules: object, name: str = "acl") -> list[str]:
    """nft rule lines for one ACL chain: ARP always allowed, the rules in order, then counter drop."""
    if not isinstance(rules, list) or not rules:
        raise ValueError(f"{name}: an ACL is a non-empty list of rules")
    lines = ["ether type arp accept"]
    lines += [compile_rule(rule, f"{name} rule {i + 1}") for i, rule in enumerate(rules)]
    lines.append("counter drop")
    return lines


# Ruleset text (pure).

TABLE = "netdev nac"
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_ACL_NAME = re.compile(r"[A-Za-z0-9_-]{1,32}")


def _check_port(port: str) -> str:
    if not isinstance(port, str) or not _NAME.fullmatch(port):
        raise ValueError(f"bad port name {port!r}")
    return port


def _check_acl_name(name: str) -> str:
    if not isinstance(name, str) or not _ACL_NAME.fullmatch(name):
        raise ValueError(f"bad ACL name {name!r}")
    return name


def base_ruleset(ports: list[str], acls: dict[str, list]) -> str:
    """`table netdev nac` replaced in one transaction (declare, delete, define): one chain per ACL and
    one ingress chain per access port that passes EAPOL and drops everything else (W1)."""
    lines = [f"table {TABLE}", f"delete table {TABLE}", f"table {TABLE} {{"]
    for name, rules in acls.items():
        lines.append(f"\tchain acl_{_check_acl_name(name)} {{")
        lines += [f"\t\t{rule}" for rule in compile_acl(rules, name)]
        lines.append("\t}")
    for port in ports:
        lines.append(f"\tchain p_{_check_port(port)} {{")
        lines.append(f'\t\ttype filter hook ingress device "{port}" priority 0; policy drop;')
        lines.append("\t\tether type 0x888e accept")
        lines.append("\t\tcounter drop")
        lines.append("\t}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def port_rules(port: str, mac: str | None, acl: str | None) -> str:
    """Rewrite one port chain: EAPOL, then the authorized MAC (accept, or jump to its ACL), then drop."""
    chain = f"{TABLE} p_{_check_port(port)}"
    lines = [f"flush chain {chain}", f"add rule {chain} ether type 0x888e accept"]
    if mac is not None:
        verdict = f"jump acl_{_check_acl_name(acl)}" if acl is not None else "accept"
        lines.append(f"add rule {chain} ether saddr {mac_colon(mac)} {verdict}")
    lines.append(f"add rule {chain} counter drop")
    return "\n".join(lines) + "\n"


# The enforcer: runs nft, bridge and ip through an injected runner(cmd, stdin=None) -> stdout.

Runner = Callable[..., str]


class Enforcer:
    def __init__(self, runner: Runner):
        self.run = runner
        self.ports: list[str] = []
        self.acls: frozenset[str] = frozenset()
        self.vlans: dict[str, int] = {}

    def init(self, ports: list[str], acls: dict[str, list]) -> None:
        """Close every port, then remove VLANs an earlier nacd run left on the access ports."""
        self.ports = [_check_port(p) for p in ports]
        self.acls = frozenset(acls)
        self.vlans = {}
        self.run(["nft", "-f", "-"], stdin=base_ruleset(self.ports, acls))
        for entry in json.loads(self.run(["bridge", "-j", "vlan", "show"]) or "[]"):
            port = entry.get("ifname")
            if port not in self.ports:
                continue
            for v in entry.get("vlans", []):
                for vid in range(int(v["vlan"]), int(v.get("vlanEnd", v["vlan"])) + 1):
                    self.run(["bridge", "vlan", "del", "dev", port, "vid", str(vid)])

    def apply(self, port: str, vlan: int, acl: str | None, mac: str) -> None:
        """Chain first, then the VLAN (old one out, new one in), then forget what the FDB learned."""
        if port not in self.ports:
            raise ValueError(f"{port} is not an access port")
        if isinstance(vlan, bool) or not isinstance(vlan, int) or not 1 <= vlan <= 4094:
            raise ValueError(f"bad VLAN {vlan!r}")
        if acl is not None and acl not in self.acls:
            raise ValueError(f"unknown ACL {acl!r}")
        self.run(["nft", "-f", "-"], stdin=port_rules(port, mac, acl))
        old = self.vlans.get(port)
        if old == vlan:
            return
        if old is not None:
            self.run(["bridge", "vlan", "del", "dev", port, "vid", str(old)])
        self.run(["bridge", "vlan", "add", "dev", port, "vid", str(vlan), "pvid", "untagged"])
        self.vlans[port] = vlan
        self._flush_fdb(port)

    def clear(self, port: str) -> None:
        if port not in self.ports:
            raise ValueError(f"{port} is not an access port")
        self.run(["nft", "-f", "-"], stdin=port_rules(port, None, None))
        old = self.vlans.pop(port, None)
        if old is not None:
            self.run(["bridge", "vlan", "del", "dev", port, "vid", str(old)])
        self._flush_fdb(port)

    def bounce(self, port: str, down: bool) -> None:
        if port not in self.ports:
            raise ValueError(f"{port} is not an access port")
        self.run(["ip", "link", "set", "dev", port, "down" if down else "up"])

    def _flush_fdb(self, port: str) -> None:
        # `bridge fdb flush` isn't in iproute2 6.1 (noble); this is.
        self.run(["ip", "link", "set", "dev", port, "type", "bridge_slave", "fdb_flush"])
