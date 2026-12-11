"""Port enforcement: nftables netdev chains and bridge VLAN membership (PROJECT_SPEC.md phase 9, W1).

compile_acl is pure and also used by `nac lint` (phase 5).
"""

from __future__ import annotations

import ipaddress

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
