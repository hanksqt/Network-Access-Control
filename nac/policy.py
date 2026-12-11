"""Load and lint policy/nac.yaml (PROJECT_SPEC.md phase 5). lint returns every error, not just the first."""

from __future__ import annotations

import ipaddress
import pathlib
import re

import yaml

from nac.authn.enforce import compile_acl

ORDERS = ("dot1x", "mab")
MAB_FORMATS = ("ietf", "bare")
SUPPLICANTS = ("tls", "peap", "none")
RADIUS_TIMERS = ("timeout_s", "retries", "dead_tries", "deadtime_s", "probe_interval_s")
SWITCH_TIMERS = ("tx_period", "max_reauth_req", "supp_timeout", "max_req", "quiet_period", "interim")
VLAN_REFS = ("access_vlan", "guest_vlan", "critical_vlan", "auth_fail_vlan")
MAB_MAX_START_S = 60

ACL_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,27}")
VLAN_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
USER_NAME = re.compile(r"[a-z][a-z0-9._-]{0,31}")
CN_SUFFIX = re.compile(r"\.[a-z0-9][a-z0-9.-]*")
MAC_LOWER = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
CLASS_TEXT = re.compile(r"[a-z0-9][a-z0-9._-]*")


def load(path: str | pathlib.Path) -> dict:
    path = pathlib.Path(path)
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise ValueError(f"{path}: not valid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path}: the policy must be a mapping")
    return data


def summary(pol: dict) -> str:
    ident = pol["identity"]
    return (f"{len(pol['vlans'])} VLANs, {len(pol['acls'])} ACLs, {len(pol['switch']['ports'])} ports, "
            f"{len(ident['users'])} users, {len(ident['mab'])} MAB entries")


def _map(node: object, where: str, errors: list[str]) -> dict:
    if isinstance(node, dict):
        return node
    errors.append(f"{where}: must be a mapping")
    return {}


def _list(node: object, where: str, errors: list[str]) -> list:
    if isinstance(node, list):
        return node
    errors.append(f"{where}: must be a list")
    return []


def _pos_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _ipv4(value: object) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        return False
    return True


def _iface(name: object, where: str, errors: list[str]) -> None:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", name) or len(name) > 15:
        errors.append(f"{where}: interface name {name!r} must be 1 to 15 characters [A-Za-z0-9._-]")


def _lint_vlans(pol: dict, errors: list[str]) -> set[str]:
    vlans = _map(pol.get("vlans"), "vlans", errors)
    seen: dict[int, str] = {}
    for name, vlan in vlans.items():
        where = f"vlans.{name}"
        if not isinstance(name, str) or not VLAN_NAME.fullmatch(name):
            errors.append(f"{where}: VLAN names are upper case")
        vlan = _map(vlan, where, errors)
        vid = vlan.get("id")
        if not isinstance(vid, int) or isinstance(vid, bool) or not 2 <= vid <= 4094:
            errors.append(f"{where}: id {vid!r} must be in 2..4094")
        elif vid in seen:
            errors.append(f"{where}: duplicate VLAN id {vid} (also {seen[vid]})")
        else:
            seen[vid] = name
        try:
            ipaddress.IPv4Network(vlan.get("subnet"), strict=True)
        except (ValueError, TypeError):
            errors.append(f"{where}: subnet {vlan.get('subnet')!r} is not a valid IPv4 network")
    return {n for n in vlans if isinstance(n, str)}


def _permits_dhcp_first(rules: list) -> bool:
    """A permit dhcp rule exists and no deny that could match DHCP comes before it."""
    for rule in rules:
        if not isinstance(rule, dict):
            return False
        if rule.get("action") == "permit" and rule.get("proto") == "dhcp":
            return True
        if rule.get("action") == "deny" and rule.get("proto") in ("ip", "udp", "dhcp"):
            return False
    return False


def _lint_acls(pol: dict, errors: list[str]) -> set[str]:
    acls = _map(pol.get("acls"), "acls", errors)
    for name, rules in acls.items():
        where = f"acls.{name}"
        if not isinstance(name, str) or not ACL_NAME.fullmatch(name):
            errors.append(f"{where}: ACL names are upper case letters, digits and _ (at most 28)")
        try:
            compile_acl(rules, str(name))
        except ValueError as exc:
            errors.append(f"{where}: {exc}")
            continue
        if not _permits_dhcp_first(rules):
            errors.append(f"{where}: must permit DHCP before any deny, or devices never get an address (W24)")
    return {n for n in acls if isinstance(n, str)}


def _lint_radius(pol: dict, errors: list[str]) -> None:
    radius = _map(pol.get("radius"), "radius", errors)
    servers = _list(radius.get("servers"), "radius.servers", errors)
    if not servers:
        errors.append("radius.servers: at least one server")
    names = set()
    for i, srv in enumerate(servers):
        srv = _map(srv, f"radius.servers[{i}]", errors)
        if not isinstance(srv.get("name"), str) or srv.get("name") in names:
            errors.append(f"radius.servers[{i}]: name missing or duplicate")
        names.add(srv.get("name"))
        if not _ipv4(srv.get("address")):
            errors.append(f"radius.servers[{i}]: address {srv.get('address')!r} is not an IPv4 address")
    for key in RADIUS_TIMERS:
        if not _pos_int(radius.get(key)):
            errors.append(f"radius.{key}: {radius.get(key)!r} must be a positive integer")
    if not isinstance(radius.get("server_cert_name"), str):
        errors.append("radius.server_cert_name: missing")


def _check_ref(value: object, known: set[str], where: str, errors: list[str], kind: str, nullable=False) -> None:
    if value is None and nullable:
        return
    if value not in known:
        errors.append(f"{where}: unknown {kind} {value!r}")


def _lint_port_settings(settings: dict, where: str, vlans: set[str], errors: list[str]) -> None:
    if "order" in settings:
        order = settings["order"]
        if (not isinstance(order, list) or not order or len(set(order)) != len(order)
                or not set(order) <= set(ORDERS)):
            errors.append(f"{where}.order: {order!r} must be a non-empty subset of {list(ORDERS)}")
    for key in VLAN_REFS:
        if key in settings:
            _check_ref(settings[key], vlans, f"{where}.{key}", errors, "VLAN", nullable=key != "access_vlan")
    if "mab_format" in settings and settings["mab_format"] not in MAB_FORMATS:
        errors.append(f"{where}.mab_format: {settings['mab_format']!r} must be ietf or bare")


def _lint_timers(sw: dict, errors: list[str]) -> None:
    timers = _map(sw.get("timers"), "switch.timers", errors)
    for key in SWITCH_TIMERS:
        if not _pos_int(timers.get(key)):
            errors.append(f"switch.timers.{key}: {timers.get(key)!r} must be a positive integer")
    if _pos_int(timers.get("tx_period")) and _pos_int(timers.get("max_reauth_req")):
        start = timers["tx_period"] * (timers["max_reauth_req"] + 1)
        if start > MAB_MAX_START_S:
            errors.append(f"switch.timers: MAB would start after {start} s, more than {MAB_MAX_START_S} s (W26)")


def _lint_ports(sw: dict, vlans: set[str], endpoints: set[str], errors: list[str]) -> None:
    ports = _map(sw.get("ports"), "switch.ports", errors)
    if not ports:
        errors.append("switch.ports: at least one port")
    nas_ports: dict[int, str] = {}
    for name, port in ports.items():
        where = f"switch.ports.{name}"
        _iface(name, where, errors)
        if name == sw.get("uplink"):
            errors.append(f"{where}: the uplink can't be an access port")
        port = _map(port, where, errors)
        nas_port = port.get("nas_port")
        if not _pos_int(nas_port):
            errors.append(f"{where}.nas_port: {nas_port!r} must be a positive integer")
        elif nas_port in nas_ports:
            errors.append(f"{where}.nas_port: {nas_port} already used by {nas_ports[nas_port]}")
        else:
            nas_ports[nas_port] = name
        if "endpoint" in port:
            _check_ref(port["endpoint"], endpoints, f"{where}.endpoint", errors, "endpoint")
        _lint_port_settings(port, where, vlans, errors)


def _lint_coa(sw: dict, errors: list[str]) -> None:
    coa = _map(sw.get("coa"), "switch.coa", errors)
    if not _pos_int(coa.get("port")) or coa.get("port", 0) > 65535:
        errors.append(f"switch.coa.port: {coa.get('port')!r} must be a UDP port")
    for i, client in enumerate(_list(coa.get("clients"), "switch.coa.clients", errors)):
        client = _map(client, f"switch.coa.clients[{i}]", errors)
        if not _ipv4(client.get("address")):
            errors.append(f"switch.coa.clients[{i}]: address {client.get('address')!r} is not an IPv4 address")
        if not isinstance(client.get("name"), str) or not USER_NAME.fullmatch(client.get("name")):
            errors.append(f"switch.coa.clients[{i}]: name must be lower case (it names the secret)")


def _lint_switch(pol: dict, vlans: set[str], endpoints: set[str], errors: list[str]) -> None:
    sw = _map(pol.get("switch"), "switch", errors)
    if not isinstance(sw.get("name"), str) or not re.fullmatch(r"[a-z0-9-]+", sw.get("name") or ""):
        errors.append("switch.name: lower case letters, digits and -")
    if not _ipv4(sw.get("mgmt_ip")):
        errors.append(f"switch.mgmt_ip: {sw.get('mgmt_ip')!r} is not an IPv4 address")
    _iface(sw.get("uplink"), "switch.uplink", errors)
    defaults = _map(sw.get("defaults"), "switch.defaults", errors)
    for key in ("order", *VLAN_REFS, "mab_format"):
        if key not in defaults:
            errors.append(f"switch.defaults.{key}: missing")
    _lint_port_settings(defaults, "switch.defaults", vlans, errors)
    _lint_timers(sw, errors)
    _lint_ports(sw, vlans, endpoints, errors)
    _lint_coa(sw, errors)


def _lint_authz(node: dict, where: str, vlans: set[str], acls: set[str], errors: list[str]) -> None:
    _check_ref(node.get("vlan"), vlans, f"{where}.vlan", errors, "VLAN")
    if "acl" in node:
        _check_ref(node["acl"], acls, f"{where}.acl", errors, "ACL")


def _lint_certificates(ident: dict, vlans: set[str], acls: set[str], errors: list[str]) -> None:
    for i, cert in enumerate(_list(ident.get("certificates"), "identity.certificates", errors)):
        where = f"identity.certificates[{i}]"
        cert = _map(cert, where, errors)
        if not isinstance(cert.get("cn_suffix"), str) or not CN_SUFFIX.fullmatch(cert["cn_suffix"]):
            errors.append(f"{where}.cn_suffix: {cert.get('cn_suffix')!r} must start with '.' ([a-z0-9.-])")
        if not isinstance(cert.get("class"), str) or not CLASS_TEXT.fullmatch(cert["class"]):
            errors.append(f"{where}.class: lower case letters, digits, . _ -")
        _lint_authz(cert, where, vlans, acls, errors)


def _lint_mab(ident: dict, vlans: set[str], acls: set[str], errors: list[str]) -> None:
    seen_macs = set()
    for i, entry in enumerate(_list(ident.get("mab"), "identity.mab", errors)):
        where = f"identity.mab[{i}]"
        entry = _map(entry, where, errors)
        mac = entry.get("mac")
        if not isinstance(mac, str) or not MAC_LOWER.fullmatch(mac):
            errors.append(f"{where}.mac: MAC {mac!r} must be lower case aa:bb:cc:dd:ee:ff")
        elif mac in seen_macs:
            errors.append(f"{where}.mac: duplicate MAC {mac}")
        seen_macs.add(mac)
        if not isinstance(entry.get("name"), str) or not CLASS_TEXT.fullmatch(entry["name"]):
            errors.append(f"{where}.name: lower case letters, digits, . _ -")
        _lint_authz(entry, where, vlans, acls, errors)


def _lint_identity(pol: dict, vlans: set[str], acls: set[str], errors: list[str]) -> set[str]:
    ident = _map(pol.get("identity"), "identity", errors)
    groups = _map(ident.get("groups"), "identity.groups", errors)
    for name, group in groups.items():
        _lint_authz(_map(group, f"identity.groups.{name}", errors), f"identity.groups.{name}", vlans, acls, errors)
    users = _map(ident.get("users"), "identity.users", errors)
    for name, user in users.items():
        where = f"identity.users.{name}"
        if not isinstance(name, str) or not USER_NAME.fullmatch(name):
            errors.append(f"{where}: user name {name!r} must be lower case")
        user = _map(user, where, errors)
        _check_ref(user.get("group"), set(groups), f"{where}.group", errors, "group")
        if "session_timeout" in user and not _pos_int(user["session_timeout"]):
            errors.append(f"{where}.session_timeout: must be a positive integer")
    _lint_certificates(ident, vlans, acls, errors)
    _lint_mab(ident, vlans, acls, errors)
    return {u for u in users if isinstance(u, str)}


def _lint_endpoints(pol: dict, users: set[str], errors: list[str]) -> set[str]:
    endpoints = _map(pol.get("endpoints"), "endpoints", errors)
    ports = pol.get("switch", {}).get("ports", {}) if isinstance(pol.get("switch"), dict) else {}
    attached = {p.get("endpoint") for p in ports.values() if isinstance(p, dict)} if isinstance(ports, dict) else set()
    for name, ep in endpoints.items():
        where = f"endpoints.{name}"
        ep = _map(ep, where, errors)
        if name not in attached:
            errors.append(f"{where}: not attached to any switch port")
        if not isinstance(ep.get("mac"), str) or not MAC_LOWER.fullmatch(ep["mac"]):
            errors.append(f"{where}.mac: MAC {ep.get('mac')!r} must be lower case aa:bb:cc:dd:ee:ff")
        kind = ep.get("supplicant")
        if kind not in SUPPLICANTS:
            errors.append(f"{where}.supplicant: {kind!r} must be one of {', '.join(SUPPLICANTS)}")
        if kind == "peap":
            _check_ref(ep.get("user"), users, f"{where}.user", errors, "user")
        if kind == "tls" and not (isinstance(ep.get("cert"), str) and re.fullmatch(r"[a-z0-9.-]+", ep["cert"])):
            errors.append(f"{where}.cert: a certificate CN is required")
    return {e for e in endpoints if isinstance(e, str)}


def lint(pol: object) -> list[str]:
    """Every problem in the policy, as readable strings. An empty list means it is clean."""
    if not isinstance(pol, dict):
        return ["the policy must be a mapping"]
    errors: list[str] = []
    if pol.get("version") != 1:
        errors.append(f"version: {pol.get('version')!r}, only version 1 is supported")
    if not isinstance(pol.get("domain"), str) or not re.fullmatch(r"[a-z0-9.-]+", pol.get("domain") or ""):
        errors.append("domain: missing or not a DNS name")
    vlans = _lint_vlans(pol, errors)
    acls = _lint_acls(pol, errors)
    _lint_radius(pol, errors)
    users = _lint_identity(pol, vlans, acls, errors)
    endpoints = _lint_endpoints(pol, users, errors)
    _lint_switch(pol, vlans, endpoints, errors)
    return errors
