"""Port enforcement (nftables netdev chains, bridge VLANs) and DHCP snooping (phase 9)."""

import json
import struct

import pytest

from nac.authn import dhcpsnoop, enforce
from nac.authn.enforce import Enforcer

ACLS = {
    "IOT": [{"action": "permit", "proto": "dhcp"}, {"action": "permit", "proto": "dns", "dst": "10.80.40.1"},
            {"action": "permit", "proto": "tcp", "dst": "10.80.100.20", "ports": [9100]},
            {"action": "deny", "proto": "ip"}],
    "QUARANTINE": [{"action": "permit", "proto": "dhcp"}, {"action": "deny", "proto": "ip"}],
}
PORTS = ["eth1", "eth2"]
MAC = "02:00:00:00:00:11"


# 1


@pytest.mark.parametrize("rule, line", [
    ({"action": "permit", "proto": "dhcp"}, "udp sport 68 udp dport 67 accept"),
    ({"action": "permit", "proto": "dns", "dst": "10.80.40.1"},
     "ip daddr 10.80.40.1 meta l4proto { tcp, udp } th dport 53 accept"),
    ({"action": "permit", "proto": "tcp", "dst": "10.80.100.20", "ports": [9100]},
     "ip daddr 10.80.100.20 tcp dport 9100 accept"),
    ({"action": "permit", "proto": "tcp", "dst": "203.0.113.0/24", "ports": [80, 443]},
     "ip daddr 203.0.113.0/24 tcp dport { 80, 443 } accept"),
    ({"action": "permit", "proto": "udp", "ports": [123]}, "udp dport 123 accept"),
    ({"action": "deny", "proto": "udp"}, "meta l4proto udp counter drop"),
    ({"action": "permit", "proto": "icmp", "dst": "10.80.20.1"}, "ip daddr 10.80.20.1 meta l4proto icmp accept"),
    ({"action": "deny", "proto": "ip"}, "meta protocol ip counter drop"),
    ({"action": "permit", "proto": "ip", "dst": "10.80.100.0/24"}, "ip daddr 10.80.100.0/24 accept"),
])
def test_compile_rule_for_each_type(rule, line):
    assert enforce.compile_rule(rule) == line


def test_compile_acl_allows_arp_first_and_drops_last():
    lines = enforce.compile_acl(ACLS["IOT"], "IOT")
    assert lines[0] == "ether type arp accept" and lines[-1] == "counter drop" and len(lines) == 6


@pytest.mark.parametrize("rules", [
    [{"action": "permit", "proto": "gre"}],
    [{"action": "permit", "proto": "tcp", "dst": "10.80.100.300"}],
    [{"action": "permit", "proto": "tcp", "dst": "10.80.100.1/24"}],
    [{"action": "permit", "proto": "icmp", "ports": [1]}],
    [{"action": "permit", "proto": "tcp", "ports": [0]}],
    [{"action": "permit", "proto": "tcp", "ports": []}],
    [{"action": "allow", "proto": "ip"}],
    [{"action": "permit", "proto": "ip", "src": "10.0.0.1"}],
    [{"action": "permit", "proto": "dhcp", "dst": "10.80.20.1"}],
    [],
    "permit all",
])
def test_compile_acl_rejects_junk(rules):
    with pytest.raises(ValueError):
        enforce.compile_acl(rules, "BAD")


# 2


def test_base_ruleset_closes_every_port_except_eapol():
    text = enforce.base_ruleset(PORTS, ACLS)
    assert "bridge" not in text  # W1: netdev only
    head = text.splitlines()[:3]
    assert head == ["table netdev nac", "delete table netdev nac", "table netdev nac {"]
    for port in PORTS:
        chain = text.split(f"chain p_{port} {{")[1].split("}")[0]
        lines = [line.strip() for line in chain.strip().splitlines()]
        assert lines == [f'type filter hook ingress device "{port}" priority 0; policy drop;',
                         "ether type 0x888e accept", "counter drop"]
    assert "chain acl_IOT {" in text and "chain acl_QUARANTINE {" in text
    assert "ip daddr 10.80.100.20 tcp dport 9100 accept" in text


@pytest.mark.parametrize("ports, acls", [(["eth1;"], ACLS), (["eth1"], {"bad name": ACLS["IOT"]}),
                                         (["eth1"], {"IOT": [{"action": "permit", "proto": "gre"}]})])
def test_base_ruleset_rejects_bad_names_and_rules(ports, acls):
    with pytest.raises(ValueError):
        enforce.base_ruleset(ports, acls)


# 3


def test_port_rules_closed_open_and_with_acl():
    head = ["flush chain netdev nac p_eth1", "add rule netdev nac p_eth1 ether type 0x888e accept"]
    tail = ["add rule netdev nac p_eth1 counter drop"]
    assert enforce.port_rules("eth1", None, None).splitlines() == head + tail
    assert enforce.port_rules("eth1", "02-00-00-00-00-11", None).splitlines() == \
        head + ["add rule netdev nac p_eth1 ether saddr 02:00:00:00:00:11 accept"] + tail
    assert enforce.port_rules("eth1", MAC, "IOT").splitlines() == \
        head + ["add rule netdev nac p_eth1 ether saddr 02:00:00:00:00:11 jump acl_IOT"] + tail
    for bad in (("eth1", "not-a-mac", None), ("eth1 x", MAC, None), ("eth1", MAC, "IOT; drop")):
        with pytest.raises(ValueError):
            enforce.port_rules(*bad)


# 4 and 5


class Runner:
    def __init__(self, vlan_json="[]"):
        self.calls = []
        self.vlan_json = vlan_json

    def __call__(self, cmd, stdin=None):
        self.calls.append((cmd, stdin))
        return self.vlan_json if cmd[:3] == ["bridge", "-j", "vlan"] else ""

    def cmds(self):
        return [" ".join(c) for c, _ in self.calls]


FLUSH = "ip link set dev eth1 type bridge_slave fdb_flush"


def started(vlan_json="[]"):
    runner = Runner(vlan_json)
    enf = Enforcer(runner)
    enf.init(PORTS, ACLS)
    runner.calls.clear()
    return runner, enf


def test_apply_change_clear_and_bounce_command_sequence():
    runner, enf = started()
    enf.apply("eth1", 20, None, MAC)
    assert runner.cmds() == ["nft -f -", "bridge vlan add dev eth1 vid 20 pvid untagged", FLUSH]
    assert runner.calls[0][1] == enforce.port_rules("eth1", MAC, None)

    runner.calls.clear()
    enf.apply("eth1", 40, "IOT", MAC)  # chain first, then the old VLAN out and the new one in
    assert runner.cmds() == ["nft -f -", "bridge vlan del dev eth1 vid 20",
                             "bridge vlan add dev eth1 vid 40 pvid untagged", FLUSH]
    assert "jump acl_IOT" in runner.calls[0][1]

    runner.calls.clear()
    enf.apply("eth1", 40, "QUARANTINE", MAC)  # same VLAN: only the chain changes
    assert runner.cmds() == ["nft -f -"]

    runner.calls.clear()
    enf.clear("eth1")
    assert runner.cmds() == ["nft -f -", "bridge vlan del dev eth1 vid 40", FLUSH]
    assert runner.calls[0][1] == enforce.port_rules("eth1", None, None)
    runner.calls.clear()
    enf.clear("eth1")
    assert runner.cmds() == ["nft -f -", FLUSH]

    runner.calls.clear()
    enf.bounce("eth1", True)
    enf.bounce("eth1", False)
    assert runner.cmds() == ["ip link set dev eth1 down", "ip link set dev eth1 up"]


def test_apply_validates_its_input():
    runner, enf = started()
    for bad in (("eth9", 20, None, MAC), ("eth1", 0, None, MAC), ("eth1", 4095, None, MAC), ("eth1", 20, "NOPE", MAC),
                ("eth1", 20, None, "junk")):
        with pytest.raises(ValueError):
            enf.apply(*bad)
    assert runner.calls == []


def test_init_loads_the_chains_then_removes_left_over_vlans():
    left = json.dumps([
        {"ifname": "br0", "vlans": [{"vlan": 10, "flags": []}]},
        {"ifname": "eth1", "vlans": [{"vlan": 20, "flags": ["PVID", "Egress Untagged"]}]},
        {"ifname": "eth2", "vlans": [{"vlan": 30, "vlanEnd": 31}]},
        {"ifname": "eth24", "vlans": [{"vlan": 10}, {"vlan": 20}]},
    ])
    runner = Runner(left)
    enf = Enforcer(runner)
    enf.init(PORTS, ACLS)
    assert runner.cmds() == ["nft -f -", "bridge -j vlan show", "bridge vlan del dev eth1 vid 20",
                             "bridge vlan del dev eth2 vid 30", "bridge vlan del dev eth2 vid 31"]
    assert runner.calls[0][1] == enforce.base_ruleset(PORTS, ACLS)


def test_runner_errors_propagate():
    def failing(cmd, stdin=None):
        raise RuntimeError("nft: syntax error")

    with pytest.raises(RuntimeError):
        Enforcer(failing).init(PORTS, ACLS)


# 6


def dhcp(msg_type=5, *, yiaddr="10.80.20.150", chaddr=MAC, op=2, sport=67, dport=68, vlan=None, cookie=True,
         options=None):
    bootp = struct.pack("!BBBB", op, 1, 6, 0) + bytes(4) + bytes(4) + bytes(4)
    bootp += bytes(int(x) for x in yiaddr.split(".")) + bytes(8)
    bootp += bytes.fromhex(chaddr.replace(":", "")) + bytes(10) + bytes(64) + bytes(128)
    bootp += b"\x63\x82\x53\x63" if cookie else bytes(4)
    bootp += options if options is not None else bytes([0, 53, 1, msg_type, 54, 4, 10, 80, 20, 1, 255])
    udp = struct.pack("!HHHH", sport, dport, 8 + len(bootp), 0) + bootp
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes([10, 80, 20, 1]),
                     bytes([255, 255, 255, 255])) + udp
    eth = bytes.fromhex(chaddr.replace(":", "")) + bytes.fromhex("02aa00000099")
    tag = struct.pack("!HH", 0x8100, vlan) if vlan else b""
    return eth + tag + b"\x08\x00" + ip


def test_a_dhcpack_is_parsed():
    assert dhcpsnoop.parse_ack(dhcp()) == (MAC, "10.80.20.150")
    assert dhcpsnoop.parse_ack(dhcp(vlan=20)) == (MAC, "10.80.20.150")


@pytest.mark.parametrize("frame", [
    dhcp(2), dhcp(1, op=1), dhcp(6), dhcp(op=1), dhcp(sport=68, dport=67), dhcp(cookie=False),
    dhcp(options=bytes([53, 1])), dhcp(options=bytes([255])), dhcp(options=bytes([53, 5, 5])),
    dhcp(yiaddr="0.0.0.0"),  # noqa: S104  an address, not a bind
    dhcp()[:40], dhcp()[:280], b"", b"\x00" * 14, dhcp()[:12] + b"\x86\xdd" + dhcp()[14:],
])
def test_other_dhcp_messages_and_junk_are_ignored(frame):
    assert dhcpsnoop.parse_ack(frame) is None


def test_ip_options_and_fragments():
    frame = bytearray(dhcp())
    frame[20:22] = b"\x20\x00"  # more-fragments flag
    assert dhcpsnoop.parse_ack(bytes(frame)) is None
    frame = bytearray(dhcp())
    frame[14] = 0x44  # IHL 4: invalid
    assert dhcpsnoop.parse_ack(bytes(frame)) is None
