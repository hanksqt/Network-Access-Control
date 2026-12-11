"""Policy lint and rendering tests (PROJECT_SPEC.md phase 5)."""

import copy
import filecmp
import pathlib
import shutil

import pytest
import yaml

from nac import policy, render

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy" / "nac.yaml"
FIXTURE_SECRETS = ROOT / "tests" / "fixtures" / "secrets"
GOLDEN = ROOT / "tests" / "golden"


@pytest.fixture(scope="module")
def pol():
    return policy.load(POLICY)


# 1. The shipped policy lints clean.
def test_shipped_policy_lints_clean(pol):
    assert policy.lint(pol) == []
    assert policy.summary(pol) == "6 VLANs, 3 ACLs, 5 ports, 3 users, 1 MAB entries"


# 2. Lint catches each rule, one broken copy of the policy per rule.
def _set(path, value):
    def mutate(p):
        *parents, last = path
        node = p
        for key in parents:
            node = node[key]
        node[last] = value
    return mutate


def _del_dhcp(p):
    p["acls"]["IOT"] = [r for r in p["acls"]["IOT"] if r.get("proto") != "dhcp"]


def _rename_acl(p):
    p["acls"]["contractor"] = p["acls"].pop("CONTRACTOR")


def _dup_vlan(p):
    p["vlans"]["GUEST"]["id"] = 20


BROKEN = [
    ("duplicate vlan id", _dup_vlan, "duplicate"),
    ("vlan id too big", _set(["vlans", "IOT", "id"], 4095), "2..4094"),
    ("vlan id 1", _set(["vlans", "IOT", "id"], 1), "2..4094"),
    ("bad subnet", _set(["vlans", "IOT", "subnet"], "10.80.40.0/33"), "subnet"),
    ("acl name not upper case", _rename_acl, "upper case"),
    ("acl not compilable", _set(["acls", "IOT", 2, "proto"], "gre"), "IOT"),
    ("acl ports on icmp", _set(["acls", "IOT", 2], {"action": "permit", "proto": "icmp", "ports": [1]}), "IOT"),
    ("acl without dhcp", _del_dhcp, "DHCP"),
    ("radius timer zero", _set(["radius", "timeout_s"], 0), "timeout_s"),
    ("radius timer not int", _set(["radius", "retries"], "2"), "retries"),
    ("switch timer negative", _set(["switch", "timers", "quiet_period"], -1), "quiet_period"),
    ("bad order", _set(["switch", "defaults", "order"], ["dot1x", "webauth"]), "order"),
    ("empty order", _set(["switch", "defaults", "order"], []), "order"),
    ("unknown vlan ref", _set(["switch", "defaults", "guest_vlan"], "VISITOR"), "VISITOR"),
    ("unknown acl ref", _set(["identity", "groups", "contractors", "acl"], "NOPE"), "NOPE"),
    ("unknown cert vlan", _set(["identity", "certificates", 0, "vlan"], "LAB"), "LAB"),
    ("unknown mab acl", _set(["identity", "mab", 0, "acl"], "PRINTERS"), "PRINTERS"),
    ("unknown group", _set(["identity", "users", "bob", "group"], "vendors"), "vendors"),
    ("bad mab_format", _set(["switch", "defaults", "mab_format"], "colon"), "mab_format"),
    ("mab too slow", _set(["switch", "timers", "tx_period"], 30), "60"),
    ("duplicate nas_port", _set(["switch", "ports", "eth2", "nas_port"], 1), "nas_port"),
    ("interface name too long", _set(["switch", "uplink"], "uplink-to-the-core"), "15"),
    ("port on unknown endpoint", _set(["switch", "ports", "eth1", "endpoint"], "h9"), "h9"),
    ("user name upper case", _set(["identity", "users", "Alice"], {"group": "employees"}), "Alice"),
    ("cn_suffix without dot", _set(["identity", "certificates", 0, "cn_suffix"], "corp.nac.test"), "cn_suffix"),
    ("mab mac upper case", _set(["identity", "mab", 0, "mac"], "02:00:00:00:00:3A"), "MAC"),
    ("mab mac dashes", _set(["identity", "mab", 0, "mac"], "02-00-00-00-00-33"), "MAC"),
    ("endpoint unknown user", _set(["endpoints", "h2", "user"], "mallory"), "mallory"),
    ("bad server address", _set(["radius", "servers", 0, "address"], "radius1"), "address"),
    ("bad version", _set(["version"], 2), "version"),
]


@pytest.mark.parametrize(("mutate", "needle"), [b[1:] for b in BROKEN], ids=[b[0] for b in BROKEN])
def test_lint_catches(pol, mutate, needle):
    broken = copy.deepcopy(pol)
    mutate(broken)
    errors = policy.lint(broken)
    assert errors, "lint passed a broken policy"
    assert any(needle in e for e in errors), errors


def test_lint_reports_every_error(pol):
    broken = copy.deepcopy(pol)
    _dup_vlan(broken)
    _del_dhcp(broken)
    _set(["switch", "defaults", "mab_format"], "colon")(broken)
    assert len(policy.lint(broken)) >= 3


@pytest.mark.parametrize("junk", [None, [], "text", {"version": 1}, {"version": 1, "vlans": "x", "acls": 3}])
def test_lint_never_crashes_on_junk(junk):
    assert policy.lint(junk)


def test_load_bad_yaml(tmp_path):
    bad = tmp_path / "p.yaml"
    bad.write_text("vlans: [unclosed\n")
    with pytest.raises(ValueError, match="p.yaml"):
        policy.load(bad)


# 3. Rendering with the fixture secrets matches tests/golden/ byte for byte.
def _tree(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_render_matches_golden(pol, tmp_path):
    written = render.write_all(pol, FIXTURE_SECRETS, tmp_path)
    assert written
    assert _tree(tmp_path) == _tree(GOLDEN)
    for rel in _tree(GOLDEN):
        assert filecmp.cmp(tmp_path / rel, GOLDEN / rel, shallow=False), f"{rel} differs from golden"


def test_rendered_files_have_header_and_modes(pol, tmp_path):
    render.write_all(pol, FIXTURE_SECRETS, tmp_path)
    for rel in _tree(tmp_path):
        assert (tmp_path / rel).read_text().startswith("# GENERATED by nac render"), rel
    for rel in ["radius/clients.conf", "radius/users", "sw1/nacd.yaml", "hosts/h2/alice.conf", "tester/bob.conf"]:
        assert (tmp_path / rel).stat().st_mode & 0o777 == 0o600, rel
    assert (tmp_path / "radius/authorized_macs").stat().st_mode & 0o777 == 0o644


def test_rendered_supplicant_configs(pol, tmp_path):
    render.write_all(pol, FIXTURE_SECRETS, tmp_path)
    assert _tree(tmp_path / "hosts") == sorted(
        ["h1/laptop1.corp.nac.test.conf"]
        + [f"h2/{u}.conf" for u in ("alice", "bob", "carol", "eve")]
        + [f"h5/laptop{n}.corp.nac.test.conf" for n in (2, 3, 4, 5)]
        + ["h5/rogue.corp.nac.test.conf", "h5/cam1.iot.nac.test.conf"]
    )
    tls = (tmp_path / "hosts/h1/laptop1.corp.nac.test.conf").read_text()
    for line in ("ap_scan=0", "eapol_flags=0", 'identity="host/laptop1.corp.nac.test"', "eap=TLS",
                 'domain_match="radius.nac.test"', 'ca_cert="/lab/pki/nac-ca.crt"',
                 'client_cert="/lab/pki/laptop1.corp.nac.test.crt"'):
        assert line in tls
    peap = (tmp_path / "hosts/h2/alice.conf").read_text()
    for line in ('anonymous_identity="anonymous@nac.test"', 'phase2="auth=MSCHAPV2"', "eap=PEAP",
                 'password="TestuseraliceSecret0001"', 'domain_match="radius.nac.test"', "ap_scan=0"):
        assert line in peap
    # The critical VLAN's local EAP-Success comes with no method exchange; without this wpa_supplicant 2.10
    # calls it EAP-FAILURE, never reports CONNECTED and never restarts DHCP in VLAN 50 (S15).
    assert 'phase1="allow_canned_success=1"' in tls and 'phase1="allow_canned_success=1"' in peap
    tester = (tmp_path / "tester/laptop1.corp.nac.test.conf").read_text()
    assert "ctrl_interface" not in tester and "ap_scan" not in tester and "phase1" not in tester
    assert "eap=TLS" in tester


def test_rendered_freeradius_data(pol, tmp_path):
    render.write_all(pol, FIXTURE_SECRETS, tmp_path)
    clients = (tmp_path / "radius/clients.conf").read_text()
    for name, addr, secret in (("localhost", "127.0.0.1", "TestradiuslocalhostSecret0001"),
                               ("secops", "10.80.100.40", "TestradiussecopsSecret0001"),
                               ("sw1", "10.80.10.2", "Testradiussw1Secret0001")):
        block = clients.split(f"client {name} {{", 1)[1].split("}", 1)[0]
        assert f"ipaddr = {addr}" in block and f'secret = "{secret}"' in block
        assert "require_message_authenticator = yes" in block and "limit_proxy_state = yes" in block
    users = (tmp_path / "radius/users").read_text()
    assert 'bob\tCleartext-Password := "TestuserbobSecret0001"' in users
    assert 'Filter-Id = "CONTRACTOR"' in users and "Termination-Action = RADIUS-Request" in users
    macs = (tmp_path / "radius/authorized_macs").read_text()
    assert "\n02-00-00-00-00-33\n" in macs and 'Class = "mab:printer-lobby"' in macs
    nac = (tmp_path / "radius/policy.d/nac").read_text()
    assert "nac_mab {" in nac and "nac_cert_policy {" in nac
    assert r"/\.corp\.nac\.test$/" in nac and r"/\.iot\.nac\.test$/" in nac
    assert nac.index(r"\.corp\.") < nac.index(r"\.iot\.")
    assert nac.count("{") == nac.count("}")


# 4. A missing or malformed secret is a clear error naming the file.
@pytest.mark.parametrize("problem", ["missing", "short", "symbols", "long"])
def test_bad_secret_names_the_file(pol, tmp_path, problem):
    secrets_dir = tmp_path / "secrets"
    shutil.copytree(FIXTURE_SECRETS, secrets_dir)
    target = secrets_dir / "radius_sw1"
    if problem == "missing":
        target.unlink()
    else:
        target.write_text({"short": "abc123", "symbols": "Secret-with-dash-0001", "long": "a" * 65}[problem])
    with pytest.raises(ValueError, match="radius_sw1"):
        render.write_all(pol, secrets_dir, tmp_path / "out")


# 5. The rendered nacd.yaml loads and matches the policy.
def test_nacd_yaml_matches_policy(pol, tmp_path):
    render.write_all(pol, FIXTURE_SECRETS, tmp_path)
    cfg = yaml.safe_load((tmp_path / "sw1/nacd.yaml").read_text())
    assert cfg["nas"] == {"name": "sw1", "ip": "10.80.10.2", "identifier": "sw1.nac.test"}
    assert cfg["uplink"] == "eth24"
    assert cfg["vlans"] == {n: v["id"] for n, v in pol["vlans"].items()}
    assert cfg["acls"] == pol["acls"]
    assert cfg["timers"] == pol["switch"]["timers"]
    assert cfg["radius"]["servers"] == pol["radius"]["servers"]
    assert cfg["radius"]["secret"] == "Testradiussw1Secret0001"
    for key in ("timeout_s", "retries", "dead_tries", "deadtime_s", "probe_interval_s"):
        assert cfg["radius"][key] == pol["radius"][key]
    assert cfg["coa"] == {"port": 3799, "clients": [{"address": "10.80.100.40", "secret": "TestcoasecopsSecret0001"}]}
    assert sorted(cfg["ports"]) == ["eth1", "eth2", "eth3", "eth4", "eth5"]
    assert cfg["ports"]["eth3"] == {"nas_port": 3, "order": ["dot1x", "mab"], "access_vlan": 20, "guest_vlan": 30,
                                    "critical_vlan": 50, "auth_fail_vlan": None, "mab_format": "ietf"}
