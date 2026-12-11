"""The scenario runner against a fake lab (phase 11)."""

import re

import pytest
import yaml

from nac.labctl import lab as labmod
from nac.labctl import runner

START = 1_800_000_000.0


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeLab:
    """Just enough of nac.labctl.lab.Lab: state the steps read, and a record of what they did."""

    def __init__(self, clock):
        self.clock = clock
        self.ran = []
        self.sessions = {"h1": {"port": "eth1", "state": "authorized", "method": "dot1x", "vlan": 20, "acl": None}}
        self.ips = {"h1": "10.80.20.179"}
        self.reachable = {("h1", "http://10.80.100.20/")}
        self.maps = {"10.80.20.179": "nac\\laptop1$"}
        self.logs = {"radius1": ""}
        self.events = []
        self.servers = [{"name": "radius1", "alive": True}, {"name": "radius2", "alive": True}]
        self.posts = []
        self.on_wait = []  # callables run each time a step polls, to make things happen later

    def tick(self):
        for fn in self.on_wait:
            fn()

    def exec(self, node, cmd, timeout=60):
        self.ran.append((node, cmd))
        self.tick()
        curl = re.search(r"curl .* (\S+)$", cmd)
        if curl:
            url = curl.group(1).strip("'")
            return (0, "200") if (node, url) in self.reachable else (28, "000")
        if cmd.startswith("nac coa"):
            return 0, "CoA-ACK\n"
        return 0, ""

    def session(self, host):
        self.tick()
        return self.sessions.get(host)

    def host_ip(self, host):
        self.tick()
        return self.ips.get(host)

    def host_mac(self, host):
        return labmod.HOST_MAC[host]

    def mappings(self):
        self.tick()
        return dict(self.maps)

    def log(self, node):
        self.tick()
        return self.logs.get(node, "")

    def nacd_events(self):
        self.tick()
        return list(self.events)

    def nacd_servers(self):
        self.tick()
        return list(self.servers)

    def post(self, url, obj):
        self.posts.append((url, obj))
        return 200, {"coa": {"result": "CoA-ACK"}}

    def revoke(self, cn):
        self.ran.append(("local", f"revoke {cn}"))
        return 0, f"Revoked {cn}."


def make(steps, cleanup=None, setup=None, sid="S90", title="test"):
    sc = {"id": sid, "group": "core", "title": title, "steps": steps}
    if cleanup:
        sc["cleanup"] = cleanup
    if setup:
        sc["setup"] = setup
    return sc


def run_one(sc, lab=None, clock=None):
    clock = clock or Clock()
    lab = lab or FakeLab(clock)
    r = runner.Runner(lab, clock=clock, sleep=clock.sleep)
    runner.validate({"scenarios": [sc]})
    return r.run_scenario(sc), lab, clock


# 1


def test_the_real_scenario_file_loads_and_validates():
    scenarios = runner.load("verify/scenarios.yaml")
    assert len(scenarios) == 18
    assert len({s["id"] for s in scenarios}) == 18
    assert [s["id"] for s in scenarios if s["group"] == "core"] == [f"S{n:02d}" for n in range(1, 17)]
    assert [s["id"] for s in scenarios if s["group"] == "slow"] == ["S17", "S18"]
    used = {next(iter(step)) for s in scenarios for part in ("setup", "steps", "cleanup") for step in s.get(part, [])}
    assert used <= set(runner.STEPS)
    assert all(hasattr(runner.Runner, f"step_{name}") for name in runner.STEPS)


@pytest.mark.parametrize("bad, message", [
    ({"scenarios": [make([{"teleport": {"host": "h1"}}])]}, "unknown step"),
    ({"scenarios": [make([{"session": {"state": "authorized"}}])]}, "needs host"),
    ({"scenarios": [make([{"session": {"host": "h1", "colour": "red"}}])]}, "unknown argument colour"),
    ({"scenarios": [make([{"session": {"host": "h9"}}])]}, "unknown host h9"),
    ({"scenarios": [make([{"reach": {"from": "h1", "url": "http://x/", "expect": "maybe"}}])]}, "expect"),
    ({"scenarios": [make([{"sh": {"node": "h1", "cmd": "true"}, "sleep": {"seconds": 1}}])]}, "one key"),
    ({"scenarios": [make([]), make([])]}, "no steps"),
    ({"scenarios": [make([{"sleep": {"seconds": 1}}]), make([{"sleep": {"seconds": 1}}])]}, "duplicate id S90"),
    ({"scenarios": [dict(make([{"sleep": {"seconds": 1}}]), group="fast")]}, "group"),
    ({"scenarios": [make([{"mapping": {"host": "h1"}}])]}, "needs user"),
    ({"scenarios": [make([{"radius": {"node": "radius1", "state": "sideways"}}])]}, "state"),
    ({}, "scenarios"),
])
def test_bad_scenario_files_are_refused(bad, message):
    with pytest.raises(ValueError, match=message):
        runner.validate(bad)


# 2


def test_a_passing_scenario():
    result, lab, _ = run_one(make([
        {"session": {"host": "h1", "state": "authorized", "method": "dot1x", "vlan": 20, "acl": None, "within": 20}},
        {"ip": {"host": "h1", "subnet": "10.80.20.0/24"}},
        {"reach": {"from": "h1", "url": "http://10.80.100.20/", "expect": "ok"}},
        {"reach": {"from": "h1", "url": "http://10.80.100.30/", "expect": "blocked"}},
        {"mapping": {"host": "h1", "user": "nac\\laptop1$"}},
        {"coa": {"host": "h1", "args": "--command reauthenticate"}},
        {"alert": {"host": "h1", "reason": "lab: C2 beacon"}},
    ]))
    assert result.ok, result.detail
    assert ("secops", "nac coa --mac 02:00:00:00:00:11 --command reauthenticate") in lab.ran
    assert lab.posts == [(labmod.PLAYBOOK + "/alert", {"ip": "10.80.20.179", "reason": "lab: C2 beacon"})]


def test_a_failing_scenario_still_runs_cleanup_and_says_why():
    result, lab, _ = run_one(make(
        [{"reach": {"from": "h1", "url": "http://10.80.100.20/", "expect": "blocked"}},
         {"sh": {"node": "h1", "cmd": "never runs"}}],
        cleanup=[{"supplicant": {"host": "h2", "conf": "alice"}}]))
    assert not result.ok
    assert "step 1 reach" in result.detail and "expected blocked" in result.detail
    assert ("h1", "never runs") not in lab.ran
    assert ("h2", "/lab/bin/supplicant.sh alice") in lab.ran


def test_session_within_turns_timing_into_a_check():
    clock = Clock()
    lab = FakeLab(clock)
    lab.sessions["h3"] = {"port": "eth3", "state": "connecting"}
    lab.on_wait.append(lambda: clock.now - START >= 25 and lab.sessions["h3"].update(state="authorized"))
    result, _, _ = run_one(make([{"session": {"host": "h3", "state": "authorized", "within": 20}}]), lab, clock)
    assert not result.ok and "more than within 20" in result.detail
    result, _, _ = run_one(make([{"session": {"host": "h3", "state": "authorized", "within": 30}}]), lab, clock)
    assert result.ok


def test_a_step_that_times_out_shows_the_last_state():
    result, _, _ = run_one(make([{"session": {"host": "h1", "acl": "QUARANTINE", "timeout": 5}}]))
    assert not result.ok and "QUARANTINE" in result.detail and "'acl': None" in result.detail


def test_setup_failure_skips_the_steps_but_not_cleanup():
    result, lab, _ = run_one(make(
        [{"sh": {"node": "h1", "cmd": "the step"}}],
        setup=[{"ip": {"host": "h2", "subnet": "10.80.20.0/24", "timeout": 3}}],
        cleanup=[{"sh": {"node": "h1", "cmd": "the cleanup"}}]))
    assert not result.ok and "setup step 1 ip" in result.detail
    assert ("h1", "the step") not in lab.ran and ("h1", "the cleanup") in lab.ran


def test_a_cleanup_failure_fails_the_scenario():
    result, _, _ = run_one(make([{"sleep": {"seconds": 1}}],
                                cleanup=[{"sh": {"node": "h1", "cmd": "x", "contains": "nope"}}]))
    assert not result.ok and "cleanup step 1 sh" in result.detail


def test_radius_and_event_and_server_steps():
    clock = Clock()
    lab = FakeLab(clock)
    lab.events = [{"ts": START - 50, "port": "eth1", "event": "violation"}]

    def later():
        if clock.now - START >= 3 and not any(e["ts"] >= START for e in lab.events):
            lab.events.append({"ts": clock.now, "port": "eth1", "event": "violation"})
            lab.servers[0]["alive"] = False

    lab.on_wait.append(later)
    result, _, _ = run_one(make([
        {"radius": {"node": "radius1", "state": "down"}},
        {"event": {"host": "h1", "event": "violation"}},
        {"server": {"name": "radius1", "alive": False}},
        {"radius": {"node": "radius1", "state": "up"}},
    ]), lab, clock)
    assert result.ok, result.detail
    assert ("radius1", "/lab/bin/radius-ctl.sh stop") in lab.ran and ("radius1", "/lab/bin/radius-ctl.sh start") in lab.ran


def test_no_ip_fails_when_an_address_appears():
    result, _, _ = run_one(make([{"no_ip": {"host": "h1", "wait": 2}}]))
    assert not result.ok and "10.80.20.179" in result.detail
    result, _, _ = run_one(make([{"no_ip": {"host": "h5", "wait": 2}}]))
    assert result.ok


def test_mapping_null_means_no_mapping():
    clock = Clock()
    lab = FakeLab(clock)
    lab.on_wait.append(lambda: clock.now - START >= 4 and lab.maps.pop("10.80.20.179", None))
    result, _, _ = run_one(make([{"mapping": {"host": "h1", "user": None}}]), lab, clock)
    assert result.ok, result.detail


def test_run_writes_the_report_and_counts(tmp_path, capsys):
    clock = Clock()
    lab = FakeLab(clock)
    scenarios = [make([{"sleep": {"seconds": 2}}], sid="S90", title="passes"),
                 make([{"reach": {"from": "h1", "url": "http://10.80.100.20/", "expect": "blocked"}}],
                      sid="S91", title="fails | with a pipe")]
    report = tmp_path / "reports" / "scenarios.md"
    rc = runner.run_all(scenarios, lab, report, "core", clock=clock, sleep=clock.sleep)
    out = capsys.readouterr().out
    assert rc == 1 and "1/2 passed" in out and "FAIL  S91" in out
    text = report.read_text()
    assert "1/2 passed" in text and "| S90 | passes | PASS |" in text
    assert r"fails \| with a pipe" in text and "| FAIL |" in text and "expected blocked" in text
    assert "—" not in text and "–" not in text


def test_selecting_scenarios():
    scenarios = runner.load("verify/scenarios.yaml")
    assert len(runner.select(scenarios, "core", None)) == 16
    assert [s["id"] for s in runner.select(scenarios, "slow", None)] == ["S17", "S18"]
    assert len(runner.select(scenarios, "all", None)) == 18
    assert [s["id"] for s in runner.select(scenarios, "core", "S17")] == ["S17"]
    with pytest.raises(ValueError):
        runner.select(scenarios, "core", "S99")


# 3


def test_a_log_step_ignores_lines_from_before_the_scenario():
    clock = Clock()
    lab = FakeLab(clock)
    old = f"auth|Access-Reject|anonymous@nac.test|02-00-00-00-00-22|10.80.10.2|eth2|PEAP||||{int(START) - 1}\n"
    lab.logs["radius1"] = old
    step = {"log": {"node": "radius1", "contains": "auth|Access-Reject|anonymous@nac.test", "timeout": 5}}
    result, _, _ = run_one(make([step]), lab, clock)
    assert not result.ok and "no line" in result.detail

    clock = Clock()
    lab = FakeLab(clock)
    lab.logs["radius1"] = old
    lab.on_wait.append(lambda: clock.now - START >= 2 and not lab.logs["radius1"].endswith(f"{int(clock.now)}\n")
                       and lab.logs.update(radius1=old + old.replace(str(int(START) - 1), str(int(clock.now)))))
    result, _, _ = run_one(make([step]), lab, clock)
    assert result.ok, result.detail


def test_the_scenario_file_is_the_one_in_the_spec():
    spec = open("PROJECT_SPEC.md").read()
    block = spec.split("**`verify/scenarios.yaml`**\n\n```yaml\n", 1)[1].split("```", 1)[0]
    assert yaml.safe_load(block) == yaml.safe_load(open("verify/scenarios.yaml"))
