"""Lab scenarios (PROJECT_SPEC.md 2.12.8, phase 11): load and validate verify/scenarios.yaml, run
setup, steps and then always cleanup for each scenario, and write a Markdown report.
"""

from __future__ import annotations

import argparse
import ipaddress
import math
import shlex
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from nac.labctl import lab as labmod

# step: (required arguments, optional arguments)
STEPS: dict[str, tuple[set[str], set[str]]] = {
    "sh": ({"node", "cmd"}, {"rc", "contains", "timeout"}),
    "supplicant": ({"host", "conf"}, set()),
    "session": ({"host"}, {"state", "method", "vlan", "acl", "timeout", "within"}),
    "ip": ({"host", "subnet"}, {"timeout"}),
    "no_ip": ({"host"}, {"wait"}),
    "reach": ({"from", "url", "expect"}, set()),
    "alert": ({"host"}, {"code", "reason"}),
    "release": ({"host"}, {"code"}),
    "coa": ({"host", "args"}, {"expect"}),
    "mapping": ({"user"}, {"host", "ip", "timeout"}),
    "radius": ({"node", "state"}, set()),
    "revoke": ({"cn"}, set()),
    "server": ({"name", "alive"}, {"timeout"}),
    "event": ({"host", "event"}, {"timeout", "since"}),
    "log": ({"node", "contains"}, {"timeout"}),
    "sleep": ({"seconds"}, set()),
    "mark": ({"name"}, set()),
}
PARTS = ("setup", "steps", "cleanup")
RADIUS_STATES = {"down": "stop", "stop": "stop", "up": "start", "start": "start"}
SESSION_KEYS = ("state", "method", "vlan", "acl")
DEFAULT_TIMEOUT = 30
POLL = 1.0


class StepFailed(Exception):
    pass


@dataclass
class Result:
    id: str
    title: str
    ok: bool
    seconds: float
    detail: str = ""


# Loading.


def _check_step(where: str, step: object) -> None:
    if not isinstance(step, dict) or len(step) != 1:
        raise ValueError(f"{where}: a step is a map with one key")
    (name, args), = step.items()
    if name not in STEPS:
        raise ValueError(f"{where}: unknown step {name!r}")
    if not isinstance(args, dict):
        raise ValueError(f"{where} {name}: arguments must be a map")
    required, optional = STEPS[name]
    for key in sorted(required - args.keys()):
        raise ValueError(f"{where} {name}: needs {key}")
    for key in sorted(args.keys() - required - optional):
        raise ValueError(f"{where} {name}: unknown argument {key}")
    _check_values(where, name, args)


def _check_values(where: str, name: str, args: dict) -> None:
    for key in ("host", "from"):
        if key in args and args[key] not in labmod.HOSTS:
            raise ValueError(f"{where} {name}: unknown host {args[key]}")
    if "node" in args and args["node"] not in labmod.NODES:
        raise ValueError(f"{where} {name}: unknown node {args['node']}")
    if name == "reach" and args["expect"] not in ("ok", "blocked"):
        raise ValueError(f"{where} reach: expect must be ok or blocked")
    if name == "radius" and args["state"] not in RADIUS_STATES:
        raise ValueError(f"{where} radius: state must be one of {', '.join(RADIUS_STATES)}")
    if name == "mapping" and ("host" in args) == ("ip" in args):
        raise ValueError(f"{where} mapping: give host or ip")


def _check_scenario(sc: object) -> str:
    if not isinstance(sc, dict) or not isinstance(sc.get("id"), str) or not isinstance(sc.get("title"), str):
        raise ValueError(f"every scenario needs an id and a title: {sc!r}")
    sid = sc["id"]
    if sc.get("group") not in ("core", "slow"):
        raise ValueError(f"{sid}: group must be core or slow")
    unknown = sc.keys() - {"id", "group", "title", *PARTS}
    if unknown:
        raise ValueError(f"{sid}: unknown keys {sorted(unknown)}")
    if not sc.get("steps"):
        raise ValueError(f"{sid}: no steps")
    for part in PARTS:
        steps = sc.get(part, [])
        if not isinstance(steps, list):
            raise ValueError(f"{sid} {part}: must be a list")
        for n, step in enumerate(steps, 1):
            _check_step(f"{sid} {part} step {n}", step)
    return sid


def validate(doc: object) -> list[dict]:
    if not isinstance(doc, dict) or not isinstance(doc.get("scenarios"), list):
        raise ValueError("the file needs a scenarios list")
    seen: set[str] = set()
    for sc in doc["scenarios"]:
        sid = _check_scenario(sc)
        if sid in seen:
            raise ValueError(f"duplicate id {sid}")
        seen.add(sid)
    return doc["scenarios"]


def load(path: str | Path) -> list[dict]:
    with open(path) as fh:
        return validate(yaml.safe_load(fh))


def select(scenarios: list[dict], group: str, only: str | None) -> list[dict]:
    if only:
        picked = [s for s in scenarios if s["id"] == only]
        if not picked:
            raise ValueError(f"no scenario {only}")
        return picked
    return [s for s in scenarios if group == "all" or s["group"] == group]


# Running.


def _epoch(line: str) -> int | None:
    last = line.rsplit("|", 1)[-1].strip()
    return int(last) if last.isdigit() else None


class Runner:
    def __init__(self, lab: Any, *, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], object] = time.sleep):
        self.lab = lab
        self.clock = clock
        self.sleep = sleep
        self.start = clock()
        self.marks: dict[str, float] = {}

    def wait(self, fn: Callable[[], Any], timeout: float) -> Any:
        return labmod.wait(fn, timeout, poll=POLL, clock=self.clock, sleep=self.sleep)

    def run_scenario(self, sc: dict) -> Result:
        self.start = self.clock()
        self.marks = {}
        failures: list[str] = []
        for part in PARTS:
            if part == "steps" and failures:
                continue  # setup failed: skip the steps, still clean up
            for n, step in enumerate(sc.get(part, []), 1):
                (name, args), = step.items()
                where = f"{'' if part == 'steps' else part + ' '}step {n} {name}"
                try:
                    getattr(self, f"step_{name}")(args)
                except StepFailed as exc:
                    failures.append(f"{where}: {exc}")
                    break
                except (OSError, ValueError) as exc:
                    failures.append(f"{where}: {type(exc).__name__}: {exc}")
                    break
        return Result(sc["id"], sc["title"], not failures, round(self.clock() - self.start, 1), "; ".join(failures))

    # Steps (2.12.8).

    def step_sh(self, a: dict) -> None:
        rc, out = self.lab.exec(a["node"], a["cmd"], timeout=a.get("timeout", 60))
        if rc != a.get("rc", 0):
            raise StepFailed(f"exit {rc}, expected {a.get('rc', 0)}: {out.strip()[-300:]}")
        if "contains" in a and a["contains"] not in out:
            raise StepFailed(f"output lacks {a['contains']!r}: {out.strip()[-300:]}")

    def step_supplicant(self, a: dict) -> None:
        rc, out = self.lab.exec(a["host"], f"/lab/bin/supplicant.sh {shlex.quote(str(a['conf']))}")
        if rc != 0:
            raise StepFailed(f"supplicant.sh {a['conf']} exit {rc}: {out.strip()[-300:]}")

    def step_session(self, a: dict) -> None:
        want = {k: a[k] for k in SESSION_KEYS if k in a}
        timeout = max(a.get("timeout", 40), a.get("within", 0))
        last: dict = {}

        def matches() -> bool:
            nonlocal last
            last = self.lab.session(a["host"]) or {}
            return all(last.get(k) == v for k, v in want.items())

        began = self.clock()
        if not self.wait(matches, timeout):
            seen = {k: last.get(k) for k in SESSION_KEYS}
            raise StepFailed(f"{a['host']} never matched {want} in {timeout} s; last {seen}")
        took = self.clock() - began
        if "within" in a and took > a["within"]:
            raise StepFailed(f"{a['host']} matched {want} after {took:.1f} s, more than within {a['within']}")

    def step_ip(self, a: dict) -> None:
        net = ipaddress.IPv4Network(a["subnet"])
        last: list[str | None] = [None]

        def has() -> bool:
            last[0] = self.lab.host_ip(a["host"])
            return last[0] is not None and ipaddress.IPv4Address(last[0]) in net

        if not self.wait(has, a.get("timeout", DEFAULT_TIMEOUT)):
            raise StepFailed(f"{a['host']} has {last[0] or 'no address'}, not one in {net}")

    def step_no_ip(self, a: dict) -> None:
        ip = self.wait(lambda: self.lab.host_ip(a["host"]), a.get("wait", 10))
        if ip:
            raise StepFailed(f"{a['host']} got {ip}")

    def step_reach(self, a: dict) -> None:
        cmd = f"curl -s -o /dev/null -w '%{{http_code}}' -m 3 {shlex.quote(a['url'])}"
        _, out = self.lab.exec(a["from"], cmd, timeout=15)
        code = out.strip()[-3:]
        got = "ok" if code == "200" else "blocked"
        if got != a["expect"]:
            raise StepFailed(f"{a['from']} -> {a['url']}: HTTP {code or 'none'}, expected {a['expect']}")

    def _need_ip(self, host: str) -> str:
        ip = self.lab.host_ip(host)
        if not ip:
            raise StepFailed(f"{host} has no address")
        return ip

    def _post(self, path: str, body: dict, code: int) -> None:
        status, answer = self.lab.post(labmod.PLAYBOOK + path, body)
        if status != code:
            raise StepFailed(f"{path} answered {status}, expected {code}: {str(answer)[:300]}")

    def step_alert(self, a: dict) -> None:
        body = {"ip": self._need_ip(a["host"]), "reason": a.get("reason", "lab scenario")}
        self._post("/alert", body, a.get("code", 200))

    def step_release(self, a: dict) -> None:
        self._post("/release", {"mac": self.lab.host_mac(a["host"])}, a.get("code", 200))

    def step_coa(self, a: dict) -> None:
        args = " ".join(shlex.quote(x) for x in shlex.split(str(a["args"])))
        rc, out = self.lab.exec("secops", f"nac coa --mac {self.lab.host_mac(a['host'])} {args}")
        expect = a.get("expect", "CoA-ACK")
        if expect not in out:
            raise StepFailed(f"nac coa {args}: {out.strip()[-300:] or f'exit {rc}'}, expected {expect}")

    def step_mapping(self, a: dict) -> None:
        user = a["user"]
        ip = a.get("ip") or self.lab.host_ip(a["host"])
        if ip is None:
            if user is None:
                return
            raise StepFailed(f"{a['host']} has no address to map")
        last: list[str | None] = [None]

        def mapped() -> bool:
            last[0] = self.lab.mappings().get(ip)
            return last[0] == user

        if not self.wait(mapped, a.get("timeout", DEFAULT_TIMEOUT)):
            raise StepFailed(f"{ip} maps to {last[0]!r}, expected {user!r}")

    def step_radius(self, a: dict) -> None:
        action = RADIUS_STATES[a["state"]]
        rc, out = self.lab.exec(a["node"], f"/lab/bin/radius-ctl.sh {action}", timeout=90)
        if rc != 0:
            raise StepFailed(f"radius-ctl.sh {action} exit {rc}: {out.strip()[-300:]}")

    def step_revoke(self, a: dict) -> None:
        rc, out = self.lab.revoke(a["cn"])
        if rc != 0:
            raise StepFailed(f"revoke.sh {a['cn']} exit {rc}: {out.strip()[-300:]}")

    def step_server(self, a: dict) -> None:
        last: list[dict | None] = [None]

        def state() -> bool:
            last[0] = next((s for s in self.lab.nacd_servers() if s.get("name") == a["name"]), None)
            return last[0] is not None and last[0].get("alive") == a["alive"]

        if not self.wait(state, a.get("timeout", DEFAULT_TIMEOUT)):
            raise StepFailed(f"{a['name']} is {last[0]}, expected alive={a['alive']}")

    def step_event(self, a: dict) -> None:
        port = labmod.HOST_PORT[a["host"]]
        since = self.marks[a["since"]] if "since" in a else self.start

        def logged() -> bool:
            return any(e.get("port") == port and e.get("event") == a["event"] and e.get("ts", 0) >= since
                       for e in self.lab.nacd_events())

        if not self.wait(logged, a.get("timeout", DEFAULT_TIMEOUT)):
            raise StepFailed(f"no {a['event']} event on {port} since the scenario started")

    def step_log(self, a: dict) -> None:
        since = math.floor(self.start)

        def found() -> bool:
            return any(a["contains"] in line and (_epoch(line) or 0) >= since
                       for line in self.lab.log(a["node"]).splitlines())

        if not self.wait(found, a.get("timeout", DEFAULT_TIMEOUT)):
            raise StepFailed(f"no line with {a['contains']!r} in {a['node']}'s log since the scenario started")

    def step_sleep(self, a: dict) -> None:
        self.sleep(float(a["seconds"]))

    def step_mark(self, a: dict) -> None:
        self.marks[a["name"]] = self.clock()


# Report.


def _cell(text: str) -> str:
    return text.replace("|", r"\|").replace("\n", " ")


def write_report(path: Path, results: list[Result], group: str, started: float, seconds: float) -> None:
    passed = sum(r.ok for r in results)
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(started))
    lines = ["# Lab scenarios", "",
             f"Run {when}, group {group}: {passed}/{len(results)} passed in {seconds:.0f} s.", "",
             "| ID | Title | Result | Seconds | Detail |", "|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r.id} | {_cell(r.title)} | {'PASS' if r.ok else 'FAIL'} | {r.seconds:.1f} | "
                     f"{_cell(r.detail)} |")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")


def run_all(scenarios: list[dict], lab: Any, report: str | Path, group: str, *,
            clock: Callable[[], float] = time.time, sleep: Callable[[float], object] = time.sleep) -> int:
    runner = Runner(lab, clock=clock, sleep=sleep)
    started = clock()
    results = []
    for sc in scenarios:
        print(f"....  {sc['id']}  {sc['title']}", flush=True)
        r = runner.run_scenario(sc)
        results.append(r)
        print(f"{'PASS' if r.ok else 'FAIL'}  {r.id}  {r.seconds:.1f} s", flush=True)
        if not r.ok:
            print(f"      {r.detail}", flush=True)
    write_report(Path(report), results, group, started, clock() - started)
    passed = sum(r.ok for r in results)
    print(f"{passed}/{len(results)} passed, report in {report}")
    return 0 if passed == len(results) else 1


def run(args: argparse.Namespace) -> int:
    """`nac lab scenarios`."""
    scenarios = select(load(args.file), args.group, args.only)
    lab = labmod.Lab()
    try:
        lab.get(f"{labmod.SW1_API}/sessions")
    except OSError as exc:
        print(f"error: the lab isn't answering ({exc}); deploy it with `make up`", file=sys.stderr)
        return 1
    return run_all(scenarios, lab, args.report, args.only or args.group)
