"""The `nac` command line (PROJECT_SPEC.md 2.12.1).

Every subcommand imports its module inside its handler, so `nac --help` and the
early subcommands work before the later phases exist.
"""

from __future__ import annotations

import argparse
import sys

from nac import __version__


def _lint(args: argparse.Namespace) -> int:
    from nac import policy

    pol = policy.load(args.policy)
    errors = policy.lint(pol)
    for err in errors:
        print(f"error: {err}", file=sys.stderr)
    if errors:
        return 1
    print(f"ok: {policy.summary(pol)}")
    return 0


def _render(args: argparse.Namespace) -> int:
    from nac import policy, render

    pol = policy.load(args.policy)
    errors = policy.lint(pol)
    for err in errors:
        print(f"error: {err}", file=sys.stderr)
    if errors:
        return 1
    for path in render.write_all(pol, args.secrets, args.out):
        print(f"wrote {path}")
    return 0


def _selftest(args: argparse.Namespace) -> int:
    from nac import selftest

    return selftest.run(args)


def _nacd(args: argparse.Namespace) -> int:
    from nac.authn import daemon

    return daemon.run(args.config)


def _useridd(args: argparse.Namespace) -> int:
    from nac.secops import services

    return services.run_useridd(args)


def _mockpan(args: argparse.Namespace) -> int:
    from nac.secops import services

    return services.run_mockpan(args)


def _playbook(args: argparse.Namespace) -> int:
    from nac.secops import services

    return services.run_playbook(args)


def _coa(args: argparse.Namespace) -> int:
    from nac.secops import playbook

    return playbook.run_coa(args)


def _lab_scenarios(args: argparse.Namespace) -> int:
    from nac.labctl import runner

    return runner.run(args)


def _lab_session(args: argparse.Namespace) -> int:
    from nac.labctl import lab

    return lab.print_session(args.host)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nac", description="Network Access Control lab tools")
    p.add_argument("--version", action="version", version=f"nac {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    s = sub.add_parser("lint", help="lint the policy")
    s.add_argument("--policy", default="policy/nac.yaml")
    s.set_defaults(func=_lint)

    s = sub.add_parser("render", help="render FreeRADIUS data, nacd.yaml and supplicant configs")
    s.add_argument("--policy", default="policy/nac.yaml")
    s.add_argument("--secrets", default="build/secrets", help="directory with one file per secret")
    s.add_argument("-o", "--out", default="build", help="output directory")
    s.set_defaults(func=_render)

    s = sub.add_parser("radius-selftest", help="probe one RADIUS server with eapol_test, MAB and Status-Server")
    s.add_argument("--server", required=True, help="RADIUS server IP")
    s.add_argument("--secret-file", default="/lab/secrets/radius_secops")
    s.add_argument("--events", help="the server's event log, to read VLAN and Filter-Id back")
    s.add_argument("--only", choices=["blastradius"], help="run one case only")
    s.set_defaults(func=_selftest)

    s = sub.add_parser("nacd", help="run the switch authenticator")
    s.add_argument("--config", default="/lab/gen/nacd.yaml")
    s.set_defaults(func=_nacd)

    s = sub.add_parser("useridd", help="tail accounting lines, push User-ID")
    s.add_argument("--logs", nargs="+", default=["/lab/events/radius1.log", "/lab/events/radius2.log"])
    s.add_argument("--firewall", default="http://127.0.0.1:8081/api/")
    s.add_argument("--key-file", default="/lab/secrets/panos_api")
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(func=_useridd)

    s = sub.add_parser("mockpan", help="mock PAN-OS User-ID XML API")
    s.add_argument("--key-file", default="/lab/secrets/panos_api")
    s.add_argument("--port", type=int, default=8081)
    s.set_defaults(func=_mockpan)

    s = sub.add_parser("playbook", help="quarantine service")
    s.add_argument("--port", type=int, default=8082)
    s.add_argument("--useridd", default="http://127.0.0.1:8080")
    s.add_argument("--coa-port", type=int, default=3799)
    s.add_argument("--coa-secret-file", default="/lab/secrets/coa_secops")
    s.add_argument("--quarantine", default="/lab/live/quarantine")
    s.add_argument("--incidents", default="/lab/live/incidents")
    s.set_defaults(func=_playbook)

    s = sub.add_parser("coa", help="send one CoA or Disconnect request")
    s.add_argument("--nas", default="10.80.10.2", help="NAS IP")
    s.add_argument("--mac", help="Calling-Station-Id of the session")
    s.add_argument("--session-id", help="Acct-Session-Id of the session")
    s.add_argument("--port", type=int, default=3799)
    s.add_argument("--secret-file", default="/lab/secrets/coa_secops")
    what = s.add_mutually_exclusive_group(required=True)
    what.add_argument("--filter-id", metavar="NAME")
    what.add_argument("--command", choices=["reauthenticate", "bounce-host-port", "disable-host-port"])
    what.add_argument("--disconnect", action="store_true")
    s.set_defaults(func=_coa)

    lab = sub.add_parser("lab", help="drive the running lab")
    labsub = lab.add_subparsers(dest="labcmd", required=True, metavar="COMMAND")
    s = labsub.add_parser("scenarios", help="run lab scenarios")
    s.add_argument("--file", default="verify/scenarios.yaml")
    s.add_argument("--group", choices=["core", "slow", "all"], default="core")
    s.add_argument("--only", help="run one scenario id, e.g. S10")
    s.add_argument("--report", default="reports/scenarios.md")
    s.set_defaults(func=_lab_scenarios)
    s = labsub.add_parser("session", help="print a host's port session as JSON")
    s.add_argument("host", choices=["h1", "h2", "h3", "h4", "h5"])
    s.set_defaults(func=_lab_session)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
