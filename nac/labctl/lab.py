"""The running lab, seen from the laptop or the CI runner (PROJECT_SPEC.md phase 11).

`docker exec` into nodes and HTTP to the management IPs. The scenario runner only talks to the
lab through a `Lab`, so its tests use a fake one.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import time
from collections.abc import Callable
from typing import Any

from nac.secops.services import http_json

PREFIX = "clab-nac-"
HOSTS = ("h1", "h2", "h3", "h4", "h5")
HOST_PORT = {h: f"eth{h[1]}" for h in HOSTS}
HOST_MAC = {h: f"02:00:00:00:00:{h[1]}{h[1]}" for h in HOSTS}  # LAB_MAC in lab/nac.clab.yml
NODES = ("sw1", "core", "dcsw", "radius1", "radius2", "srv", "secops", "inet", *HOSTS)
MGMT = {"sw1": "172.20.25.11", "secops": "172.20.25.24"}
SW1_API = f"http://{MGMT['sw1']}:9200"
USERIDD = f"http://{MGMT['secops']}:8080"
MOCKPAN = f"http://{MGMT['secops']}:8081"
PLAYBOOK = f"http://{MGMT['secops']}:8082"
RADIUS_LOG = "/var/log/freeradius/nac/{node}.log"


def wait(fn: Callable[[], Any], timeout: float, *, poll: float = 1.0, clock: Callable[[], float] = time.monotonic,
         sleep: Callable[[float], object] = time.sleep) -> Any:
    """Call fn until it returns something truthy (returned) or timeout seconds pass (None). Always tries once."""
    deadline = clock() + timeout
    while True:
        value = fn()
        if value:
            return value
        if clock() >= deadline:
            return None
        sleep(min(poll, max(deadline - clock(), 0)))


class Lab:
    def exec(self, node: str, cmd: str, timeout: float = 60) -> tuple[int, str]:
        """Run `sh -c cmd` in a node: (exit code, stdout and stderr)."""
        if node not in NODES:
            raise ValueError(f"unknown node {node}")
        try:
            p = subprocess.run(["docker", "exec", PREFIX + node, "sh", "-c", cmd],  # noqa: S603, S607
                               capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {timeout} s"
        return p.returncode, p.stdout + p.stderr

    def get(self, url: str) -> Any:
        status, body = http_json("GET", url)
        if status != 200:
            raise OSError(f"GET {url}: HTTP {status}")
        return body

    def post(self, url: str, obj: object) -> tuple[int, Any]:
        return http_json("POST", url, obj, timeout=30)

    def session(self, host: str) -> dict | None:
        port = HOST_PORT[host]
        return next((s for s in self.get(f"{SW1_API}/sessions") if s.get("port") == port), None)

    def nacd_events(self) -> list[dict]:
        return self.get(f"{SW1_API}/events")

    def nacd_servers(self) -> list[dict]:
        return self.get(f"{SW1_API}/servers")

    def mappings(self) -> dict[str, str]:
        return self.get(f"{MOCKPAN}/mappings")

    def host_ip(self, host: str) -> str | None:
        rc, out = self.exec(host, "ip -4 -o addr show dev eth1")
        for word in out.split() if rc == 0 else []:
            if "/" in word:
                try:
                    return str(ipaddress.IPv4Interface(word).ip)
                except ValueError:
                    continue
        return None

    def host_mac(self, host: str) -> str:
        return HOST_MAC[host]

    def log(self, node: str) -> str:
        rc, out = self.exec(node, f"cat {RADIUS_LOG.format(node=node)}")
        return out if rc == 0 else ""

    def revoke(self, cn: str) -> tuple[int, str]:
        p = subprocess.run(["bash", "scripts/revoke.sh", cn], capture_output=True, text=True)  # noqa: S603, S607
        return p.returncode, p.stdout + p.stderr


def print_session(host: str) -> int:
    """`nac lab session HOST`."""
    session = Lab().session(host)
    print(json.dumps(session, indent=2))
    return 0 if session else 1
