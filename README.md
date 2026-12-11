# Network Access Control Lab

[![ci](https://github.com/hanksqt/Network-Access-Control/actions/workflows/ci.yml/badge.svg)](https://github.com/hanksqt/Network-Access-Control/actions/workflows/ci.yml)

Port-based network access control built from open source parts and run end to end in Containerlab.
A Linux access switch runs an 802.1X and MAB authenticator written in Python (nacd). It relays EAP to
two FreeRADIUS 3.2.5 servers whose policy is rendered from one YAML file, puts each device in the VLAN
and port ACL that RADIUS returns, and accepts Change of Authorization. A secops node turns RADIUS
accounting into PAN-OS User-ID mappings and runs a quarantine playbook an alert can trigger. All 13
nodes deploy on a GitHub runner on every push and 16 scenarios check the result.

## Why

Anything plugged into an office wall jack lands on the corporate network unless the switch port asks
who it is first. NAC answers that per port: who is this (certificate, password, or MAC for printers),
which VLAN it goes to, what it may reach, and what happens when something breaks, like a revoked
certificate or RADIUS being down. After admission, the security team needs two more things: which user
is behind an IP, and a way to pull a compromised host off the network without walking to the switch.
In real networks Cisco ISE and Aruba ClearPass do this job; this lab builds the same moving parts so
each one can be read, broken and tested.

## Topology

```
+---------------------+ +---------------------+ +---------------------+ +---------------------+
| radius1             | | radius2             | | srv                 | | secops 10.80.100.40 |
| 10.80.100.11        | | 10.80.100.12        | | 10.80.100.20 app    | | useridd, mockpan    |
| FreeRADIUS 3.2.5    | | FreeRADIUS 3.2.5    | | 10.80.100.30 portal | | playbook, selftest  |
+----------+----------+ +----------+----------+ +----------+----------+ +----------+----------+
      eth1 |                  eth1 |                  eth1 |                  eth1 |
           |                       |                       |                       |
      eth2 |                  eth3 |                  eth4 |                  eth5 |
    +------+-----------------------+-----------------------+-----------------------+-------+
    | dcsw  data-center switch: plain Linux bridge, server LAN 10.80.100.0/24, no NAC      |
    +------------------------------------------+-------------------------------------------+
                                          eth1 |
                                               |
                                          eth2 |
            +----------------------------------+---------------------+      +-----------------+
            | core  router-on-a-stick, DHCP + DNS (dnsmasq),         |      | inet            |
            |       inter-VLAN policy (nftables)                     |      | 203.0.113.10/24 |
            | eth1.V = 10.80.V.1/24 for V = 10 20 30 40 50 99        | eth3 | web on :80      |
            | eth2 10.80.100.1/24    eth3 203.0.113.1/24             |------| (the internet)  |
            +----------------------------------+---------------------+ eth1 +-----------------+
                                          eth1 |
                                               | 802.1Q trunk, VLANs 10 20 30 40 50 99 tagged
                                         eth24 |
  +--------------------------------------------+-----------------------------------------------+
  | sw1  access switch: VLAN-aware bridge br0 (vlan_filtering 1, vlan_default_pvid 0)          |
  |      mgmt10 = VLAN 10 SVI 10.80.10.2 (NAS IP)    nacd: 802.1X, MAB, CoA on :3799           |
  |      every access port: netdev ingress chain (EAPOL always; authorized MAC + ACL)          |
  +---------+------------------+------------------+------------------+------------------+------+
       eth1 |             eth2 |             eth3 |             eth4 |             eth5 |
            |                  |                  |                  |                  |
       eth1 |             eth1 |             eth1 |             eth1 |             eth1 |
  +---------+------+ +---------+------+ +---------+------+ +---------+------+ +---------+--------+
  | h1 laptop      | | h2 user        | | h3 printer     | | h4 unknown     | | h5 bad laptop    |
  | EAP-TLS        | | PEAP alice     | | no supplicant  | | no supplicant  | | revoked/expired  |
  | laptop1 cert   | | (bob, carol)   | | MAB allowed    | | MAB rejected   | | wrong EKU, rogue |
  | -> CORP 20     | | -> CORP 20     | | -> IOT 40      | | -> GUEST 30    | | -> held          |
  +----------------+ +----------------+ +----------------+ +----------------+ +------------------+
```

Every node also has eth0 on the management network 172.20.25.0/24. Endpoints firewall it so it
can't be used to walk around the NAC.

| VLAN | Name | Subnet | Gets there by | May reach |
|---|---|---|---|---|
| 10 | MGMT | 10.80.10.0/24 | sw1 SVI only | RADIUS servers on 1812/1813; CoA in from secops on 3799 |
| 20 | CORP | 10.80.20.0/24 | 802.1X success | Everything (contractors are limited by a port ACL) |
| 30 | GUEST | 10.80.30.0/24 | MAB rejected | The internet (203.0.113.0/24) only |
| 40 | IOT | 10.80.40.0/24 | MAB allowlist or an `.iot.nac.test` certificate | Print server 10.80.100.20:9100 only |
| 50 | CRITICAL | 10.80.50.0/24 | Every RADIUS server dead | App 10.80.100.20:80 and :9100 only |
| 99 | QUARANTINE | 10.80.99.0/24 | Not used by default (quarantine is an ACL) | Remediation portal only |

| Identity | Method | VLAN | Filter-Id | Class |
|---|---|---|---|---|
| Certificate CN `*.corp.nac.test` | EAP-TLS | 20 | | cert:corp-device |
| Certificate CN `*.iot.nac.test` | EAP-TLS | 40 | IOT | cert:iot-device |
| alice | PEAP | 20 | | group:employees |
| bob | PEAP | 20 | CONTRACTOR | group:contractors |
| carol | PEAP | 20 | | group:employees, Session-Timeout 60 |
| 02-00-00-00-00-33 | MAB | 40 | IOT | mab:printer-lobby |
| Unknown MAC | MAB | reject, switch puts it in GUEST 30 | | |
| MAC on the quarantine list | any | unchanged | QUARANTINE | unchanged |

## How it works

**nacd** ([2.8](PROJECT_SPEC.md#28-the-port-state-machine)) runs one state machine per port: down,
connecting, authenticating, authorized, held. It speaks EAPOL to the endpoint over an AF_PACKET socket
and RADIUS to the servers, tries 802.1X first and MAB after the 802.1X timeout, lets 802.1X take over a
MAB session, and falls back to the guest VLAN or, with every server dead, the critical VLAN. The state
machine is pure Python that takes events and returns actions, so its 62 unit tests (398 in the repo)
need no lab. Enforcement has two layers: bridge VLAN membership puts the port in the right VLAN, and a netdev
ingress chain per port drops everything except EAPOL until a MAC is authorized, then jumps to the
session's ACL. DHCP snooping learns the IP for accounting.

**FreeRADIUS policy** ([2.9](PROJECT_SPEC.md#29-radius-policy-and-attributes)) is rendered from
`policy/nac.yaml` by `nac render` into clients, users, the MAB allowlist and an unlang policy, with
golden files in `tests/golden`. EAP-TLS checks the CRL, PEAP returns the inner user name so
accounting shows `alice` and not `anonymous@nac.test`, and every request and reply carries
Message-Authenticator first (BlastRADIUS).

**CoA quarantine** ([2.7 H](PROJECT_SPEC.md#27-authentication-flows-step-by-step)): an alert posts an
IP to the playbook, which asks useridd for the RADIUS session behind it, adds the MAC to a quarantine
list FreeRADIUS checks on every Accept, and sends a CoA with Filter-Id QUARANTINE to the switch. The
host keeps its IP but can only reach DHCP, DNS and the portal. Because the list is checked on every
Accept, reauthenticating doesn't undo it. Release removes the MAC and sends a CoA reauthenticate.

**User-ID** ([2.7 I](PROJECT_SPEC.md#27-authentication-flows-step-by-step)): useridd tails both
servers' accounting logs, keeps sessions by Acct-Session-Id, and posts PAN-OS `uid-message` XML
(login, logout, logout then login on an IP change) to a mock firewall. MAB devices are never mapped,
and Accounting-On from the switch logs out everything it had.

## Quick start

Needs Linux or WSL2 with Docker, Containerlab 0.83.0, Python 3.12, openssl and nft.
`make help` lists every target.

```bash
make preflight   # kernel modules and an nftables netdev check (uses sudo)
make images      # naclab/node and naclab/radius, both ubuntu:24.04
make up          # PKI, secrets, rendered config, deploy 13 nodes (sudo for containerlab)
make smoke
make scenarios
```

If you're in the `clab_admins` group, `make up SUDO=` skips sudo. Output from a real run (the
scenario runner also prints each title before its result; those lines are left out here):

```
bash scripts/wait_lab.sh 240
PASS
bash scripts/smoke.sh
PASS  eth1 authorized dot1x 20
PASS  eth2 authorized dot1x 20
PASS  eth3 authorized mab 40 IOT
PASS  eth4 authorized guest 30
PASS  eth5 not authorized (held)
PASS  h1 has 10.80.20.179/24
PASS  h1 gets HTTP 200 from 10.80.100.20
PASS  both RADIUS servers alive
PASS
.venv/bin/nac lab scenarios --group core
PASS  S01  18.7 s
PASS  S02  0.3 s
PASS  S03  3.9 s
PASS  S04  10.0 s
PASS  S05  4.9 s
PASS  S06  3.4 s
PASS  S07  3.5 s
PASS  S08  14.3 s
PASS  S09  2.5 s
PASS  S10  14.5 s
PASS  S11  0.3 s
PASS  S12  0.2 s
PASS  S13  33.3 s
PASS  S14  17.6 s
PASS  S15  42.2 s
PASS  S16  3.2 s
16/16 passed, report in reports/scenarios.md
```

The switch's sessions, read like `show access-session`:

```
$ curl -s 172.20.25.11:9200/sessions | jq -c '.[] | {port,state,method,user,vlan,acl,ip}'
{"port":"eth1","state":"authorized","method":"dot1x","user":"host/laptop1.corp.nac.test","vlan":20,"acl":null,"ip":"10.80.20.179"}
{"port":"eth2","state":"authorized","method":"dot1x","user":"alice","vlan":20,"acl":null,"ip":"10.80.20.196"}
{"port":"eth3","state":"authorized","method":"mab","user":"02-00-00-00-00-33","vlan":40,"acl":"IOT","ip":"10.80.40.113"}
{"port":"eth4","state":"authorized","method":"guest","user":null,"vlan":30,"acl":null,"ip":"10.80.30.130"}
{"port":"eth5","state":"held","method":null,"user":null,"vlan":null,"acl":null,"ip":null}
```

Who is behind each IP, on the mock firewall:

```
$ curl -s 172.20.25.24:8081/mappings
{
  "10.80.20.179": "nac\\laptop1$",
  "10.80.20.196": "nac\\alice"
}
```

A quarantine incident (`build/live/incidents/<id>.json`). Alert to CoA-ACK took 43 ms here and 41 to
63 ms across the runs I kept:

```json
{
  "id": "20261211-030154-69f35f",
  "type": "quarantine",
  "ip": "10.80.20.196",
  "reason": "manual test",
  "timeline": [
    {"step": "alert", "ts": 1796958114.253, "ip": "10.80.20.196", "reason": "manual test"},
    {"step": "session", "ts": 1796958114.274, "session": {"session_id": "SW1-B6792001", "user": "alice",
      "mac": "02-00-00-00-00-22", "nas_ip": "10.80.10.2", "port": "eth2", "ip": "10.80.20.196",
      "klass": "group:employees", "last_seen": 1796958107, "userid": "nac\\alice"}},
    {"step": "quarantine-list", "ts": 1796958114.274, "mac": "02-00-00-00-00-22", "added": true},
    {"step": "coa", "ts": 1796958114.296, "result": "CoA-ACK"}
  ],
  "user": "nac\\alice",
  "mac": "02-00-00-00-00-22",
  "nas_ip": "10.80.10.2",
  "port": "eth2",
  "session_id": "SW1-B6792001",
  "coa": {"result": "CoA-ACK"}
}
```

`make test` runs the unit tests (no lab needed), `make destroy` removes the lab. Run `make redeploy`
for a fresh PKI: S13 revokes laptop5, so a second scenario run on the same deploy fails it.

## Scenarios

Defined in `verify/scenarios.yaml`, run by `nac lab scenarios`. CI runs the core group on every push;
the latest CI report is in [docs/scenarios.md](docs/scenarios.md).

| ID | Group | What it checks |
|---|---|---|
| S01 | core | Both RADIUS servers pass a self-test (eapol_test, radclient) before the switch is involved |
| S02 | core | EAP-TLS laptop lands in CORP and reaches the app |
| S03 | core | PEAP alice lands in CORP; the firewall maps her real name, not the anonymous outer identity |
| S04 | core | PEAP contractor bob gets CORP plus the CONTRACTOR ACL |
| S05 | core | Wrong password is rejected, port held, no address |
| S06 | core | Printer without a supplicant gets in by MAB into IOT with the IOT ACL |
| S07 | core | Unknown device fails MAB and lands in GUEST, internet only |
| S08 | core | Revoked, expired, wrong-EKU and rogue-CA certificates are all refused |
| S09 | core | Single-host port drops a second MAC (spoofing attempt) |
| S10 | core | Quarantine from an alert, still quarantined after reauthentication, then release |
| S11 | core | CoA Disconnect restarts the session and the supplicant gets back in |
| S12 | core | CoA for a session that doesn't exist gets NAK 503 |
| S13 | core | A revoked certificate is refused at the next authentication, not before |
| S14 | core | radius1 down: sw1 marks it dead and fails over to radius2 |
| S15 | core | Both servers down: new logins land in CRITICAL, back to CORP when a server returns |
| S16 | core | BlastRADIUS hardening: an Access-Request without Message-Authenticator is dropped |
| S17 | slow | Session-Timeout 60 with Termination-Action reauthenticates without dropping the port |
| S18 | slow | Logoff closes the port and removes the User-ID mapping |

`make scenarios GROUP=slow` runs S17 and S18 (about 90 s). Both passed on my last local run.

## Design decisions

**A custom authenticator instead of hostapd.** hostapd's wired mode expects one station per port and
has no MAB fallback, no authentication order and no per-port VLAN assignment for wired ports. It would
still need a port manager next to it, and that port manager is the interesting part (what IOS calls
the authentication manager), so nacd is that part written out.

**netdev chains instead of a bridge table.** The WSL2 kernel has no nftables bridge family
(`CONFIG_NF_TABLES_BRIDGE` is not set in 6.6 or 6.18), so sw1 filters with one netdev ingress chain
per access port plus bridge VLAN membership. That also runs unchanged on the CI runner.

**Quarantine is an ACL, not a VLAN.** A VLAN change means a new IP, and the endpoint doesn't know it
should ask for one. An ACL by Filter-Id changes what the session can reach while the IP stays put, so
the quarantine applies in tens of milliseconds and the user can still reach the portal.

**The critical VLAN fails open, on purpose and narrowly.** With both RADIUS servers dead, new logins
get VLAN 50 so the business keeps running, but core only lets VLAN 50 reach the app server's two
ports. Status-Server probes every 10 s notice a server coming back, and every critical session is
reinitialized into its real policy.

## Mapping to Cisco ISE, Aruba ClearPass and Palo Alto

| This lab | Cisco | Aruba ClearPass | Palo Alto |
|---|---|---|---|
| nacd on sw1 | IOS XE authentication manager, `dot1x`, `mab`, `authentication order` | | |
| Critical VLAN, reinitialize on server alive | `authentication event server dead action authorize vlan`, `server alive action reinitialize` | | |
| CoA on UDP 3799 | `aaa server radius dynamic-author` (Cisco defaults to 1700) | RADIUS CoA enforcement | |
| `policy/nac.yaml` rendered to unlang | ISE policy sets and authorization profiles | Services and enforcement policies | |
| Quarantine list plus CoA | ISE ANC quarantine | Endpoint attribute plus CoA | XSOAR playbook calling the NAC |
| useridd pushing `uid-message` | | | User-ID XML API, `type=user-id` |
| `curl :9200/sessions` | `show access-session` | Access Tracker | `show user ip-user-mapping all` |

Many command names in this table are from memory. Appendix B of PROJECT_SPEC.md marks which ones were
checked against vendor docs.

## What I learned

1. FreeRADIUS 3.2.5 won't reload a CRL faster than every 5 minutes. I set
   `ca_path_reload_interval = 10` so a new CRL would load within seconds. FreeRADIUS 3.2.5 quietly raises anything under 300 to 300
   (`src/main/tls.c`), and the EAP module ignores HUP. S13 caught it: a revoked laptop got back in 15 s
   after revocation. `scripts/revoke.sh` now restarts FreeRADIUS on each server, one at a time.
2. wpa_supplicant is strict about EAP-Success. In the critical VLAN the switch sends EAP-Success
   with no method in between, and wpa_supplicant 2.10 logs that as a failure unless the network has
   `phase1="allow_canned_success=1"`. A second problem showed up in the same scenario: after a
   reauthentication that moves the VLAN, wpa_cli never reports CONNECTED again, so the host kept its
   old IP. The endpoints now watch the supplicant log for every `CTRL-EVENT-EAP-SUCCESS` and renew
   their lease, and only release it when the renew gets no answer. My first version released every
   time, which left a short gap with no address on each reauth; CI caught that in S10.
3. PEAP accounting shows "anonymous" unless the server fixes it. The Access-Accept has to carry the inner user name,
   exactly once, or the switch accounts for `anonymous@nac.test` and the firewall maps the wrong user.
   The stock FreeRADIUS post-auth guard does this; removing it gave two User-Name attributes.
4. CI found two bugs my laptop never showed. On the runner, OpenSSL 3.0 prints `CN = NAC Lab CA` where 3.5
   prints `CN=NAC Lab CA`, and a rotated log file got the same inode number as the old one, which
   fooled the log tailer into resuming mid-file. Both were fixed with a test for each.

Section 2.11 of PROJECT_SPEC.md lists all 51 watch-outs found while planning and building.

## Limits

1. No MACsec: the WSL2 kernel doesn't have it.
2. Single-host ports only (one device per port). No multi-domain voice VLAN.
3. The firewall is a mock that accepts the documented PAN-OS XML; pointing useridd at a real one is
   a URL and a key.
4. Lab secrets live in flat files under `build/secrets`, and the PKI is rebuilt on every deploy.
5. IPv4 only.
6. Revocation reaches FreeRADIUS by restarting it (see above), not by OCSP.
