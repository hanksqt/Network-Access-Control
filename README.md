# Network Access Control Lab

[![ci](https://github.com/hanksqt/Network-Access-Control/actions/workflows/ci.yml/badge.svg)](https://github.com/hanksqt/Network-Access-Control/actions/workflows/ci.yml)

Port-based network access control (NAC) built from open source parts, running in Containerlab.
The access switch runs an 802.1X and MAB authenticator I wrote in Python (nacd). It relays EAP to two
FreeRADIUS servers, puts each device in the VLAN and port ACL that RADIUS sends back, and takes Change
of Authorization requests. RADIUS policy is one YAML file rendered into FreeRADIUS config.

A secops node turns accounting into PAN-OS User-ID mappings and runs a quarantine playbook that an
alert can trigger. CI deploys all 13 nodes on a GitHub runner on every push and runs 16 scenarios
against them.

## Why

Plug something into an office wall jack and it lands on the corporate network, unless the switch port
asks who it is first. That's what NAC does on every port. It works out who the device is (certificate,
password, or just its MAC for printers), which VLAN it belongs in, what it may reach, and what happens
when something goes wrong: a revoked certificate, an unknown device, RADIUS being down.

The security team wants two more things once a device is in. Which user is behind this IP? And can we
pull this laptop off the network now, without anyone walking to the switch? Cisco ISE and Aruba
ClearPass do all of this in real networks. Here every piece is small enough to read and break on
purpose.

## Topology

```mermaid
flowchart TB
  subgraph lan["Server LAN 10.80.100.0/24"]
    direction LR
    r1["radius1<br/>10.80.100.11<br/>FreeRADIUS 3.2.5"]
    r2["radius2<br/>10.80.100.12<br/>FreeRADIUS 3.2.5"]
    srv["srv<br/>.20 app and print server<br/>.30 remediation portal"]
    secops["secops 10.80.100.40<br/>useridd, mockpan, playbook"]
  end
  dcsw["dcsw<br/>plain Linux bridge, no NAC"]
  core["core<br/>router on a stick, DHCP and DNS<br/>inter-VLAN policy in nftables<br/>eth1.V = 10.80.V.1/24"]
  inet["inet<br/>203.0.113.10<br/>stands in for the internet"]
  sw1["sw1 access switch, NAS IP 10.80.10.2<br/>nacd: 802.1X, MAB, CoA on 3799<br/>VLAN-aware bridge, netdev chain per port"]
  subgraph ports["Access ports"]
    direction LR
    h1["h1 laptop<br/>EAP-TLS cert<br/>CORP 20"]
    h2["h2 user<br/>PEAP alice, bob, carol<br/>CORP 20"]
    h3["h3 printer<br/>no supplicant, MAB<br/>IOT 40"]
    h4["h4 unknown device<br/>MAB rejected<br/>GUEST 30"]
    h5["h5 bad certificates<br/>revoked, expired, rogue<br/>held"]
  end
  r1 & r2 & srv & secops --- dcsw
  dcsw --- core
  core ---|eth3| inet
  core ===|"802.1Q trunk, VLANs 10 20 30 40 50 99"| sw1
  sw1 ---|eth1| h1
  sw1 ---|eth2| h2
  sw1 ---|eth3| h3
  sw1 ---|eth4| h4
  sw1 ---|eth5| h5
```

Every node also has eth0 on the management network 172.20.25.0/24, and endpoints firewall it so it
can't be used to get around the NAC. The full ASCII diagram with every interface is in
[PROJECT_SPEC.md 2.2](PROJECT_SPEC.md#22-network-topology).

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

### nacd, the authenticator

One state machine per port ([2.8](PROJECT_SPEC.md#28-the-port-state-machine)): down, connecting,
authenticating, authorized, held. nacd talks EAPOL to the endpoint over an AF_PACKET socket and RADIUS
to the servers. It tries 802.1X first and MAB after the 802.1X timeout, and lets 802.1X take over a MAB
session. A rejected MAB device goes to the guest VLAN. If every server is dead, new logins get the
critical VLAN.

The state machine itself does no I/O. It takes events and returns actions, which is why its 62 unit
tests (398 in the repo) run without a lab.

Enforcement has two layers. Bridge VLAN membership puts the port in its VLAN. A netdev ingress chain on
each port drops everything except EAPOL until a MAC is authorized, then jumps to the session's ACL.
DHCP snooping picks up the IP for accounting.

### FreeRADIUS policy

`nac render` turns `policy/nac.yaml` into clients, users, the MAB allowlist and an unlang policy
([2.9](PROJECT_SPEC.md#29-radius-policy-and-attributes)), checked against golden files in
`tests/golden`. EAP-TLS checks the CRL. PEAP sends back the inner user name, so accounting says
`alice` instead of `anonymous@nac.test`. Message-Authenticator goes first in every request and reply
(the BlastRADIUS fix).

### CoA quarantine

An alert posts an IP to the playbook ([flow H](PROJECT_SPEC.md#27-authentication-flows-step-by-step)).
The playbook asks useridd which RADIUS session has that IP, adds the MAC to a quarantine list, and sends
the switch a CoA with Filter-Id QUARANTINE. The host keeps its IP but can only reach DHCP, DNS and the
remediation portal. FreeRADIUS checks the list on every Accept, so reauthenticating doesn't get the
host out. Release takes the MAC off the list and sends a CoA reauthenticate.

### User-ID

useridd tails both servers' accounting logs and tracks sessions by Acct-Session-Id
([flow I](PROJECT_SPEC.md#27-authentication-flows-step-by-step)). It posts PAN-OS `uid-message` XML to
a mock firewall: a login once a session has a user and an IP, logout then login when the IP changes, a
logout on Stop. MAB devices never get mapped. When the switch restarts and sends Accounting-On,
everything it had is logged out.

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

### My own authenticator instead of hostapd

hostapd's wired mode expects one station per port and has no MAB fallback, no authentication order and
no VLAN assignment for wired ports. I'd still need a port manager next to it, and the port manager is
the part worth learning (IOS calls it the authentication manager). So nacd is that part.

### netdev chains instead of a bridge table

The WSL2 kernel ships without the nftables bridge family (`CONFIG_NF_TABLES_BRIDGE` is off in both 6.6
and 6.18). sw1 filters with a netdev ingress chain per access port plus bridge VLAN membership instead,
and the same setup runs unchanged on the CI runner.

### Quarantine is an ACL, not a VLAN

Moving a host to another VLAN means it needs a new IP, and the host has no idea it should ask. A
Filter-Id ACL changes what the session can reach and leaves the IP alone. It applies in tens of
milliseconds, and the user can still open the portal.

### The critical VLAN fails open, narrowly

With both RADIUS servers down, new logins get VLAN 50 so people can keep working. Core only lets VLAN
50 reach two ports on the app server. Status-Server probes every 10 s notice when a server is back, and
every critical session is reinitialized into its real policy.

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

1. FreeRADIUS 3.2.5 won't reload a CRL faster than every 5 minutes. I'd set
   `ca_path_reload_interval = 10` so a new CRL would load in seconds, but anything under 300 gets
   raised to 300 (`src/main/tls.c`, with only a debug-level log line), and the EAP module ignores
   HUP. S13 caught it when a revoked laptop got back in 15 s after revocation. `scripts/revoke.sh` now
   restarts FreeRADIUS on each server, one at a time.
2. wpa_supplicant 2.10 is picky about EAP-Success. In the critical VLAN the switch sends one with no
   EAP method before it, and the supplicant logs that as a failure unless the network block has
   `phase1="allow_canned_success=1"`. Then a second problem: after a reauth that moves the VLAN,
   wpa_cli never reports CONNECTED again, so the host kept its old IP. The hosts now watch the
   supplicant log for `CTRL-EVENT-EAP-SUCCESS` and renew their lease, releasing it only when the renew
   gets no answer. My first version released every time, which dropped the address for a moment on
   every reauth. CI caught that one in S10.
3. PEAP accounting says "anonymous" unless the server fixes it. The Access-Accept has to carry the
   inner user name, exactly once, or the switch accounts for `anonymous@nac.test` and the firewall maps
   the wrong user. FreeRADIUS's stock post-auth guard handles it; taking it out gave me two User-Name
   attributes.
4. CI found bugs my laptop never showed. The runner's OpenSSL 3.0 prints `CN = NAC Lab CA` where 3.5
   prints `CN=NAC Lab CA`. A rotated log file got the old file's inode number back, and the log
   tailer resumed in the middle of it. Each fix has a test now.

PROJECT_SPEC.md section 2.11 has all 51 watch-outs from planning and building.

## Limits

1. No MACsec: the WSL2 kernel doesn't have it.
2. Single-host ports only (one device per port). No multi-domain voice VLAN.
3. The firewall is a mock that accepts the documented PAN-OS XML. Pointing useridd at a real one
   takes a URL and an API key.
4. Lab secrets live in flat files under `build/secrets`, and the PKI is rebuilt on every deploy.
5. IPv4 only.
6. Revocation reaches FreeRADIUS by restarting it (see above), not by OCSP.
