# PROJECT_SPEC.md: Network Access Control Lab (plan)

Suggested repo name: `Network-Access-Control` (your call, as with SD-WAN-Edge). Python package and CLI: `nac`. Containerlab lab name: `nac`.
Owner: Hank Shih (github.com/hanksqt)
Spec date: 2026-12-10
Target effort: about 107 hours, so 9 to 11 weeks at 10 to 12 hours a week. Stretch work (section 1.3 and phase 13) is extra.

## 0. How to use this document

This is the plan, not the code. You build the lab with Claude Code in WSL2, phase by phase, from this file. It holds the requirements, the design, the interfaces between the parts, the tests to write, and a pass or fail check for every phase. Claude Code needs nothing else.

Five things are given in full, because they are the design itself rather than its implementation: the topology (`lab/nac.clab.yml`), the policy (`policy/nac.yaml`), the scenarios that define "done" (`verify/scenarios.yaml`), the CI workflow, and CLAUDE.md (which stays on your machine: it's gitignored and never pushed). Everything else is described: what each file must do, which interface it implements (section 2.12), and which tests prove it.

Rules for the build:

1. Work the phases in section 4 in order. Every phase ends with a command that prints PASS or exits non-zero, and a phase is done only when that command passes.
2. Never commit a private key or a secret. Everything under `pki/out/` and `build/` is generated and gitignored. `make secrets` and `make pki` recreate them.
3. Keep the repo in the WSL filesystem (`~/code/<repo>`), never under `/mnt/c`. Bind mounts and file permissions misbehave on the Windows side.
4. Read section 2.11 (watch-outs) before phase 2, again before phase 6, and again before phase 9. Most of the hours you could lose are listed there.
5. Keep the interfaces in section 2.12 exactly as written (paths, ports, field names, file formats). Later phases, the scenarios and the troubleshooting appendix all depend on them.
6. When reality and this plan disagree, trust reality, fix the code, and update the plan in the same commit.

### 0.1 Working with Claude Code

1. Put this file at the repo root as `PROJECT_SPEC.md` and section 7 as `CLAUDE.md`. Claude Code reads CLAUDE.md at the start of every session. CLAUDE.md is local only: it's in `.gitignore` from the first commit and never goes to GitHub, so never `git add -f` it.
2. One phase per session. A prompt that works: "Read PROJECT_SPEC.md sections 2, 2.11 and 2.12, then phase N in section 4. Show me your plan first. Write the listed tests before the code, then run the acceptance check. Don't start phase N+1."
3. Read its plan before it writes anything, and push back where it drifts from section 2.12. That's where mismatches between phases come from.
4. Commands that need sudo (`make preflight`, `make spike`, `make up`, `make radius-only`) are best run by you in a second WSL terminal, with the output pasted back to Claude Code. You see exactly what touches your system.
5. Commit after every passing check. If a phase goes sideways, `git restore` back to the last green commit instead of letting it pile fixes on fixes.
6. Read what it writes for `session.py`, `coa.py` and `lab/raddb/` line by line. Those are the files interviewers will ask about, and debugging phases 6 and 9 goes much faster when you know them.

### 0.2 What was verified while planning

My workspace can't create network namespaces, bridges or veths, and it can't install or run FreeRADIUS. To check that the design holds together, I built a throwaway prototype of everything that runs without a kernel network stack and tested it. None of that code is in this file; the design decisions it confirmed are. The honest split:

| Design piece | Status | How it was checked |
|---|---|---|
| RADIUS packet handling (authenticators, password hiding, Message-Authenticator, tags) | Verified | Against the RFC 2865 section 7.1 example packets byte for byte, and cross-checked against pyrad 2.6.0, an independent implementation (Message-Authenticator on Access-Request, CoA and accounting authenticators, verifying pyrad's replies) |
| PKI profiles and the certificate failure cases | Verified | Built the CA, the server certificate and 7 device certificates; real TLS 1.2 handshakes with the server checking the client the way FreeRADIUS does. Good accepted; revoked, expired, wrong-EKU and rogue-CA refused with the exact OpenSSL reasons in W13 and appendix C |
| Port state machine (section 2.8) | Verified as logic | Every event and transition in 2.8 as a unit test in the prototype |
| RADIUS client: retransmit, failover, dead marking, Status-Server | Verified as logic | Unit tests plus a real UDP round trip on loopback |
| CoA handling (RFC 5176) | Verified as logic | Every Error-Cause, silent discards, duplicates, and a real UDP CoA from the playbook's client to the switch's handler on loopback |
| ACL compilation, nftables text, bridge command sequence | Verified as text | Rendered and checked, never applied to a real kernel |
| Policy lint and rendering | Verified | Lint rules and rendered FreeRADIUS data, nacd config and supplicant configs |
| User-ID tracking and the PAN-OS payload | Verified as logic | Accounting lines to login and logout events; payload shape against the PAN-OS documentation example |
| FreeRADIUS configuration design (sections 2.7, 2.9) | Checked against 3.2.5 source, not run | check-eap-tls reply copy and certificate attributes, cert attributes in every EAP-TLS request, inner-tunnel `outer.session-state`, BlastRADIUS defaults, Message-Authenticator always first in replies, `check_crl`, `ca_path_reload_interval`. Phase 6 is where it first runs |
| wpa_supplicant and eapol_test options | Checked against Ubuntu 2.10 docs | `ap_scan=0`, `eapol_flags=0`, `domain_match`, TLS 1.3 default, eapol_test flags |
| WSL2 kernel features | Verified | Microsoft's configs for 6.6.y and 6.18.y (section 0.4) |
| Containerlab, bridge, VLANs, netdev chains, dnsmasq, core firewall, endpoints | Not verified | Expect to debug here. Phase 2 is a spike that proves the four data-plane behaviours the design depends on before you build on them |

### 0.3 Requirements and versions

Every tool is free. "WSL2" means it runs in a Docker container on the WSL2 kernel.

| Tool | Version used | Licence | Source | WSL2 |
|---|---|---|---|---|
| Ubuntu base image | 24.04 (noble) | free | Docker Hub `ubuntu:24.04` | yes |
| FreeRADIUS | 3.2.5+dfsg-3~ubuntu24.04.3 (noble-updates, main). Upstream is at 3.2.11 | GPLv2 | packages.ubuntu.com; FreeRADIUS git tags and Docker Hub tags | yes (user space) |
| wpa_supplicant | 2:2.10-21ubuntu0.4 (noble-updates). Upstream is at 2.12.2 (2026-12-07) | BSD-3-Clause | packages.ubuntu.com; w1.fi/releases | yes, `-D wired` |
| eapol_test (`eapoltest`) | 2:2.10-21ubuntu0.4 (universe) | BSD-3-Clause | packages.ubuntu.com | yes |
| dnsmasq (`dnsmasq-base`) | 2.91-0ubuntu0.24.04.2 | GPLv2/GPLv3 | apt-cache on Ubuntu 24.04 | yes |
| udhcpc (BusyBox) | 1:1.36.1-6ubuntu3.1 | GPLv2 | apt-cache; packages.ubuntu.com file list | yes |
| nftables | 1.0.9-1ubuntu0.2 | GPLv2 | apt-cache | yes, inet and netdev families only (0.4) |
| iproute2 (`ip`, `bridge`) | 6.1.0-1ubuntu6.4 | GPLv2 | apt-cache | yes |
| OpenSSL | 3.0.x (noble) | Apache 2.0 | Ubuntu | yes |
| Python | 3.12.3 (noble) | PSF | Ubuntu | yes |
| PyYAML | 6.x | MIT | PyPI | yes |
| pyrad (tests only) | 2.6.0 | BSD-3-Clause (checked with `pip show`) | PyPI | n/a |
| pytest, ruff | current | MIT | PyPI | n/a |
| Containerlab | 0.83.0 (latest tag on 2026-12-10) | BSD-3-Clause (LICENSE file checked) | github.com/srl-labs/containerlab tags and LICENSE | yes |
| Docker Engine | current | Apache 2.0 | docker.com | yes |
| shellcheck | current | GPLv3 | apt or GitHub runner image | n/a |

Not used, on purpose:

1. **hostapd as the authenticator.** Its wired driver uses the PAE group address and the 2.10 documentation says that mode "requires that the port is only used by one station". It has no MAB fallback and no authentication order, and its dynamic VLAN support is documented for per-station wireless interfaces. You would still need your own port manager next to it. Writing the authenticator (nacd) is the core of this lab and the part that teaches what IOS's authentication manager does. (The no-port-enforcement part is inferred; I couldn't fetch hostapd's source.)
2. **The official FreeRADIUS Docker image.** `freeradius/freeradius-server:3.2.11` exists (tagged 2026-11-26), but its build files default to an Ubuntu 26.04 base and an upstream file layout (`/etc/freeradius/`) that differs from Ubuntu's (`/etc/freeradius/3.0/`). The Ubuntu package keeps every image on the same 24.04 base as your other labs, and the 3.2.5 source is what this spec's config was checked against. Moving to 3.2.11 later is a stretch item.
3. **MACsec.** See 0.4.

### 0.4 Kernel facts that shaped the design

From Microsoft's WSL2 kernel configs (6.6.y and 6.18.y, both checked):

| Config | 6.6 | 6.18 | What it means here |
|---|---|---|---|
| `CONFIG_NF_TABLES_BRIDGE` | not set | not set | No `table bridge` in nftables. Port filtering uses the **netdev** family instead (W1) |
| `CONFIG_NF_TABLES_NETDEV` | y | y | Per-port ingress chains work, built in |
| `CONFIG_BRIDGE` | m | m | Load with `modprobe bridge` on the WSL host (preflight) |
| `CONFIG_BRIDGE_VLAN_FILTERING` | y | y | VLAN-aware bridge and per-port VLAN membership work |
| `CONFIG_VLAN_8021Q` | m | m | `modprobe 8021q` for the trunk subinterfaces |
| `CONFIG_BRIDGE_NF_EBTABLES` and `EBT_*` | m | m | Legacy ebtables would work, as a fallback only (W1) |
| `CONFIG_MACSEC` | not set | not set | MACsec (802.1AE with MKA) can't run on the stock WSL kernel. Cut from the core |
| `CONFIG_PACKET`, `CONFIG_VETH` | y | y | AF_PACKET sockets (nacd reads and writes EAPOL) and Containerlab links |
| `CONFIG_NFT_CT` | m | m | `modprobe nft_ct` for `ct state` rules on the core router |

## 1. Goal, problem statement, scope and non goals

### 1.1 Goal

Build port-based network access control the way an enterprise campus runs it, from open source parts, and prove it in CI. A Linux access switch runs an 802.1X authenticator you write yourself (nacd). It relays EAP to two FreeRADIUS servers, falls back to MAB for devices without a supplicant, puts each device in the VLAN and ACL that RADIUS returns, accounts for every session, and accepts Change of Authorization. A secops node turns RADIUS accounting into PAN-OS User-ID mappings and runs a quarantine playbook that a security alert can trigger, the way an XSOAR playbook calls a NAC's adaptive network control action.

### 1.2 Problem statement

Any device plugged into an office wall jack lands on the corporate network unless the switch port asks it who it is first. NAC answers four questions on every port: who or what is this (802.1X with certificates or passwords, MAB for printers and cameras), where does it go (VLAN), what may it reach (ACL), and what happens when something breaks (wrong password, revoked certificate, unknown device, RADIUS down). Then, after admission, security tools need two more things from it: which user is behind an IP (so firewall policy can be per user), and a way to pull a compromised device off the network in seconds without a person walking to the switch.

Who has this problem: every enterprise and government campus network (Cisco ISE, Aruba ClearPass and FortiNAC run this), the NOC that gets "my laptop can't get on the network" tickets, and the SOC that needs to isolate a host when Cortex XDR fires.

### 1.3 Core and stretch, with reasons

| Item | Core or stretch | Reason |
|---|---|---|
| 802.1X EAP-TLS with device certificates from a lab CA | Core | The method every serious deployment moves to. Teaches certificate profiles, CRLs and server validation |
| PEAP-MSCHAPv2 for users, with an anonymous outer identity | Core | Still the most common user method, and the anonymous identity breaks accounting unless you handle it (W19) |
| MAB with an allowlist, order dot1x then MAB, 802.1X preempts MAB | Core | Printers and cameras are where real networks leak. Timing defaults are a classic trap (W26) |
| Dynamic VLAN (RFC 3580 tunnel attributes, tagged and by name) | Core | The basic authorization result |
| Per-session ACL by Filter-Id | Core | VLAN alone can't say "contractor may reach the app server only" |
| Guest VLAN (MAB rejected), held state and quiet period (802.1X rejected) | Core | The two failure paths every interview asks about |
| Critical VLAN when every RADIUS server is dead, reinitialize when one returns (Status-Server) | Core | The availability tradeoff of NAC (W32) |
| Two RADIUS servers, failover, dead-server detection | Core | Without it, one server restart is a campus outage |
| Reauthentication by Session-Timeout and Termination-Action | Core | Shows the difference between "reauthenticate" and "end session" (RFC 3580) |
| RADIUS accounting with IP learned by DHCP snooping, Class echo, Accounting-On | Core | It feeds User-ID and incident lookups |
| CoA (RFC 5176): Filter-Id change, reauthenticate, bounce, Disconnect, with Event-Timestamp and Message-Authenticator | Core | Post-admission control. This is what makes NAC useful to a SOC |
| Quarantine playbook triggered by an alert, quarantine that survives re-authentication | Core | Ties to your XSOAR and Cortex XDR work |
| Accounting to PAN-OS User-ID XML API payloads (mock firewall) | Core | Ties to your Palo Alto work. The payload format is from PAN-OS documentation |
| BlastRADIUS (CVE-2024-3596) hardening | Core | A 2024 RADIUS protocol flaw; current interviews ask about it |
| Single-host port (second MAC dropped and logged) | Core | Stops a hub or a spoofed MAC behind an authorized laptop |
| Multi-domain (voice VLAN for a phone plus data for a PC) | Stretch | Needs tagged voice traffic and per-MAC VLAN on one port; adds a lot of switch logic |
| RadSec (RADIUS over TLS, RFC 6614) between switch and servers | Stretch | The long-term BlastRADIUS fix; FreeRADIUS supports it, nacd would need a TLS transport |
| EAP-TLS 1.3 (RFC 9190) | Stretch | Off by default in wpa_supplicant 2.10 and FreeRADIUS 3.2.5 |
| Profiling by DHCP fingerprint | Stretch | Real NACs do it; it's a classifier project on its own |
| MACsec | Cut | Not in the WSL2 kernel (0.4) |
| Posture (agent checks) | Cut | Needs an endpoint agent; out of scope for a network lab |
| TACACS+ device administration | Cut | Different problem (who may configure the switch); good separate lab |

### 1.4 Non goals

1. No Cisco, Aruba or Fortinet images. Appendix B maps every piece to ISE, ClearPass and Palo Alto.
2. No IPv6. Disabled on every node (W8).
3. No high availability for nacd itself. One access switch, one daemon.
4. No real firewall. The User-ID target is a mock that accepts the documented XML format. Pointing useridd at a real PAN-OS (VM licence) is a config change.
5. No multi-auth host mode. Ports are single-host (one device per port), which is also the safest default.

## 2. Architecture

### 2.1 Component overview

```
                                Windows 11 laptop
 +------------------------------------------------------------------------------------+
 |  WSL2 Ubuntu 24.04                                                                 |
 |                                                                                    |
 |  policy/nac.yaml + build/secrets --nac render--> build/radius/  (FreeRADIUS data)  |
 |                                                  build/sw1/nacd.yaml               |
 |                                                  build/hosts/<h>/*.conf (supplicant)|
 |  scripts/build_pki.sh -> pki/out/ --stage_pki--> build/pki/{radius,hosts,tester}/  |
 |  make images -> naclab/node, naclab/radius                                         |
 |                                                                                    |
 |  Docker + Containerlab 0.83.0  --  lab/nac.clab.yml  (13 nodes, 12 links)          |
 |  .venv/bin/nac lab scenarios  (docker exec + HTTP on the management network)       |
 +------------------------------------------------------------------------------------+
```

Inside sw1, per access port:

```
   endpoint                  sw1 (Linux)                                       uplink
   eth1 ----veth----> ethN ---> [AF_PACKET tap] --> nacd (EAPOL, MAC learning, DHCP snoop)
                        |                               |  RADIUS (UDP 1812/1813) via mgmt10
                        |                               |  CoA in (UDP 3799) on mgmt10
                        v                               v
              [netdev ingress chain p_ethN]     Enforcer: nft -f (chain rewrite)
              EAPOL: accept                               bridge vlan add/del
              authorized MAC: accept or jump acl_<Filter-Id>
              everything else: counter drop
                        |
                        v
                 [br0, vlan_filtering 1]  port in no VLAN until authorized,
                        |                 then RADIUS VLAN untagged + PVID
                        v
                     eth24 (802.1Q trunk to core)
```

The Python package `nac`:

| Module | Runs where | Job |
|---|---|---|
| `nac.radius.packet` | everywhere | RADIUS codec: attributes, password hiding, authenticators, Message-Authenticator, tagged attributes, VSAs |
| `nac.radius.client` | sw1 | Retransmit, failover, dead marking, Status-Server probes |
| `nac.eapol` | sw1 | EAPOL and EAP framing |
| `nac.authn.session` | sw1 | The port state machine (pure) |
| `nac.authn.coa` | sw1 | RFC 5176 CoA and Disconnect handling (pure) |
| `nac.authn.enforce` | sw1 | nftables netdev chains, ACL compiler, bridge VLAN commands |
| `nac.authn.dhcpsnoop` | sw1 | DHCPACK parsing (IP learning) |
| `nac.authn.daemon` | sw1 | nacd: selector loop, sockets, status API on :9200 |
| `nac.policy`, `nac.render` | laptop, CI | Lint `policy/nac.yaml`, render everything derived from it |
| `nac.secops.useridd`, `services` | secops | Accounting to User-ID, mock PAN-OS API, quarantine playbook |
| `nac.selftest` | secops | eapol_test and MAB probes against each RADIUS server |
| `nac.labctl` | laptop, CI | Scenario runner and report |

### 2.2 Network topology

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

Out of band: every node also has eth0 on the Containerlab management network `nac-mgmt` 172.20.25.0/24 (2.5). Data-plane nodes delete Docker's eth0 default route at boot, and endpoints firewall eth0 so it can't be used to walk around the NAC (W42).

### 2.3 Nodes, interfaces, IPs, VLANs, ASNs and roles

There is no BGP or OSPF in this lab: the core routes everything it has connected, so the ASN column is "none" throughout.

| Node | Image | Interface | Peer | IP address | VLAN | ASN | Role |
|---|---|---|---|---|---|---|---|
| sw1 | naclab/node | eth1 | h1:eth1 | none (bridge port) | access, RADIUS assigned | none | Access port 1 (NAS-Port 1) |
| sw1 | naclab/node | eth2 | h2:eth1 | none (bridge port) | access, RADIUS assigned | none | Access port 2 |
| sw1 | naclab/node | eth3 | h3:eth1 | none (bridge port) | access, RADIUS assigned | none | Access port 3 |
| sw1 | naclab/node | eth4 | h4:eth1 | none (bridge port) | access, RADIUS assigned | none | Access port 4 |
| sw1 | naclab/node | eth5 | h5:eth1 | none (bridge port) | access, RADIUS assigned | none | Access port 5 |
| sw1 | naclab/node | eth24 | core:eth1 | none (bridge port) | trunk 10,20,30,40,50,99 tagged | none | Uplink |
| sw1 | naclab/node | mgmt10 (on br0) | core:eth1.10 | 10.80.10.2/24, gw 10.80.10.1 | 10 | none | Management SVI, NAS IP, CoA listener |
| core | naclab/node | eth1 | sw1:eth24 | none (trunk parent) | trunk | none | Router-on-a-stick |
| core | naclab/node | eth1.10 | sw1 mgmt10 | 10.80.10.1/24 | 10 | none | MGMT gateway |
| core | naclab/node | eth1.20 | VLAN 20 hosts | 10.80.20.1/24 | 20 | none | CORP gateway, DHCP, DNS |
| core | naclab/node | eth1.30 | VLAN 30 hosts | 10.80.30.1/24 | 30 | none | GUEST gateway, DHCP, DNS |
| core | naclab/node | eth1.40 | VLAN 40 hosts | 10.80.40.1/24 | 40 | none | IOT gateway, DHCP, DNS |
| core | naclab/node | eth1.50 | VLAN 50 hosts | 10.80.50.1/24 | 50 | none | CRITICAL gateway, DHCP, DNS |
| core | naclab/node | eth1.99 | VLAN 99 hosts | 10.80.99.1/24 | 99 | none | QUARANTINE gateway, DHCP, DNS |
| core | naclab/node | eth2 | dcsw:eth1 | 10.80.100.1/24 | untagged | none | Server LAN gateway |
| core | naclab/node | eth3 | inet:eth1 | 203.0.113.1/24 | untagged | none | "Internet" uplink |
| dcsw | naclab/node | eth1 | core:eth2 | none (bridge port) | untagged | none | Server LAN switch |
| dcsw | naclab/node | eth2 | radius1:eth1 | none (bridge port) | untagged | none | Server LAN switch |
| dcsw | naclab/node | eth3 | radius2:eth1 | none (bridge port) | untagged | none | Server LAN switch |
| dcsw | naclab/node | eth4 | srv:eth1 | none (bridge port) | untagged | none | Server LAN switch |
| dcsw | naclab/node | eth5 | secops:eth1 | none (bridge port) | untagged | none | Server LAN switch |
| radius1 | naclab/radius | eth1 | dcsw:eth2 | 10.80.100.11/24, gw 10.80.100.1 | untagged | none | FreeRADIUS, primary |
| radius2 | naclab/radius | eth1 | dcsw:eth3 | 10.80.100.12/24, gw 10.80.100.1 | untagged | none | FreeRADIUS, secondary |
| srv | naclab/node | eth1 | dcsw:eth4 | 10.80.100.20/24 and 10.80.100.30/24, gw 10.80.100.1 | untagged | none | App :80, print server :9100 (.20), remediation portal :80 (.30) |
| secops | naclab/node | eth1 | dcsw:eth5 | 10.80.100.40/24, gw 10.80.100.1 | untagged | none | useridd :8080, mockpan :8081, playbook :8082, CoA source, RADIUS self-test client |
| inet | naclab/node | eth1 | core:eth3 | 203.0.113.10/24, gw 203.0.113.1 | untagged | none | Internet web server :80 |
| h1 | naclab/node | eth1 | sw1:eth1 | DHCP (10.80.20.0/24 when authorized) | untagged | none | Corporate laptop, EAP-TLS, MAC 02:00:00:00:00:11 |
| h2 | naclab/node | eth1 | sw1:eth2 | DHCP (10.80.20.0/24) | untagged | none | User PC, PEAP (alice, bob, carol, eve), MAC 02:00:00:00:00:22 |
| h3 | naclab/node | eth1 | sw1:eth3 | DHCP (10.80.40.0/24) | untagged | none | Printer, no supplicant, MAB allowed, MAC 02:00:00:00:00:33 |
| h4 | naclab/node | eth1 | sw1:eth4 | DHCP (10.80.30.0/24) | untagged | none | Unknown device, no supplicant, MAB rejected, MAC 02:00:00:00:00:44 |
| h5 | naclab/node | eth1 | sw1:eth5 | none while held | untagged | none | "Bad" laptop: revoked, expired, wrong-EKU, rogue-CA certs, MAC 02:00:00:00:00:55 |

### 2.4 Links (must match `lab/nac.clab.yml` exactly)

| # | Endpoint A | Endpoint B | Carries |
|---|---|---|---|
| 1 | sw1:eth24 | core:eth1 | 802.1Q trunk, VLANs 10 20 30 40 50 99 |
| 2 | sw1:eth1 | h1:eth1 | Access port, untagged |
| 3 | sw1:eth2 | h2:eth1 | Access port, untagged |
| 4 | sw1:eth3 | h3:eth1 | Access port, untagged |
| 5 | sw1:eth4 | h4:eth1 | Access port, untagged |
| 6 | sw1:eth5 | h5:eth1 | Access port, untagged |
| 7 | core:eth2 | dcsw:eth1 | Server LAN 10.80.100.0/24 |
| 8 | dcsw:eth2 | radius1:eth1 | Server LAN |
| 9 | dcsw:eth3 | radius2:eth1 | Server LAN |
| 10 | dcsw:eth4 | srv:eth1 | Server LAN |
| 11 | dcsw:eth5 | secops:eth1 | Server LAN |
| 12 | core:eth3 | inet:eth1 | "Internet" 203.0.113.0/24 |

### 2.5 Management addresses (Containerlab `mgmt-ipv4`, network `nac-mgmt` 172.20.25.0/24)

| Node | Mgmt IP | Node | Mgmt IP |
|---|---|---|---|
| core | 172.20.25.10 | sw1 | 172.20.25.11 (nacd API :9200) |
| dcsw | 172.20.25.12 | radius1 | 172.20.25.21 |
| radius2 | 172.20.25.22 | srv | 172.20.25.23 |
| secops | 172.20.25.24 (:8080, :8081, :8082) | inet | 172.20.25.30 |
| h1 | 172.20.25.41 | h2 | 172.20.25.42 |
| h3 | 172.20.25.43 | h4 | 172.20.25.44 |
| h5 | 172.20.25.45 | | |

172.20.25.0/24 avoids Containerlab's default (172.20.20.0/24), Routing-Lab-as-Code (.21), the PKI lab (.23) and SD-WAN (.24). The phase 2 spike uses 172.20.26.0/24 and the phase 6 RADIUS-only lab 172.20.27.0/24. 203.0.113.0/24 is TEST-NET-3 (RFC 5737).

### 2.6 VLANs and what each may reach

| VLAN | Name | Subnet | Gets there by | May reach (core nftables) |
|---|---|---|---|---|
| 10 | MGMT | 10.80.10.0/24 | sw1 SVI only | RADIUS servers UDP 1812/1813 (from 10.80.10.2); CoA in from secops UDP 3799 |
| 20 | CORP | 10.80.20.0/24 | 802.1X success (EAP-TLS corp cert, PEAP employee or contractor) | Everything. Contractors are limited by the CONTRACTOR port ACL, not by the VLAN |
| 30 | GUEST | 10.80.30.0/24 | MAB rejected (no supplicant, unknown MAC) | The internet (203.0.113.0/24) only |
| 40 | IOT | 10.80.40.0/24 | MAB allowlist, or an `.iot.nac.test` certificate | Print server port 10.80.100.20:9100 only |
| 50 | CRITICAL | 10.80.50.0/24 | Every RADIUS server dead | App 10.80.100.20:80 and :9100 only |
| 99 | QUARANTINE | 10.80.99.0/24 | Not used by default (quarantine is an ACL, see W25); available to CoA as a VLAN change | Remediation portal 10.80.100.30:80 only |

DHCP and DNS for every user VLAN come from dnsmasq on core (`lab/nodes/core/dnsmasq.conf`), 10 minute leases.

### 2.7 Authentication flows, step by step

**A. EAP-TLS laptop (h1), happy path**

1. Link comes up. nacd sees `/sys/class/net/eth1/carrier` go to 1, sends EAP-Request/Identity to 01:80:C2:00:00:03 (the PAE group address), and starts the tx_period timer (5 s).
2. h1's wpa_supplicant (wired driver) answers EAP-Response/Identity `host/laptop1.corp.nac.test`.
3. nacd sends Access-Request to radius1: Message-Authenticator first, User-Name, NAS-IP-Address 10.80.10.2, NAS-Identifier, NAS-Port 1, NAS-Port-Id eth1, NAS-Port-Type Ethernet (15), Calling-Station-Id `02-00-00-00-00-11`, Called-Station-Id (port MAC), Service-Type Framed, Framed-MTU 1400, EAP-Message.
4. FreeRADIUS proposes EAP-TLS (`default_eap_type = tls`) in an Access-Challenge with a State attribute. nacd relays the EAP packet over EAPOL and keeps State for the next request. This repeats for the TLS handshake (server certificate in fragments of 1024 bytes, client certificate, Finished).
5. FreeRADIUS verifies the client certificate: chain to the NAC Lab CA, dates, `sslclient` purpose (EKU clientAuth), CRL (`check_crl`). Then it runs the `check-eap-tls` virtual server once, with `TLS-Client-Cert-Common-Name` set. The rendered `nac_cert_policy` matches `.corp.nac.test`, sets Tunnel-Type VLAN, Tunnel-Medium-Type IEEE-802, Tunnel-Private-Group-Id "20", Class "cert:corp-device", and Auth-Type Accept. FreeRADIUS copies that reply into the final Access-Accept (verified in 3.2.5 source).
6. Post-auth runs `nac_quarantine_check` (not on the list, nothing added) and writes `auth|Access-Accept|host/laptop1.corp.nac.test|02-00-00-00-00-11|...|TLS|20||0x...|<epoch>` to the event log.
7. nacd verifies the response authenticator and Message-Authenticator, parses VLAN 20, relays EAP-Success, rewrites `p_eth1` to accept `02:00:00:00:00:11`, runs `bridge vlan add dev eth1 vid 20 pvid untagged`, and sends Accounting-Request Start (with Class echoed).
8. wpa_cli's action script sees CONNECTED and restarts DHCP. dnsmasq hands out 10.80.20.1xx. nacd sees the DHCPACK leave the port, learns the IP, and sends an Interim-Update with Framed-IP-Address.
9. useridd reads the accounting line and pushes a User-ID login for `nac\laptop1$` (machine account).

**B. PEAP user (h2, alice) with an anonymous outer identity**

1. Same start; the outer identity is `anonymous@nac.test`, so RADIUS and the event log see that name for the outer exchange.
2. FreeRADIUS proposes TLS; wpa_supplicant NAKs and asks for PEAP; the TLS tunnel comes up with the server certificate checked against the CA and `domain_match="radius.nac.test"`.
3. Inside the tunnel, EAP-MSCHAPv2 runs against the `inner-tunnel` server. `files` finds alice with `Cleartext-Password` and reply items VLAN 20 and Class "group:employees".
4. inner-tunnel post-auth strips keys and EAP from its reply, copies the rest into `outer.session-state`, and sets `outer.session-state:User-Name := alice` (W18, W19).
5. The outer post-auth copies session-state into the Access-Accept. nacd uses the returned User-Name for accounting, so User-ID gets `nac\alice`, not "anonymous".

**C. MAB printer (h3)**

1. Link up, EAP-Request/Identity at t=0, 5 and 10 s. No answer.
2. Meanwhile h3's DHCP DISCOVER arrives. The netdev chain drops it, but the AF_PACKET tap already saw it, so nacd learns `02:00:00:00:00:33`.
3. At t=15 s (tx_period x (max_reauth_req + 1)) 802.1X is declared timed out and nacd sends a MAB Access-Request: User-Name and User-Password both `02-00-00-00-00-33` (password hidden with the secret), Service-Type Call-Check (10), Calling-Station-Id, Message-Authenticator.
4. FreeRADIUS: no EAP-Message and Service-Type Call-Check, so `nac_mab` runs. `rewrite_calling_station_id` already normalized the MAC; `authorized_macs` matches and adds VLAN 40, Filter-Id IOT, Class "mab:printer-lobby"; Auth-Type Accept.
5. nacd applies VLAN 40 and jumps the MAC to `acl_IOT` (DHCP, DNS to 10.80.40.1, TCP 9100 to 10.80.100.20, drop the rest). The next DHCP retry (every 5 s) gets an IOT address.

**D. Unknown device (h4)**

Steps 1 to 3 as C, then FreeRADIUS rejects ("MAC is not in the MAB allowlist"). The port config has `guest_vlan: 30`, so nacd authorizes the port locally in GUEST with no ACL and no RADIUS accounting (there is no RADIUS session). Core lets VLAN 30 reach the internet only.

**E. Bad certificates (h5)**

The TLS handshake fails inside FreeRADIUS: revoked (`certificate revoked`), expired (`certificate has expired`), wrong EKU (`unsuitable certificate purpose`), rogue CA (`unable to get local issuer certificate`). Access-Reject with EAP-Failure. No auth-fail VLAN is configured, so nacd sends EAP-Failure and holds the port for quiet_period (15 s), ignoring EAPOL-Start, then starts over.

**F. RADIUS down**

1. radius1 stops answering. The request is retransmitted twice (same identifier and authenticator), then counted as a failure. dead_tries is 1, so radius1 is marked dead for 60 s and the same attributes go to radius2 (new identifier, new authenticator, new secret if they differed). If this happened mid-EAP, radius2 doesn't know the State, rejects, and the conversation restarts (W30).
2. Both dead: the request completes with "no server". Ports with `critical_vlan` are authorized locally in VLAN 50 (and the supplicant gets EAP-Success). Sessions already authorized keep their access; a reauthentication that times out keeps the session (like `authentication event server dead action authorize`).
3. Every 10 s nacd sends Status-Server (RFC 5997, with Message-Authenticator) to dead servers. The first Access-Accept marks the server alive and every session in CRITICAL is reinitialized (like `authentication event server alive action reinitialize`). The endpoint re-authenticates, lands back in CORP, and restarts DHCP.

**G. Reauthentication (h2 as carol)**

carol's reply includes Session-Timeout 60 and Termination-Action RADIUS-Request (1). At 60 s nacd sends EAP-Request/Identity while the port stays authorized. Success: same VLAN, Interim-Update. Failure: Accounting Stop with Acct-Terminate-Cause Reauthentication-Failure (20), port cleared. Without Termination-Action, Session-Timeout ends the session instead (Stop with Session-Timeout (5)), as RFC 3580 says.

**H. Quarantine from an alert (h2 as alice)**

1. `POST http://172.20.25.24:8082/alert {"ip": "10.80.20.1xx", "reason": "C2 beacon"}` (what an XDR alert or an XSOAR playbook would send).
2. The playbook asks useridd for the RADIUS session with that IP: user, MAC, NAS IP, Acct-Session-Id, port.
3. It adds the MAC to `/lab/live/quarantine`. From now on every Access-Accept for that MAC gets `Filter-Id := "QUARANTINE"` from `nac_quarantine_check`, so a reauthentication doesn't undo the quarantine (W36).
4. It sends CoA-Request to 10.80.10.2:3799: NAS-IP-Address, Calling-Station-Id, Acct-Session-Id, Event-Timestamp, Filter-Id QUARANTINE, Message-Authenticator. nacd checks the source, the request authenticator, Message-Authenticator and the timestamp window, finds the session, rewrites the port chain to `jump acl_QUARANTINE`, sends an Interim-Update, and answers CoA-ACK.
5. The playbook records the incident (`/lab/live/incidents/<id>.json`) with a timeline. The host keeps its IP (no VLAN change, no DHCP problem) but can only reach DHCP, DNS and the portal.
6. Release: `POST /release {"mac": ...}` removes the MAC from the list and sends CoA with `Cisco-AVPair = "subscriber:command=reauthenticate"`. The host re-authenticates and gets its normal policy.

**I. Accounting to User-ID**

FreeRADIUS writes one line per accounting packet to `/var/log/freeradius/nac/<server>.log` (bind mounted as `build/events/`). useridd on secops tails both files, keeps sessions by Acct-Session-Id, and emits a User-ID login when a session first has both a person and an IP, a logout plus login when the IP changes, and a logout on Stop. MAB sessions (Class "mab:..." or a MAC as the user name) are not mapped. Accounting-On from a NAS logs out everything that NAS had. Payloads go to the firewall URL (`http://127.0.0.1:8081/api/` mock) in the PAN-OS User-ID XML format.

### 2.8 The port state machine

| State | Meaning | Data plane |
|---|---|---|
| down | Link down | Chain closed, no VLAN |
| connecting | Sending EAP-Request/Identity every tx_period | Closed (EAPOL only) |
| authenticating | An 802.1X or MAB conversation with RADIUS is in flight | Closed |
| authorized | dot1x, mab, guest, critical or auth-fail | VLAN + MAC (+ ACL) open |
| held | 802.1X or MAB rejected, waiting quiet_period | Closed, EAPOL-Start ignored |

| Event | From | To | What nacd does |
|---|---|---|---|
| carrier up | down | connecting | Identity request now and every tx_period |
| EAPOL-Start | connecting | connecting | Identity request now |
| EAP-Response/Identity (matching id) | connecting | authenticating | Access-Request with EAP-Message |
| Access-Challenge | authenticating | authenticating | Relay EAP, keep State, start supp_timeout |
| Access-Accept | authenticating | authorized | Validate VLAN and ACL exist (else treat as failure), relay EAP-Success, apply, Accounting Start |
| Access-Reject (802.1X) | authenticating | held (or authorized auth-fail) | Relay EAP-Failure |
| Identity timeout, MAC seen | connecting | authenticating (MAB) | MAB Access-Request |
| Access-Reject (MAB) | authenticating | authorized guest (or held) | Local authorization, no accounting |
| No RADIUS server answers | authenticating | authorized critical (or held) | EAP-Success for 802.1X, local authorization |
| EAPOL-Start or Identity while authorized by MAB or guest | authorized | authorized | 802.1X attempt; success replaces MAB (Stop + Start), failure keeps MAB |
| EAPOL-Logoff from the authorized MAC | authorized | connecting | Clear, Stop (User-Request) |
| Session-Timeout, Termination-Action 1 | authorized | authorized | Reauthenticate in place |
| Session-Timeout, no Termination-Action | authorized | connecting | Clear, Stop (Session-Timeout) |
| CoA Filter-Id or VLAN | authorized | authorized | Apply, Interim-Update, ACK |
| CoA reauthenticate | authorized | authorized | Reauthenticate, ACK |
| CoA bounce-host-port | authorized | down then up | Clear, Stop (Admin-Reset), link down 3 s |
| Disconnect-Request | authorized | connecting | Clear, Stop (Admin-Reset), ACK |
| Status-Server answered after all dead | authorized critical | connecting | Reinitialize |
| Second MAC on the port | authorized | authorized | Dropped by the chain, `violation` event (first 3 logged) |
| carrier down | any | down | Clear, Stop (Lost-Carrier) |

Timers (`policy/nac.yaml` `switch.timers`). The lab shortens IOS defaults so scenarios run in seconds; the IOS defaults are from memory, verify them for your platform:

| Timer | Lab | IOS default (verify) | Effect |
|---|---|---|---|
| tx_period | 5 s | 30 s | Gap between identity requests |
| max_reauth_req | 2 | 2 | Extra identity requests before MAB. MAB starts after tx_period x 3: 15 s lab, 90 s IOS (W26) |
| supp_timeout | 10 s | 30 s | Wait for the supplicant mid-conversation |
| max_req | 2 | 2 | Retransmissions mid-conversation |
| quiet_period | 15 s | 60 s | Held time after a reject |
| RADIUS timeout x retransmits | 2 s x 3 tries | 5 s x 3 tries | Time before failover |
| deadtime | 60 s | 0 (never mark dead) | W31 |
| Status-Server probe | 10 s | automate-tester, configured per server | Revival |
| Interim accounting | 300 s, or Acct-Interim-Interval | `aaa accounting update periodic` | Plus one interim when the IP is learned |

### 2.9 RADIUS policy and attributes

Policy (rendered from `policy/nac.yaml`):

| Identity | Method | Matched by | VLAN | Filter-Id | Class | Other |
|---|---|---|---|---|---|---|
| Certificate CN `*.corp.nac.test` | EAP-TLS | `check-eap-tls` regex on TLS-Client-Cert-Common-Name | 20 | none | cert:corp-device | |
| Certificate CN `*.iot.nac.test` | EAP-TLS | same | 40 | IOT | cert:iot-device | stretch demo with `cam1` |
| Any other valid certificate | EAP-TLS | no rule matched | reject | | | |
| alice | PEAP | `users` (inner-tunnel) | 20 | none | group:employees | |
| bob | PEAP | `users` | 20 | CONTRACTOR | group:contractors | |
| carol | PEAP | `users` | 20 | none | group:employees | Session-Timeout 60, Termination-Action RADIUS-Request |
| 02-00-00-00-00-33 | MAB | `authorized_macs` | 40 | IOT | mab:printer-lobby | |
| Unknown MAC | MAB | no entry | reject (switch: GUEST 30) | | | |
| MAC on the quarantine list | any | `nac_quarantine_check` (exec) | unchanged | QUARANTINE | unchanged | added on every Accept |

Attributes nacd sends:

| Attribute (#) | Access-Request (802.1X) | Access-Request (MAB) | Accounting | Notes |
|---|---|---|---|---|
| Message-Authenticator (80) | first | first | no | BlastRADIUS fix wants it first |
| User-Name (1) | EAP identity | MAC, IETF format | from Accept if returned | W19 |
| User-Password (2) | no | MAC, hidden | no | RFC 2865 5.2 |
| NAS-IP-Address (4), NAS-Identifier (32) | yes | yes | yes | 10.80.10.2, sw1.nac.test |
| NAS-Port (5), NAS-Port-Id (87) | 1..5, eth1..eth5 | yes | yes | |
| NAS-Port-Type (61) | Ethernet (15) | Ethernet (15) | yes | |
| Service-Type (6) | Framed (2) | Call-Check (10) | no | How FreeRADIUS tells MAB apart |
| Calling-Station-Id (31) | `AA-BB-CC-DD-EE-FF` | same | yes | RFC 3580 format |
| Called-Station-Id (30) | port MAC | port MAC | yes | |
| Framed-MTU (12) | 1400 | no | no | W12 |
| State (24) | echoed from Challenge | no | no | |
| EAP-Message (79) | split at 253 bytes | no | no | RFC 3579 |
| Acct-Status-Type (40) | | | Start 1, Stop 2, Interim 3, Accounting-On 7 | |
| Acct-Session-Id (44) | | | `SW1-XXXXXXXX` | unique per session |
| Class (25) | | | echoed unchanged | W45 |
| Framed-IP-Address (8) | | | once learned | DHCP snooping |
| Acct-Session-Time (46), octets and packets (42, 43, 47, 48) | | | Interim and Stop | from port counters |
| Acct-Terminate-Cause (49) | | | Stop | 1, 2, 5, 6, 20, 21 |
| Acct-Authentic (45), Event-Timestamp (55) | | | RADIUS (1), epoch | |

Attributes nacd acts on in Access-Accept and CoA-Request:

| Attribute | Meaning | Validation |
|---|---|---|
| Tunnel-Type (64) = VLAN (13), Tunnel-Medium-Type (65) = IEEE-802 (6) | The VLAN set is valid | Tag in the high byte accepted (RFC 2868) |
| Tunnel-Private-Group-Id (81) | VLAN number or name | Tag byte 0x01..0x1F stripped; must exist on the switch, else authorization failure (Accept) or NAK 407 (CoA). No Tunnel attributes at all: the port's access VLAN (CORP 20) |
| Filter-Id (11) | Port ACL name | Must exist in `acls`, else failure or NAK 407 |
| Session-Timeout (27), Termination-Action (29) | Reauth or end | |
| Acct-Interim-Interval (85) | Interim period | |
| Class (25) | Opaque, echoed in accounting | |
| User-Name (1) | Name for accounting | |
| Cisco-AVPair (26/9/1) `subscriber:command=reauthenticate` or `bounce-host-port` | CoA commands | Others: NAK 405 |
| Error-Cause (101) in NAKs | 401, 402, 403, 404, 405, 407, 503 | RFC 5176 |

### 2.10 Security model

1. **Closed by default, two layers.** A port is in no VLAN and its netdev chain drops everything but EAPOL until nacd authorizes it. A bug in one layer doesn't open the port.
2. **One device per port.** The chain only accepts the authorized MAC. A second MAC (a hub, a spoof) is dropped and logged.
3. **Mutual authentication.** EAP-TLS and PEAP only; EAP-MD5 and GTC removed. Supplicants check the server certificate against the lab CA and the name `radius.nac.test`.
4. **Certificate hygiene.** EKU enforced (serverAuth for the server, clientAuth for devices), CRL checked and reloaded every 10 s, CRL refreshed weekly by CI.
5. **RADIUS transport.** Message-Authenticator required both ways (BlastRADIUS). Secrets are 32 random letters and digits per pair, generated, never committed. RADIUS and CoA only allowed between the expected IPs by the core firewall.
6. **CoA.** Only from secops's IP, with its own secret, Message-Authenticator and Event-Timestamp required, 300 s window, duplicates answered from cache and not applied twice.
7. **Least privilege for files.** Each endpoint mounts only its own certificates; RADIUS servers get only the server key; secops holds the identities the self-test uses (it is the test client).
8. **Lab artifacts called out.** Lab passwords in a flat file, management network reachability, shared kernel clock (W35). Each is documented where it matters.

### 2.11 Watch-outs

Each item: what you see, why, what to do, and the phase where it bites. "Verified" items were checked while writing this spec; "inferred" ones are reasoning you should confirm.

**Kernel and containers**

**W1. No nftables bridge family on WSL2** (phases 2, 9). Symptom: `nft` fails on any `table bridge ...` with "No such file or directory" or "Operation not supported". Cause: `CONFIG_NF_TABLES_BRIDGE` is not set in either WSL kernel (verified). Fix: filter per port with the netdev family (`hook ingress device "ethN"`), which is built in, plus bridge VLAN membership. Legacy ebtables modules exist as a fallback, but Ubuntu's `ebtables` command is the nft-based one, so you'd need `ebtables-legacy`. Note the GitHub runner's kernel does have the bridge family, so code that wrongly uses it passes CI and fails on your laptop; preflight checks for that.

**W2. No MACsec on WSL2** (stretch). Symptom: `ip link add link eth1 macsec0 type macsec` fails. Cause: `CONFIG_MACSEC` not set (verified). Fix: leave MACsec out, or build a custom WSL kernel.

**W3. Modules that aren't loaded** (phase 0). Symptom: inside a container, `ip link add br0 type bridge` or `ip link add ... type vlan` gives "Operation not supported". Cause: `bridge`, `8021q` and `nft_ct` are modules (=m) and containers can't load them. Fix: `scripts/preflight.sh` runs `sudo modprobe` on the WSL host. After a `wsl --shutdown` they're gone again; rerun preflight.

**W4. A bridge between supplicant and switch eats EAPOL** (phases 2, 9). Symptom: wpa_supplicant sends EAPOL-Start and nothing ever answers. Cause: frames to 01:80:C2:00:00:03 are link-local; a Linux bridge (including a Docker network bridge) doesn't forward them unless bit 3 of `group_fwd_mask` is set. Fix: Containerlab links are direct veth pairs, so don't put a bridge or a Docker network between endpoints and sw1. And never set `group_fwd_mask=8` on sw1's own br0, or EAPOL would leak between access ports.

**W5. Ports open the moment they join the bridge** (phases 2, 9). Symptom: a new port forwards in VLAN 1 before any authentication. Cause: a VLAN-aware bridge gives new ports PVID 1 by default. Fix: create br0 with `vlan_default_pvid 0`. The spike checks that a port in no VLAN forwards nothing.

**W6. The management SVI can't talk** (phase 9). Symptom: every RADIUS request times out, both servers marked dead. Cause: with `vlan_filtering 1`, the bridge device itself must be a member of VLAN 10 (`bridge vlan add dev br0 vid 10 self`), or `mgmt10` (a VLAN device on br0) can't send or receive. Fix: the line is in `lab/nodes/sw1/start.sh`; check with `bridge vlan show dev br0`.

**W7. RADIUS source address** (phase 9). Symptom: FreeRADIUS logs "Ignoring request ... from unknown client" (wording from memory) and never answers. Cause: the NAS must send from the IP listed in `clients.conf` (10.80.10.2). Fix: nacd binds its RADIUS socket to the NAS IP from `nacd.yaml`; if you change addressing, change both.

**W8. IPv6 noise starts MAB** (phase 9). Symptom: MAB runs on a port before the device sends anything useful, or `mac_seen` is a MAC you didn't expect. Cause: with IPv6 on, a Linux endpoint's first frames are router solicitations and duplicate address detection. Fix: IPv6 is disabled on every node via `sysctls` in the topology.

**W9. The MAC changes after the switch saw it** (phase 9). Symptom: MAB for an allowlisted printer is rejected; the event shows a random 52:54 or aa:c1 style MAC. Cause: Docker gives the veth a random MAC, and if the start script changes it with the link up, the switch may learn the old one. Fix: `lab/nodes/host/start.sh` sets `LAB_MAC` with the link down, before anything is sent.

**W10. AF_PACKET sees your own outgoing traffic** (phase 9). Symptom: nacd "learns" its own MAC, or treats frames the bridge forwards to the host as input. Cause: an `ETH_P_ALL` socket gets both directions (`pkttype` 4 = outgoing). Fix: nacd uses outgoing frames only for DHCPACK snooping. The socket that sends a frame doesn't receive its own copy.

**W11. The FDB never learns an unauthorized MAC** (phase 9, inferred from reading `br_handle_frame_finish`). Symptom: `bridge fdb show` doesn't list the printer, so code that waits for the FDB never starts MAB. Cause: frames dropped by VLAN ingress filtering are dropped before learning. Fix: learn MACs from the AF_PACKET tap, which sees frames before the bridge and before the netdev hook.

**W12. Docker creates missing bind-mount sources as root** (phase 9). Symptom: `make clean` fails with "Permission denied" in `build/`. Cause: a bind source that doesn't exist (h3 and h4 have no supplicant configs) is created by the Docker daemon as root. Fix: `make dirs` creates every source first.

**Supplicants, EAP and certificates**

**W13. EKU and purpose checks** (phases 4, 6). Symptom: a valid-looking device cert is refused with "unsuitable certificate purpose" (verified with OpenSSL). Cause: OpenSSL checks the `sslclient` purpose for client certs, so a cert with only serverAuth fails; Windows supplicants also want serverAuth on the RADIUS cert. Fix: `ext_server` and `ext_client` in `ca.cnf`; laptop4 is the deliberate wrong-EKU case.

**W14. CRL expiry stops all EAP-TLS** (phases 4, 6, 11). Symptom: every EAP-TLS login fails a week after `make pki`, with an OpenSSL "CRL has expired" error in `freeradius -X`. Cause: `check_crl = yes` and the CRL's nextUpdate (7 days here) passed. Fix: `make crl` re-issues it; CI's weekly schedule catches it; `allow_expired_crl` exists in 3.2.5 but is a bad idea.

**W15. Revocation doesn't kick a connected device** (phases 6, 11). Symptom: you revoke laptop5, it stays online. Cause: the certificate is checked only during authentication. Fix: after `scripts/revoke.sh`, send CoA reauthenticate (scenario S13). The server must also have the new CRL by then: FreeRADIUS reads `ca_path` at start and, with `ca_path_reload_interval`, again at most every 300 s (the default 0 means never; 3.2.5 raises any value under 300 to 300 in `src/main/tls.c`, and `rlm_eap` is not HUP-safe, both found in phase 11 when S13 failed). So `revoke.sh` restarts FreeRADIUS on each running RADIUS node, one at a time, with `radius-ctl.sh` (skipping a node stopped on purpose), and the interval is 300 so a routine `make crl` still loads within 5 minutes. A real ISE or ClearPass deployment has the same gap between CRL download intervals; OCSP closes it.

**W16. ca_path needs hashed names** (phase 6). Symptom: `check_crl` is on but a revoked cert still gets in. Cause: OpenSSL looks CRLs up in a directory by subject hash (`<hash>.r0`). Fix: the radius start script runs `openssl rehash` on `certs/nac/ca`. The CRL there is a link to the bind-mounted file, so `crl.sh` updates it in place.

**W17. Ubuntu's stock EAP config** (phase 6, inferred). Symptom: EAP-TLS works for certificates you never issued, or the server presents a "snakeoil" cert. Cause: Ubuntu's `freeradius-config` points `mods-available/eap` at the snakeoil certificate, and stock configs often trust a broad CA bundle. Fix: this lab replaces the file entirely (`lab/raddb/mods-available/eap`) and trusts only the NAC Lab CA. Run `grep -n ca_file /etc/freeradius/3.0/mods-available/eap` in a fresh container once, to see what Ubuntu ships.

**W18. PEAP authorization never reaches the switch** (phase 6). Symptom: bob authenticates but gets no CONTRACTOR ACL, carol is never reauthenticated, and accounting has no Class. (alice still lands in CORP, because CORP is the port's default access VLAN, which hides the bug.) Cause: reply items set inside `inner-tunnel` stay inside the tunnel. The stock inner-tunnel has the copy to `outer.session-state` wrapped in `if (0)` (verified in 3.2.5). Fix: `lab/raddb/sites-available/inner-tunnel` copies the filtered reply to `outer.session-state`, and the outer post-auth copies session-state into the Access-Accept.

**W19. Anonymous outer identity in accounting** (phases 6, 7). Symptom: User-ID maps every PEAP user as `nac\anonymous@nac.test`. Cause: the NAS only saw the outer identity. Fix: inner-tunnel returns the real User-Name; nacd uses User-Name from the Access-Accept for accounting (RFC 2865 says the NAS should).

**W20. wired wpa_supplicant needs three settings** (phases 9, 11). Symptom: EAP completes but wpa_supplicant never reports success, or it scans for SSIDs. Cause: the wired driver needs `ap_scan=0` globally and `eapol_flags=0` in the network block (verified in the 2.10 docs: "eapol_flags must be set to 0 for the authentication to be completed successfully"). Third, the critical VLAN's local EAP-Success (flow F) comes with no method exchange, and wpa_supplicant 2.10 treats that as EAP-FAILURE unless the network has `phase1="allow_canned_success=1"` (seen in the lab: no CONNECTED, so no DHCP in VLAN 50, S15). Fix: the renderer writes all three (the eapol_test configs don't need the third).

**W21. No server validation on the supplicant** (phase 5). Symptom: none, until someone runs a fake RADIUS server. Cause: without `ca_cert` and a name check, wpa_supplicant accepts any server certificate. Fix: `ca_cert` plus `domain_match="radius.nac.test"` (the full-match form; `domain_suffix_match` accepts subdomains).

**W22. EAP-TLS fragments bigger than the link** (phase 6). Symptom: TLS stalls right after the server sends its certificate; supplicant timeout. Cause: EAP packets larger than the Ethernet MTU can't be carried in EAPOL. Fix: nacd sends Framed-MTU 1400 and FreeRADIUS uses `fragment_size = 1024`.

**W23. TLS 1.3 mismatch** (stretch). Symptom: handshakes fail after "upgrading" one side to TLS 1.3. Cause: wpa_supplicant 2.10 has TLS 1.3 for EAP disabled by default ("experimental", verified) and FreeRADIUS 3.2.5 pins 1.2. Fix: keep both at 1.2 in the core lab.

**Policy and authorization**

**W24. An ACL without DHCP** (phase 5). Symptom: the contractor or the printer authenticates, the ACL applies, and the device never gets an address. Cause: a per-session ACL that doesn't permit DHCP and DNS blocks them too (the classic dACL mistake). Fix: ARP is always allowed; DHCP is not implicit on purpose, and `nac lint` refuses an ACL without a DHCP permit.

**W25. VLAN changes and stale IPs** (phases 9, 11). Symptom: after a CoA VLAN change or a critical-to-CORP reinitialize, the host keeps its old IP and can't reach anything. Cause: the endpoint doesn't know its VLAN changed. Fix: endpoints restart DHCP after every EAP success (wpa_cli action on CONNECTED, plus `authwatch.sh` for reauthentications, which wpa_cli never reports) and on link up; quarantine uses an ACL (no IP change) instead of VLAN 99; for devices without a supplicant use CoA bounce-host-port.

**W26. MAB timing** (phase 7). Symptom: printers come up without an address and stay that way. Cause: MAB starts after tx_period x (max_reauth_req + 1): 90 s with IOS defaults, and many devices give up on DHCP sooner. Fix: lab tx_period 5 s; `nac lint` refuses a policy where MAB would start after 60 s. In production people tune tx-period down or use `authentication order mab dot1x`.

**W27. MAC format mismatches** (phases 5, 6). Symptom: the printer's MAC is in the allowlist and MAB is still rejected. Cause: `aabbccddeeff`, `aa:bb:...` and `AA-BB-...` are different strings. Fix: nacd sends RFC 3580 format, `rewrite_calling_station_id` normalizes it, and `authorized_macs` is keyed on Calling-Station-Id (not User-Name) in that format.

**W28. Tagged tunnel attributes** (phase 7). Symptom: VLAN "\x0120" doesn't exist, or Tunnel-Type reads as 16777229. Cause: RFC 2868 tags: a string attribute may start with a tag byte 0x01..0x1F, an integer one carries the tag in its high byte. Fix: `tagged_str` and `tagged_int` (tested both ways).

**W29. Unknown VLAN or ACL in an Accept** (phase 7). Symptom: a typo in policy puts a user nowhere. Cause: RADIUS can send anything. Fix: nacd treats an Accept naming a VLAN or ACL the switch doesn't have as an authorization failure (EAP-Failure, held), the way IOS fails authorization; CoA gets NAK 407.

**RADIUS transport and availability**

**W30. Failover in the middle of EAP** (phase 8). Symptom: during a server failure, one authentication fails and then succeeds on the retry. Cause: State belongs to the server that issued it; the second server rejects a mid-conversation request. Fix: expected; the conversation restarts after quiet_period. Don't try to "carry" State across servers.

**W31. Dead-server detection off by default on IOS** (phase 8; IOS default from memory, verify). Symptom: every login waits timeout x retries on the dead primary before trying the secondary. Cause: `radius-server deadtime` defaults to 0, so the server is never skipped. Fix: lab deadtime 60 s and dead_tries 1; revival by Status-Server probes.

**W32. Critical VLAN is a security decision** (phase 8). Symptom: during a RADIUS outage, anyone who plugs in gets VLAN 50. Cause: fail-open by design, to keep the business running. Fix: keep VLAN 50 tightly limited at the core (apps only), reinitialize on server alive, and say this tradeoff out loud in interviews.

**W33. CoA port 3799 versus 1700** (phase 8). Symptom: every CoA times out. Cause: RFC 5176 uses UDP 3799, Cisco IOS defaults to 1700 (verified in Cisco documentation and forum answers), and ISE sends to 1700 for Cisco devices. Fix: both ends agree; this lab uses 3799 everywhere and the core firewall allows only that.

**W34. CoA authenticators** (phase 8). Symptom: the NAS silently ignores your CoA. Cause: CoA and Disconnect use the accounting-style request authenticator (MD5 over the packet with 16 zero bytes), and Message-Authenticator is computed with that field zeroed (RFC 5176 3.3, verified). Fix: `sign_request` handles it; cross-checked against pyrad.

**W35. CoA replay window and clocks** (phase 8). Symptom: CoA works in the lab and fails in production. Cause: Event-Timestamp must be within 300 s of the NAS clock. Containers share the kernel clock, real devices need NTP. Fix: document it; nacd discards stale or missing timestamps and answers duplicates from its cache without applying them twice.

**W36. Quarantine undone by reauthentication** (phase 10). Symptom: the quarantined host reauthenticates (or the user unplugs and replugs) and gets full access back. Cause: CoA changes the current session only. Fix: the playbook also adds the MAC to the quarantine list, which FreeRADIUS checks on every Accept, like an ISE ANC policy.

**W37. BlastRADIUS defaults** (phases 3, 6). Symptom: nothing visible, which is the problem. Cause: FreeRADIUS 3.2.5 defaults `require_message_authenticator` and `limit_proxy_state` to `auto` (3.2.11 defaults to yes; both verified). Fix: the radius Dockerfile sets both to `yes` and fails the build if it can't, every client in `clients.conf` sets them, nacd puts Message-Authenticator first in every Access-Request and requires it in every reply (3.2.5 always adds it as the first attribute of Accept, Reject and Challenge, verified in source). Scenario S16 proves a request without it is dropped.

**W38. Secret mismatch looks like an outage** (phases 6, 9). Symptom: timeouts, then "server dead". Cause: FreeRADIUS drops requests whose Message-Authenticator doesn't verify, and nacd drops replies it can't verify; neither side answers the other. Fix: check secrets first (`make secrets` writes one file per pair); `freeradius -X` names the problem.

**W39. Status-Server needs Message-Authenticator** (phase 8). Symptom: probes never revive a server. Cause: RFC 5997 requires it, and FreeRADIUS ignores Status-Server without it. Fix: `sign_request` adds it to Status-Server too; `status_server = yes` is the 3.2.5 default (verified).

**Lab mechanics**

**W40. Never restart a lab node** (phases 9, 11). Symptom: after `docker restart clab-nac-radius1`, the node has no eth1. Cause: Containerlab's veth links belong to the container's network namespace and aren't recreated. Fix: `make redeploy`, or `/lab/bin/radius-ctl.sh stop|start` (a supervisor loop keeps the container up while FreeRADIUS is down).

**W41. Bind paths are relative to the topology file** (phase 9). Symptom: Containerlab can't find `build/...`. Cause: relative binds resolve from the directory of `lab/nac.clab.yml`. Fix: the topology uses `../build/...`.

**W42. The management network bypasses NAC** (phase 9). Symptom: an unauthorized endpoint can still reach a server's management IP. Cause: every container has eth0 on 172.20.25.0/24. Fix: endpoints drop eth0 traffic except to and from the lab host (172.20.25.1); scenarios only test data-plane addresses.

**W43. The event log must be writable by freerad** (phases 6, 10). Symptom: no User-ID mappings; FreeRADIUS warns it can't open the linelog file. Cause: radiusd runs as `freerad`, the log dir is a bind mount from your WSL home. Fix: `make dirs` creates `build/events` with mode 0777; files inside are 0644.

**W44. Log lines are untrusted input** (phase 10). Symptom: a crafted EAP identity with `|` in it confuses the parser. Cause: User-Name comes from the endpoint. Fix: useridd checks the field count and every field's format and drops the line (counted in `/stats`).

**W45. Class must be echoed unchanged** (phases 7, 10). Symptom: the server can't tie accounting to the authorization. Cause: RFC 2865 says the NAS sends Class back as received. Fix: nacd copies every Class from the Accept into accounting; useridd uses it to skip MAB devices.

**W46. Stale sessions after a switch restart** (phases 9, 10). Symptom: the firewall keeps old IP-to-user mappings after nacd restarts. Cause: the switch never sent Stops for sessions it forgot. Fix: nacd sends Accounting-On at start; useridd logs out every session of that NAS.

**W47. Mapping devices as users** (phase 10). Symptom: the firewall shows a "user" called 02-00-00-00-00-33. Cause: MAB sessions have the MAC as User-Name. Fix: useridd skips sessions with Class `mab:` or a MAC-shaped name.

**W48. Session resumption skips policy** (phase 6). Symptom: after a policy change, a resumed EAP-TLS session keeps the old VLAN. Cause: TLS session caching would bypass `check-eap-tls`. Fix: `cache { enable = no }` in `tls-common`.

**W49. Legacy EAP methods** (phase 6). Symptom: none until someone uses them. Cause: the stock eap module enables EAP-MD5 and GTC (no mutual auth, no keys). Fix: removed from the lab's eap file.

**W50. wpa_supplicant gives up on 802.1X** (phase 9, inferred). Symptom: an endpoint started before nacd never authenticates. Cause: after a few EAPOL-Starts without an answer, a supplicant assumes the port doesn't do 802.1X. Fix: nacd sends EAP-Request/Identity on every link-up and at start, which wpa_supplicant always answers.

**W51. Python versions** (phase 1). Symptom: code works locally and fails in the image. Cause: the images run Python 3.12 (noble); a newer laptop Python allows newer syntax. Fix: `requires-python >= 3.12` and ruff `target-version = "py312"`.

### 2.12 Interfaces between the parts

These are the contracts that let each phase be built on its own and still fit. Keep names, paths, ports and formats exactly as written; the scenarios (`verify/scenarios.yaml`), the Makefile and appendix C depend on them.

**2.12.1 The `nac` CLI** (`nac/cli.py`; each subcommand imports its module only when it runs, so the CLI works before later phases exist)

| Command | Arguments | Does | Phase |
|---|---|---|---|
| `nac lint` | `--policy policy/nac.yaml` | Lint the policy; prints `ok: 6 VLANs, 3 ACLs, 5 ports, 3 users, 1 MAB entries` or every error, exit 1 | 5 |
| `nac render` | `--policy`, `--secrets build/secrets`, `-o build` | Write every generated file in 2.12.2 | 5 |
| `nac radius-selftest` | `--server IP`, `--secret-file /lab/secrets/radius_secops`, `--events FILE`, `--only blastradius` | Run the self-test from secops; one `PASS`/`FAIL` line per case, then `SELFTEST PASS` or exit 1 | 6 |
| `nac nacd` | `--config /lab/gen/nacd.yaml` | Run the switch authenticator | 9 |
| `nac useridd` | `--logs FILE...`, `--firewall URL`, `--key-file FILE`, `--port 8080` | Tail accounting lines, push User-ID | 10 |
| `nac mockpan` | `--key-file FILE`, `--port 8081` | Mock PAN-OS User-ID XML API | 10 |
| `nac playbook` | `--port 8082`, `--useridd URL`, `--coa-port 3799`, `--coa-secret-file`, `--quarantine FILE`, `--incidents DIR` | Quarantine service | 10 |
| `nac coa` | `--nas IP`, `--mac MAC`, `--session-id`, `--port 3799`, `--secret-file /lab/secrets/coa_secops`, one of `--filter-id NAME`, `--command reauthenticate\|bounce-host-port\|disable-host-port`, `--disconnect` | Send one CoA or Disconnect; prints the reply code (`CoA-ACK`, `CoA-NAK error 503`, `Disconnect-ACK`) or `no reply` | 10 |
| `nac lab scenarios` | `--file verify/scenarios.yaml`, `--group core\|slow\|all`, `--only S10`, `--report reports/scenarios.md` | Run scenarios; one `PASS`/`FAIL` line per scenario, then `N/M passed`, exit 1 on any failure | 11 |
| `nac lab session` | `HOST` (h1..h5) | Print that host's port session as JSON | 11 |

**2.12.2 Generated files** (all under `build/`, gitignored)

| Path | Made by | Content |
|---|---|---|
| `build/secrets/<name>` | `scripts/secrets.sh` | 32 random letters and digits, mode 0600. Names: `radius_localhost`, `radius_sw1`, `radius_secops`, `coa_secops`, `panos_api`, `user_alice`, `user_bob`, `user_carol` |
| `pki/out/` | `scripts/build_pki.sh` | `nac-ca.crt`, `nac-ca.crl.pem`, `certs/<cn>.crt`, `private/<cn>.key`, plus the Rogue CA and `rogue.corp.nac.test` |
| `build/pki/radius/` | `scripts/stage_pki.sh` | `nac-ca.crt`, `nac-ca.crl.pem`, `radius.nac.test.crt`, `radius.nac.test.key` |
| `build/pki/hosts/<h>/` | `stage_pki.sh` | `nac-ca.crt` and only that host's own cert and key: h1 laptop1; h5 laptop2, laptop3, laptop4, laptop5, rogue, cam1; h2 only the CA (PEAP); h3 and h4 empty |
| `build/pki/tester/` | `stage_pki.sh` | The CA plus laptop1 to laptop4 and rogue, for the secops self-test |
| `build/radius/clients.conf` | `nac render` | Clients `localhost`, `secops` 10.80.100.40, `sw1` 10.80.10.2, each with `require_message_authenticator = yes` and `limit_proxy_state = yes` |
| `build/radius/users` | `nac render` | PEAP users: `Cleartext-Password` and reply items (VLAN, Filter-Id, Class, Session-Timeout, Termination-Action) |
| `build/radius/authorized_macs` | `nac render` | MAB allowlist keyed `AA-BB-CC-DD-EE-FF` with reply items |
| `build/radius/policy.d/nac` | `nac render` | Unlang policies `nac_mab` and `nac_cert_policy` (CN suffix rules, first match wins, else reject) |
| `build/sw1/nacd.yaml` | `nac render` | nacd config, schema in 2.12.4 |
| `build/hosts/<h>/<identity>.conf` | `nac render` | wpa_supplicant configs: h1 `laptop1.corp.nac.test`; h2 `alice`, `bob`, `carol`, `eve`; h5 `laptop2..5.corp.nac.test`, `rogue.corp.nac.test`, `cam1.iot.nac.test` |
| `build/tester/<identity>.conf` | `nac render` | The same identities for eapol_test (no `ctrl_interface` or `ap_scan` lines) |
| `build/events/` | `make dirs` (mode 0777) | FreeRADIUS writes `radius1.log` and `radius2.log` here (W43) |
| `build/live/quarantine` | `make dirs`, then the playbook | One MAC per line, `AA-BB-CC-DD-EE-FF` |
| `build/live/incidents/<id>.json` | playbook | Incident record with a timeline |
| `reports/scenarios.md` | `nac lab scenarios` | Markdown report, uploaded by CI |

Rendered files that hold secrets are written mode 0600. `make golden` renders with `tests/fixtures/secrets/` into `tests/golden/`, which is committed.

**2.12.3 Paths inside the containers** (bind mounts in `lab/nac.clab.yml`)

| Path | Nodes | Source | Mode |
|---|---|---|---|
| `/lab/common.sh` | all | `lab/common.sh` | ro |
| `/lab/node/` | core, sw1, dcsw, srv, inet, secops | `lab/nodes/<node>/` | ro |
| `/lab/bin/` | radius1, radius2; h1 to h5 | `lab/nodes/radius/`; `lab/nodes/host/` (shared by all endpoints) | ro |
| `/lab/raddb/` | radius1, radius2 | `lab/raddb/` overlay | ro |
| `/lab/gen/` | sw1; radius1, radius2 | `build/sw1`; `build/radius` | ro |
| `/lab/conf/` | h1 to h5 | `build/hosts/<h>` (that host's supplicant configs) | ro |
| `/lab/pki/` | radius1, radius2; secops; h1 to h5 | `build/pki/radius`; `build/pki/tester`; `build/pki/hosts/<h>` | ro |
| `/var/log/freeradius/nac/` | radius1, radius2 | `build/events` | rw |
| `/lab/events/` | secops | `build/events` | ro |
| `/lab/live/` | radius1, radius2 (ro); secops (rw) | `build/live` | |
| `/lab/secrets/` | secops | `build/secrets` | ro |
| `/lab/tester/` | secops | `build/tester` | ro |

Node conventions: every start script touches `/tmp/ready` when the node is up (`scripts/wait_lab.sh` waits for it on all 13 nodes). `touch /tmp/radius.disabled` (through `/lab/bin/radius-ctl.sh stop`) and `/tmp/nacd.disabled` pause the supervisor loops without stopping the container (W40). Endpoints take `LAB_MAC` and `LAB_CONF` (identity file name without `.conf`, or `none`) from the topology's `env`.

**2.12.4 `nacd.yaml` schema**

```yaml
nas: {name: sw1, ip: 10.80.10.2, identifier: sw1.nac.test}
uplink: eth24
vlans: {MGMT: 10, CORP: 20, GUEST: 30, IOT: 40, CRITICAL: 50, QUARANTINE: 99}
acls:                       # name -> ordered rules, same shape as policy/nac.yaml
  IOT:
    - {action: permit, proto: dhcp}
    - {action: permit, proto: dns, dst: 10.80.40.1}
    - {action: permit, proto: tcp, dst: 10.80.100.20, ports: [9100]}
    - {action: deny, proto: ip}
timers: {tx_period: 5, max_reauth_req: 2, supp_timeout: 10, max_req: 2, quiet_period: 15, interim: 300}
radius:
  servers: [{name: radius1, address: 10.80.100.11}, {name: radius2, address: 10.80.100.12}]
  secret: <radius_sw1>
  timeout_s: 2
  retries: 2
  dead_tries: 1
  deadtime_s: 60
  probe_interval_s: 10
coa:
  port: 3799
  clients: [{address: 10.80.100.40, secret: <coa_secops>}]
ports:
  eth1: {nas_port: 1, order: [dot1x, mab], access_vlan: 20, guest_vlan: 30,
         critical_vlan: 50, auth_fail_vlan: null, mab_format: ietf}
  # eth2 to eth5 the same, nas_port 2 to 5
```

Rule actions are `permit` or `deny`; protos are `dhcp`, `dns`, `tcp`, `udp` (with `ports`), `icmp`, `ip`; `dst` is an address or prefix. ARP is always allowed and isn't written in policy.

**2.12.5 nacd status API** (sw1, `http://172.20.25.11:9200`, read only, JSON)

| Path | Returns |
|---|---|
| `GET /sessions` | One object per port: `port`, `state` (`down`, `connecting`, `authenticating`, `authorized`, `held`), `conv` (`dot1x`, `mab` or null while authenticating), `method` (`dot1x`, `mab`, `guest`, `critical`, `auth-fail` or null), `mac`, `user`, `vlan`, `acl`, `ip`, `acct_session_id` (`SW1-0000000A`), `violations` |
| `GET /servers` | `name`, `address`, `alive`, `dead_for_s` |
| `GET /events` | The last few hundred events: `ts`, `port`, `event`, plus detail. Event names: `link-up`, `link-down`, `eapol-start`, `mab-start`, `authorized`, `authz-failed`, `held`, `held-expired`, `cleared`, `reauth`, `reauth-no-response`, `server-dead`, `server-alive`, `ip-learned`, `violation`, `coa`, `coa-change`, `bad-eap`, `unexpected-reply` |
| `GET /state` | `nas`, `sessions`, `servers`, `events` together |

Every event is also logged as one JSON line to stdout (`docker logs clab-nac-sw1`).

**2.12.6 FreeRADIUS event log lines** (`linelog`, pipe separated, 11 fields, written to `/var/log/freeradius/nac/<server>.log`)

```
auth|<Access-Accept or Access-Reject>|<User-Name>|<Calling-Station-Id>|<NAS-IP-Address>|<NAS-Port-Id>|<EAP-Type>|<reply VLAN>|<reply Filter-Id>|<reply Class>|<epoch>
acct|<Acct-Status-Type>|<User-Name>|<Calling-Station-Id>|<Framed-IP-Address>|<NAS-IP-Address>|<NAS-Port-Id>|<Acct-Session-Id>|<Class>|<Acct-Terminate-Cause>|<epoch>
```

Class is logged as FreeRADIUS prints octets (`0x...` hex), so readers decode it. Empty attributes are empty fields. Readers treat every line as untrusted (W44): wrong field count or a malformed field drops the line and counts it.

**2.12.7 Secops services** (secops, management IP 172.20.25.24)

| Service | Endpoint | Contract |
|---|---|---|
| useridd :8080 | `GET /sessions?ip=...&mac=...` | Tracked sessions: `session_id`, `user`, `mac` (`AA-BB-...`), `nas_ip`, `port`, `ip`, `klass`, `last_seen`, `userid` (e.g. `nac\alice`, `nac\laptop1$`, or null for MAB) |
| | `GET /stats` | `dropped`, `pushed`, `push_errors` |
| | `GET /auth` | Last auth result per MAC |
| mockpan :8081 | `POST /api/?type=user-id&key=<panos_api>` | Body is the PAN-OS `uid-message` XML (login and logout entries). Answers `<response status="success"/>` or `status="error"` |
| | `GET /mappings` | Current IP to user table |
| playbook :8082 | `POST /alert` `{"ip": "...", "reason": "..."}` | Look up the session, add the MAC to the quarantine list, CoA Filter-Id QUARANTINE, write the incident; 200 on CoA-ACK, 502 otherwise, 404 if no session |
| | `POST /release` `{"mac": "..."}` | Remove from the list, CoA reauthenticate |
| | `GET /health` | `{"ok": true}` |

User-ID names: `host/<name>.<domain>` becomes `nac\<name>$`; a user `alice` becomes `nac\alice`; MAB sessions (Class starting `mab:` or a MAC-shaped User-Name) are never mapped.

**2.12.8 Scenario file** (`verify/scenarios.yaml`, given in full in phase 11)

Each scenario has `id`, `group` (`core` or `slow`), `title`, optional `setup`, `steps` and `cleanup`. A step is one key with a map of arguments. Steps that wait take `timeout` (seconds). `session` also takes `within`, the most seconds the match may take, which turns timing (MAB in under 30 s, say) into a check.

| Step | Arguments | Checks or does |
|---|---|---|
| `sh` | `node`, `cmd`, optional `rc` (default 0), `contains` | Run a command in a node |
| `supplicant` | `host`, `conf` | Restart that host's wpa_supplicant with another identity (`none` stops it) |
| `session` | `host`, any of `state`, `method`, `vlan`, `acl`; `timeout` (default 40), `within` | nacd's session for that host's port matches |
| `ip` / `no_ip` | `host`, `subnet` / `host`, `wait` (default 10) | Host has an address in the subnet / still has none after the wait |
| `reach` | `from`, `url`, `expect: ok\|blocked` | HTTP 200 within 3 s, or not |
| `alert` / `release` | `host`, optional `code` (default 200) / `host` | Call the playbook with the host's IP or MAC |
| `coa` | `host`, `args` (the `nac coa` options after `--mac`), `expect` (default `CoA-ACK`) | Run `nac coa` on secops; output contains `expect` |
| `mapping` | `host` or `ip`, `user` (null for none) | mockpan maps the IP to the user |
| `radius` | `node`, `state: stop\|start` | `radius-ctl.sh` on a RADIUS node |
| `revoke` | `cn` | Revoke a certificate, reissue the CRL and restart FreeRADIUS so it loads it (`scripts/revoke.sh`, W15) |
| `server` | `name`, `alive` | nacd's view of a RADIUS server |
| `event` | `host`, `event` | nacd logged that event on the host's port |
| `log` | `node`, `contains` | A RADIUS event line written since the scenario started contains the text |
| `mark` / `sleep` | `name` / `seconds` | Report marker, wait |

## 3. Repo structure and tech stack

### 3.1 Repo structure

Every file below is described in the phase that creates it (section 4). The five design artifacts (`lab/nac.clab.yml`, `policy/nac.yaml`, `verify/scenarios.yaml`, `ci.yml`, `CLAUDE.md`) are given in full in sections 4, 5.2 and 7. Items marked "generated" come from `make` targets and are never edited by hand.

```
Network-Access-Control/
  .github/workflows/ci.yml        unit job (every push) + lab job (Containerlab on the runner), weekly cron
  .gitignore
  CLAUDE.md                       section 7; local only, gitignored, never pushed
  Makefile                        every workflow is a make target; `make help` lists them
  README.md                       written in phase 12 (outline in section 6)
  pyproject.toml                  package nac-lab, CLI `nac`
  docs/                           phase 12: demo recording, screenshots, design notes
  images/
    node/Dockerfile               naclab/node: switch, router, servers, secops, endpoints
    radius/Dockerfile             naclab/radius: FreeRADIUS 3.2.5, BlastRADIUS defaults hardened
  lab/
    nac.clab.yml                  the full lab: 13 nodes, 12 links
    spike.clab.yml                phase 2: two nodes, data-plane spike
    radius-only.clab.yml          phase 6: radius1 + secops
    common.sh                     wait_ifaces, del_default, ready
    nodes/
      sw1/start.sh                bridge, VLANs, management SVI, nacd supervisor
      core/start.sh               router-on-a-stick, nftables, dnsmasq
      core/nftables.nft           inter-VLAN policy (section 2.6)
      core/dnsmasq.conf           DHCP and DNS for every user VLAN
      dcsw/start.sh               server LAN bridge
      radius/start.sh             FreeRADIUS overlay, certs, -XC check, supervisor
      radius/radius-ctl.sh        stop|start FreeRADIUS without stopping the container
      radius/quarantine-check     exec helper: Filter-Id QUARANTINE for listed MACs
      srv/start.sh                app :80, print :9100, portal :80
      inet/start.sh               "internet" web server
      secops/start.sh             useridd, mockpan, playbook
      host/start.sh               endpoint: MAC, eth0 lockdown, udhcpc, link and auth watchers, supplicant
      host/supplicant.sh          (re)start wpa_supplicant with one identity
      host/on-auth.sh             wpa_cli action: restart DHCP on CONNECTED
      host/dhcp-restart.sh        release and renew
      host/linkwatch.sh           restart DHCP on carrier up
      host/authwatch.sh           restart DHCP after every EAP success, reauthentications too
      host/udhcpc.sh              udhcpc event script (address, route, DNS)
    raddb/
      mods-available/eap          EAP: TLS default, PEAP, TLS 1.2, CRL, no MD5 or GTC
      mods-available/nac          authorized_macs, quarantine exec, event log lines
      sites-available/default     MAB branch, EAP, accounting, post-auth
      sites-available/inner-tunnel  PEAP inner auth, copy reply to the outer Accept
      sites-available/check-eap-tls certificate policy hook
  nac/
    __init__.py, __main__.py
    cli.py                        `nac` subcommands
    eapol.py                      EAPOL and EAP framing
    policy.py                     load and lint policy/nac.yaml
    render.py                     render FreeRADIUS data, nacd.yaml, supplicant configs
    selftest.py                   eapol_test, MAB, Status-Server and BlastRADIUS probes
    radius/packet.py              RADIUS codec
    radius/client.py              retransmit, failover, dead servers, Status-Server
    authn/session.py              port state machine (pure)
    authn/coa.py                  RFC 5176 handler (pure)
    authn/enforce.py              nftables netdev chains, ACL compiler, bridge VLANs
    authn/dhcpsnoop.py            DHCPACK parser
    authn/daemon.py               nacd: sockets, timers, status API
    secops/useridd.py             accounting lines to User-ID sessions and XML
    secops/playbook.py            CoA client, quarantine list, incident records
    secops/services.py            HTTP services: useridd, mockpan, playbook
    labctl/lab.py                 docker exec and HTTP helpers for the running lab
    labctl/runner.py              scenario steps, runner, report
  pki/openssl/ca.cnf              CA config and certificate profiles
  pki/out/                        generated, gitignored (keys!)
  policy/nac.yaml                 the single source of policy
  scripts/
    preflight.sh  spike.sh  radius_only.sh  smoke.sh  wait_lab.sh
    secrets.sh  build_pki.sh  stage_pki.sh  revoke.sh  crl.sh
  tests/
    test_radius_packet.py  test_pki.py  test_policy_render.py  test_session.py
    test_radius_client.py  test_coa.py  test_enforce_dhcp.py  test_daemon.py
    test_secops.py  test_runner.py
    fixtures/pyrad.dictionary     attribute dictionary for the pyrad cross-checks
    fixtures/secrets/             fixed fake secrets for golden rendering
    golden/                       generated by `make golden`, committed, reviewed by diff
  verify/scenarios.yaml           18 lab scenarios (16 core, 2 slow)
  build/                          generated, gitignored: secrets, rendered config, staged PKI, events
```

### 3.2 Tech stack

| Layer | Choice | Version | Why |
|---|---|---|---|
| Host | Windows 11, WSL2 Ubuntu 24.04 | WSL kernel 6.6.x or 6.18.x | Your laptop. Section 0.4 for kernel facts |
| Containers | Docker Engine (or Docker Desktop with WSL integration), Containerlab | Containerlab 0.83.0 | Same as your other labs |
| Node images | ubuntu:24.04 | noble | One base for everything |
| RADIUS server | FreeRADIUS | 3.2.5 (Ubuntu noble-updates) | Free, the reference open source RADIUS server; ISE-like policy is expressible in unlang |
| Supplicant | wpa_supplicant, wired driver | 2.10 (Ubuntu) | Same supplicant Linux endpoints use in real 802.1X networks |
| RADIUS test client | eapol_test | 2.10 (Ubuntu `eapoltest`) | Tests EAP against the server without a switch |
| Authenticator | nacd, your Python | Python 3.12, stdlib only (+ PyYAML) | No open source wired authenticator does MAB, order, VLAN and CoA together (section 0.3) |
| Port enforcement | Linux bridge VLAN filtering + nftables netdev | iproute2 6.1, nftables 1.0.9 | Works on the WSL kernel (W1) |
| DHCP, DNS | dnsmasq on core; BusyBox udhcpc on endpoints | 2.91; 1.36.1 | Small, scriptable |
| PKI | OpenSSL CLI, EC P-256 | OpenSSL 3.0 | Same pattern as your PKI and TLS Inspection lab, new profiles |
| Tests | pytest, pyrad 2.6.0 (cross-check only), ruff, shellcheck | current | |
| CI | GitHub Actions, ubuntu-24.04 runners | free tier | Unit job plus the full lab |

Reused from the PKI and TLS Inspection lab: the OpenSSL CA layout idea (one `ca.cnf` with named extension sections, a script that builds everything, a CRL script). The profiles, the EKU tests and the revocation flow are new here.

## 4. Build phases

Work them in order. Each phase lists its goal, the tasks, every file it creates with what that file must do, the tests to write before the code, and an acceptance check that prints PASS or exits non-zero. Hours assume Claude Code writes the code and you review, run and debug; the lab phases (2, 6, 9, 11) are mostly debugging either way.

| Phase | What | Hours | Risk |
|---|---|---|---|
| 0 | Preflight: tools and kernel modules | 2 | low |
| 1 | Skeleton, packaging, unit CI | 3 | low |
| 2 | Data-plane spike (first risk check) | 4 | **high**: proves the switch design works on your kernel |
| 3 | RADIUS codec | 6 | low (design verified) |
| 4 | PKI | 4 | low (design verified) |
| 5 | Policy as code and rendering | 8 | low |
| 6 | FreeRADIUS on its own (second risk check) | 10 | **high**: config designed against source, never run |
| 7 | EAPOL and the port state machine | 14 | medium |
| 8 | RADIUS client and CoA | 8 | low |
| 9 | Enforcement, nacd and the full lab | 12 | **high**: first time everything meets |
| 10 | Secops: User-ID and quarantine | 10 | medium |
| 11 | Scenarios and lab CI | 10 | medium |
| 12 | README, demo, resume bullets | 6 | low |
| | Total | **97** | plus about 10 hours of buffer for the parts nobody has run yet: **about 107 hours** |

At 10 to 12 hours a week that's 9 to 11 weeks. Stretch work (phase 13) is on top.

### Phase 0: Preflight (2 h)

**Goal.** Your WSL2 has Docker, Containerlab, the build tools and the kernel modules the lab needs.

**Tasks.**

1. Docker in WSL2: Docker Desktop with WSL integration for your Ubuntu distro, or Docker Engine installed inside Ubuntu. Add yourself to the `docker` group and log in again.
2. Containerlab 0.83.0: `bash -c "$(curl -sL https://get.containerlab.dev)" -- -v 0.83.0`.
3. `sudo apt install -y make python3-venv python3-pip openssl shellcheck jq nftables`.
4. Create the repo in the WSL filesystem: `mkdir -p ~/code/Network-Access-Control && cd ~/code/Network-Access-Control && git init`. Add this file as `PROJECT_SPEC.md` and section 7 as `CLAUDE.md`, and put `CLAUDE.md` in `.gitignore` before the first commit so it never reaches GitHub.
5. Have Claude Code write `scripts/preflight.sh`, then run it yourself (it uses sudo).

**Files.**

| File | Must do |
|---|---|
| `scripts/preflight.sh` | `set -euo pipefail`. Fail with a clear message unless: running on Linux; `docker info` works; `containerlab`, `openssl`, `python3` (3.12 or newer) and `nft` exist. `sudo modprobe bridge 8021q nf_conntrack nft_ct` (W3). Check the netdev family with `sudo nft -c -f -` on `table netdev preflight { chain c { type filter hook ingress device "lo" priority 0; }; }` (the `;` after the inner `}` is required on one line; without it nft gives a syntax error that looks like a kernel failure) and fail if it's rejected (W1). Try the same with a `table bridge` and only print a note if it works (CI runners have it, WSL doesn't). Print the kernel and Containerlab versions, then `PASS` |

**Acceptance check.**

```bash
bash scripts/preflight.sh      # last line: PASS
```

If `modprobe` fails, run `wsl --update` and `wsl --shutdown` from Windows and try again. If the netdev check fails, stop: the switch design depends on it (W1).

### Phase 1: Skeleton, packaging, unit CI (3 h)

**Goal.** An installable Python package with the `nac` CLI, a Makefile for every workflow, and a CI job on every push.

**Files.**

| File | Must do |
|---|---|
| `pyproject.toml` | Package `nac-lab` 0.1.0, `requires-python = ">=3.12"`, MIT, runtime dependency PyYAML only, dev extras `pytest`, `ruff`, `pyrad==2.6.0`; console script `nac = nac.cli:main`. Ruff: `target-version = "py312"` (W51), line length 120, rules E F W I B UP C90 S, ignoring S101 (pytest asserts), S105, S106, S603, S607 (tests run openssl and the CLI) and E501 in `tests/`. pytest `testpaths = ["tests"]` |
| `.gitignore` | `CLAUDE.md` (local only), `build/`, `pki/out/`, `reports/`, `.venv/`, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`, `lab/clab-*/` |
| `Makefile` | Targets in the table below. `VENV := .venv`, `PY := $(VENV)/bin/python`, `SUDO ?= sudo` in front of every `containerlab` call (members of `clab_admins` get a setuid containerlab and can run `make up SUDO=`). `make help` prints every target with its `## comment` |
| `README.md` | Stub: title, one paragraph, "work in progress". Written properly in phase 12 |
| `nac/__init__.py` | `__version__ = "0.1.0"` |
| `nac/__main__.py` | `python -m nac` runs `nac.cli.main` |
| `nac/cli.py` | The argparse CLI from 2.12.1. Every subcommand imports its module inside its handler, so `nac --help` works before later phases exist |
| `tests/__init__.py` | Empty |
| `.github/workflows/ci.yml` | Only the `unit` job from section 5.2 for now, with the `nac lint` line and the golden step commented out until phase 5. The `lab` job comes in phase 11 |

Makefile targets (dependencies in brackets):

| Target | Does |
|---|---|
| `help` | List targets |
| `preflight` | `bash scripts/preflight.sh` |
| `venv` | Create `.venv`, `pip install -e '.[dev]'` |
| `secrets` | `scripts/secrets.sh` (keeps existing secrets) |
| `pki` | `scripts/build_pki.sh` then `scripts/stage_pki.sh` |
| `crl` | `scripts/crl.sh` |
| `render` [venv, secrets] | `nac render` |
| `dirs` | Create every bind-mount source (`build/hosts/h3`, `build/hosts/h4`, `build/pki/hosts/h3`, `build/pki/hosts/h4`, `build/live/incidents`, `build/events` with `install -d -m 0777`, `touch build/live/quarantine`) (W12, W43) |
| `build` [pki, render, dirs] | Everything the lab mounts |
| `images` | `docker build` `naclab/node:latest` and `naclab/radius:latest` from the repo root |
| `spike` | Deploy `lab/spike.clab.yml`, run `scripts/spike.sh`, destroy |
| `radius-only` [build] | `bash scripts/radius_only.sh` |
| `up` [build] | `sudo containerlab deploy -t lab/nac.clab.yml --reconfigure`, then `scripts/wait_lab.sh 240` |
| `smoke` | `bash scripts/smoke.sh` |
| `scenarios` | `nac lab scenarios --group $(GROUP)`, `GROUP ?= core` |
| `sessions` | `curl -s http://172.20.25.11:9200/sessions` through `python3 -m json.tool` |
| `destroy` | `sudo containerlab destroy -t lab/nac.clab.yml --cleanup` |
| `redeploy` | `destroy` then `up` |
| `test` [venv] | `pytest` |
| `lint` [venv] | ruff, `shellcheck -x -e SC1091` on every script, `nac lint`, parse every YAML file outside `.venv` and `lab/clab-*` |
| `golden` | `nac render --secrets tests/fixtures/secrets -o tests/golden` |
| `ci` | `lint test` plus a golden diff, what the unit CI job runs |
| `clean` [destroy] | Remove generated files and `lab/clab-*`; keep `build/secrets` unless `CLEAN_SECRETS=1` |
| `shell-sw1` | `docker exec -it clab-nac-sw1 bash` |

**Acceptance check.**

```bash
make venv && .venv/bin/nac --help >/dev/null && .venv/bin/ruff check . \
  && git check-ignore -q CLAUDE.md && ! git ls-files --error-unmatch CLAUDE.md 2>/dev/null \
  && echo PASS
```

### Phase 2: Data-plane spike (4 h), first risk check

**Goal.** Before any nacd code, prove the four kernel behaviours it depends on, in containers, on your WSL kernel:

1. EAPOL from wpa_supplicant reaches an AF_PACKET socket on a bridged port.
2. A port in no VLAN on a bridge with `vlan_default_pvid 0` forwards nothing.
3. `bridge vlan add dev eth1 vid 20 pvid untagged` opens it.
4. A netdev ingress chain on the port drops data and counts it, while EAPOL still passes; deleting the chain reopens the port.

**Files.**

| File | Must do |
|---|---|
| `images/node/Dockerfile` | `FROM ubuntu:24.04`. apt install (no recommends): iproute2, iputils-ping, nftables, curl, ca-certificates, tcpdump, procps, openssl, python3, python3-venv, wpasupplicant, eapoltest, udhcpc, dnsmasq-base. Create a venv at `/opt/nac`, copy `pyproject.toml`, `README.md` and `nac/`, `pip install .`, put `/opt/nac/bin` on PATH. One image for every node except the RADIUS servers |
| `lab/spike.clab.yml` | Lab `nacspike`, management network 172.20.26.0/24. Nodes `sw` and `h` (`naclab/node`, `kind: linux`, `cmd: sleep infinity`), one link `sw:eth1` to `h:eth1`. IPv6 off via `sysctls` |
| `scripts/spike.sh` | Runs the four checks with `docker exec clab-nacspike-...`, printing `PASS  <what>` per check and `FAIL  <what>` plus exit 1 on the first failure, then `SPIKE PASS`. Setup on sw: `br0` with `vlan_filtering 1 vlan_default_pvid 0 stp_state 0`, `eth1` enslaved, `bridge vlan add dev br0 vid 20 self`, SVI `br0.20` 10.80.20.1/24. h: 10.80.20.50/24. Check 1: a Python AF_PACKET `ETH_P_ALL` listener on sw `eth1` sees Ethertype 0x888E type 1 after wpa_supplicant (`-D wired`, `ap_scan=0`, `eapol_flags=0`) starts on h. Check 2: ping from h fails. Check 3: after the bridge vlan add, ping works. Check 4: a netdev chain on `eth1` (`ether type 0x888e accept`, `counter drop`) makes ping fail and the counter move; deleting the table makes ping work again. Heredocs into `docker exec` need `-i`, and with `sleep infinity` as PID 1 a killed wpa_supplicant stays a zombie, so restart loops must ignore state Z |

**Commands.**

```bash
docker build -t naclab/node:latest -f images/node/Dockerfile .
make spike
# after a failure, clean up with:
sudo containerlab destroy -t lab/spike.clab.yml --cleanup
```

**Acceptance check.**

```bash
make spike      # four "PASS  ..." lines, then SPIKE PASS
```

What a failure means:

1. Check 1: something bridges between the two veth ends (W4), or wpa_supplicant didn't start (run it by hand with `-d`).
2. Check 2: the bridge isn't VLAN-aware or the default PVID isn't 0 (W5). `docker exec clab-nacspike-sw bridge -d vlan show`.
3. Check 4: unlikely on 6.6 or 6.18. If it happens, the fallback is ebtables-legacy per port (W1), and the enforcer needs a second backend. Decide that now, before phase 9.

### Phase 3: RADIUS codec (6 h)

**Goal.** Encode and decode RADIUS correctly for every packet type the lab uses. Pure code, no sockets.

**Files.**

| File | Must do |
|---|---|
| `nac/radius/__init__.py` | Empty |
| `nac/radius/packet.py` | Constants for codes (1 to 5, 11, 12, 40 to 45), attribute numbers used in section 2.9, enums (Service-Type, NAS-Port-Type, Acct-Status-Type, Terminate-Cause, Error-Cause 201 to 508). A `Packet` (code, identifier, authenticator, ordered attribute list) with `add`, `get`, `get_all`, `get_str`, `get_int`, `encode`, and `decode(bytes)` that rejects malformed packets. `hide_password`/`unhide_password` (RFC 2865 5.2). Authenticators: random for Access-Request and Status-Server; MD5 over the packet with a zero authenticator for Accounting, CoA and Disconnect requests (RFC 2866, RFC 5176 3.3); response authenticator for replies. Message-Authenticator (HMAC-MD5) added as the **first** attribute and computed over the right authenticator for each type (W34, W37). `sign_request`, `sign_response`, `verify_response(require_ma=True)`, `verify_request_acct`, `verify_request_access`. EAP-Message split and join at 253 bytes (RFC 3579). Tagged attributes (RFC 2868) both ways (W28). Vendor-Specific build and parse, Cisco-AVPair helpers. MAC formatting `AA-BB-CC-DD-EE-FF` and bare (W27) |
| `tests/fixtures/pyrad.dictionary` | Minimal FreeRADIUS-style dictionary with the attributes the tests use, for pyrad |
| `tests/test_radius_packet.py` | The tests below |

**Tests to write first.**

1. Decode the RFC 2865 section 7.1 Access-Request example (secret `xyzzy5461`, password `arctangent`) and check every attribute.
2. Password hiding of `arctangent` matches the RFC's bytes exactly.
3. The response authenticator of the RFC's Access-Accept example matches.
4. Password round trip for lengths 1, 16, 17, 64 and 128.
5. EAP-Message split and join, including exactly 253 and 254 bytes.
6. Access-Request: Message-Authenticator is the first attribute and verifies.
7. Replies: sign and verify with Message-Authenticator; a reply without one fails when required.
8. CoA-Request: request authenticator and Message-Authenticator computed the RFC 5176 way.
9. Tagged Tunnel-Type and Tunnel-Private-Group-Id, with and without tags.
10. Cisco-AVPair round trip.
11. Malformed packets rejected: short header, length mismatch, attribute overrunning the packet, zero-length attribute.
12. MAC formats.
13. pyrad verifies our Access-Request's Message-Authenticator, our CoA-Request and our Accounting-Request; we verify a reply pyrad signed.

**Acceptance check.**

```bash
.venv/bin/python -m pytest tests/test_radius_packet.py && echo PASS
```

### Phase 4: PKI (4 h)

**Goal.** A lab CA and certificates for every EAP-TLS outcome, staged so each node mounts only what it needs. Reuses the CA layout idea from your PKI and TLS Inspection lab; the profiles and failure cases are new.

**Files.**

| File | Must do |
|---|---|
| `pki/openssl/ca.cnf` | CA `ca_nac` with `default_crl_days = 7` (W14), `unique_subject = no`, an index and serial under `pki/out`. Extension sections: `ext_root` (CA:true, keyCertSign, cRLSign), `ext_server` (EKU serverAuth, SAN from an environment variable), `ext_client` (EKU clientAuth), `ext_wrong_eku` (serverAuth only, for laptop4) |
| `scripts/build_pki.sh` | Wipe and rebuild `pki/out` (`PKI_OUT` overridable for tests). EC P-256 keys. "NAC Lab CA" valid 2025 to 2035. Server `radius.nac.test` with SAN `DNS:radius.nac.test`. Devices: `laptop1` to `laptop5.corp.nac.test`, `cam1.iot.nac.test` (ext_client); `laptop3` with dates 2024-01-01 to 2025-01-01 (expired); `laptop4` with ext_wrong_eku. A separate "Rogue CA" and `rogue.corp.nac.test` signed by it. Revoke laptop2, generate `nac-ca.crl.pem`. Keys mode 0600 |
| `scripts/stage_pki.sh` | Copy into `build/pki/` exactly as 2.12.2 says. `chmod -R go-rwx`, then make `build/pki/radius/` (0755) and its CA and CRL (0644) readable: FreeRADIUS runs as `freerad` and reads the CRL through a link into that bind mount (W16). Keys stay 0600 |
| `scripts/crl.sh` | Reissue the CRL and overwrite `build/pki/radius/nac-ca.crl.pem` in place (keep the inode; the RADIUS nodes link to it, W16) |
| `scripts/revoke.sh` | `revoke.sh <cn>`: revoke that certificate, then run `crl.sh`, then restart FreeRADIUS on each running RADIUS node in the lab, one at a time (`radius-ctl.sh stop` and `start`; a node stopped on purpose is skipped), so the next authentication sees the CRL (W15). Prints a reminder that a connected device needs CoA reauthenticate (W15) |
| `tests/test_pki.py` | The tests below. Build a fresh PKI into a temp dir with `PKI_OUT` |

**Tests to write first.**

1. A TLS 1.2 handshake with Python's `ssl` (server requires a client cert, CA file, `VERIFY_CRL_CHECK_LEAF`) accepts laptop1.
2. Revoked (laptop2), expired (laptop3), wrong EKU (laptop4) and rogue are refused, and the server-side error contains `certificate revoked`, `certificate has expired`, `unsuitable certificate purpose`, `unable to get local issuer certificate` respectively (W13).
3. Without the CRL check, laptop2 is accepted (proves the CRL is what refuses it).
4. A client that checks the hostname refuses a server certificate with the wrong name or wrong EKU (the supplicant side of W21).

**Acceptance check.**

```bash
make pki && .venv/bin/python -m pytest tests/test_pki.py \
  && openssl verify -CAfile pki/out/nac-ca.crt -crl_check -CRLfile pki/out/nac-ca.crl.pem \
       pki/out/certs/laptop1.corp.nac.test.crt \
  && ! openssl verify -CAfile pki/out/nac-ca.crt -crl_check -CRLfile pki/out/nac-ca.crl.pem \
       pki/out/certs/laptop2.corp.nac.test.crt 2>/dev/null \
  && echo PASS
```

### Phase 5: Policy as code and rendering (8 h)

**Goal.** One YAML file holds the whole policy. `nac lint` catches mistakes before they reach a RADIUS server; `nac render` writes every generated file in 2.12.2. Golden files make every rendering change a reviewable diff.

**The policy (given in full; it is the design).**

**`policy/nac.yaml`**

```yaml
# NAC policy as code. `nac render` turns this into:
#   build/radius/   FreeRADIUS data: clients.conf, users, authorized_macs, policy.d/nac
#   build/sw1/      nacd.yaml for the access switch
#   build/hosts/    wpa_supplicant.conf files for the endpoints
# Secrets (RADIUS and CoA shared secrets, lab user passwords) are NOT here.
# `make secrets` generates them into build/secrets/, which is gitignored.
version: 1
domain: nac.test

vlans:
  MGMT:       {id: 10, subnet: 10.80.10.0/24}
  CORP:       {id: 20, subnet: 10.80.20.0/24}
  GUEST:      {id: 30, subnet: 10.80.30.0/24}
  IOT:        {id: 40, subnet: 10.80.40.0/24}
  CRITICAL:   {id: 50, subnet: 10.80.50.0/24}
  QUARANTINE: {id: 99, subnet: 10.80.99.0/24}

# Port ACLs the switch can apply when RADIUS (or a CoA) sends Filter-Id.
# ARP is always allowed. DHCP and DNS are not implicit (see watch-out W24).
acls:
  CONTRACTOR:
    - {action: permit, proto: dhcp}
    - {action: permit, proto: dns, dst: 10.80.20.1}
    - {action: permit, proto: tcp, dst: 10.80.100.20, ports: [80]}
    - {action: permit, proto: tcp, dst: 203.0.113.0/24, ports: [80, 443]}
    - {action: deny, proto: ip}
  IOT:
    - {action: permit, proto: dhcp}
    - {action: permit, proto: dns, dst: 10.80.40.1}
    - {action: permit, proto: tcp, dst: 10.80.100.20, ports: [9100]}
    - {action: deny, proto: ip}
  QUARANTINE:
    - {action: permit, proto: dhcp}
    - {action: permit, proto: dns, dst: 10.80.20.1}
    - {action: permit, proto: tcp, dst: 10.80.100.30, ports: [80]}
    - {action: deny, proto: ip}

radius:
  servers:
    - {name: radius1, address: 10.80.100.11}
    - {name: radius2, address: 10.80.100.12}
  server_cert_name: radius.nac.test      # one EAP certificate shared by both servers
  timeout_s: 2
  retries: 2
  dead_tries: 1
  deadtime_s: 60
  probe_interval_s: 10

switch:
  name: sw1
  mgmt_ip: 10.80.10.2
  uplink: eth24
  defaults:
    order: [dot1x, mab]
    access_vlan: CORP
    guest_vlan: GUEST
    critical_vlan: CRITICAL
    auth_fail_vlan: null
    mab_format: ietf
  timers: {tx_period: 5, max_reauth_req: 2, supp_timeout: 10, max_req: 2, quiet_period: 15, interim: 300}
  ports:
    eth1: {nas_port: 1, endpoint: h1}
    eth2: {nas_port: 2, endpoint: h2}
    eth3: {nas_port: 3, endpoint: h3}
    eth4: {nas_port: 4, endpoint: h4}
    eth5: {nas_port: 5, endpoint: h5}
  coa:
    port: 3799
    clients:
      - {name: secops, address: 10.80.100.40}

identity:
  # PEAP-MSCHAPv2 lab accounts. Passwords come from build/secrets/user_<name>.
  groups:
    employees:   {vlan: CORP}
    contractors: {vlan: CORP, acl: CONTRACTOR}
  users:
    alice: {group: employees}
    bob:   {group: contractors}
    carol: {group: employees, session_timeout: 60}     # short reauth timer for the demo
  # EAP-TLS: first matching CN suffix wins; no match is a reject.
  certificates:
    - {cn_suffix: .corp.nac.test, vlan: CORP, class: corp-device}
    - {cn_suffix: .iot.nac.test, vlan: IOT, acl: IOT, class: iot-device}
  # MAB allowlist. Unknown MACs are rejected, and the switch puts them in GUEST.
  mab:
    - {mac: "02:00:00:00:00:33", name: printer-lobby, vlan: IOT, acl: IOT}

endpoints:
  h1: {mac: "02:00:00:00:00:11", supplicant: tls, cert: laptop1.corp.nac.test}
  h2: {mac: "02:00:00:00:00:22", supplicant: peap, user: alice}
  h3: {mac: "02:00:00:00:00:33", supplicant: none}
  h4: {mac: "02:00:00:00:00:44", supplicant: none}
  h5: {mac: "02:00:00:00:00:55", supplicant: tls, cert: laptop2.corp.nac.test}
```

**Files.**

| File | Must do |
|---|---|
| `policy/nac.yaml` | As above |
| `nac/policy.py` | `load(path)` and `lint(policy)` returning every error, not just the first. Rules: VLAN ids unique in 2..4094 with valid subnets; ACL names upper case and compilable by the ACL compiler (phase 9's `compile_acl`; write it here as a pure function in `nac/authn/enforce.py` and test it in phase 9); every ACL permits DHCP (W24); RADIUS timers are positive integers; port `order` is a subset of `[dot1x, mab]`; every VLAN and ACL reference exists; `mab_format` is `ietf` or `bare`; MAB would start within 60 s, i.e. `tx_period * (max_reauth_req + 1) <= 60` (W26); `nas_port` unique; interface names 15 characters or fewer; endpoints reference real ports; user names lower case; certificate rules' `cn_suffix` starts with `.`; MAB MACs lower case `aa:bb:...` |
| `nac/render.py` | Pure functions returning text, plus `write_all(policy, secrets_dir, out_dir)`. `read_secrets`: each 16 to 64 letters and digits, else a clear error naming the file. Renders the files in 2.12.2, with the FreeRADIUS formats in 2.9: `clients.conf`, `users` (PEAP users with reply items), `authorized_macs` (key `AA-BB-CC-DD-EE-FF`), `policy.d/nac` (`nac_mab`: `authorized_macs`, Accept if found, else reject with Reply-Message; `nac_cert_policy`: if/elsif on `TLS-Client-Cert-Common-Name` suffix regexes, Accept with reply items, final else reject), `nacd.yaml` (2.12.4), and the supplicant configs (wired: `ap_scan=0`, `eapol_flags=0`, `phase1="allow_canned_success=1"` (W20); EAP-TLS with `identity="host/<cn>"`, client cert and key; PEAP with `anonymous_identity="anonymous@nac.test"`, `phase2="auth=MSCHAPV2"`; every one with `ca_cert` and `domain_match="radius.nac.test"` (W21)). Every file starts with a `GENERATED by nac render` comment. Secret-bearing files mode 0600 |
| `scripts/secrets.sh` | Create the secrets in 2.12.2 if missing, 32 letters and digits from `/dev/urandom`, `umask 077` |
| `tests/fixtures/secrets/*` | Fixed fake secrets, created by the command in the tasks |
| `tests/test_policy_render.py` | The tests below |
| `tests/golden/` | Generated by `make golden`, committed |

**Tasks.**

1. Write the files above.
2. Create the fixed test secrets:
   ```bash
   mkdir -p tests/fixtures/secrets
   for n in radius_localhost radius_sw1 radius_secops coa_secops panos_api user_alice user_bob user_carol; do
     printf 'Test%sSecret0001' "${n//_/}" > "tests/fixtures/secrets/$n"
   done
   ```
3. `make golden`, then read every file under `tests/golden/` against sections 2.7, 2.9 and 2.12. This is your one chance to review the FreeRADIUS syntax before phase 6.
4. Uncomment the `nac lint` line and the golden step in `ci.yml`.

**Tests to write first.**

1. The shipped policy lints clean.
2. Lint catches each rule above (one broken copy of the policy per rule, parametrized).
3. Rendering with the fixture secrets matches `tests/golden/` byte for byte.
4. A missing or malformed secret is a clear error naming the file.
5. The rendered `nacd.yaml` loads and matches the policy (ports, VLANs, timers, servers).

**Acceptance check.**

```bash
make render && .venv/bin/python -m pytest tests/test_policy_render.py && echo PASS
```

### Phase 6: FreeRADIUS on its own (10 h), second risk check

**Goal.** Every RADIUS policy path works before a switch exists: each EAP identity gets the right result from FreeRADIUS, tested with eapol_test from secops, plus MAB, Status-Server and the BlastRADIUS probe.

**Files.**

| File | Must do |
|---|---|
| `images/radius/Dockerfile` | `FROM ubuntu:24.04`; install freeradius, freeradius-utils, openssl, iproute2, iputils-ping, procps, ca-certificates. `sed` `require_message_authenticator` and `limit_proxy_state` from `auto` to `yes` in `/etc/freeradius/3.0/radiusd.conf`, then `grep` that both say `yes` or fail the build (W37). Run `freeradius -v` as a build check |
| `lab/common.sh` | Sourced by every start script. `wait_ifaces <ifs...>` (wait up to 60 s for Containerlab to plug the links), `del_default` (remove Docker's default route via eth0, W42), `ready` (`touch /tmp/ready`) |
| `lab/raddb/mods-available/eap` | Replaces Ubuntu's file entirely (W17). `default_eap_type = tls`. `tls-common`: `private_key_file`, `certificate_file`, `ca_file` under `${certdir}/nac/`, `ca_path = ${certdir}/nac/ca`, `check_crl = yes`, `ca_path_reload_interval = 300` (the 3.2.5 minimum, W15, W16), `tls_min_version = "1.2"`, `tls_max_version = "1.2"` (W23), `fragment_size = 1024` (W22), `cache { enable = no }` (W48). `tls { virtual_server = check-eap-tls }`. `peap` with `default_eap_type = mschapv2` and `virtual_server = inner-tunnel`. `mschapv2 {}`. No md5, no gtc (W49) |
| `lab/raddb/mods-available/nac` | `files authorized_macs` keyed on `%{Calling-Station-Id}` (W27); `exec nac_quarantine_check` running `/lab/bin/quarantine-check %{Calling-Station-Id}` with `output_pairs = reply`; `linelog nac_auth_log` and `nac_acct_log` with the exact formats in 2.12.6, to `/var/log/freeradius/nac/$ENV{LAB_NAME}.log` |
| `lab/raddb/sites-available/default` | Listen auth 1812 and acct 1813. authorize: `filter_username`, `rewrite_calling_station_id`; if Service-Type is Call-Check and there's no EAP-Message, run `nac_mab` and return; reject any other non-EAP request; `eap` with `ok = return`. authenticate: `eap`. preacct: `rewrite_calling_station_id`. accounting: `nac_acct_log`. `Autz-Type Status-Server { ok }` so Status-Server gets an Access-Accept. post-auth: the stock guard that deletes the outer User-Name the eap module put in the reply when session-state has one (without it a PEAP Accept carries `anonymous@nac.test` first and the real name second, W19), `update { &reply: += &session-state: }`, `nac_quarantine_check`, `nac_auth_log`; `Post-Auth-Type REJECT` runs `eap` (EAP-Failure) and logs the reject too (W18) |
| `lab/raddb/sites-available/inner-tunnel` | Listen on 127.0.0.1:18120. authorize: `filter_username`, `mschap`, `Proxy-To-Realm := LOCAL`, `eap`, `files` (the rendered `users`). post-auth: strip keys and EAP attributes from the reply, copy the rest to `&outer.session-state:`, and set `&outer.session-state:User-Name := &request:User-Name` (W18, W19) |
| `lab/raddb/sites-available/check-eap-tls` | authorize: `nac_cert_policy` (from the rendered `policy.d/nac`) |
| `lab/nodes/radius/start.sh` | `wait_ifaces eth1`, address `$LAB_ADDR` (`/24` added if it has no prefix; the topology gives `10.80.100.11/24`), gateway 10.80.100.1. Copy the overlay into `/etc/freeradius/3.0/` and enable the mods and sites; install `clients.conf`, `users` (as `mods-config/files/authorize`), `authorized_macs`, `policy.d/nac` from `/lab/gen` (mode 0640, group freerad). Certs: `certs/nac/server.{crt,key}`, `ca.crt`, and `certs/nac/ca/` with the CA and a symlink to `/lab/pki/nac-ca.crl.pem`, then `openssl rehash` (W16). `freeradius -XC` and exit with its output if it fails. `ready`. Then a supervisor loop: run `freeradius -f` unless `/tmp/radius.disabled` exists (W40) |
| `lab/nodes/radius/radius-ctl.sh` | `stop`: touch `/tmp/radius.disabled`, kill FreeRADIUS, wait until gone. `start`: remove the file, wait until it answers |
| `lab/nodes/radius/quarantine-check` | Called by the exec module with one MAC. Validate it matches `^[0-9A-F]{2}(-[0-9A-F]{2}){5}$`; if `grep -qxF` finds it in `/lab/live/quarantine`, print `Filter-Id := "QUARANTINE"`. Always exit 0 |
| `lab/nodes/secops/start.sh` | `wait_ifaces eth1`, 10.80.100.40/24, gateway 10.80.100.1. Start `nac mockpan`, `nac useridd` (logs `/lab/events/radius1.log` and `radius2.log`), `nac playbook` in the background with the secret files in `/lab/secrets` (these fail harmlessly until phase 10). `ready`, then `sleep infinity` so the node stays up if a service exits (W40) |
| `nac/selftest.py` | From secops, against one server: an Access-Request without Message-Authenticator must get no reply (`DROPPED`, W37); Status-Server must be answered; then eapol_test (`-c /lab/tester/<id>.conf -a <server> -s <secret> -M <mac> -t 15 -r 0`) for laptop1 (accept, VLAN 20), laptop2, laptop3, laptop4, rogue (reject), alice (VLAN 20), bob (VLAN 20, Filter-Id CONTRACTOR), eve (reject); MAB probes for `02-00-00-00-00-33` (accept, VLAN 40, IOT) and an unknown MAC (reject). For EAP cases, read the VLAN and Filter-Id back from the event log line (2.12.6) so the log format is tested too; each case uses its own `-M` MAC so its line is found by Calling-Station-Id, and a reject only passes if the server logged one. For PEAP accepts, the Access-Accept must carry exactly one User-Name, the inner one (W19). Print `PASS`/`FAIL` per case, then `SELFTEST PASS` or exit 1 |
| `lab/radius-only.clab.yml` | Lab `nacradius`, management network 172.20.27.0/24. `radius1` (`naclab/radius`, env `LAB_NAME=radius1`, `LAB_ADDR=10.80.100.11/24`) and `secops`, linked `radius1:eth1` to `secops:eth1`, with the same binds as the full lab (2.12.3) |
| `scripts/radius_only.sh` | Deploy that lab, wait for `/tmp/ready` on both nodes (print `docker logs --tail 40` of radius1 on timeout, which shows the `-XC` error), run the self-test against 10.80.100.11, require `SELFTEST PASS`, destroy unless `--keep`, print `PASS` |

**Tasks.**

1. Optional, 5 minutes, worth it: see what Ubuntu ships before you replace it (W17): `docker run --rm naclab/radius:latest grep -n -e ca_file -e private_key_file /etc/freeradius/3.0/mods-available/eap`.
2. Write the files, `make images build radius-only`.
3. Expect to iterate here. For a failing identity: `bash scripts/radius_only.sh --keep`, then in one terminal `docker exec -it clab-nacradius-radius1 sh -c '/lab/bin/radius-ctl.sh stop; freeradius -X'`, and in another rerun the self-test with `docker exec clab-nacradius-secops nac radius-selftest --server 10.80.100.11 --events /lab/events/radius1.log`.

**Acceptance check.**

```bash
make images build radius-only      # self-test lines, then SELFTEST PASS, then PASS
```

### Phase 7: EAPOL and the port state machine (14 h)

**Goal.** The heart of the lab: the per-port state machine from section 2.8 as pure code. Events in (link, frames, RADIUS replies, DHCP, time), actions out. No sockets, so every behaviour is a unit test.

**Files.**

| File | Must do |
|---|---|
| `nac/eapol.py` | Ethertype 0x888E, PAE group `01:80:c2:00:00:03`. EAPOL packet types (EAP-Packet, Start, Logoff), EAP codes and types. `parse_frame` (Ethernet header, EAPOL header, EAP), `build_eapol` (pads to 60 bytes), EAP encode and parse, MAC helpers |
| `nac/authn/__init__.py` | Empty |
| `nac/authn/session.py` | `PortSession(port_config, nas_info, port_mac, session_ids, wall, counters)` with methods `link_up`, `link_down`, `on_frame` (any frame: learns the MAC, counts violations, may start MAB), `on_eapol`, `on_radius(tag, reply)`, `on_dhcp(mac, ip)`, `tick(now)`, `reauthenticate`, `disconnect`, `bounce`, `change(vlan, acl)`, `status()` (the fields in 2.12.5). Each returns a list of actions: `SendFrame`, `RadiusAuth(tag, attrs, password)`, `RadiusAcct`, `Apply(vlan, acl, mac)`, `Clear`, `Bounce(seconds)`, `Log(event, detail)`. Behaviour exactly as the tables in 2.8 and the attribute tables in 2.9. `authz_from_accept` turns an Accept into VLAN, ACL, User-Name, Session-Timeout, Termination-Action, Class and Acct-Interim-Interval, and raises on a VLAN or ACL the switch doesn't have (W29). RADIUS replies carry a tag so stale replies are ignored. Details the 2.8 tables leave open, as built: a supplicant that stops answering (identity or mid-conversation) restarts the port at connecting, or during reauthentication logs `reauth-no-response` and clears with Reauthentication-Failure; a failed attempt logs `authz-failed` with the reason before its outcome; 802.1X replacing MAB stops the MAB session with Port-Reinitialized (21); guest, critical and auth-fail sessions have no Acct-Session-Id; Acct-Interim-Interval below 60 s is raised to 60 |
| `tests/test_session.py` | The tests below, with a fake clock and fake RADIUS replies |

**Tests to write first.**

1. Link up sends EAP-Request/Identity to the PAE group address.
2. A full 802.1X exchange (identity, challenge relayed with State, Accept) authorizes with the RADIUS VLAN and sends Accounting Start.
3. An EAP Response with the wrong EAP id is dropped.
4. Tagged VLAN attributes and a VLAN given by name both work.
5. An Accept with an unknown VLAN, or an unknown ACL, is an authorization failure.
6. A Reject holds the port for quiet_period, then it starts over.
7. With `auth_fail_vlan` set, a Reject authorizes there instead.
8. No supplicant: MAB starts after tx_period x (max_reauth_req + 1).
9. A MAC seen after the 802.1X timeout starts MAB at once.
10. A MAB Reject goes to the guest VLAN with no accounting.
11. All servers dead gives the critical VLAN and EAP-Success.
12. Server alive reinitializes critical sessions.
13. Supplicant timeout: retransmit max_req times, then fail.
14. Logoff from the authorized MAC clears and sends Stop (User-Request); Logoff from another MAC is ignored.
15. Link down sends Stop (Lost-Carrier).
16. Session-Timeout with Termination-Action RADIUS-Request reauthenticates without dropping the port; without it, the session ends (Session-Timeout).
17. A Reject during reauthentication clears with Reauthentication-Failure.
18. Server dead during reauthentication keeps the session.
19. 802.1X preempts MAB and restarts accounting; a failed 802.1X attempt over MAB keeps MAB.
20. A second MAC on a single-host port is a violation.
21. A DHCP ACK teaches the IP and sends an Interim with Framed-IP-Address.
22. CoA change of ACL and VLAN, with validation; CoA disconnect and bounce.
23. Interim accounting runs on schedule.
24. A stale RADIUS reply is ignored.
25. User-Name from the Accept replaces the anonymous identity in accounting (W19).

**Acceptance check.**

```bash
.venv/bin/python -m pytest tests/test_session.py && echo PASS
```

### Phase 8: RADIUS client and CoA (8 h)

**Goal.** Talk to two RADIUS servers the way a switch does, and accept CoA and Disconnect the way RFC 5176 says a NAS must. Both pure, with I/O injected.

**Files.**

| File | Must do |
|---|---|
| `nac/radius/client.py` | `RadiusClient(servers, send, timeout, retries, dead_tries, deadtime, probe_interval, nas_ip, require_ma)`. `send_auth(tag, attrs, password=None)`, `send_acct(attrs)`, `on_datagram(data, src)`, `tick(now)`, `all_dead()`. Identifier per server. Retransmit the **same bytes** on timeout (same identifier and authenticator); after `retries`, count a failure and fail over to the next alive server with a fresh packet; mark a server dead after `dead_tries` failures for `deadtime` (W31); probe dead servers with Status-Server (with Message-Authenticator, W39) every `probe_interval` and revive on any valid reply (while probing is on, a dead server stays dead until a probe is answered, like IOS `automate-tester ... probe-on`; `deadtime` ends the dead state only with `probe_interval` 0); report `server-dead` and `server-alive` events. When every server is dead, complete requests at once with "no server" so ports go critical fast. MAB passwords hidden with the request authenticator before Message-Authenticator is computed. Replies without a valid Message-Authenticator are dropped (W37) |
| `nac/authn/coa.py` | `handle(datagram, src, sessions, config, cache, now)` returning a reply (or None for a silent discard) and a log record. Silent discard: unknown client, malformed, wrong code, bad request authenticator or Message-Authenticator, missing or stale Event-Timestamp (300 s window, W35). Duplicates (same client, identifier and authenticator) get the cached reply and are not applied again. NAK with Error-Cause: 403 NAS-IP mismatch, 402 no session identification, 401 unsupported attribute, 503 no such session, 405 unsupported Cisco command, 407 unknown VLAN or ACL (or a malformed session identifier), 404 nothing to change (also a command and a change in one request), 508 more than one session matches. Disconnect-Request clears the session. `Cisco-AVPair` `subscriber:command=reauthenticate` and `bounce-host-port`. Filter-Id and the tunnel attributes change the session |
| `tests/test_radius_client.py`, `tests/test_coa.py` | The tests below |

**Tests to write first (client).**

1. A valid reply completes the request; a reply without Message-Authenticator doesn't.
2. A reply signed with the wrong secret is ignored.
3. Timeouts retransmit the identical packet, then fail over, then mark the server dead.
4. All dead: the pending request completes with "no server", and new ones fail at once.
5. A Status-Server answer revives a dead server.
6. The MAB password is hidden with the request authenticator.
7. Accounting uses the MD5 request authenticator.
8. A real UDP round trip on loopback against a tiny test server.

**Tests to write first (CoA).**

1. Filter-Id QUARANTINE: ACK and the session's ACL changes.
2. Session matched by Framed-IP-Address and by Acct-Session-Id.
3. NAK 503, 403, 402, 401, 407, 405 each in its own case.
4. Disconnect ACKs and clears; reauthenticate and bounce commands work.
5. Silent discards: unknown client, bad authenticator, no Message-Authenticator, stale or missing Event-Timestamp.
6. A duplicate gets the same reply and is applied once.

**Acceptance check.**

```bash
.venv/bin/python -m pytest tests/test_radius_client.py tests/test_coa.py && echo PASS
```

### Phase 9: Enforcement, nacd and the full lab (12 h)

**Goal.** nacd runs on sw1, all 13 nodes come up, and every port reaches its default state: h1 and h2 in CORP by 802.1X, the printer in IOT by MAB, the unknown device in GUEST, the revoked laptop held. DHCP and routing work.

**The topology (given in full; it is the design). It must match tables 2.3 and 2.4 exactly.**

**`lab/nac.clab.yml`**

```yaml
# NAC lab topology. Deploy from the repo root: sudo containerlab deploy -t lab/nac.clab.yml
# Bind paths are relative to this file's directory (lab/), so build/ is ../build.
name: nac

mgmt:
  network: nac-mgmt
  ipv4-subnet: 172.20.25.0/24

topology:
  kinds:
    linux:
      sysctls:
        # No IPv6: router solicitations would be the first frames a port sees,
        # and the switch would start MAB on them.
        net.ipv6.conf.all.disable_ipv6: 1
        net.ipv6.conf.default.disable_ipv6: 1

  nodes:
    core:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.10
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/core:/lab/node:ro
      cmd: bash /lab/node/start.sh

    sw1:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.11
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/sw1:/lab/node:ro
        - ../build/sw1:/lab/gen:ro
      cmd: bash /lab/node/start.sh

    dcsw:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.12
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/dcsw:/lab/node:ro
      cmd: bash /lab/node/start.sh

    radius1:
      kind: linux
      image: naclab/radius:latest
      mgmt-ipv4: 172.20.25.21
      env:
        LAB_NAME: radius1
        LAB_ADDR: 10.80.100.11/24
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/radius:/lab/bin:ro
        - raddb:/lab/raddb:ro
        - ../build/radius:/lab/gen:ro
        - ../build/pki/radius:/lab/pki:ro
        - ../build/events:/var/log/freeradius/nac
        - ../build/live:/lab/live:ro
      cmd: bash /lab/bin/start.sh

    radius2:
      kind: linux
      image: naclab/radius:latest
      mgmt-ipv4: 172.20.25.22
      env:
        LAB_NAME: radius2
        LAB_ADDR: 10.80.100.12/24
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/radius:/lab/bin:ro
        - raddb:/lab/raddb:ro
        - ../build/radius:/lab/gen:ro
        - ../build/pki/radius:/lab/pki:ro
        - ../build/events:/var/log/freeradius/nac
        - ../build/live:/lab/live:ro
      cmd: bash /lab/bin/start.sh

    srv:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.23
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/srv:/lab/node:ro
      cmd: bash /lab/node/start.sh

    secops:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.24
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/secops:/lab/node:ro
        - ../build/secrets:/lab/secrets:ro
        - ../build/events:/lab/events:ro
        - ../build/live:/lab/live
        - ../build/tester:/lab/tester:ro
        - ../build/pki/tester:/lab/pki:ro
      cmd: bash /lab/node/start.sh

    inet:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.30
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/inet:/lab/node:ro
      cmd: bash /lab/node/start.sh

    h1:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.41
      env: {LAB_MAC: "02:00:00:00:00:11", LAB_CONF: laptop1.corp.nac.test}
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/host:/lab/bin:ro
        - ../build/hosts/h1:/lab/conf:ro
        - ../build/pki/hosts/h1:/lab/pki:ro
      cmd: bash /lab/bin/start.sh

    h2:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.42
      env: {LAB_MAC: "02:00:00:00:00:22", LAB_CONF: alice}
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/host:/lab/bin:ro
        - ../build/hosts/h2:/lab/conf:ro
        - ../build/pki/hosts/h2:/lab/pki:ro
      cmd: bash /lab/bin/start.sh

    h3:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.43
      env: {LAB_MAC: "02:00:00:00:00:33", LAB_CONF: none}
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/host:/lab/bin:ro
        - ../build/hosts/h3:/lab/conf:ro
        - ../build/pki/hosts/h3:/lab/pki:ro
      cmd: bash /lab/bin/start.sh

    h4:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.44
      env: {LAB_MAC: "02:00:00:00:00:44", LAB_CONF: none}
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/host:/lab/bin:ro
        - ../build/hosts/h4:/lab/conf:ro
        - ../build/pki/hosts/h4:/lab/pki:ro
      cmd: bash /lab/bin/start.sh

    h5:
      kind: linux
      image: naclab/node:latest
      mgmt-ipv4: 172.20.25.45
      env: {LAB_MAC: "02:00:00:00:00:55", LAB_CONF: laptop2.corp.nac.test}
      binds:
        - common.sh:/lab/common.sh:ro
        - nodes/host:/lab/bin:ro
        - ../build/hosts/h5:/lab/conf:ro
        - ../build/pki/hosts/h5:/lab/pki:ro
      cmd: bash /lab/bin/start.sh

  links:
    - endpoints: ["sw1:eth24", "core:eth1"]
    - endpoints: ["sw1:eth1", "h1:eth1"]
    - endpoints: ["sw1:eth2", "h2:eth1"]
    - endpoints: ["sw1:eth3", "h3:eth1"]
    - endpoints: ["sw1:eth4", "h4:eth1"]
    - endpoints: ["sw1:eth5", "h5:eth1"]
    - endpoints: ["core:eth2", "dcsw:eth1"]
    - endpoints: ["dcsw:eth2", "radius1:eth1"]
    - endpoints: ["dcsw:eth3", "radius2:eth1"]
    - endpoints: ["dcsw:eth4", "srv:eth1"]
    - endpoints: ["dcsw:eth5", "secops:eth1"]
    - endpoints: ["core:eth3", "inet:eth1"]
```

**Files.**

| File | Must do |
|---|---|
| `lab/nac.clab.yml` | As above |
| `nac/authn/enforce.py` | `compile_acl(rules)`: nft rule lines; ARP always allowed; `dhcp` = UDP 67/68, `dns` = UDP and TCP 53 to `dst`, `tcp`/`udp` with ports, `icmp`, `ip`; ends with `counter drop`; rejects bad input with a clear error. `base_ruleset(ports, acls)`: `table netdev nac` recreated atomically (declare, delete, define) with one `acl_<NAME>` chain per ACL and one base chain per port `p_<port>`: `type filter hook ingress device "<port>" priority 0; policy drop;`, `ether type 0x888e accept`, `counter drop` (W1). `port_rules(port, mac, acl)`: flush the port chain and add EAPOL accept, then the authorized MAC either `accept` or `jump acl_<ACL>`, then `counter drop`. `Enforcer(runner)`: `init` (load the base ruleset, then remove any VLANs a previous nacd run left on the access ports, read with `bridge -j vlan show`), `apply(port, vlan, acl, mac)` (chain first, then `bridge vlan del` old and `bridge vlan add dev <port> vid <vlan> pvid untagged`, then flush the port's FDB with `ip link set dev <port> type bridge_slave fdb_flush`, because iproute2 6.1 in noble has no `bridge fdb flush`), `clear(port)`, `bounce(port, down)` |
| `nac/authn/dhcpsnoop.py` | `parse_ack(frame)` returns `(client_mac, yiaddr)` for a DHCPACK, else None. Checks lengths; never raises on junk |
| `nac/authn/daemon.py` | nacd. Loads `nacd.yaml`. One AF_PACKET `ETH_P_ALL` socket per access port (W10: outgoing frames only feed DHCP snooping; inbound EAPOL goes to `on_eapol`, everything else to `on_frame`). RADIUS UDP socket bound to the NAS IP (W7); CoA socket on the NAS IP, port 3799. Polls `/sys/class/net/<port>/carrier` every 0.2 s for link changes. A selector loop with a 0.2 s tick drives `tick` on sessions and the client. Executes actions (frames, RADIUS, enforcer, bounces, events). Sends Accounting-On at start (W46). On `server-alive`, reauthenticates critical sessions. Serves the status API in 2.12.5 on :9200 |
| `tests/test_enforce_dhcp.py`, `tests/test_daemon.py` | The tests below |
| `lab/nodes/sw1/start.sh` | `wait_ifaces eth1 .. eth5 eth24`, `del_default`. `br0` with `vlan_filtering 1 vlan_default_pvid 0 stp_state 0` (W5). Access ports enslaved with no VLANs. `eth24` enslaved, tagged in 10 20 30 40 50 99. `bridge vlan add dev br0 vid 10 self` (W6), `mgmt10` VLAN 10 device on br0 with 10.80.10.2/24, default route via 10.80.10.1. Supervisor loop running `nac nacd --config /lab/gen/nacd.yaml`, restarting it if it exits (paused by `/tmp/nacd.disabled`). Wait until `:9200/sessions` answers, `ready`, `sleep infinity` |
| `lab/nodes/core/start.sh` | `eth1.<vlan>` subinterfaces with 10.80.`<vlan>`.1/24 for 10 20 30 40 50 99; eth2 10.80.100.1/24; eth3 203.0.113.1/24; IP forwarding on; `nft -f nftables.nft`; dnsmasq in the background; `ready`; `sleep infinity` |
| `lab/nodes/core/nftables.nft` | `table inet core`. input: established, ICMP, DHCP and DNS from the user VLAN interfaces, drop the rest. forward: established; sw1 (10.80.10.2) to the RADIUS servers on UDP 1812 and 1813; secops (10.80.100.40) to sw1 on UDP 3799 (W33); return traffic; then the VLAN policy in table 2.6; drop and count the rest |
| `lab/nodes/core/dnsmasq.conf` | `bind-interfaces` on eth1.20, .30, .40, .50, .99; ranges .100 to .199 with 10 minute leases; router and DNS options per VLAN; `dhcp-authoritative`; `dhcp-leasefile=/tmp/dnsmasq.leases`; `address=` records for `radius.nac.test`, `app.nac.test`, `portal.nac.test`, `www.internet.test` |
| `lab/nodes/dcsw/start.sh` | Plain bridge of eth1 to eth5, no VLANs, no IP. `ready`, `sleep infinity` |
| `lab/nodes/srv/start.sh` | 10.80.100.20/24 and 10.80.100.30/24 on eth1, gateway .1. Python `http.server` on 10.80.100.20:80 (app), on 10.80.100.20:9100 (the "print server", HTTP so scenarios can test it with curl) and on 10.80.100.30:80 (portal), each serving a page that names itself. `ready`, `sleep infinity` |
| `lab/nodes/inet/start.sh` | 203.0.113.10/24, gateway .1, `http.server` on :80 |
| `lab/nodes/host/start.sh` | `wait_ifaces eth1`, `del_default`. Set `LAB_MAC` with the link down (W9). Firewall eth0 so only 172.20.25.1 (the lab host) can use it (W42). Bring eth1 up. Start `udhcpc -f -i eth1 -t 3 -T 3 -A 5 -s /lab/bin/udhcpc.sh -p /run/udhcpc.pid` in the background, `linkwatch.sh` and `authwatch.sh` in the background, and `supplicant.sh "$LAB_CONF"` unless it's `none`. `ready`, `sleep infinity` |
| `lab/nodes/host/supplicant.sh` | `supplicant.sh <config>`: stop any running wpa_cli and wpa_supplicant (`wpa_cli logoff`, then `terminate`, so the switch clears the session at once), copy `/lab/conf/<config>.conf` to `/run/wpa.conf`, start `wpa_supplicant -B -D wired -i eth1 -c /run/wpa.conf -f /var/log/wpa_supplicant.log`, then `wpa_cli -i eth1 -a /lab/bin/on-auth.sh -B`. `supplicant.sh none` only stops it |
| `lab/nodes/host/on-auth.sh` | wpa_cli action script: on `CONNECTED`, run `dhcp-restart.sh` (W25) |
| `lab/nodes/host/dhcp-restart.sh` | Wait 0.5 s (nacd applies the VLAN right after EAP-Success), send udhcpc USR1 (renew) and wait up to 2 s for a new lease: in the same VLAN the server ACKs and the address never goes away, which keeps every reauthentication free of a gap (S10 on CI caught the gap a release causes). No lease: USR2 (release), then USR1. Holds a `flock` so two triggers from one authentication give one run |
| `lab/nodes/host/linkwatch.sh` | `ip monitor link dev eth1`; on `state UP`, run `dhcp-restart.sh` |
| `lab/nodes/host/authwatch.sh` | `tail -F /var/log/wpa_supplicant.log`; on `CTRL-EVENT-EAP-SUCCESS`, run `dhcp-restart.sh`. wpa_cli 2.10 passes only CONNECTED and DISCONNECTED to action scripts, and a reauthentication (critical to CORP, CoA reauthenticate) gives EAP-SUCCESS without CONNECTED (W25, found in phase 11) |
| `lab/nodes/host/udhcpc.sh` | Own udhcpc event script, so behaviour doesn't depend on the image's default: `deconfig` flushes the address; `bound`/`renew` set address, default route and `/etc/resolv.conf`, and write a timestamp to `/run/udhcpc.lease` for `dhcp-restart.sh` |
| `scripts/wait_lab.sh` | `wait_lab.sh <seconds>`: wait for `/tmp/ready` on all 13 `clab-nac-*` nodes; on timeout, name the nodes that aren't ready and show their logs; print `PASS` |
| `scripts/smoke.sh` | Poll `:9200/sessions` for up to 90 s until eth1 and eth2 are `authorized`/`dot1x`/VLAN 20, eth3 `mab`/40/IOT, eth4 `guest`/30, eth5 not authorized; then h1 has a 10.80.20.x address, h1 gets HTTP 200 from 10.80.100.20, and both RADIUS servers are alive. `PASS` per check, final `PASS`, exit 1 with the sessions JSON on failure |

**Tests to write first.**

1. `compile_acl` output for each rule type, and rejection of junk (bad proto, bad address, ports on ICMP).
2. The base ruleset closes every port except EAPOL.
3. Port rules with and without an ACL.
4. The enforcer's exact command sequence for apply, change of VLAN, clear and bounce (fake runner).
5. `init` removes VLANs left from an earlier run, after the chains are closed.
6. A DHCPACK is parsed; other DHCP messages and junk are ignored.
7. nacd: an EAPOL-Start from a port becomes an Identity request on that port; outgoing frames only feed DHCP snooping; every action kind is executed (fake sockets and enforcer).

**Commands.** Debug order when something's wrong: `docker logs clab-nac-sw1`, `curl -s 172.20.25.11:9200/state`, `docker exec clab-nac-sw1 nft list ruleset`, `docker exec clab-nac-sw1 bridge vlan show`, `docker exec clab-nac-h1 cat /var/log/wpa_supplicant.log`, then tcpdump (appendix C).

**Acceptance check.**

```bash
.venv/bin/python -m pytest tests/test_enforce_dhcp.py tests/test_daemon.py \
  && make images up && make smoke      # last line: PASS
```

### Phase 10: Secops: User-ID and quarantine (10 h)

**Goal.** Accounting becomes PAN-OS User-ID mappings on the mock firewall, and an alert quarantines a host by CoA in seconds, in a way that survives re-authentication.

**Files.**

| File | Must do |
|---|---|
| `nac/secops/__init__.py` | Empty |
| `nac/secops/useridd.py` | `Tracker.feed(line)` for the two line formats in 2.12.6, returning User-ID events. Sessions by Acct-Session-Id. Login when a session first has a mappable user and an IP; logout then login when the IP changes; logout on Stop; Accounting-On or Off logs out every session of that NAS (W46). Skip MAB (W47). `userid_name` as in 2.12.7. Drop and count malformed lines (W44). `uid_message(logins, logouts)` builds the PAN-OS XML: `<uid-message><version>1.0</version><type>update</type><payload><login><entry name="nac\alice" ip="10.80.20.101" timeout="..."/></login><logout>...</logout></payload></uid-message>` |
| `nac/secops/playbook.py` | `build_coa` (NAS-IP-Address, Calling-Station-Id, Acct-Session-Id, Event-Timestamp, then Filter-Id, a Cisco-AVPair command, or Disconnect; signed with Message-Authenticator), `send_coa` (UDP, timeout, verifies the reply, returns `{"result": "CoA-ACK"}` or the NAK and Error-Cause), `QuarantineList` (file of MACs, atomic rewrite), `record(incidents_dir, incident)` |
| `nac/secops/services.py` | The three HTTP services in 2.12.7 on `ThreadingHTTPServer`. useridd tails its log files (keeps offsets, handles partial lines and rotation), pushes payloads to the firewall URL with the API key. mockpan checks the key, parses the XML with the standard library, keeps an IP to user table. playbook implements `/alert` and `/release` (flow H in 2.7). Request bodies capped at 64 KB (413 over it); bad JSON or XML returns 400, not a stack trace. useridd feeds each poll's lines from both logs in event-time order, since a session can fail over between servers |
| `tests/test_secops.py` | The tests below |

**Tests to write first.**

1. Login only once the IP is known, then logout on Stop.
2. MAB devices are never mapped.
3. `host/laptop1.corp.nac.test` maps to `nac\laptop1$`.
4. An IP change sends logout then login.
5. Accounting-On clears that NAS only.
6. Garbage lines are dropped and counted.
7. The uid-message XML has the shape in the PAN-OS documentation.
8. Quarantine list add, remove, idempotent.
9. The playbook's CoA over real UDP on loopback against the phase 8 CoA handler applies QUARANTINE.
10. mockpan accepts login and logout with the right key, refuses a wrong key.
11. useridd tails files and skips partial lines until they're complete.
12. The alert flow with fakes, including the 404 path.

**Tasks.**

1. Write the files, `make images redeploy`.
2. Try the flow by hand once before phase 11 automates it:
   ```bash
   curl -s 172.20.25.24:8081/mappings                 # ip -> nac\laptop1$, nac\alice
   IP=$(docker exec clab-nac-h2 sh -c "ip -4 -o addr show dev eth1" | awk '{print $4}' | cut -d/ -f1)
   curl -s -X POST 172.20.25.24:8082/alert -H 'Content-Type: application/json' \
        -d "{\"ip\": \"$IP\", \"reason\": \"manual test\"}"
   curl -s 172.20.25.11:9200/sessions | jq '.[] | select(.port=="eth2") | .acl'   # "QUARANTINE"
   docker exec clab-nac-h2 curl -s -m 3 http://10.80.100.30/    # portal works
   docker exec clab-nac-h2 curl -s -m 3 http://10.80.100.20/ || echo blocked
   curl -s -X POST 172.20.25.24:8082/release -H 'Content-Type: application/json' \
        -d '{"mac": "02:00:00:00:00:22"}'
   ```

**Acceptance check.**

```bash
.venv/bin/python -m pytest tests/test_secops.py && make images redeploy \
  && timeout 120 bash -c 'until curl -s 172.20.25.24:8081/mappings | grep -q "laptop1\\$" \
       && curl -s 172.20.25.24:8081/mappings | grep -q "alice"; do sleep 3; done' \
  && echo PASS
```

### Phase 11: Scenarios and lab CI (10 h)

**Goal.** Every flow in section 2.7 is an automated scenario with a pass or fail result, and the whole lab runs on a GitHub runner on every push.

**The scenarios (given in full; they define "done" for the lab).**

**`verify/scenarios.yaml`**

```yaml
# Lab scenarios. `nac lab scenarios --group core` runs every scenario in that group,
# in file order, and writes reports/scenarios.md. Steps are defined in
# nac/labctl/runner.py (step_<name>). Hosts: h1 EAP-TLS laptop, h2 PEAP user,
# h3 printer (MAB), h4 unknown device, h5 the "bad certificate" laptop.
scenarios:
  - id: S01
    group: core
    title: RADIUS servers answer before the switch is involved (eapol_test, radclient)
    steps:
      - sh: {node: secops, cmd: "nac radius-selftest --server 10.80.100.11 --events /lab/events/radius1.log", contains: "SELFTEST PASS", timeout: 180}
      - sh: {node: secops, cmd: "nac radius-selftest --server 10.80.100.12 --events /lab/events/radius2.log", contains: "SELFTEST PASS", timeout: 180}

  - id: S02
    group: core
    title: EAP-TLS laptop lands in CORP and reaches the app
    steps:
      - session: {host: h1, state: authorized, method: dot1x, vlan: 20, acl: null, within: 20}
      - ip: {host: h1, subnet: 10.80.20.0/24}
      - reach: {from: h1, url: "http://10.80.100.20/", expect: ok}

  - id: S03
    group: core
    title: PEAP employee (alice) lands in CORP, real name in accounting despite anonymous outer identity
    steps:
      - supplicant: {host: h2, conf: alice}
      - session: {host: h2, state: authorized, method: dot1x, vlan: 20, acl: null, within: 20}
      - ip: {host: h2, subnet: 10.80.20.0/24}
      - reach: {from: h2, url: "http://10.80.100.20/", expect: ok}
      - reach: {from: h2, url: "http://203.0.113.10/", expect: ok}
      - mapping: {host: h2, user: "nac\\alice"}

  - id: S04
    group: core
    title: PEAP contractor (bob) gets CORP plus the CONTRACTOR ACL
    steps:
      - supplicant: {host: h2, conf: bob}
      - session: {host: h2, state: authorized, method: dot1x, vlan: 20, acl: CONTRACTOR, within: 25}
      - ip: {host: h2, subnet: 10.80.20.0/24}
      - reach: {from: h2, url: "http://10.80.100.20/", expect: ok}
      - reach: {from: h2, url: "http://10.80.100.30/", expect: blocked}
      - reach: {from: h2, url: "http://10.80.100.20:9100/", expect: blocked}
      - mapping: {host: h2, user: "nac\\bob"}

  - id: S05
    group: core
    title: Wrong password is rejected, port held, no address
    steps:
      - supplicant: {host: h2, conf: eve}
      - session: {host: h2, state: held, within: 25}
      - log: {node: radius1, contains: "auth|Access-Reject|anonymous@nac.test"}
    cleanup:
      - supplicant: {host: h2, conf: alice}

  - id: S06
    group: core
    title: Printer without a supplicant gets in by MAB into IOT with the IOT ACL
    steps:
      - session: {host: h3, state: authorized, method: mab, vlan: 40, acl: IOT, within: 30}
      - ip: {host: h3, subnet: 10.80.40.0/24}
      - reach: {from: h3, url: "http://10.80.100.20:9100/", expect: ok}
      - reach: {from: h3, url: "http://10.80.100.20/", expect: blocked}

  - id: S07
    group: core
    title: Unknown device fails MAB and lands in GUEST (internet only)
    steps:
      - session: {host: h4, state: authorized, method: guest, vlan: 30, within: 30}
      - ip: {host: h4, subnet: 10.80.30.0/24}
      - reach: {from: h4, url: "http://203.0.113.10/", expect: ok}
      - reach: {from: h4, url: "http://10.80.100.20/", expect: blocked}

  - id: S08
    group: core
    title: Revoked, expired, wrong-EKU and rogue-CA certificates are all refused
    steps:
      - supplicant: {host: h5, conf: laptop2.corp.nac.test}
      - session: {host: h5, state: held, within: 25}
      - log: {node: radius1, contains: "auth|Access-Reject|host/laptop2.corp.nac.test"}
      - supplicant: {host: h5, conf: laptop3.corp.nac.test}
      - log: {node: radius1, contains: "auth|Access-Reject|host/laptop3.corp.nac.test", timeout: 40}
      - supplicant: {host: h5, conf: laptop4.corp.nac.test}
      - log: {node: radius1, contains: "auth|Access-Reject|host/laptop4.corp.nac.test", timeout: 40}
      - supplicant: {host: h5, conf: rogue.corp.nac.test}
      - log: {node: radius1, contains: "auth|Access-Reject|host/rogue.corp.nac.test", timeout: 40}
      - no_ip: {host: h5, wait: 2}

  - id: S09
    group: core
    title: Single-host port drops a second MAC (spoofing attempt)
    steps:
      - session: {host: h1, state: authorized, method: dot1x}
      - sh: {node: h1, cmd: "ip link add link eth1 name spoof0 address 02:00:00:00:66:66 type macvlan && ip link set spoof0 up && ip addr add 10.80.20.250/24 dev spoof0 && ! ping -c 2 -W 1 -I spoof0 10.80.20.1"}
      - event: {host: h1, event: violation}
      - reach: {from: h1, url: "http://10.80.100.20/", expect: ok}
    cleanup:
      - sh: {node: h1, cmd: "ip link del spoof0 || true"}

  - id: S10
    group: core
    title: Quarantine from an alert (CoA Filter-Id), persists across re-auth, then release
    setup:
      - supplicant: {host: h2, conf: alice}
      - session: {host: h2, state: authorized, method: dot1x, acl: null}
      - ip: {host: h2, subnet: 10.80.20.0/24}
    steps:
      - alert: {host: h2, reason: "lab: C2 beacon"}
      - session: {host: h2, acl: QUARANTINE, within: 5}
      - reach: {from: h2, url: "http://10.80.100.30/", expect: ok}
      - reach: {from: h2, url: "http://10.80.100.20/", expect: blocked}
      - reach: {from: h2, url: "http://203.0.113.10/", expect: blocked}
      - coa: {host: h2, args: "--command reauthenticate"}
      - sleep: {seconds: 3}
      - session: {host: h2, state: authorized, acl: QUARANTINE, within: 20}
      - release: {host: h2}
      - session: {host: h2, state: authorized, acl: null, within: 20}
      - reach: {from: h2, url: "http://10.80.100.20/", expect: ok}

  - id: S11
    group: core
    title: CoA Disconnect restarts the session; the supplicant gets back in
    steps:
      - coa: {host: h1, args: "--disconnect", expect: "Disconnect-ACK"}
      - event: {host: h1, event: cleared}
      - session: {host: h1, state: authorized, method: dot1x, vlan: 20, within: 25}

  - id: S12
    group: core
    title: CoA for a session that doesn't exist gets a NAK 503
    steps:
      - sh: {node: secops, cmd: "nac coa --nas 10.80.10.2 --mac 02:00:00:00:99:99 --filter-id QUARANTINE", contains: "CoA-NAK error 503"}

  - id: S13
    group: core
    title: Runtime revocation only bites at the next authentication
    setup:
      - supplicant: {host: h5, conf: laptop5.corp.nac.test}
      - session: {host: h5, state: authorized, method: dot1x, vlan: 20, within: 30}
    steps:
      - revoke: {cn: laptop5.corp.nac.test}
      - sleep: {seconds: 15}
      - session: {host: h5, state: authorized, method: dot1x}
      - coa: {host: h5, args: "--command reauthenticate"}
      - session: {host: h5, state: held, within: 30}

  - id: S14
    group: core
    title: radius1 down, sw1 marks it dead and fails over to radius2
    steps:
      - radius: {node: radius1, state: down}
      - supplicant: {host: h2, conf: alice}
      - session: {host: h2, state: authorized, method: dot1x, vlan: 20, within: 40}
      - server: {name: radius1, alive: false}
      - log: {node: radius2, contains: "auth|Access-Accept|anonymous@nac.test"}
    cleanup:
      - radius: {node: radius1, state: up}
      - server: {name: radius1, alive: true, timeout: 30}

  - id: S15
    group: core
    title: Both servers down, new logins land in CRITICAL, back to CORP when a server returns
    steps:
      - radius: {node: radius1, state: down}
      - radius: {node: radius2, state: down}
      - supplicant: {host: h2, conf: alice}
      - session: {host: h2, state: authorized, method: critical, vlan: 50, within: 60}
      - ip: {host: h2, subnet: 10.80.50.0/24, timeout: 40}
      - reach: {from: h2, url: "http://10.80.100.20/", expect: ok}
      - radius: {node: radius2, state: up}
      - session: {host: h2, state: authorized, method: dot1x, vlan: 20, within: 60}
      - ip: {host: h2, subnet: 10.80.20.0/24, timeout: 40}
    cleanup:
      - radius: {node: radius1, state: up}
      - radius: {node: radius2, state: up}

  - id: S16
    group: core
    title: BlastRADIUS hardening, an Access-Request without Message-Authenticator is dropped
    steps:
      - sh: {node: secops, cmd: "nac radius-selftest --server 10.80.100.11 --events /lab/events/radius1.log --only blastradius", contains: "DROPPED"}

  - id: S17
    group: slow
    title: Session-Timeout 60 with Termination-Action reauthenticates without dropping the port
    steps:
      - supplicant: {host: h2, conf: carol}
      - session: {host: h2, state: authorized, method: dot1x, within: 25}
      - mark: {name: t0}
      - sleep: {seconds: 75}
      - event: {host: h2, event: reauth}
      - session: {host: h2, state: authorized, method: dot1x}
      - reach: {from: h2, url: "http://10.80.100.20/", expect: ok}
    cleanup:
      - supplicant: {host: h2, conf: alice}

  - id: S18
    group: slow
    title: Logoff closes the port and removes the User-ID mapping (Accounting Stop)
    steps:
      - supplicant: {host: h2, conf: alice}
      - mapping: {host: h2, user: "nac\\alice"}
      - sh: {node: h2, cmd: "wpa_cli -i eth1 logoff"}
      - session: {host: h2, state: connecting, within: 10}
      - mapping: {host: h2, user: null}
      - reach: {from: h2, url: "http://10.80.100.20/", expect: blocked}
    cleanup:
      - sh: {node: h2, cmd: "wpa_cli -i eth1 logon"}
```

**Files.**

| File | Must do |
|---|---|
| `verify/scenarios.yaml` | As above |
| `nac/labctl/__init__.py` | Empty |
| `nac/labctl/lab.py` | Constants for the lab (management IPs, host to port map `h1..h5 -> eth1..eth5`, API URLs). `exec(node, cmd)` via `docker exec clab-nac-<node> sh -c`, `get`/`post` JSON, `session(host)`, `host_ip`, `host_mac`, `wait(fn, timeout)` |
| `nac/labctl/runner.py` | Load and validate the scenario file. One method per step type in 2.12.8. Run `setup`, `steps`, then `cleanup` always. Record each scenario's time and failure detail. `log` steps only count lines with an epoch at or after the scenario's start (stale lines from earlier scenarios would pass wrongly). Write the Markdown report |
| `tests/test_runner.py` | The tests below, against a fake lab |
| `.github/workflows/ci.yml` | The full file in section 5.2 |

**Tests to write first.**

1. The real scenario file loads and validates (18 scenarios, unique ids, known step types).
2. A passing and a failing scenario against a fake lab, and the report.
3. A `log` step ignores lines written before the scenario started.

**Tasks.**

1. `make scenarios` until 16/16 core pass, then `make scenarios GROUP=slow`.
2. Add the `lab` job and push. The first CI lab run usually fails on timing; raise a `within:` only after reading why it was slow in the uploaded report and event logs.

**Acceptance check.**

```bash
.venv/bin/python -m pytest tests/test_runner.py && make scenarios      # "16/16 passed", exit 0
gh run watch --exit-status        # after pushing: the CI run (both jobs) is green
```

### Phase 12: README, demo, resume bullets (6 h)

**Goal.** Someone who never talks to you understands the lab in two minutes and can run it in twenty.

**Tasks.**

1. Write `README.md` from the outline in section 6.1. Paste real output from your runs (the sessions table, a scenario report, a User-ID mapping, an incident JSON), not made-up output.
2. Record the demo from section 6.2 (asciinema is free; or a screen recording turned into a GIF) into `docs/`.
3. Put the latest scenario report from CI in `docs/`.
4. Update the resume bullets in 6.3 with your real numbers.

**Acceptance check.**

```bash
make ci && python3 - <<'EOF' && echo PASS
import pathlib, sys
readme = pathlib.Path("README.md").read_text()
need = ["## Why", "## Topology", "## How it works", "## Quick start", "## Scenarios", "## What I learned"]
missing = [h for h in need if h not in readme]
dashes = [n for n, line in enumerate(readme.splitlines(), 1) if "—" in line or "–" in line]
if missing or dashes:
    sys.exit(f"missing sections {missing}, em or en dashes on lines {dashes}")
EOF
```

### Phase 13: Stretch (optional)

| Item | What to build | Effort |
|---|---|---|
| RadSec (RFC 6614) | FreeRADIUS `listen` with `proto = tcp` and a `tls` section on 2083; a TLS transport in `nac/radius/client.py`; the switch gets a client certificate from the lab CA. Removes the shared secret from the wire, the long-term BlastRADIUS fix | 12 h |
| EAP-TLS 1.3 (RFC 9190) | Raise `tls_max_version` to 1.3 and set `phase1="tls_disable_tlsv1_3=0"` in the supplicant. Check first whether the 2.10 and 3.2.5 versions behave (W23), or move both to newer versions | 6 h |
| Multi-domain (voice) | A phone endpoint, `device-traffic-class=voice` Cisco-AVPair, two MACs with different VLANs on one port (per-port bridge VLAN membership won't do; needs per-MAC handling). Big change to session.py | 16 h |
| Downloadable ACLs | `Cisco-AVPair = "ip:inacl#1=..."` parsed into nftables rules instead of named Filter-Id ACLs | 6 h |
| DHCP profiling | Fingerprint option 55 and the vendor class from the AF_PACKET tap, send it in accounting, use it in policy | 10 h |
| Second access switch | sw2 with its own NAS IP and secret, to show per-NAS policy and Accounting-On scope | 4 h |
| Metrics | Prometheus endpoint on nacd (sessions by method and VLAN, RADIUS latency, dead servers) and a Grafana dashboard | 6 h |
| MACsec | Custom WSL kernel with `CONFIG_MACSEC=y`, wpa_supplicant `macsec_policy=1`, MKA keyed from EAP-TLS | 20 h+ |

## 5. Test plan and CI

### 5.1 Test layers

| Layer | Where | What it proves | Command |
|---|---|---|---|
| Unit | laptop, CI `unit` job | Protocol and state machine logic, the tests listed in each phase | `make test` |
| Golden | laptop, CI | Rendered FreeRADIUS data, switch config and supplicant configs only change on purpose | `make golden` then `git diff tests/golden` |
| Static | laptop, CI | ruff, shellcheck, policy lint, every YAML parses | `make lint` |
| Data-plane spike | laptop (phase 2) | The kernel behaviours nacd needs, on your kernel | `make spike` |
| RADIUS self-test | laptop (phase 6), lab S01 | Every identity against each server, without a switch | `make radius-only` |
| Smoke | laptop (phase 9) | Default port states, DHCP, reachability | `make smoke` |
| Scenarios | laptop, CI `lab` job | Every flow in section 2.7, end to end | `make scenarios`, `make scenarios GROUP=slow` |

Unit test files (the cases are listed in the phase that creates each one):

| File | Phase | Covers |
|---|---|---|
| test_radius_packet.py | 3 | RFC 2865 vectors, authenticators, Message-Authenticator for all packet types, tags, EAP splitting, VSAs; pyrad cross-checks |
| test_pki.py | 4 | Real TLS 1.2 handshakes: good, revoked, expired, wrong EKU, rogue CA, server name and EKU |
| test_policy_render.py | 5 | Lint rules (negative cases), golden files, nacd config round trip |
| test_session.py | 7 | The port state machine (section 2.8) |
| test_radius_client.py | 8 | Retransmit, failover, dead servers, Status-Server, MAB password, UDP loopback |
| test_coa.py | 8 | RFC 5176 handling and every Error-Cause the NAS returns |
| test_enforce_dhcp.py | 9 | ACL compiler, nftables text, bridge command sequence, leftover VLAN cleanup, DHCPACK parsing |
| test_daemon.py | 9 | Frame routing and action dispatch with fake sockets |
| test_secops.py | 10 | Accounting to User-ID, XML payloads, mock PAN-OS, playbook with a real UDP CoA |
| test_runner.py | 11 | Scenario runner pass, fail, report, stale log lines |

Lab scenarios (`verify/scenarios.yaml`):

| ID | Group | Scenario | Proves |
|---|---|---|---|
| S01 | core | RADIUS self-test against radius1 and radius2 | Both servers' policy, before the switch matters |
| S02 | core | EAP-TLS laptop lands in CORP and reaches the app | Flow A, DHCP, routing |
| S03 | core | PEAP alice in CORP, real name in User-ID | Flow B, W18, W19, accounting to User-ID |
| S04 | core | PEAP bob gets the CONTRACTOR ACL | Filter-Id from the inner tunnel, ACL enforcement |
| S05 | core | eve's wrong password: held, no address | Reject path, quiet period |
| S06 | core | Printer by MAB into IOT with the IOT ACL | Flow C, MAC format, MAB timing |
| S07 | core | Unknown device to GUEST, internet only | Flow D, core policy |
| S08 | core | Revoked, expired, wrong-EKU and rogue certs refused | Flow E, every certificate failure |
| S09 | core | Second MAC on a port is dropped | Single-host enforcement |
| S10 | core | Quarantine from an alert, survives re-auth, release | Flow H, W36 |
| S11 | core | CoA Disconnect; supplicant gets back in | RFC 5176 Disconnect |
| S12 | core | CoA for a missing session gets NAK 503 | Error-Cause handling |
| S13 | core | Runtime revocation bites at the next authentication | W15, CRL reload |
| S14 | core | radius1 down: dead marking and failover | Flow F step 1 |
| S15 | core | Both down: CRITICAL, back to CORP on revival | Flow F steps 2 and 3 |
| S16 | core | Access-Request without Message-Authenticator dropped | W37, BlastRADIUS |
| S17 | slow | carol reauthenticates at Session-Timeout 60 without losing the port | Flow G |
| S18 | slow | Logoff closes the port and removes the User-ID mapping | Accounting Stop to User-ID logout |

### 5.2 GitHub Actions

Two jobs. `unit` runs on every push (about 1 minute). `lab` needs `unit`, builds both images, deploys all 13 nodes on the runner, runs the core scenarios, uploads the report and the RADIUS event logs, and always destroys the lab. The weekly cron catches Ubuntu package updates and Containerlab changes before you find them in a demo. CI builds a fresh PKI on every run, so it never sees an expired CRL; on your laptop, `make crl` (or `make redeploy`) at least weekly (W14).

**`.github/workflows/ci.yml`**

```yaml
name: ci

on:
  push:
  pull_request:
  workflow_dispatch:
  schedule:
    - cron: "17 9 * * 1"        # weekly: catches Ubuntu package and Containerlab drift

jobs:
  unit:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install
        run: |
          python -m venv .venv
          .venv/bin/pip install -q -e '.[dev]'
      - name: Lint
        run: |
          command -v shellcheck >/dev/null || sudo apt-get install -y shellcheck
          .venv/bin/ruff check .
          shellcheck -x -e SC1091 scripts/*.sh lab/nodes/*/*.sh lab/nodes/radius/quarantine-check
          .venv/bin/nac lint
      - name: Unit tests (includes real TLS handshakes against a fresh PKI)
        run: .venv/bin/python -m pytest
      - name: Golden files are current
        run: |
          rm -rf /tmp/golden
          .venv/bin/nac render --secrets tests/fixtures/secrets -o /tmp/golden
          diff -r /tmp/golden tests/golden

  lab:
    needs: unit
    runs-on: ubuntu-24.04
    timeout-minutes: 40
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install Containerlab
        run: bash -c "$(curl -sL https://get.containerlab.dev)" -- -v 0.83.0
      - name: Preflight
        run: bash scripts/preflight.sh
      - name: Images
        run: make images
      - name: Deploy
        run: make up
      - name: Core scenarios
        run: make scenarios GROUP=core
      - name: Logs on failure
        if: failure()
        run: |
          for n in sw1 radius1 radius2 secops h1 h2 h3 h4 h5; do
            echo "::group::$n"; docker logs --tail 80 "clab-nac-$n" || true; echo "::endgroup::"
          done
          curl -s http://172.20.25.11:9200/state || true
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: nac-reports
          path: |
            reports/
            build/events/
      - name: Destroy
        if: always()
        run: make destroy
```

## 6. README outline, demo scenarios, resume bullets

### 6.1 README outline

1. **Title and one paragraph**: what it is, in plain words. Badge for CI.
2. **Why**: the wall-jack problem from section 1.2 in four sentences, and who runs this in real life (ISE, ClearPass).
3. **Topology**: the ASCII diagram, the VLAN table (2.6), and the identity table (2.9 policy).
4. **How it works**: one short paragraph each for nacd (state machine, two enforcement layers), FreeRADIUS policy (rendered from YAML), CoA quarantine, User-ID. Link the matching section of PROJECT_SPEC.md.
5. **Quick start**: `make preflight images up smoke scenarios`, with the expected output pasted from a real run.
6. **Scenarios**: the 18-row table with the latest CI report linked.
7. **Design decisions**: why a custom authenticator instead of hostapd; why netdev chains instead of a bridge table (WSL kernel); why quarantine is an ACL and not a VLAN; why critical VLAN is fail-open and how it's limited.
8. **Mapping to Cisco ISE, Aruba ClearPass, Palo Alto**: appendix B in short form.
9. **What I learned**: three or four real things that bit you (your own W items).
10. **Limits**: no MACsec on WSL, single-host only, mock firewall, lab passwords.

### 6.2 Demo scenarios (about 5 minutes, recorded)

1. **Admission** (60 s): `make sessions` right after `make up`, read it like `show access-session`: two laptops in CORP by 802.1X, the printer in IOT by MAB, the unknown device in GUEST, the revoked laptop held. One `freeradius -X` line showing "certificate revoked".
2. **Who is behind this IP** (30 s): `curl 172.20.25.24:8081/mappings`: `nac\laptop1$` and `nac\alice`, not "anonymous".
3. **Quarantine** (90 s): post an alert for alice's IP, show the CoA-ACK in the incident file, the session's ACL turn to QUARANTINE, the portal reachable and the app blocked. Unplug and replug h2 (`ip link set eth1 down/up` on the switch side): still quarantined. Release.
4. **RADIUS outage** (60 s): `radius-ctl.sh stop` on both servers, bounce h2: CRITICAL VLAN 50, app reachable, internet not. Start radius1: h2 back in CORP within one probe interval.
5. **Proof** (30 s): the green CI run with both jobs, and the uploaded scenario report.

### 6.3 Resume bullets

Written plain and short on purpose. Fill the brackets from your own runs; don't round up.

1. Built a network access control lab in Containerlab: wrote an 802.1X and MAB authenticator in Python for a Linux access switch, with FreeRADIUS doing EAP-TLS and PEAP, and VLANs and port ACLs generated from one policy file.
2. Fed RADIUS accounting into Palo Alto User-ID (XML API format) and built a quarantine playbook that isolates a host by CoA in about [ ] seconds after an alert, and keeps it isolated when it re-authenticates.
3. Automated 18 lab scenarios in GitHub Actions, including revoked and rogue certificates, RADIUS failover, critical VLAN and BlastRADIUS hardening, running the full [13] node lab on every push.

## 7. CLAUDE.md

Put this at the repo root. It's short on purpose: the spec has the detail. It stays on your machine: `.gitignore` lists it, and it's never committed or pushed.

**`CLAUDE.md`**

```markdown
# CLAUDE.md

Network Access Control lab: a Python 802.1X/MAB authenticator (nacd) on a Linux
bridge, FreeRADIUS 3.2.5 policy rendered from policy/nac.yaml, CoA quarantine,
and RADIUS accounting to PAN-OS User-ID payloads. PROJECT_SPEC.md is the source
of truth; build phases in order and don't start a phase until its check passes.

## Commands
1. `make test` unit tests, no lab needed. `make lint` ruff, shellcheck, policy lint.
2. `make spike` phase 2 data-plane check. `make radius-only` phase 6 FreeRADIUS check.
3. `make images && make up` build and deploy. `make smoke`, then `make scenarios`.
4. `make golden` after an intended change to rendered output, then review the diff.
5. `curl -s 172.20.25.11:9200/sessions` the switch's sessions.

## Rules
1. Pure logic stays pure: nac/authn/session.py, coa.py, radius/packet.py, render.py
   take events and return actions or text. I/O lives in daemon.py and services.py.
   Every behaviour change gets a unit test in the matching tests/ file first.
2. Never commit anything under build/ or pki/out/ (keys, secrets).
3. WSL2 has no nftables bridge family: switch enforcement uses netdev ingress
   chains plus bridge VLAN membership. Don't "fix" this by using `table bridge`.
4. Never `docker restart` a lab node: it loses its Containerlab links. Use
   `make redeploy`, or `/lab/bin/radius-ctl.sh stop|start` on the RADIUS nodes.
5. FreeRADIUS changes: edit lab/raddb/ or the renderer, then check with
   `docker exec clab-nac-radius1 freeradius -XC`.
6. When a fix changes behaviour described in PROJECT_SPEC.md, update the spec in
   the same commit.
7. Writing outside code: no em or en dashes, no dash bullets, no emojis.
8. This file is local only. It's in .gitignore; never `git add -f` it or mention it
   in the README or other committed files.
```

## Appendix A. Interview Q&A

Short answers at CCNP ENCOR depth, each tied to something you can show in this lab.

1. **Walk me through 802.1X on a wired port.** Three roles: supplicant (the endpoint), authenticator (the switch), authentication server (RADIUS). The switch talks EAP over LAN (EAPOL, Ethertype 0x888E, to 01:80:C2:00:00:03) with the endpoint and EAP inside RADIUS (EAP-Message, RFC 3579) with the server. It's a relay: the switch doesn't understand the TLS inside. When the server sends Access-Accept, the switch opens the port with whatever authorization came back. Show: `make sessions` and a tcpdump of EAPOL on sw1.
2. **EAP-TLS or PEAP?** EAP-TLS: both sides present certificates, no password to phish, revocation per device. PEAP: only the server has a certificate; the user's password is checked inside the tunnel with MSCHAPv2. EAP-TLS is stronger and is where most enterprises are heading, but needs a PKI and device enrolment (in real life, Intune or GPO auto-enrolment).
3. **Why must the supplicant validate the RADIUS server?** Otherwise anyone with a fake RADIUS server (an evil twin on Wi-Fi, or a rogue switch) completes PEAP and captures the MSCHAPv2 exchange, which can be cracked offline. Fix: trusted CA plus the server name (`ca_cert` and `domain_match` here).
4. **What is MAB and why is it weak?** The switch sends the device's MAC as username and password. MACs are easy to spoof (MAC is printed on the printer's label). Mitigate with a tight ACL for MAB devices, profiling, single-host ports, and moving devices to certificates when they can. Show: S09 (spoofed second MAC dropped) and the IOT ACL.
5. **Order versus priority.** Order is what the switch tries first (dot1x, then MAB after the 802.1X timeout). Priority decides which method can take over an authorized session: with dot1x above MAB, a device that starts speaking EAPOL after MAB succeeded gets 802.1X. In this lab: 802.1X preempts MAB, and a failed 802.1X attempt keeps the MAB session.
6. **What happens when RADIUS is down?** The switch marks the server dead after its dead criteria, tries the next one, and when all are dead applies the "server dead" action: usually a critical VLAN with limited access. When a server comes back (detected by test probes, here Status-Server), "server alive" reinitializes those ports so they authenticate properly. The tradeoff is fail-open versus fail-closed. Show: S14 and S15.
7. **How does RADIUS give a VLAN?** RFC 3580: Tunnel-Type = VLAN (13), Tunnel-Medium-Type = IEEE-802 (6), Tunnel-Private-Group-Id = the VLAN number or name. These are tagged attributes (RFC 2868). If the VLAN doesn't exist on the switch, authorization fails.
8. **VLAN, named ACL or downloadable ACL?** VLAN changes the subnet (needs a new IP). A named ACL (Filter-Id) or a downloadable ACL changes what the session may reach without changing the IP, which is why quarantine here is an ACL. Every ACL must permit DHCP and DNS, or the device never gets an address (W24).
9. **What is CoA?** RFC 5176: the RADIUS server (or any dynamic authorization client) sends CoA-Request or Disconnect-Request to the NAS on UDP 3799 (Cisco defaults to 1700) to change or end an existing session. Common Cisco commands: reauthenticate, bounce-host-port, disable-host-port. The NAS answers ACK or NAK with an Error-Cause. Show: S10 to S12.
10. **How would you quarantine a compromised laptop from the SOC?** The EDR alert triggers a playbook (XSOAR), which asks the NAC to apply a quarantine policy to that endpoint (ISE ANC). The NAC sends CoA to the switch, and remembers the endpoint so a re-authentication doesn't undo it. Here: `/alert` on the playbook, CoA Filter-Id QUARANTINE, the quarantine list in FreeRADIUS, S10.
11. **How does the firewall know which user is on an IP?** User-ID. Sources include the Windows agent, syslog parsing, GlobalProtect, and the XML API. NAC accounting is one of the best sources because it has the MAC, the IP and the authenticated identity in one place. Here: RADIUS accounting, then the documented `uid-message` XML to the firewall's `type=user-id` API.
12. **A user authenticates but shows up as "anonymous" in logs.** PEAP outer identity. The server must return the real User-Name in the Access-Accept, and the switch must use it for accounting.
13. **What is BlastRADIUS?** CVE-2024-3596: RADIUS integrity relies on MD5 in the response authenticator, and an attacker on path can forge an Access-Accept with a chosen-prefix collision. The fix is to require Message-Authenticator (HMAC-MD5 over the whole packet) as the first attribute of Access-Request and every reply, and longer term RADIUS over TLS. Show: S16.
14. **A device's certificate was revoked but it's still on the network. Why?** Certificates are checked only during authentication. Fix: trigger a re-authentication with CoA, keep reauth timers reasonable, and make sure the server's CRL (or OCSP) is fresh. Show: S13.
15. **The printer passes MAB but never gets an IP.** Usual suspects: MAB started after the printer gave up on DHCP (802.1X timeouts), the ACL doesn't allow DHCP, or a VLAN change after it already had an address from another VLAN.
16. **Host modes.** single-host: one MAC. multi-host: first MAC authenticates, the rest ride along (risky). multi-domain: one data device and one voice device. multi-auth: every MAC authenticates separately. This lab is single-host.
17. **How do you troubleshoot "can't connect" on IOS?** `show access-session interface <if> details` (method, state, VLAN, ACL, server), `debug dot1x` or `debug access-session`, `test aaa group`, then the RADIUS server's live logs (ISE Live Logs, FreeRADIUS `-X` here). Appendix C has the lab equivalents.
18. **How does MACsec relate to 802.1X?** 802.1X with EAP-TLS can derive keys for MKA (802.1X-2010), which then encrypts the link with MACsec (802.1AE). It protects against someone inserting a device between the endpoint and the switch. Not in this lab: the WSL kernel lacks MACsec.

## Appendix B. Mapping to Cisco, Aruba and Palo Alto

Items marked **(verify)** are from memory, not checked for this spec. Check them against current vendor docs before you quote them in an interview.

**Switch side (nacd versus Cisco IOS XE):**

| This lab | Cisco IOS XE |
|---|---|
| nacd started on sw1 | `aaa new-model`, `dot1x system-auth-control` (verify) |
| `radius.servers` in policy | `radius server ISE1` with `address ipv4 ... auth-port 1812 acct-port 1813` and `key` (verify) |
| Status-Server probes every 10 s | `automate-tester username <probe> probe-on` under the radius server (verify) |
| dead_tries 1, deadtime 60 s | `radius-server dead-criteria time 2 tries 1`, `radius-server deadtime 1` (minutes) (verify) |
| Port in `ports:` | `authentication port-control auto`, `dot1x pae authenticator`, `mab` (verify) |
| `order: [dot1x, mab]`, dot1x preempts MAB | `authentication order dot1x mab`, `authentication priority dot1x mab` (verify) |
| guest_vlan for failed MAB | `authentication event fail action next-method` plus a MAB-reject handling; the classic `authentication event no-response action authorize vlan` is the closest (verify) |
| critical_vlan | `authentication event server dead action authorize vlan 50` (verify) |
| Reinitialize when a server returns | `authentication event server alive action reinitialize` (verify) |
| Session-Timeout and Termination-Action from RADIUS | `authentication periodic`, `authentication timer reauthenticate server` (verify) |
| tx_period, max_reauth_req, quiet_period | `dot1x timeout tx-period`, `dot1x max-reauth-req`, `dot1x timeout quiet-period` (verify) |
| Single-host, second MAC dropped | `authentication host-mode single-host`, `authentication violation restrict` (verify) |
| Accounting Start, Interim, Stop, Accounting-On | `aaa accounting dot1x default start-stop group <group>`, `aaa accounting update periodic` (verify) |
| IP in accounting from DHCP snooping | Device tracking (`device-tracking` policy) plus `radius-server attribute 8 include-in-access-req` (verify) |
| CoA listener on UDP 3799 | `aaa server radius dynamic-author`, `client <ip> server-key <key>`, `port 1700` by default (verified: Cisco and partner docs say 1700) |
| `curl :9200/sessions` | `show access-session`, `show access-session interface <if> details` |
| New IOS XE syntax | IBNS 2.0: `policy-map type control subscriber`, `access-session` commands (verify) |

**Server side (FreeRADIUS here versus Cisco ISE and Aruba ClearPass):**

| This lab | Cisco ISE | Aruba ClearPass |
|---|---|---|
| `clients.conf` (NAS IP, secret) | Network Devices (RADIUS secret, CoA port) | Network Devices |
| `policy/nac.yaml` rendered to unlang | Policy Sets, Authentication and Authorization policies | Services, Enforcement Policies |
| `check-eap-tls` CN rules | Certificate Authentication Profile, conditions on certificate attributes (verify) | Authentication method EAP-TLS with certificate attribute rules (verify) |
| `users` (PEAP) | Internal Users or AD join point | Local User Repository or AD |
| `authorized_macs` (MAB) | Endpoint Identity Groups, MAB allowed list (verify) | Endpoints repository, Static Host Lists (verify) |
| Reply items (VLAN, Filter-Id, Class) | Authorization Profiles (VLAN, dACL, Filter-ID) (verify) | Enforcement Profiles (RADIUS attributes, Aruba roles) (verify) |
| `nac_quarantine_check` + quarantine list | ANC policy Quarantine on the endpoint (verify) | Endpoint attribute plus enforcement condition (verify) |
| Playbook CoA | ANC triggers CoA; pxGrid or API from XSOAR (verify) | RADIUS CoA enforcement profiles, API (verify) |
| Event log lines | Live Logs, Live Sessions | Access Tracker |
| `freeradius -X` | Live Logs details, debug logs on the PSN (verify) | Access Tracker details, TIPS logs (verify) |
| CRL check every 10 s | Trusted Certificates: CRL distribution and OCSP (verify) | Certificate Revocation Lists in ClearPass (verify) |

**Firewall and SOC side:**

| This lab | Palo Alto and Cortex |
|---|---|
| useridd pushes `uid-message` login and logout | PAN-OS XML API `type=user-id` (verified in PAN-OS docs) |
| `nac\alice` mapping with an IP | `show user ip-user-mapping all` (verify) |
| Accounting as the identity source | User-ID syslog parsing from ISE or ClearPass, or the XML API (verify) |
| `/alert` from an EDR | Cortex XDR alert into a Cortex XSOAR playbook (your co-op work) |
| CoA quarantine by playbook | XSOAR Cisco ISE integration, ANC apply (verify) |
| Contractor ACL by Filter-Id | On the firewall: user-based policy using the User-ID group (verify) |

## Appendix C. Troubleshooting

Where to look, in order: the switch's view, the RADIUS server's view, the wire.

| Symptom | Look at | Command |
|---|---|---|
| Port stuck in `connecting` | Is the supplicant talking? | `docker exec clab-nac-sw1 tcpdump -eni eth2 ether proto 0x888e` |
| | Supplicant state | `docker exec clab-nac-h2 wpa_cli -i eth1 status`, `docker exec clab-nac-h2 tail -50 /var/log/wpa_supplicant.log` |
| `authenticating` then timeouts | Requests leaving sw1 and replies coming back | `docker exec clab-nac-sw1 tcpdump -vvni mgmt10 'udp port 1812 or udp port 1813'` |
| | Server marked dead? | `curl -s 172.20.25.11:9200/servers` |
| | Secret or client IP mismatch | `docker logs --tail 50 clab-nac-radius1` |
| Rejected and you don't know why | The server's reasoning | `docker exec -it clab-nac-radius1 sh -c '/lab/bin/radius-ctl.sh stop; freeradius -X'`, then Ctrl-C and `docker exec clab-nac-radius1 /lab/bin/radius-ctl.sh start` |
| Accepted but wrong VLAN or ACL | What the Accept carried | `curl -s 172.20.25.11:9200/events`, `tail build/events/radius1.log` |
| Authorized but no IP | VLAN membership, chain, DHCP | `docker exec clab-nac-sw1 bridge vlan show`, `docker exec clab-nac-sw1 nft list ruleset`, `docker exec clab-nac-core cat /tmp/dnsmasq.leases`, `docker exec clab-nac-core tcpdump -ni eth1.20 port 67` |
| Authorized, IP, can't reach a server | Core policy or the session ACL | `docker exec clab-nac-core nft list ruleset`, counters in `docker exec clab-nac-sw1 nft list chain netdev nac acl_CONTRACTOR` |
| No User-ID mapping | Accounting lines and useridd | `tail build/events/radius*.log`, `curl -s 172.20.25.24:8080/sessions`, `curl -s 172.20.25.24:8080/stats` |
| CoA times out | Port, source and secret | `docker exec clab-nac-sw1 tcpdump -vvni mgmt10 udp port 3799`, `curl -s 172.20.25.11:9200/events` |
| CoA NAK | Error-Cause | `docker exec clab-nac-secops nac coa --nas 10.80.10.2 --mac 02:00:00:00:00:22 --command reauthenticate` prints it |
| A node has no eth1 | It was restarted (W40) | `make redeploy` |

OpenSSL reasons you'll see in `freeradius -X` (confirmed with OpenSSL while writing this spec):

| Certificate | OpenSSL error |
|---|---|
| laptop2 (revoked) | `certificate revoked` |
| laptop3 (expired) | `certificate has expired` |
| laptop4 (serverAuth only) | `unsuitable certificate purpose` |
| rogue (other CA) | `unable to get local issuer certificate` |
| any, after the CRL's nextUpdate | `CRL has expired` (from OpenSSL's error list, not reproduced here) |

## Appendix D. Sources

Checked while writing this spec (December 2026):

1. FreeRADIUS releases (git tags, latest `release_3_2_11`): https://github.com/FreeRADIUS/freeradius-server/tags
2. FreeRADIUS 3.2.5 source, the version the config was checked against (`raddb/radiusd.conf.in`, `raddb/mods-available/eap`, `raddb/sites-available/inner-tunnel`, `raddb/sites-available/check-eap-tls`, `src/lib/radius.c`, `src/modules/rlm_eap/types/rlm_eap_tls/`): https://github.com/FreeRADIUS/freeradius-server/tree/release_3_2_5
3. FreeRADIUS 3.2.11 source (defaults comparison, Docker build files): https://github.com/FreeRADIUS/freeradius-server/tree/release_3_2_11
4. FreeRADIUS official Docker image tags: https://hub.docker.com/r/freeradius/freeradius-server/tags
5. Ubuntu 24.04 packages: https://packages.ubuntu.com/noble-updates/freeradius, https://packages.ubuntu.com/noble-updates/wpasupplicant, https://packages.ubuntu.com/noble-updates/eapoltest, https://packages.ubuntu.com/noble-updates/hostapd, https://packages.ubuntu.com/noble/udhcpc
6. hostapd and wpa_supplicant releases (2.12.2, 2026-12-07): https://w1.fi/releases/
7. wpa_supplicant 2.10 documentation as packaged by Ubuntu (`wpa_supplicant.conf` example, `eapol_test` usage, `hostapd.conf` example), read from the noble packages
8. Microsoft WSL2 kernel configs: https://raw.githubusercontent.com/microsoft/WSL2-Linux-Kernel/linux-msft-wsl-6.6.y/arch/x86/configs/config-wsl and https://raw.githubusercontent.com/microsoft/WSL2-Linux-Kernel/linux-msft-wsl-6.18.y/arch/x86/configs/config-wsl
9. Containerlab releases (0.83.0): https://github.com/srl-labs/containerlab/releases
10. pyrad 2.6.0: https://pypi.org/project/pyrad/
11. RFC 2865 RADIUS: https://www.rfc-editor.org/rfc/rfc2865
12. RFC 2866 RADIUS Accounting: https://www.rfc-editor.org/rfc/rfc2866
13. RFC 2868 Tunnel attributes: https://www.rfc-editor.org/rfc/rfc2868
14. RFC 3579 RADIUS support for EAP: https://www.rfc-editor.org/rfc/rfc3579
15. RFC 3580 IEEE 802.1X RADIUS usage guidelines: https://www.rfc-editor.org/rfc/rfc3580
16. RFC 3748 EAP: https://www.rfc-editor.org/rfc/rfc3748
17. RFC 5176 Dynamic Authorization (CoA): https://www.rfc-editor.org/rfc/rfc5176
18. RFC 5216 EAP-TLS: https://www.rfc-editor.org/rfc/rfc5216
19. RFC 5997 Status-Server: https://www.rfc-editor.org/rfc/rfc5997
20. RFC 6614 RADIUS over TLS: https://www.rfc-editor.org/rfc/rfc6614
21. RFC 9190 EAP-TLS 1.3: https://www.rfc-editor.org/rfc/rfc9190
22. PAN-OS XML API, Apply User-ID Mapping: https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-use-cases/apply-user-id-mapping-and-populate-dynamic-address-groups-api
23. Cisco CoA default port 1700: https://www.cisco.com/c/en/us/support/docs/smb/switches/Catalyst-switches/kmgmt3736-coa-message-types-catalyst-1300.html and https://documentation.meraki.com/MS/Access_Control/Change_of_Authorization_with_RADIUS_%28CoA%29_on_MS_Switches
24. FreeRADIUS BlastRADIUS notes: https://www.freeradius.org/security/

Not fetched, cited from knowledge: IEEE 802.1X-2020 (standards.ieee.org, paywalled), BlastRADIUS paper and CVE-2024-3596 details (blastradius.fail), Cisco IOS XE configuration guides for the commands in appendix B.
