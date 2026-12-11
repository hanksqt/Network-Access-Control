# Lab scenarios

From CI run [48709347197](https://github.com/hanksqt/Network-Access-Control/actions/runs/48709347197) on main (the `nac-reports` artifact), on a GitHub `ubuntu-24.04` runner.

Run 2026-12-11 03:56 UTC, group core: 16/16 passed in 156 s.

| ID | Title | Result | Seconds | Detail |
|---|---|---|---|---|
| S01 | RADIUS servers answer before the switch is involved (eapol_test, radclient) | PASS | 18.4 |  |
| S02 | EAP-TLS laptop lands in CORP and reaches the app | PASS | 0.1 |  |
| S03 | PEAP employee (alice) lands in CORP, real name in accounting despite anonymous outer identity | PASS | 3.3 |  |
| S04 | PEAP contractor (bob) gets CORP plus the CONTRACTOR ACL | PASS | 9.4 |  |
| S05 | Wrong password is rejected, port held, no address | PASS | 3.4 |  |
| S06 | Printer without a supplicant gets in by MAB into IOT with the IOT ACL | PASS | 3.1 |  |
| S07 | Unknown device fails MAB and lands in GUEST (internet only) | PASS | 3.1 |  |
| S08 | Revoked, expired, wrong-EKU and rogue-CA certificates are all refused | PASS | 14.2 |  |
| S09 | Single-host port drops a second MAC (spoofing attempt) | PASS | 2.2 |  |
| S10 | Quarantine from an alert (CoA Filter-Id), persists across re-auth, then release | PASS | 13.5 |  |
| S11 | CoA Disconnect restarts the session; the supplicant gets back in | PASS | 0.1 |  |
| S12 | CoA for a session that doesn't exist gets a NAK 503 | PASS | 0.1 |  |
| S13 | Runtime revocation only bites at the next authentication | PASS | 34.0 |  |
| S14 | radius1 down, sw1 marks it dead and fails over to radius2 | PASS | 17.0 |  |
| S15 | Both servers down, new logins land in CRITICAL, back to CORP when a server returns | PASS | 31.5 |  |
| S16 | BlastRADIUS hardening, an Access-Request without Message-Authenticator is dropped | PASS | 3.1 |  |
