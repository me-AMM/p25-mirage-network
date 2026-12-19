# P25 Mirage Network: Firewall + IDS + Honeypot Lab (CET231, team T3-T23)

Isolated VMware lab. Decoys sit among real servers; the first touch of a decoy (or a high-confidence IDS alert) makes the
controller quarantine the source on pfSense and redirect its database traffic to a twin with synthetic data.
All data is synthetic. No live malware. Lab addresses only.

> AI disclosure: the block scripts, controller, dashboard and test tooling were written with AI assistance (Claude) and run by
> the team; see the contribution ledger / disclosure log. The report narrative is written by the team.

![architecture](docs/architecture.png)

**Final results** (`evidence/results-v7.csv`, after the freeze): quarantine 0.131 s after the first decoy touch (goal 5 s); the loud intruder reads only the twin; TC-01..TC-05 pass (`evidence/tc/`); 5 repeats: touch-to-quarantine 0.053-0.145 s.

## Environment (versions as built, Dec 2026)
| Item | Version / size |
|---|---|
| Host | Windows 11, VMware Workstation, ~15.5 GB RAM |
| pfSense | CE 2.9.2 (2 GB), router/firewall for all zones |
| mirage | Ubuntu 26.04.1 (4 GB, 6 vCPU), Docker 29.10.1 (runc + gVisor runsc), Python 3.14 |
| IDS | Suricata 8.0.9 (container `jasonish/suricata`), ET Open emerging-scan + 3 local rules |
| Honeypots | Cowrie (5 fake-SSH) + 10 shallow Python listeners, all on gVisor |
| Databases | PostgreSQL 17 (alpine): hr-db (real, 60 synthetic rows), twin-hr-db (twin, different synthetic rows) |
| pc-17 | Alpine 3.24 (office PC, assumed-breach start point), nmap, psql |
| Kali | attacker on Outside 10.66.0.66 |

## Topology
| Zone | Subnet | Hosts |
|---|---|---|
| Admin (VMnet10) | 10.99.0.0/24 | pfSense .1, PC .2, mirage .10 (dashboard :2017) |
| Zone1 office | 10.10.1.0/24 | pc-17 .17 |
| Zone2 servers | 10.10.2.0/24 | decoys .101-.112 |
| Zone3 data | 10.10.3.0/24 | hr-db .20, decoys .31-.33 |
| Twins | 10.10.9.0/24 | twin-hr-db .20 |
| Outside | 10.66.0.0/24 | Kali .66 |

Default deny on every zone; P25 pass rules are logged. Quarantine = pfSense table `QUARANTINE` + NAT redirect
10.10.3.20:5432 -> 10.10.9.20 + DROP inside hr-db. Profiles: A firewall only, B honeypot + IDS alerts, C full Mirage.

## Repository layout
| Path | Content |
|---|---|
| `run.ps1` | runner: `.\run.ps1 <block>` uploads and runs one block on its target (first line `# TARGET:`), logs to `logs\` |
| `blocks\` | numbered setup and test blocks (B00-B57); each starts with CHANGE and Undo comments |
| `interactive\run-experiment.ps1` | one measured run: `-Setup A|B|C -Style loud|quiet -Id <name> [-Results file.csv]` |
| `src\` | controller `mirage.py`, dashboard `dashboard\`, IDS rules `ids\`, systemd units |
| `evidence\results-v7.csv` | FINAL 3x3 matrix after the freeze (O1-O4); `evidence\runs\V7-*` per-run raw evidence + `SHA256SUMS.txt` |
| `evidence\tc\` | brief example checks TC-01..TC-05 (+ `results-tc05.csv`, `runs\TC05-*`); `evidence\SHA256SUMS-all.txt` hashes every evidence file |
| `evidence\archive\` | superseded / invalid runs (kept for honesty, see notes inside) |
| `logs\` | output of every block run |
| `docs\` | architecture.svg/png, demo-runsheet.md (demo + live test + backup plan) |
| `evidence\coverage\`, `evidence\kali\`, `evidence\livetest\` | stretch coverage matrix (+ TI feed), Kali runs, live-test kit outputs |

## Install (order)
1. VMs and networks as in the topology; snapshot (`B13`, `B19`, `B38`, `B46`).
2. Elevated PowerShell on the PC: `.\run.ps1 B10` (routes to the lab; repeat after every PC reboot).
3. `B11`, `B12` (pc-17 Zone1 NIC, mirage macvlan + gVisor), `B14` (pfSense policy), `B20` (hr-db + twin), `B21` (decoys),
   `B22` (pc-17 breadcrumbs + O1), `B30`/`B30a` (controller key), `B31` (controller), `B32`-`B37` (IDS, tuning, fixes),
   `B39` (mirage Outside sniff NIC), `B42`-`B44`, `B48`, `B49` (IDS coverage, gVisor decoys, tiers, dedupe), `B47` (dashboard), `B56` (logging + Outside rules), `B58` (freeze), `B60` (package + GitHub), `B61` (Kali), `B62` (live-test kit), `B63` (TI feed), `B64` (coverage). After the demo only: `B99 -DemoIsDone` (cleanup).
4. Secrets are created on mirage only (`~/p25/secrets/.env`, controller key, dashboard token) and are **not** in this repo.

## Run
```powershell
.\run.ps1 B59          # full matrix A/B/C x loud/quiet + O1 x3 -> evidence\results-v7.csv
.\run.ps1 B57; .\run.ps1 B58   # TC-01, 02, 04, 05; freeze (NAT cards unplugged) + TC-03 -> evidence\tc\
.\run.ps1 B33; .\run.ps1 B45   # IDS + tier gate tests
```
On mirage: `mirage status | profile A|B|C | reset | release [ip|all] | ttl <s> | events`.
Dashboard: http://10.99.0.10:2017 (Admin net only; token from mirage `~/p25/secrets/dash_token`).

## Known limitations
Quiet intruder with the stolen credential is detected (bulk-read rule) but quarantined only after the read; the twin can be
fingerprinted (`inet_server_addr()`, different rows); decoys, IDS, controller and databases share one host (mirage);
the controller key is root on pfSense (source-IP restricted only); n is small (3x3 matrix + 5 repeats).
