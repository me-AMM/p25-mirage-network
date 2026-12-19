# P25 demo run-sheet (10 minutes) and live-test plan

Operational checklist only. The spoken explanation is the team's own.

## Before the session (T-15 min)
| Step | Command / action | Expect |
|---|---|---|
| 1 | Start pfSense, mirage, pc-17, Kali in VMware | all boot |
| 2 | Elevated PowerShell in `p25\`: `.\run.ps1 B10` | `GATE ping 10.10.1.1 via route: PASS` |
| 3 | `.\run.ps1 B33` | 4 x PASS (IDS + quarantine work) |
| 4 | Kali: `sudo ip addr add 10.66.0.66/24 dev eth1; sudo ip route add 10.10.0.0/16 via 10.66.0.1` (if rebooted) | ping 10.10.2.104 works |
| 5 | Browser: http://10.99.0.10:2017, paste token from `p25\secrets\dashboard.env` | all chips green, profile C |
| 6 | Dashboard: Reset run | quarantined = 0 |

## Timeline (10 min)
| Min | Part | On screen |
|---|---|---|
| 0-1 | Problem | architecture.png |
| 1-3 | Method: zones, default deny, decoys, IDS, controller tiers | architecture.png, pfSense rules page |
| 3-6 | **Live attack** (setup C, loud): `.\interactive\run-experiment.ps1 -Setup C -Style loud -Id DEMO-C-loud -Results demo.csv` | dashboard: touch -> quarantine (< 0.2 s), attacker reads the twin |
| 6-7 | Quiet intruder (setup C): `-Style quiet -Id DEMO-C-quiet` | bulk-read alert 2500002, quarantine after the read (limit) |
| 7-8 | Results: `evidence\results-v7.csv`, TC-05 spread, coverage.md | tables |
| 8-9 | Limits + residual risk | README "Known limitations" |
| 9-10 | Lesson learned | - |

## Live test (fresh input from the instructor)
| Input | Command (PC, in `p25\`) | Shows |
|---|---|---|
| pcap | `powershell -ExecutionPolicy Bypass -File .\interactive\livetest.ps1 -Kind pcap -File <file>` | Suricata alerts with our rules, sources that would be quarantined |
| scan output | `... -Kind scan -File <file>` | which scanned hosts are decoys / real servers |
| log bundle | `... -Kind log -File <file>` | top IPs, decoy touches, current quarantine |
| new target / attack | run it from Kali or pc-17 against a decoy | dashboard event feed + quarantine |
Evidence is copied to `evidence\livetest\<time>-<kind>\` with SHA256SUMS.

## Backup plan
| Failure | Fallback |
|---|---|
| a VM will not boot / lab broken | revert snapshot `p25-hardened` (mirage, pfSense) |
| dashboard down | `ssh abot@10.99.0.10 mirage status` and `mirage events` |
| controller down | `sudo systemctl restart mirage-controller`; dashboard chip turns green |
| PC cannot reach lab | rerun B10 elevated (routes are lost on every PC reboot) |
| live run fails | show recorded run `evidence\runs\V7-M-C-loud` (pcaps, timeline, SHA256SUMS) |
