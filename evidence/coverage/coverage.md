# Detection coverage (counts of events per sensor; 0 = not seen)

| Attack | ATT&CK | Evidence | Cowrie | Shallow decoys | Suricata P25 | Suricata ET | TI feed | Sensors | First alarm (s) |
|---|---|---|---|---|---|---|---|---|---|
| Network service discovery (nmap sweep) + SSH to decoys, from office PC | T1046, T1021.004 | V7-M-B-loud | 8 | 15 | 4 | 0 | 0 | 3/5 | 0.045 |
| Valid accounts: stolen credential, bulk read of the real DB (quiet) | T1078, T1213 | V7-M-B-quiet | 0 | 0 | 2 | 0 | 0 | 1/5 | 0.085 |
| Kali: scan + SSH brute force (Hydra) + web scan (Nikto) on decoys | T1046, T1110.001, T1595.002 | K1 (profile B) | 10 | 3065 | 11 | 3 | 0 | 4/5 | 0.038 |
| Kali: ICMP host discovery of a decoy (TI watchlisted source) | T1018 | TI check | 0 | 0 | 1 | 0 | 1 | 2/5 | 0.06 |

Attack scenarios detected by at least one sensor: 4 of 4. Quiet valid-account access is seen only by the P25 bulk-read rule (single point of detection).
