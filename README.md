# kev-watch

![CI](https://github.com/satzgits/kev-watch/actions/workflows/ci.yml/badge.svg)

**Which actively exploited vulnerabilities affect *our* assets, and what do we patch first?**

`kev-watch` reads two sources and checks them against an asset inventory:
- the **CISA Known Exploited Vulnerabilities (KEV)** catalog: CVEs confirmed exploited in the wild;
- **FIRST EPSS** scores: the probability a CVE is exploited in the next 30 days.

It produces a prioritised, explainable patch list. Neither source needs an API key, and the tool uses only the Python standard library.

```bash
python kevwatch.py --kev samples/kev_sample.json --epss samples/epss_sample.json \
                   --assets samples/assets.csv --today 2026-12-03 --report out/report.md --csv out/report.csv
python kevwatch.py --live --assets samples/assets.csv              # download the current catalog + EPSS
python kevwatch.py --live --assets my_assets.csv --since 2026-12-01 # daily "what's new" check
python -m pytest -q
```

```
7 KEV entries x 7 assets -> 6 finding(s)
  P1 patch now   100  CVE-2023-4966    vpn-gw01   Citrix NetScaler ADC and NetScaler Gateway Buffer Overflow Vulnerability
  P1 patch now   100  CVE-2024-3400    fw-edge01  Palo Alto Networks PAN-OS Command Injection Vulnerability
  P1 patch now    93  CVE-2023-34362   mft01      Progress MOVEit Transfer SQL Injection Vulnerability
  P2 this week    68  CVE-2023-42793   build01    JetBrains TeamCity Authentication Bypass Vulnerability
  P2 this week    68  CVE-2024-27198   build01    JetBrains TeamCity Authentication Bypass Vulnerability
  P2 this week    60  CVE-2021-44228   app02      Apache Log4j2 Remote Code Execution Vulnerability
```

## Why not just sort by CVSS?

CVSS measures how bad a bug *could* be. Most high-CVSS bugs are never exploited. Defenders get further by asking three questions:
- Is it **actually being exploited**? That is KEV.
- Is exploitation **likely soon**? That is EPSS.
- Is the affected system **reachable by attackers and important**? That comes from your inventory.

## Scoring (every point is written into the report)

| Factor | Points |
|---|---|
| Listed in CISA KEV (exploited in the wild) | 30 |
| Known use in ransomware campaigns (KEV field) | +15 |
| Asset is internet-facing | +25 |
| Asset criticality high / critical | +8 / +15 |
| EPSS percentile | +0 to 10 |
| CISA remediation due date already passed | +5 |

**P1** (patch now) at a score of 80 or more, **P2** (this week) at 60 or more, and **P3** (next cycle) below that.

## Sample data

- `samples/kev_sample.json` is a **real subset** of the CISA KEV catalog (version 2026.11.30) with 7 well-known entries: Citrix Bleed, MOVEit, Log4Shell, PAN-OS GlobalProtect, two TeamCity bugs and BlueKeep.
- `samples/epss_sample.json` holds real FIRST EPSS scores from 2026-12-02.
- `samples/assets.csv` is a fictional inventory.

## Limitations (stated in the report too)

- **KEV has no version ranges.** A match means "this product is affected; confirm your version with the vendor advisory". The tool says so instead of guessing.
- **Matching is by vendor + product name, and KEV naming is loose.** BlueKeep is listed under "Microsoft / Remote Desktop Services", so an inventory row that only says "Windows" will not match it. Real tools match on CPE identifiers, which is the next step.
- `--live` asks the EPSS API for at most 100 CVEs per run.
