"""kev-watch: which actively exploited vulnerabilities affect *our* assets, and what to patch first?

Inputs
  CISA KEV catalog   vulnerabilities confirmed exploited in the wild (JSON feed, no API key)
  FIRST EPSS         probability a CVE gets exploited in the next 30 days (API, no key)
  asset inventory    CSV: hostname,vendor,product,version,internet_facing,criticality

Output: a prioritized list (CSV / Markdown / console). Priority is explainable:
  KEV-listed                       30  (exploitation is already confirmed)
  used in ransomware campaigns     +15
  asset is internet-facing         +25 (reachable by every attacker on the internet)
  asset criticality high/critical  +8 / +15
  EPSS percentile                  +0..10
  CISA due date already passed     +5   (federal remediation deadline as an urgency signal)

KEV has no version ranges, so a match means "this product is affected - confirm your version
against the vendor advisory". The tool says so in every row instead of guessing.

  python kevwatch.py --kev samples/kev_sample.json --epss samples/epss_sample.json \
                     --assets samples/assets.csv --today 2026-12-03 --report out/report.md
  python kevwatch.py --live --assets my_assets.csv          # download current KEV + EPSS
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import urllib.request
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
CRIT_POINTS = {"critical": 15, "high": 8}


@dataclass
class Asset:
    hostname: str
    vendor: str
    product: str
    version: str
    internet_facing: bool
    criticality: str


@dataclass
class Finding:
    cve: str
    name: str
    asset: Asset
    date_added: str
    due_date: str
    ransomware: bool
    epss: float | None
    epss_percentile: float | None
    required_action: str
    score: int = 0
    reasons: list[str] = field(default_factory=list)


def _norm(text: str) -> str:
    return " ".join(text.lower().replace("_", " ").replace("-", " ").split())


def load_assets(path: str | Path) -> list[Asset]:
    with open(path, encoding="utf-8", newline="") as fh:
        return [Asset(r["hostname"], r["vendor"], r["product"], r.get("version", ""),
                      r.get("internet_facing", "").strip().lower() in ("yes", "true", "1"),
                      r.get("criticality", "medium").strip().lower())
                for r in csv.DictReader(fh)]


def matches(entry: dict, asset: Asset) -> bool:
    """Vendor must match; product matches if either name contains the other (KEV naming is loose:
    'NetScaler ADC and NetScaler Gateway' vs 'NetScaler ADC')."""
    if _norm(entry.get("vendorProject", "")) != _norm(asset.vendor):
        return False
    kev_product, ours = _norm(entry.get("product", "")), _norm(asset.product)
    return bool(ours) and (ours in kev_product or kev_product in ours)


def score(f: Finding, today: date) -> None:
    pts, why = 30, ["listed in CISA KEV (exploited in the wild): +30"]
    if f.ransomware:
        pts += 15
        why.append("known use in ransomware campaigns: +15")
    if f.asset.internet_facing:
        pts += 25
        why.append("asset is internet-facing: +25")
    if f.asset.criticality in CRIT_POINTS:
        pts += CRIT_POINTS[f.asset.criticality]
        why.append(f"asset criticality {f.asset.criticality}: +{CRIT_POINTS[f.asset.criticality]}")
    if f.epss_percentile is not None:
        e = round(10 * f.epss_percentile)
        pts += e
        why.append(f"EPSS {f.epss:.2f} (percentile {f.epss_percentile:.2f}): +{e}")
    if f.due_date and date.fromisoformat(f.due_date) < today:
        pts += 5
        why.append(f"CISA due date {f.due_date} has passed: +5")
    f.score, f.reasons = min(pts, 100), why


def analyze(kev: dict, epss: dict[str, tuple[float, float]], assets: list[Asset], today: date,
            since: date | None = None) -> list[Finding]:
    findings = []
    for entry in kev.get("vulnerabilities", []):
        if since and date.fromisoformat(entry["dateAdded"]) < since:
            continue
        for asset in assets:
            if not matches(entry, asset):
                continue
            e = epss.get(entry["cveID"])
            f = Finding(cve=entry["cveID"], name=entry.get("vulnerabilityName", ""), asset=asset,
                        date_added=entry.get("dateAdded", ""), due_date=entry.get("dueDate", ""),
                        ransomware=entry.get("knownRansomwareCampaignUse", "").lower() == "known",
                        epss=e[0] if e else None, epss_percentile=e[1] if e else None,
                        required_action=entry.get("requiredAction", ""))
            score(f, today)
            findings.append(f)
    findings.sort(key=lambda f: (-f.score, f.cve, f.asset.hostname))
    return findings


def priority(score_value: int) -> str:
    return "P1 patch now" if score_value >= 80 else "P2 this week" if score_value >= 60 else "P3 next cycle"


def load_epss(path_or_json) -> dict[str, tuple[float, float]]:
    doc = json.loads(Path(path_or_json).read_text(encoding="utf-8")) if not isinstance(path_or_json, dict) \
        else path_or_json
    return {d["cve"]: (float(d["epss"]), float(d["percentile"])) for d in doc.get("data", [])}


def fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "kev-watch/0.1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def to_markdown(findings: list[Finding], assets_count: int, kev_count: int, today: date) -> str:
    out = [f"# KEV exposure report - {today.isoformat()}", "",
           f"{len(findings)} finding(s): {kev_count} KEV entries checked against {assets_count} assets.",
           "KEV has no version ranges: confirm each affected version with the vendor advisory before patching.", "",
           "| Priority | Score | CVE | Vulnerability | Host | Product (ours) | Internet | Ransomware | EPSS |",
           "|---|---|---|---|---|---|---|---|---|"]
    for f in findings:
        epss = f"{f.epss:.2f}" if f.epss is not None else "-"
        out.append(f"| {priority(f.score)} | {f.score} | {f.cve} | {f.name} | {f.asset.hostname} | "
                   f"{f.asset.vendor} {f.asset.product} {f.asset.version} | "
                   f"{'yes' if f.asset.internet_facing else 'no'} | {'yes' if f.ransomware else 'no'} | {epss} |")
    out += ["", "## Why each score"]
    for f in findings:
        out.append(f"- **{f.cve} on {f.asset.hostname}** ({f.score}): " + "; ".join(f.reasons)
                   + f". CISA action: {f.required_action}")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Match CISA KEV + EPSS against an asset inventory.")
    p.add_argument("--assets", required=True)
    p.add_argument("--kev", help="local KEV JSON (default with --live: download from CISA)")
    p.add_argument("--epss", help="local EPSS JSON in FIRST API format")
    p.add_argument("--live", action="store_true", help="download current KEV and EPSS (no API key needed)")
    p.add_argument("--since", type=date.fromisoformat, help="only KEV entries added on/after this date")
    p.add_argument("--today", type=date.fromisoformat, default=date.today())
    p.add_argument("--report", help="write Markdown report")
    p.add_argument("--csv", help="write CSV")
    a = p.parse_args(argv)

    assets = load_assets(a.assets)
    kev = fetch_json(KEV_URL) if a.live and not a.kev else json.loads(Path(a.kev).read_text(encoding="utf-8"))
    epss: dict[str, tuple[float, float]] = load_epss(a.epss) if a.epss else {}
    findings = analyze(kev, epss, assets, a.today, a.since)
    if a.live and not a.epss and findings:
        cves = sorted({f.cve for f in findings})
        epss = load_epss(fetch_json(EPSS_URL + ",".join(cves[:100])))
        findings = analyze(kev, epss, assets, a.today, a.since)

    print(f"{len(kev.get('vulnerabilities', []))} KEV entries x {len(assets)} assets -> {len(findings)} finding(s)")
    for f in findings:
        print(f"  {priority(f.score):<14} {f.score:3d}  {f.cve:<16} {f.asset.hostname:<10} {f.name}")
    if a.report:
        Path(a.report).parent.mkdir(parents=True, exist_ok=True)
        Path(a.report).write_text(to_markdown(findings, len(assets), len(kev.get("vulnerabilities", [])), a.today),
                                  encoding="utf-8")
        print(f"written: {a.report}")
    if a.csv:
        Path(a.csv).parent.mkdir(parents=True, exist_ok=True)
        with open(a.csv, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["priority", "score", "cve", "name", "hostname", "vendor", "product", "version",
                        "internet_facing", "ransomware", "epss", "due_date", "reasons"])
            for f in findings:
                w.writerow([priority(f.score), f.score, f.cve, f.name, f.asset.hostname, f.asset.vendor,
                            f.asset.product, f.asset.version, f.asset.internet_facing, f.ransomware,
                            f.epss, f.due_date, " | ".join(f.reasons)])
        print(f"written: {a.csv}")
    return 2 if any(f.score >= 80 for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
