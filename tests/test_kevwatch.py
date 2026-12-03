import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import kevwatch as kw  # noqa: E402

SAMPLES = ROOT / "samples"
TODAY = date(2026, 12, 3)


def asset(vendor="Citrix", product="NetScaler ADC", internet=True, crit="critical", host="h1"):
    return kw.Asset(host, vendor, product, "1.0", internet, crit)


def entry(cve="CVE-2023-4966", vendor="Citrix", product="NetScaler ADC and NetScaler Gateway",
          ransomware="Known", added="2023-10-18", due="2023-11-08"):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": "x",
            "knownRansomwareCampaignUse": ransomware, "dateAdded": added, "dueDate": due, "requiredAction": "patch"}


def test_product_matching_is_loose_but_vendor_must_match():
    assert kw.matches(entry(), asset())
    assert kw.matches(entry(vendor="Apache", product="Log4j2"), asset("Apache", "Log4j"))
    assert not kw.matches(entry(), asset(vendor="Citrix Systems"))
    assert not kw.matches(entry(vendor="Apache", product="Tomcat"), asset("Apache", "Log4j"))
    assert not kw.matches(entry(), asset(product=""))


def test_score_components():
    f = kw.analyze({"vulnerabilities": [entry()]}, {"CVE-2023-4966": (0.9, 1.0)}, [asset()], TODAY)[0]
    assert f.score == 100 and len(f.reasons) == 6   # 30+15+25+15+10+5 capped at 100
    internal = kw.analyze({"vulnerabilities": [entry(ransomware="Unknown", due="2027-01-01")]}, {},
                          [asset(internet=False, crit="medium")], TODAY)[0]
    assert internal.score == 30 and kw.priority(internal.score) == "P3 next cycle"


def test_internet_facing_outranks_internal():
    kev = {"vulnerabilities": [entry()]}
    out = kw.analyze(kev, {}, [asset(host="internal", internet=False), asset(host="edge")], TODAY)
    assert [f.asset.hostname for f in out] == ["edge", "internal"]


def test_since_filter_keeps_only_new_entries():
    kev = {"vulnerabilities": [entry(added="2023-10-18"), entry(cve="CVE-2026-0001", added="2026-11-30")]}
    out = kw.analyze(kev, {}, [asset()], TODAY, since=date(2026, 11, 1))
    assert [f.cve for f in out] == ["CVE-2026-0001"]


def test_epss_loader_reads_first_api_format():
    epss = kw.load_epss({"data": [{"cve": "CVE-1", "epss": "0.5", "percentile": "0.9"}]})
    assert epss == {"CVE-1": (0.5, 0.9)}


def test_sample_run_on_real_kev_subset(tmp_path, capsys):
    report = tmp_path / "r.md"
    code = kw.main(["--kev", str(SAMPLES / "kev_sample.json"), "--epss", str(SAMPLES / "epss_sample.json"),
                    "--assets", str(SAMPLES / "assets.csv"), "--today", "2026-12-03", "--report", str(report)])
    assert code == 2
    md = report.read_text(encoding="utf-8")
    assert md.index("CVE-2023-4966") < md.index("CVE-2021-44228")    # internet-facing VPN before internal app
    assert "confirm each affected version" in md
    assert "nginx" not in md.lower().split("## why")[0].split("|---|")[1]   # no KEV entry -> no finding
    capsys.readouterr()


def test_sample_files_are_valid():
    kev = json.loads((SAMPLES / "kev_sample.json").read_text(encoding="utf-8"))
    assert kev["count"] == len(kev["vulnerabilities"]) == 7
    assert all(v["cveID"].startswith("CVE-") for v in kev["vulnerabilities"])
