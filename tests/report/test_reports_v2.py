"""Reports v2 (T4.6): risk ranking, detected vs confirmed kept apart (rule
B4), assets, and the evidence index with hashes."""
from __future__ import annotations

import json

from autopwn.core.findings import Finding, SeverityInfo, Target
from autopwn.models import EvidenceRecord
from autopwn.report import ReportBuilder, ReportMeta
from autopwn.report.model import build_report_data
from autopwn.report.renderers import to_html, to_json, to_markdown, to_sarif

EV = EvidenceRecord(sha256="ab" * 32, kind="proof", source="nse", finding_id="F-FTP", id="E-1")


def F(fid, host, cvss, status, band=None, score=None, note="", **kw):
    risk = {"band": band, "score": score, "cvss": cvss, "criticality": "high", "exposure": "internal",
            "rules": []} if band else {}
    return Finding(id=fid, title=fid.lower(), target=Target(host=host), severity=SeverityInfo(cvss), status=status,
                   risk=risk, validation={"note": note} if note else {}, **kw)


FINDINGS = [
    F("F-LOW", "10.0.0.5", 9.8, "confirmed", "low", 3.9),             # high CVSS, low risk (isolated host)
    F("F-FTP", "10.0.0.6", 5.3, "confirmed", "medium", 5.3, evidence_ids=["E-1"]),
    F("F-SSH", "10.0.0.6", 3.7, "unconfirmed", "low", 1.8, note="no weak algorithms offered"),
    F("F-CVE", "10.0.0.5", 7.5, "inconclusive", "medium", 5.25, note="confirm the patch level by hand"),
]


def test_confirmed_ranked_by_risk_and_the_rest_kept_apart():
    d = build_report_data(FINDINGS, ReportMeta(run_id="r"), evidence=[EV])
    assert [f.id for f in d.findings] == ["F-FTP", "F-LOW"]                       # risk band first, not CVSS
    assert [f.id for f in d.not_confirmed] == ["F-CVE", "F-SSH"] and d.suspected_count == 2
    assert d.risk_counts == {"critical": 0, "high": 0, "medium": 1, "low": 1}
    assert d.by_asset["10.0.0.6"] == {"confirmed": 1, "not_confirmed": 1, "top": "medium 5.3"}
    assert d.evidence_for(d.findings[0]) == [EV]


def test_markdown_shows_every_section():
    md = to_markdown(build_report_data(FINDINGS, ReportMeta(run_id="r"), evidence=[EV]))
    assert "| 1 | P3 | medium 5.3 | medium | 5.3 | f-ftp |" in md
    assert "## Detected, not confirmed" in md and "| unconfirmed | low | f-ssh | 10.0.0.6 | no weak algorithms" in md
    assert "confirm the patch level by hand" in md
    assert "## Assets" in md and "| 10.0.0.5 | 1 | 1 | low 3.9 |" in md
    assert "## Evidence index" in md and EV.sha256 in md and "**Evidence E-1:**" in md
    assert "- **Risk:** medium 5.3 (CVSS 5.3 × high criticality × internal exposure)" in md


def test_executive_style_skips_the_evidence_index():
    md = to_markdown(build_report_data(FINDINGS, ReportMeta(), style="executive", evidence=[EV]))
    assert "## Evidence index" not in md and "## Detected, not confirmed" in md


def test_html_json_and_sarif():
    d = build_report_data(FINDINGS, ReportMeta(run_id="r"), evidence=[EV])
    html = to_html(d)
    assert "Detected, not confirmed" in html and EV.sha256 in html and "medium 5.3" in html and "Assets" in html
    doc = json.loads(to_json(d))
    assert [r["id"] for r in doc["findings"]] == ["F-FTP", "F-LOW"]
    assert [r["id"] for r in doc["not_confirmed"]] == ["F-CVE", "F-SSH"]
    assert doc["evidence"][0]["sha256"] == EV.sha256 and doc["assets"]["10.0.0.5"]["confirmed"] == 1
    assert doc["summary"]["by_risk"]["medium"] == 1
    sarif = json.loads(to_sarif(d))
    assert len(sarif["runs"][0]["results"]) == 2                                 # confirmed only


def test_reports_without_risk_still_work(tmp_path):
    plain = [F("F-A", "h", 7.5, "confirmed"), F("F-B", "h", 9.8, "confirmed")]
    d = build_report_data(plain, ReportMeta())
    assert [f.id for f in d.findings] == ["F-B", "F-A"] and not d.has_risk
    out = ReportBuilder(tmp_path).build(plain, ReportMeta(run_id="x"), formats=["md", "html", "json"], evidence=[])
    assert all(r["ok"] for r in out.values())
