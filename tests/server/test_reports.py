"""Reports and exports (T8.5): aggregates and CSV with pandas, technical and
executive reports in HTML and PDF, who may export what."""
from __future__ import annotations

import csv
import io

import pytest

from autopwn.report.renderers import pdf_available
from tests.server.test_findings import scan, setup


def test_aggregates(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    scan(srv, lab, sara)
    rid = srv.call("GET", "/api/findings", sup, params={"owner": "sara"}).json()["items"][0]["id"]
    srv.call("POST", f"/api/findings/{rid}/signoff", sup, json={})
    srv.call("POST", f"/api/findings/{rid}/remediation", sup, json={"status": "fixed"})
    a = srv.call("GET", "/api/reports/aggregates", sup, params={"lab_id": lab["id"]}).json()
    assert a["total"] == 2 and a["remediation"] == {"open": 1, "in_progress": 0, "fixed": 1, "reopened": 0}
    assert a["fix_rate"] == 0.5
    medium = next(m for m in a["matrix"] if m["severity"] == "medium")
    assert medium == {"severity": "medium", "detected": 0, "confirmed": 2, "unconfirmed": 0, "inconclusive": 0}
    assert [s["owner"] for s in a["students"]] == ["ali", "sara"]
    sara_row = a["students"][1]
    assert (sara_row["findings"], sara_row["confirmed"], sara_row["signed_off"], sara_row["fixed"]) == (1, 1, 1, 1)
    assert sara_row["mean_cvss"] == 5.3
    asset = a["assets"][0]
    assert (asset["address"], asset["findings"], asset["distinct"], asset["students"], asset["worst"]) == \
        ("172.30.66.10", 2, 1, 2, "medium")
    mine = srv.call("GET", "/api/reports/aggregates", ali, params={"owner": "sara"}).json()
    assert mine["total"] == 1 and [s["owner"] for s in mine["students"]] == ["ali"]
    empty = srv.call("GET", "/api/reports/aggregates", sup, params={"lab_id": "LAB-NONE00"}).json()
    assert empty["total"] == 0 and empty["fix_rate"] is None


def test_csv_export(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    scan(srv, lab, sara)
    with srv.ctx.db.session() as s:                    # a title that would be a spreadsheet formula
        from autopwn.db.tables import LabFindingRow
        s.get(LabFindingRow, 1).title = "=HYPERLINK(\"http://x\")"
    r = srv.call("GET", "/api/reports/findings.csv", sup, params={"lab_id": lab["id"]})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert f'findings-{lab["id"]}.csv' in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert len(rows) == 2 and {x["owner"] for x in rows} == {"ali", "sara"}
    assert rows[0]["severity"] == "medium" and rows[0]["status"] == "confirmed" and rows[0]["address"] == "172.30.66.10"
    assert any(x["title"].startswith("'=") for x in rows)                    # neutralised
    assert srv.call("GET", "/api/reports/findings.csv", sup, params={"owner": "nobody"}).text.count("\n") == 1
    own = list(csv.DictReader(io.StringIO(srv.call("GET", "/api/reports/findings.csv", ali).text)))
    assert [x["owner"] for x in own] == ["ali"]
    assert srv.ctx.audit.entries(action="report.export")[0]["data"]["what"] == "findings.csv"


def test_html_reports(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    scan(srv, lab, sara)
    tech = srv.call("GET", f"/api/reports/labs/{lab['id']}", sup, params={"style": "technical", "fmt": "html"})
    assert tech.status_code == 200 and tech.headers["content-type"].startswith("text/html")
    assert f'{lab["id"]}-technical.html' in tech.headers["content-disposition"]
    assert "Anonymous FTP login allowed" in tech.text and "172.30.66.10" in tech.text
    exe = srv.call("GET", f"/api/reports/labs/{lab['id']}", sup,
                   params={"style": "executive", "fmt": "html", "owner": "sara"})
    assert exe.status_code == 200 and "sara" in exe.text
    none = srv.call("GET", f"/api/reports/labs/{lab['id']}", sup, params={"signed_only": True}).text
    assert "Anonymous FTP login allowed" not in none                           # nothing signed off yet
    assert srv.call("GET", f"/api/reports/labs/{lab['id']}", sup, params={"fmt": "docx"}).status_code == 422
    assert srv.call("GET", "/api/reports/labs/LAB-NONE00", sup).status_code == 404
    own = srv.call("GET", f"/api/reports/labs/{lab['id']}", ali, params={"owner": "sara"})
    assert own.status_code == 200 and f'{lab["id"]}-ali-technical' in own.headers["content-disposition"]
    exports = srv.ctx.audit.entries(action="report.export")
    assert {e["data"]["what"] for e in exports} == {"technical.html", "executive.html"}


def test_students_need_report_export(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    srv.call("PUT", f"/api/labs/{lab['id']}/members/ali/permissions", sup,
             json={"validation": "allowed", "report_export": False})
    assert srv.call("GET", f"/api/reports/labs/{lab['id']}", ali).status_code == 403
    assert srv.call("GET", "/api/reports/findings.csv", ali).status_code == 403
    assert srv.call("GET", "/api/reports/aggregates", ali).status_code == 200          # looking is fine
    assert srv.call("GET", "/api/reports/labs/LAB-OTHER2", sara).status_code == 403


@pytest.mark.skipif(not pdf_available(), reason="WeasyPrint is not installed")
def test_pdf_report(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    r = srv.call("GET", f"/api/reports/labs/{lab['id']}", sup, params={"style": "executive", "fmt": "pdf"})
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf" and r.content[:5] == b"%PDF-"
