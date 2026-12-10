"""AI-assisted validation and the executive narrative (T5.5)."""
from __future__ import annotations

import json

from autopwn.core.findings import Finding, SeverityInfo, Status, Target
from autopwn.llm.provider import ToolCall
from autopwn.report import narrative
from tests.conftest import ScriptedLLM
from tests.pipeline.test_stage_validate import ftp, redis


def _session(make_session, llm=None):
    s = make_session(llm or ScriptedLLM(), targets=["127.0.0.1"])
    s.set_scope(authorized=True)
    return s


def _call(s, name, **args):
    return s.registry.dispatch(ToolCall("1", name, args), s.ctx)


def _detected(fid, title, rule, port, cvss=5.0, host="127.0.0.1"):
    return Finding(id=fid, title=title, target=Target(host=host), severity=SeverityInfo(cvss), port=port,
                   sources=["nse"], status="detected", validation={"rules": [rule]})


def test_plan_lists_only_checks_that_fit_highest_risk_first(make_session):
    s = _session(make_session)
    s.pipeline.adopt([_detected("F-FTP", "Anonymous FTP login allowed", "nse:ftp-anon", 21, 5.3),
                      _detected("F-RDS", "Redis without authentication", "nse:redis-info", 6379, 7.5),
                      Finding(id="F-X", title="Something odd", target=Target(host="127.0.0.1"),
                              severity=SeverityInfo(4.0), port=8080, sources=["manual"], status="detected")])
    r = _call(s, "plan_validation")
    rows = r.data["findings"]
    assert [x["id"] for x in rows] == ["F-RDS", "F-FTP", "F-X"]
    assert rows[1]["checks"][0] == {"check": "anonymous-ftp", "default": True,
                                    "does": "logs in as 'anonymous' (a documented default), lists nothing, disconnects"}
    assert rows[2]["checks"] == [] and "human" in rows[2]["note"]
    assert "propose a plan" in r.next[0]


def test_the_agents_plan_runs_through_the_safe_checks(make_session):
    s = _session(make_session)
    ftp_port, redis_port = ftp(True), redis(auth=True)
    s.pipeline.adopt([_detected("F-FTP", "Anonymous FTP login allowed", "nse:ftp-anon", ftp_port),
                      _detected("F-RDS", "Redis without authentication", "nse:redis-info", redis_port)])
    r = _call(s, "validate_findings", plan=[
        {"id": "F-FTP", "check": "anonymous-ftp", "reason": "internet-facing file share, cheapest to confirm"},
        {"id": "F-RDS", "check": "redis-ping", "reason": "high CVSS"},
        {"id": "F-FTP", "check": "rm -rf", "reason": "x"},
        {"id": "F-NOPE", "check": "anonymous-ftp", "reason": "x"}])
    res = {(x["id"], x.get("check", "")): x["result"] for x in r.data["results"]}
    assert res[("F-FTP", "anonymous-ftp")] == "confirmed"
    assert res[("F-RDS", "redis-ping")] == "unconfirmed"                       # the server wants a password
    assert res[("F-FTP", "")] == "skipped: already confirmed"                  # validated above
    assert res[("F-NOPE", "")].startswith("skipped")
    f = next(x for x in s.findings() if x.id == "F-FTP")
    assert f.status is Status.CONFIRMED and f.validation["proposed"]["reason"].startswith("internet-facing")
    assert f.validation["proposed"]["by"].startswith("agent (") and f.validation["recipe"]["validator"] == "anonymous-ftp"
    audit = [json.loads(x) for x in (s.ctx.run_dir / "audit.jsonl").read_text().splitlines()]
    assert any(e["action"] == "validation.agent" and e["finding"] == "F-FTP" for e in audit)
    assert "write_executive_summary" in " ".join(r.next)


def test_a_check_that_does_not_fit_is_refused(make_session):
    s = _session(make_session)
    s.pipeline.adopt([_detected("F-FTP", "Anonymous FTP login allowed", "nse:ftp-anon", 21)])
    r = _call(s, "validate_findings", plan=[{"id": "F-FTP", "check": "redis-ping", "reason": "why not"}])
    assert r.data["results"][0]["result"].startswith("refused: 'redis-ping' does not fit")
    assert next(x for x in s.findings() if x.id == "F-FTP").status is Status.DETECTED


def test_out_of_scope_and_hitl_approval(make_session):
    s = _session(make_session)
    s.pipeline.adopt([_detected("F-OUT", "Anonymous FTP login allowed", "nse:ftp-anon", 21, host="10.9.9.9")])
    r = _call(s, "validate_findings", plan=[{"id": "F-OUT", "check": "anonymous-ftp", "reason": "x"}])
    assert r.data["results"][0]["result"] == "refused: target not in scope"

    port = ftp(True)
    s.pipeline.adopt([_detected("F-FTP", "Anonymous FTP login allowed", "nse:ftp-anon", port)])
    s.set_mode("hitl")
    asked = []
    s.set_approver(lambda call, tool: asked.append(call.arguments) or False)       # the operator declines
    r = _call(s, "validate_findings", plan=[{"id": "F-FTP", "check": "anonymous-ftp", "reason": "confirm it"}])
    assert r.data["results"][0]["result"] == "not approved" and asked and asked[0]["check"] == "anonymous-ftp"


def test_executive_summary_is_grounded_and_reaches_reports(make_session):
    s = _session(make_session)
    r = _call(s, "write_executive_summary", text="All good.")
    assert not r.ok and "no confirmed findings" in r.error
    f = _detected("F-FTP", "Anonymous FTP login allowed", "nse:ftp-anon", 21)
    f.status, f.cve = Status.CONFIRMED, ["CVE-1999-0497"]
    s.pipeline.adopt([f])
    bad = _call(s, "write_executive_summary",
                text="The FTP server at 127.0.0.1 allows anonymous access (CVE-1999-0497). "
                     "Also 10.0.0.99 is vulnerable to CVE-2024-3094.")
    assert not bad.ok and "CVE-2024-3094 is not in any confirmed finding" in bad.error
    assert "10.0.0.99 is not the host" in bad.error
    text = ("One file server accepts anonymous logins (CVE-1999-0497), so anyone on the network can read it.\n\n"
            "Fix first: turn off anonymous FTP on 127.0.0.1.")
    ok = _call(s, "write_executive_summary", text=text)
    assert ok.ok and narrative.load(s.ctx.run_dir)["text"] == text
    out = s.generate_report(["md", "json", "html"], "executive")
    md = out["md"]["path"].read_text() if hasattr(out["md"]["path"], "read_text") else open(out["md"]["path"]).read()
    assert "anonymous logins" in md and "written by the AI assistant" in md
    doc = json.loads(open(out["json"]["path"]).read())
    assert doc["summary"]["narrative"]["text"] == text
    html = open(out["html"]["path"]).read()
    assert "Fix first: turn off anonymous FTP" in html


def test_narrative_problems():
    f = Finding(id="F", title="t", target=Target(host="10.0.0.5"), severity=SeverityInfo(5.0), status="confirmed",
                cve=["CVE-2021-23017"])
    assert narrative.problems("nginx on 10.0.0.5 (cve-2021-23017) needs an update", [f]) == []
    assert narrative.problems("x" * 5000, [f])[0].startswith("the summary is 5000")
    assert narrative.problems("", [f]) == ["the summary is empty"]
