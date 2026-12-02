"""Scan jobs on workers (T6.2): policy at submit, re-check on the worker,
student scope, approvals routed to the supervisor, cancel, events."""
from __future__ import annotations

import time

from autopwn.models import Asset, RawFinding, Service
from autopwn.pipeline import StageOutput
from autopwn.pipeline.base import Stage
from autopwn.pipeline.orchestrator import ORDER
from autopwn.pipeline.stages.normalize import NormalizeStage
from autopwn.pipeline.stages.risk import RiskStage
from autopwn.pipeline.stages.scope import ScopeStage
from autopwn.server import jobs
from tests.test_server_policy import _setup

SEEN: dict = {}


class Fake(Stage):
    def __init__(self, name, fn):
        self.name, self.fn = name, fn

    def execute(self, inputs, ctx):
        return StageOutput(self.fn(inputs, ctx))


def fake_stages(options):
    def discovery(i, ctx):
        SEEN["scope"] = ctx.scope
        return [Asset(t.address if hasattr(t, "address") else "172.30.66.10") for t in i[:1]] or [Asset("172.30.66.10")]

    def validate(findings, ctx):
        SEEN["approved"] = [options.approve(f, {"validator": "ftp-anon"})          # as ValidateStage does
                            if ctx.roe.validation_needs_approval else None for f in findings]
        return findings

    fakes = {"discovery": discovery,
             "enumeration": lambda i, c: [Service("172.30.66.10", 21, name="ftp")],
             "vulnscan": lambda i, c: [RawFinding("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed",
                                                  address="172.30.66.10", port=21, cvss=5.3)],
             "validate": validate, "evidence": lambda i, c: i}
    real = {"scope": ScopeStage(), "normalize": NormalizeStage(), "risk": RiskStage()}
    return {n: real.get(n) or Fake(n, fakes[n]) for n in ORDER}


def wait_for(fn, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if (v := fn()) is not None:
            return v
        time.sleep(0.05)
    raise AssertionError("timed out")


def finished(srv, tok, sid):
    return lambda: (s if (s := srv.call("GET", f"/api/scans/{sid}", tok).json())["status"]
                    in ("completed", "partial", "failed", "cancelled") else None)


def test_scan_runs_on_a_worker_with_the_students_scope(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, roe={"validation_needs_approval": False}, perms={"validation": "allowed"},
                                slice_=["172.30.66.10"])
    srv.ctx.extras["stages"] = fake_stages
    r = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok, json={"targets": ["172.30.66.10"], "ports": [21]})
    assert r.status_code == 202, r.text
    sid = r.json()["scan_id"]
    scan = wait_for(finished(srv, tok, sid))
    assert scan["status"] == "completed" and scan["created_by"] == "ali" and scan["lab_id"] == lab["id"]
    assert SEEN["scope"].in_scope == ["172.30.66.10"]                    # lab ∩ slice, not the whole lab
    assert SEEN["approved"] == [None]                                     # "allowed": no approval asked
    findings = srv.call("GET", f"/api/scans/{sid}/findings", tok).json()
    assert findings and findings[0]["title"] == "Anonymous FTP login allowed"
    kinds = [e["kind"] for e in srv.ctx.events.since(lab["id"])]
    assert "scan.queued" in kinds and "scan.finished" in kinds
    assert [s["id"] for s in srv.call("GET", f"/api/labs/{lab['id']}/scans", tok).json()] == [sid]
    assert {e["action"] for e in srv.ctx.audit.entries(action="scan.*")} == {"scan.run", "scan.finish"}


def test_policy_refuses_before_queueing(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, perms={"vuln_scan": False}, slice_=["172.30.66.10"])
    srv.ctx.extras["stages"] = fake_stages
    r = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok, json={"targets": ["172.30.66.10"]})
    assert r.status_code == 403 and r.json()["detail"]["step"] == "permission"
    r = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok,
                 json={"targets": ["172.30.66.11"], "stop_after": "enumeration"})
    assert r.status_code == 403 and r.json()["detail"]["step"] == "scope"
    ok = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok,
                  json={"targets": ["172.30.66.10"], "stop_after": "enumeration"})
    assert ok.status_code == 202                                          # port scanning alone is allowed
    assert jobs.scans(srv.ctx, lab_id=lab["id"])[0]["id"] == ok.json()["scan_id"]


def test_validation_goes_to_the_supervisor(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, perms={"validation": "approval"})
    srv.ctx.extras["stages"] = fake_stages
    sid = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok, json={"targets": ["172.30.66.10"]}).json()["scan_id"]
    pending = wait_for(lambda: (a or None) and a[0] if (a := srv.call("GET", "/api/approvals", sup).json()) else None)
    assert pending["requested_by"] == "ali" and "ftp-anon on 172.30.66.10:21" == pending["what"]
    srv.call("POST", f"/api/approvals/{pending['id']}/decide", sup, json={"approve": True})
    assert wait_for(finished(srv, tok, sid))["status"] == "completed"
    assert SEEN["approved"] == ["doctor"]


def test_worker_rechecks_the_lab(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    srv.ctx.extras["stages"] = fake_stages
    srv.ctx.extras["dispatcher"] = type("Hold", (), {"send": lambda self, sid: None})()   # queued, not run yet
    sid = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok, json={"targets": ["172.30.66.10"]}).json()["scan_id"]
    srv.call("PATCH", f"/api/labs/{lab['id']}", sup, json={"open": False})
    scan = jobs.run_job(srv.ctx, sid)
    assert scan.status.value == "failed"
    assert srv.ctx.audit.entries(action="scan.refused")[0]["data"]["reason"] == "the lab is closed"


def test_cancel_and_visibility(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    srv.ctx.extras["dispatcher"] = type("Hold", (), {"send": lambda self, sid: None})()
    sid = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok, json={"targets": ["172.30.66.10"]}).json()["scan_id"]
    assert srv.call("POST", f"/api/scans/{sid}/cancel", tok).json()["cancel"] is True
    assert srv.call("GET", f"/api/scans/{sid}", sup).json()["status"] == "cancelled"
    assert jobs.run_job(srv.ctx, sid).status.value == "cancelled"                         # the worker skips it
    assert srv.call("GET", "/api/scans/S-nope", tok).status_code == 404
    assert srv.call("GET", "/api/labs/LAB-OTHER2/scans", tok).status_code == 403


def test_job_options_are_sanitised():
    o = jobs.JobOptions.from_dict({"ports": [22, 0, 70000], "scanners": ["nuclei", "rm"], "stop_after": "x",
                                   "scan_type": "evil"})
    assert (o.ports, o.scanners, o.stop_after, o.scan_type) == ([22], ["nuclei"], "evidence", "auto")
    assert jobs.JobOptions(stop_after="enumeration").technique() == "port_scan"
