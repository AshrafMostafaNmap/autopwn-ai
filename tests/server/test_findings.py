"""Lab findings (T8.3, T8.4): per-student rows from scans, filters and
statistics, detail with evidence hashes, sign-off, remediation, retest."""
from __future__ import annotations

import os
import time

import autopwn.pipeline.retest as retest_mod
from autopwn.core.findings import Status
from autopwn.detect.model import VerifyResult
from autopwn.pipeline.evidence import EvidenceStore
from autopwn.server import jobs
from tests.server.test_policy import _setup
from tests.server.test_scans import Fake, fake_stages, finished, wait_for

RECIPE = {"validator": "ftp-anon", "host": "172.30.66.10", "port": 21}


def confirming_stages(srv):
    """The fake pipeline, but the validate stage confirms the finding with a
    stored recipe, and the evidence stage keeps a file for it."""
    def validate(findings, ctx):
        for f in findings:
            f.status = Status.CONFIRMED
            f.validation = {"recipe": RECIPE, "at": time.time(), "outcome": "confirmed"}
        return findings

    def evidence(findings, ctx):
        store = EvidenceStore(srv.ctx.settings.data_dir / "evidence")
        recs = [store.put(f"230 Login successful ({ctx.scan.created_by})", kind="response", source="validator",
                          address=f.target.host, finding_id=f.id) for f in findings]
        return [*findings, *recs]

    def build(options):
        stages = fake_stages(options)
        stages["validate"], stages["evidence"] = Fake("validate", validate), Fake("evidence", evidence)
        return stages
    return build


def add_student(srv, sup, lab, name):
    otp = srv.call("POST", "/api/users", sup, json={"username": name}).json()["one_time_pin"]
    srv.call("POST", f"/api/labs/{lab['id']}/members", sup, json={"username": name})
    tok = srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": name, "pin": otp}).json()
    srv.call("POST", "/api/auth/pin", tok["access_token"], json={"old_pin": otp, "new_pin": "520741"})
    return tok["access_token"]


def scan(srv, lab, tok):
    sid = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok, json={"targets": ["172.30.66.10"]}).json()["scan_id"]
    assert wait_for(finished(srv, tok, sid))["status"] == "completed"
    return sid


def setup(tmp_path):
    srv, sup, lab, ali = _setup(tmp_path, roe={"validation_needs_approval": False}, perms={"validation": "allowed"})
    srv.ctx.extras["stages"] = confirming_stages(srv)
    sara = add_student(srv, sup, lab, "sara")
    return srv, sup, lab, ali, sara


def test_two_students_keep_their_own_findings(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    scan(srv, lab, sara)
    every = srv.call("GET", "/api/findings", sup, params={"lab_id": lab["id"]}).json()
    assert every["total"] == 2 and {f["owner"] for f in every["items"]} == {"ali", "sara"}
    assert len({f["finding_id"] for f in every["items"]}) == 1                # same issue, two rows
    mine = srv.call("GET", "/api/findings", ali).json()
    assert [f["owner"] for f in mine["items"]] == ["ali"]
    assert srv.call("GET", "/api/findings", ali, params={"owner": "sara"}).json()["items"][0]["owner"] == "ali"
    assert srv.call("GET", "/api/findings", ali, params={"lab_id": "LAB-OTHER2"}).status_code == 403
    theirs = next(f for f in every["items"] if f["owner"] == "sara")
    assert srv.call("GET", f"/api/findings/{theirs['id']}", ali).status_code == 404

    stats = srv.call("GET", "/api/findings/stats", sup, params={"lab_id": lab["id"]}).json()
    assert stats["total"] == 2 and stats["severity"]["medium"] == 2 and stats["status"]["confirmed"] == 2
    assert stats["owners"] == {"ali": 1, "sara": 1} and stats["assets"][0]["address"] == "172.30.66.10"
    assert srv.call("GET", "/api/findings/stats", ali).json()["total"] == 1

    f = lambda **q: srv.call("GET", "/api/findings", sup, params={"lab_id": lab["id"], **q}).json()["total"]  # noqa: E731
    assert f(severity="medium,high") == 2 and f(severity="critical") == 0
    assert f(status="detected") == 0 and f(address="172.30.66.10") == 2 and f(q="anonymous") == 2
    assert f(remediation="open") == 2 and f(signed_off=True) == 0 and f(owner="sara") == 1
    assert [x["owner"] for x in srv.call("GET", "/api/findings", sup,
                                         params={"sort": "owner", "order": "asc"}).json()["items"]] == ["ali", "sara"]
    assert "finding.new" in [e["kind"] for e in srv.ctx.events.since(lab["id"])]


def test_detail_evidence_and_hashes(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    rid = srv.call("GET", "/api/findings", ali).json()["items"][0]["id"]
    d = srv.call("GET", f"/api/findings/{rid}", ali).json()
    assert d["finding"]["validation"]["recipe"] == RECIPE and d["history"][0]["kind"] == "found"
    ev = d["evidence"][0]
    assert ev["verified"] is True and len(ev["sha256"]) == 64 and ev["finding_id"] == d["finding_id"]
    r = srv.call("GET", f"/api/findings/{rid}/evidence/{ev['sha256']}", ali)
    assert r.status_code == 200 and r.text == "230 Login successful (ali)"
    assert r.headers["X-Content-SHA256"] == ev["sha256"]
    assert srv.ctx.audit.entries(action="evidence.read")[0]["actor"] == "ali"
    path = srv.ctx.settings.data_dir / "evidence" / ev["path"]                # someone edits the file
    os.chmod(path, 0o644)
    path.write_text("230 nothing to see")
    assert srv.call("GET", f"/api/findings/{rid}", ali).json()["evidence"][0]["verified"] is False
    assert srv.call("GET", f"/api/findings/{rid}/evidence/{ev['sha256']}", ali).status_code == 410
    assert srv.call("GET", f"/api/findings/{rid}/evidence/{'0' * 64}", ali).status_code == 404


def test_sign_off_and_remediation(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    rid = srv.call("GET", "/api/findings", ali).json()["items"][0]["id"]
    assert srv.call("POST", f"/api/findings/{rid}/signoff", ali, json={}).status_code == 403
    out = srv.call("POST", f"/api/findings/{rid}/signoff", sup, json={"note": "reproduced in class"}).json()
    assert out["signed_off_by"] == "doctor" and out["signed_off_at"]
    assert srv.call("POST", f"/api/findings/{rid}/signoff", sup, json={}).status_code == 409   # once
    assert srv.call("GET", "/api/findings", sup, params={"signed_off": True}).json()["total"] == 1

    move = lambda s: srv.call("POST", f"/api/findings/{rid}/remediation", sup, json={"status": s})  # noqa: E731
    assert move("in_progress").json()["remediation_status"] == "in_progress"
    assert move("fixed").json()["remediation_status"] == "fixed"
    r = move("in_progress")
    assert r.status_code == 409 and "fixed → in progress" in r.json()["detail"]
    assert move("bogus").status_code == 409
    assert srv.call("POST", f"/api/findings/{rid}/remediation", ali, json={"status": "open"}).status_code == 403

    scan(srv, lab, ali)                     # a new scan confirms it again: fixed → reopened, sign-off kept
    d = srv.call("GET", f"/api/findings/{rid}", sup).json()
    assert d["remediation_status"] == "reopened" and d["signed_off_by"] == "doctor"
    kinds = [(h["kind"], h["data"].get("to")) for h in d["history"]]
    assert kinds[:2] == [("found", None), ("status", "confirmed")]          # normalize, then validate
    assert kinds[2:5] == [("signoff", None), ("remediation", "in_progress"), ("remediation", "fixed")]
    assert kinds[-1] == ("remediation", "reopened")
    assert {e["action"] for e in srv.ctx.audit.entries(action="finding.*")} == {"finding.signoff",
                                                                                 "finding.remediation"}
    srv.call("POST", f"/api/findings/{rid}/signoff", sup, json={"withdraw": True})
    assert srv.call("GET", f"/api/findings/{rid}", sup).json()["signed_off_by"] is None


def test_unchanged_detection_changes_nothing(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    srv.ctx.extras["stages"] = fake_stages                       # detected only, no check
    scan(srv, lab, ali)
    rid = srv.call("GET", "/api/findings", ali).json()["items"][0]["id"]
    srv.call("POST", f"/api/findings/{rid}/remediation", sup, json={"status": "in_progress"})
    before = srv.call("GET", f"/api/findings/{rid}", sup).json()
    scan(srv, lab, ali)
    after = srv.call("GET", f"/api/findings/{rid}", sup).json()
    assert after["remediation_status"] == "in_progress" and len(after["history"]) == len(before["history"])
    r = srv.call("POST", f"/api/findings/{rid}/signoff", sup, json={})
    assert r.status_code == 409 and "only confirmed" in r.json()["detail"]
    assert srv.call("POST", f"/api/findings/{rid}/retest", sup).status_code == 409      # nothing to replay


def test_retest(tmp_path, monkeypatch):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    rid = srv.call("GET", "/api/findings", ali).json()["items"][0]["id"]
    srv.call("POST", f"/api/findings/{rid}/remediation", sup, json={"status": "in_progress"})
    sent = []
    srv.ctx.extras["dispatcher"] = type("Hold", (), {"retest": lambda self, r, by: sent.append((r, by))})()
    assert srv.call("POST", f"/api/findings/{rid}/retest", ali).status_code == 403
    assert srv.call("POST", f"/api/findings/{rid}/retest", sup).status_code == 202 and sent == [(rid, "doctor")]

    monkeypatch.setattr(retest_mod, "run_recipe", lambda f, recipe, ctx: VerifyResult(
        False, "ftp-anon", note="530 Login incorrect", conclusive=True))
    assert jobs.run_retest(srv.ctx, rid, "doctor")["verdict"] == "fixed"
    d = srv.call("GET", f"/api/findings/{rid}", sup).json()
    assert (d["status"], d["remediation_status"]) == ("unconfirmed", "fixed")
    assert d["history"][-1]["kind"] == "retest" and d["history"][-1]["data"]["verdict"] == "fixed"

    monkeypatch.setattr(retest_mod, "run_recipe", lambda f, recipe, ctx: VerifyResult(
        True, "ftp-anon", note="230 Login successful", conclusive=True))
    assert jobs.run_retest(srv.ctx, rid, "doctor")["verdict"] == "still vulnerable"
    d = srv.call("GET", f"/api/findings/{rid}", sup).json()
    assert (d["status"], d["remediation_status"]) == ("confirmed", "reopened")
    assert [e["result"] for e in srv.ctx.audit.entries(action="finding.retest")] == ["still vulnerable", "fixed"]

    srv.call("PATCH", f"/api/labs/{lab['id']}", sup, json={"open": False})
    assert jobs.run_retest(srv.ctx, rid, "doctor") == {"verdict": "cannot confirm", "note": "the lab is closed"}


def test_agent_findings_are_synced_per_student(tmp_path):
    from types import SimpleNamespace

    from autopwn.core.findings import Finding, SeverityInfo, Target
    from autopwn.server.workspace import Workspace
    srv, sup, lab, ali, sara = setup(tmp_path)
    f = Finding(id="F-0123456789ab", title="Directory listing on /backup", target=Target(host="172.30.66.20"),
                severity=SeverityInfo(4.3), port=80)
    ws = Workspace.__new__(Workspace)
    ws.ctx, ws.lab_id, ws.username = srv.ctx, lab["id"], "sara"
    ws.user_id = srv.ctx.accounts.by_username("sara").id
    ws.service = SimpleNamespace(session=SimpleNamespace(findings=lambda: [f], repo=None))
    ws._on_event({"kind": "tool.result"})                      # not the end of a turn: nothing yet
    assert srv.call("GET", "/api/findings", sara).json()["total"] == 0
    ws._on_event({"kind": "agent.finish"})
    got = srv.call("GET", "/api/findings", sara).json()["items"]
    assert [(x["source"], x["owner"], x["finding_id"]) for x in got] == [("agent", "sara", "F-0123456789ab")]
    assert srv.call("GET", "/api/findings", ali).json()["total"] == 0
    f.status = Status.CONFIRMED
    ws.sync_findings()
    d = srv.call("GET", f"/api/findings/{got[0]['id']}", sup).json()
    assert d["status"] == "confirmed" and d["history"][-1]["actor"] == "sara"
