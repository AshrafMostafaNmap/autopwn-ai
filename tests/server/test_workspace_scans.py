"""The agent's start_scan in a lab workspace: a server scan of the student's
own, through the same policy as the HTTP route, run by the scan workers —
never the pipeline in the API process. Its status, assets and findings come
from the server store, the student's own only."""
from __future__ import annotations

import pytest

from autopwn.db.store import owner_scope
from autopwn.llm.provider import ToolCall
from autopwn.pipeline.backend import ScanRefused
from autopwn.server import jobs
from autopwn.server.workspace import ServerScans
from tests.server.test_findings import add_student, confirming_stages
from tests.server.test_isolation import _workspace
from tests.server.test_policy import _setup


class Recorder:
    """The dispatcher, holding what was sent instead of running it."""

    def __init__(self):
        self.sent: list[str] = []

    def send(self, scan_id: str) -> None:
        self.sent.append(scan_id)


@pytest.fixture
def lab(tmp_path):
    srv, sup, lab, ali_tok = _setup(tmp_path, roe={"validation_needs_approval": False},
                                    perms={"validation": "allowed"})
    sara_tok = add_student(srv, sup, lab, "sara")
    srv.ctx.extras["stages"] = confirming_stages(srv)
    srv.ctx.extras["dispatcher"] = queue = Recorder()
    ali, sara = _workspace(srv, lab, "ali"), _workspace(srv, lab, "sara")
    for ws in (ali, sara):
        ws.handle("session.start", {})
    yield srv, lab, ali, sara, queue, ali_tok, sara_tok
    srv.ctx.workspaces.close()


def tool(ws, name, **args):
    s = ws.service.session
    return s.registry.dispatch(ToolCall("t1", name, args), s.ctx)


def test_start_scan_queues_a_server_scan_owned_by_the_student(lab, monkeypatch):
    srv, lab_, ali, sara, queue, ali_tok, _ = lab
    import autopwn.pipeline.orchestrator as orch
    monkeypatch.setattr(orch.Orchestrator, "run", lambda *a, **k: pytest.fail("ran in the API process"))
    s = ali.service.session
    assert isinstance(s.scan_backend, ServerScans)
    r = tool(ali, "start_scan", targets=["172.30.66.10"], ports=[21])
    assert r.ok, r.error
    sid = r.data["scan_id"]
    assert r.data["status"] == "queued" and "scan_status" in r.next[0]
    assert queue.sent == [sid]                                          # dispatched to the workers
    row = jobs.scans(srv.ctx, lab_id=lab_["id"])
    assert [(x["id"], x["owner_id"], x["created_by"], x["lab_id"]) for x in row] == \
        [(sid, ali.user_id, "ali", lab_["id"])]
    assert srv.ctx.store.scan_scope(sid) == owner_scope(lab_["id"], ali.user_id) == ali.scope_key
    assert s.repo.get_scan(sid) is None                                 # nothing in the workspace's own db
    assert srv.ctx.audit.entries(action="workspace.scan")[0]["data"]["scan"] == sid
    # the same scan through the HTTP API: the student's own
    assert srv.call("GET", f"/api/scans/{sid}", ali_tok).json()["status"] == "queued"

    monkeypatch.undo()
    assert jobs.run_job(srv.ctx, sid).status.value == "completed"        # what the worker does
    done = tool(ali, "scan_status", scan_id=sid)
    assert done.ok and done.data["status"] == "completed" and done.data["findings"]["confirmed"] == 1
    assert [f.title for f in s.findings()] == ["Anonymous FTP login allowed"]   # joined the session
    assets = tool(ali, "list_assets").data["assets"]
    assert assets[0]["address"] == "172.30.66.10" and assets[0]["services"][0].startswith("21/tcp ftp")
    # the scan's events go to its owner, not to the other student
    mine = {e["kind"] for e in srv.ctx.events.since(lab_["id"], viewer=ali.user_id)}
    theirs = {e["kind"] for e in srv.ctx.events.since(lab_["id"], viewer=sara.user_id)}
    assert {"scan.queued", "scan.finished"} <= mine and not {"scan.queued", "scan.finished"} & theirs
    # the scan's sink filed the finding once; the agent's sync does not file it again
    before = srv.ctx.findings.list(lab_id=lab_["id"])["items"]
    ali.sync_findings()
    after = srv.ctx.findings.list(lab_id=lab_["id"])["items"]
    assert before == after and [(f["owner"], f["source"]) for f in after] == [("ali", "scan")]


def test_scan_status_waits_for_the_worker(lab):
    srv, lab_, ali, *_ = lab
    srv.ctx.extras["dispatcher"] = jobs._ThreadDispatcher(srv.ctx)      # the no-Redis worker pool
    sid = tool(ali, "start_scan", targets=["172.30.66.10"]).data["scan_id"]
    r = tool(ali, "scan_status", scan_id=sid, wait=20)
    assert r.ok and r.data["status"] == "completed"


def test_another_student_cannot_follow_the_scan(lab):
    srv, lab_, ali, sara, queue, ali_tok, sara_tok = lab
    sid = tool(ali, "start_scan", targets=["172.30.66.10"]).data["scan_id"]
    jobs.run_job(srv.ctx, sid)
    r = tool(sara, "scan_status", scan_id=sid)
    assert not r.ok and r.error == f"no scan '{sid}'"
    assert sara.service.session.scan_backend.findings(sid) == []
    assert tool(sara, "list_assets").data["assets"] == []               # nothing of ali's inventory
    assert srv.call("GET", f"/api/scans/{sid}", sara_tok).status_code == 404
    assert tool(ali, "scan_status", scan_id=sid).ok


def test_out_of_scope_targets_are_refused_like_the_http_route(lab):
    srv, lab_, ali, sara, queue, ali_tok, _ = lab
    http = srv.call("POST", f"/api/labs/{lab_['id']}/scans", ali_tok, json={"targets": ["172.30.66.1"]})
    assert http.status_code == 403
    detail = http.json()["detail"]
    assert detail["step"] == "scope"
    # through the agent's tool call: refused before the tool runs, with the route's reason
    r = tool(ali, "start_scan", targets=["172.30.66.1"])
    assert not r.ok and r.data.get("blocked") and detail["reason"] in r.error
    # the backend itself refuses the same way (the policy path the route uses)
    with pytest.raises(ScanRefused) as e:
        ali.service.session.scan_backend.start(["172.30.66.1"], {})
    assert e.value.details["step"] == "scope" and e.value.details["rejected"] == detail["rejected"]
    assert str(e.value) == f"refused by the lab policy: {detail['reason']}"
    handler = ali.service.session.registry.get("start_scan").handler
    direct = handler({"targets": ["172.30.66.1"]}, None)
    assert not direct.ok and direct.data["step"] == "scope"
    assert queue.sent == [] and jobs.scans(srv.ctx, lab_id=lab_["id"]) == []
    denied = srv.ctx.audit.entries(action="policy.denied")
    assert len(denied) >= 3 and all(d["actor"] == "ali" for d in denied)


def test_a_paused_workspace_queues_nothing(lab):
    srv, lab_, ali, sara, queue, *_ = lab
    ali.pause("doctor")
    with pytest.raises(ScanRefused):
        ali.service.session.scan_backend.start(["172.30.66.10"], {})
    assert queue.sent == []


def test_each_workspace_runs_its_scanners_in_its_own_folder(lab):
    srv, lab_, ali, sara, *_ = lab
    a, b = ali.service.session.workdir, sara.service.session.workdir
    assert a == ali.dir / "work" and b == sara.dir / "work" and a != b


def test_start_scan_permission_follows_the_stages_asked_for(tmp_path):
    # without vuln_scan a student may still map ports, as on the HTTP route; a full scan is refused
    srv, sup, lab_, _ = _setup(tmp_path, perms={"vuln_scan": False})
    srv.ctx.extras["dispatcher"] = queue = Recorder()
    ali = _workspace(srv, lab_, "ali")
    try:
        ali.handle("session.start", {})
        ok = tool(ali, "start_scan", targets=["172.30.66.10"], stop_after="enumeration")
        assert ok.ok, ok.error
        full = tool(ali, "start_scan", targets=["172.30.66.10"])
        assert not full.ok and len(queue.sent) == 1
    finally:
        srv.ctx.workspaces.close()


def test_server_timeouts_reach_the_agents_tools(lab, monkeypatch):
    srv, lab_, ali, *_ = lab
    monkeypatch.setenv("AUTOPWN_TIMEOUTS", "nuclei=1234,bogus=5")
    ali.handle("session.new", {})
    assert ali.service.session.governor.timeout("nuclei") == 1234
