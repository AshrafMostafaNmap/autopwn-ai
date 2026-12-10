"""Per-student isolation and lab-scoped staff: a student never sees another
student's work, a supervisor sees only the labs they run, a viewer reads
only the labs they are attached to, an admin sees everything."""
from __future__ import annotations

import json

import pytest

from autopwn.server.sessions import Principal
from tests.server.test_auth import SCOPE
from tests.server.test_findings import add_student, confirming_stages, scan
from tests.server.test_llm import _gateway
from tests.server.test_policy import _setup

MODEL = "anthropic/claude-sonnet-5-5"


def staff_account(srv, admin, name, role="supervisor"):
    assert srv.call("POST", "/api/users", admin, json={"username": name, "role": role,
                                                       "password": f"{name} has a long password"}).status_code == 201
    r = srv.call("POST", "/api/auth/supervisor", json={"username": name, "password": f"{name} has a long password"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture
def world(tmp_path):
    """Lab A (doctor, the admin, owns it) with students ali and sara, who both
    scanned the same host; supervisor 'other' owns lab B; 'watch' is a viewer."""
    srv, admin, lab, ali = _setup(tmp_path, roe={"validation_needs_approval": False},
                                  perms={"validation": "allowed"})
    srv.ctx.extras["stages"] = confirming_stages(srv)
    sara = add_student(srv, admin, lab, "sara")
    scan(srv, lab, ali)
    scan(srv, lab, sara)
    other = staff_account(srv, admin, "other")
    lab_b = srv.call("POST", "/api/labs", other, json={"name": "B", "scope": SCOPE}).json()
    watch = staff_account(srv, admin, "watch", "viewer")
    return srv, admin, lab, ali, sara, other, lab_b, watch


# ── students ───────────────────────────────────────────────────────────────

def test_students_in_one_lab_see_only_their_own_work(world):
    srv, admin, lab, ali, sara, *_ = world
    mine = srv.call("GET", "/api/findings", ali).json()["items"]
    theirs = srv.call("GET", "/api/findings", sara).json()["items"]
    assert [f["owner"] for f in mine] == ["ali"] and [f["owner"] for f in theirs] == ["sara"]
    assert mine[0]["finding_id"] == theirs[0]["finding_id"]                 # the same issue, two rows
    rid = theirs[0]["id"]
    assert srv.call("GET", f"/api/findings/{rid}", ali).status_code == 404
    sha = srv.call("GET", f"/api/findings/{rid}", sara).json()["evidence"][0]["sha256"]
    assert srv.call("GET", f"/api/findings/{rid}/evidence/{sha}", ali).status_code == 404
    assert srv.call("GET", f"/api/findings/{rid}/evidence/{sha}", sara).status_code == 200
    # scans: own only, and the server's scan results don't collide either
    sara_scans = srv.call("GET", f"/api/labs/{lab['id']}/scans", sara).json()
    assert len(sara_scans) == 1
    assert srv.call("GET", f"/api/scans/{sara_scans[0]['id']}", ali).status_code == 404
    assert srv.call("GET", f"/api/scans/{sara_scans[0]['id']}/findings", sara).json()
    assert srv.call("POST", f"/api/scans/{sara_scans[0]['id']}/cancel", ali).status_code == 404
    ali_scan = srv.call("GET", f"/api/labs/{lab['id']}/scans", ali).json()[0]["id"]
    assert srv.call("GET", f"/api/scans/{ali_scan}/findings", ali).json()              # not overwritten by sara's


def test_a_students_event_stream_holds_only_their_own_events(world):
    srv, admin, lab, ali, sara, *_ = world
    sara_id = srv.ctx.accounts.by_username("sara").id
    seen = srv.call("GET", "/api/events", ali, params={"lab_id": lab["id"]}).json()["events"]
    assert seen and all(e["audience"] == "lab" or e["user_id"] == srv.ctx.accounts.by_username("ali").id
                        for e in seen)
    assert not any(e["kind"] == "activity" or e.get("user_id") == sara_id for e in seen)
    everything = srv.call("GET", "/api/events", admin, params={"lab_id": lab["id"]}).json()["events"]
    assert any(e.get("user_id") == sara_id for e in everything) and any(e["kind"] == "activity" for e in everything)
    assert srv.call("GET", "/api/events", ali, params={"lab_id": "_server"}).status_code == 403


def test_approvals_belong_to_the_requester(world):
    srv, admin, lab, ali, sara, other, *_ = world
    a = srv.call("POST", "/api/approvals", sara, json={"what": "check ftp"}).json()
    assert srv.call("GET", f"/api/approvals/{a['id']}", ali).status_code == 404
    assert srv.call("GET", "/api/approvals", ali).json() == []
    assert srv.call("GET", f"/api/approvals/{a['id']}", other).status_code == 404            # another lab's staff
    assert srv.call("POST", f"/api/approvals/{a['id']}/decide", other, json={"approve": True}).status_code == 404
    assert srv.call("POST", f"/api/approvals/{a['id']}/decide", admin, json={"approve": True}).status_code == 200


def test_public_lab_list_and_budget_tell_nothing_about_others(world):
    srv, admin, lab, ali, *_ = world
    labs = srv.call("GET", "/api/labs/public", params={"username": "ali"}).json()
    assert labs and all("member" not in x for x in labs)
    budget = srv.call("GET", "/api/me", ali).json()["budget"]
    assert set(budget) == {"student_limit", "student_used", "student_left"}


# ── staff scoped to their labs ─────────────────────────────────────────────

def test_a_supervisor_of_another_lab_is_refused(world):
    srv, admin, lab, ali, sara, other, lab_b, _ = world
    lid = lab["id"]
    assert [x["id"] for x in srv.call("GET", "/api/labs", other).json()] == [lab_b["id"]]
    for method, url in [("GET", f"/api/labs/{lid}"), ("PATCH", f"/api/labs/{lid}"), ("DELETE", f"/api/labs/{lid}"),
                        ("GET", f"/api/labs/{lid}/workspaces"), ("GET", f"/api/labs/{lid}/workspaces/ali"),
                        ("GET", f"/api/labs/{lid}/scans"), ("GET", f"/api/reports/labs/{lid}"),
                        ("POST", f"/api/labs/{lid}/members"), ("GET", f"/api/labs/{lid}/staff"),
                        ("PUT", f"/api/llm/budget/{lid}")]:
        r = srv.call(method, url, other, json={"username": "x", "tokens": 1} if method != "GET" else None)
        assert r.status_code == 403, (method, url, r.status_code)
    for url in ("/api/findings", "/api/approvals", "/api/audit", "/api/llm/usage", "/api/alerts", "/api/sessions",
                "/api/reports/aggregates", "/api/findings/stats"):
        assert srv.call("GET", url, other, params={"lab_id": lid}).status_code == 403, url
    assert srv.call("GET", "/api/findings", other).json()["total"] == 0                # lab-less: only theirs
    assert all(e["lab_id"] == lab_b["id"] for e in srv.call("GET", "/api/audit", other).json())
    rid = srv.call("GET", "/api/findings", admin).json()["items"][0]["id"]
    assert srv.call("GET", f"/api/findings/{rid}", other).status_code == 404
    assert srv.call("POST", f"/api/findings/{rid}/signoff", other, json={}).status_code == 404
    assert srv.call("GET", "/api/events", other, params={"lab_id": lid}).status_code == 403
    assert srv.call("POST", f"/api/labs/{lid}/scans", other, json={"targets": ["172.30.66.10"]}).status_code == 403
    assert srv.call("POST", "/api/policy/check", other, json={"lab_id": lid}).json()["step"] == "identity"
    # accounts: only an admin manages staff; a supervisor only their own students
    assert srv.call("POST", "/api/users", other, json={"username": "boss", "role": "admin",
                                                       "password": "a long admin password"}).status_code == 403
    assert srv.call("POST", "/api/users/ali/reset-pin", other).status_code == 404
    assert srv.call("POST", "/api/users/ali/active", other, json={"active": False}).status_code == 403
    assert srv.call("PATCH", "/api/users/ali", other, json={"group": "B"}).status_code == 404
    assert srv.call("POST", "/api/users/import", other, content="x1,X", headers={"Content-Type": "text/csv"},
                    params={"lab_id": lid}).status_code == 403


def test_co_supervisors_viewers_and_admins(world):
    srv, admin, lab, ali, sara, other, lab_b, watch = world
    lid = lab["id"]
    assert srv.call("GET", f"/api/labs/{lid}", watch).status_code == 403                  # not attached yet
    assert srv.call("POST", f"/api/labs/{lid}/staff", other, json={"username": "other"}).status_code == 403
    assert srv.call("POST", f"/api/labs/{lid}/staff", admin, json={"username": "other"}).status_code == 201
    assert srv.call("POST", f"/api/labs/{lid}/staff", admin, json={"username": "watch", "role": "viewer"}
                    ).status_code == 201
    assert srv.call("POST", f"/api/labs/{lid}/staff", admin, json={"username": "watch", "role": "owner"}
                    ).status_code == 400                                                      # a viewer stays one
    # the co-supervisor runs the lab but cannot hand it out or delete it
    assert srv.call("GET", "/api/findings", other).json()["total"] == 2
    assert srv.call("POST", "/api/users/ali/reset-pin", other).status_code == 200
    assert srv.call("PATCH", "/api/users/ali", other, json={"student_number": "S-77", "group": "G1"}).json()["group"] \
        == "G1"
    assert srv.call("PATCH", "/api/users/ali", other, json={"email": "x@y.org"}).status_code == 403
    assert srv.call("DELETE", f"/api/labs/{lid}", other).status_code == 403
    assert srv.call("POST", f"/api/labs/{lid}/staff", other, json={"username": "watch"}).status_code == 403
    # the viewer reads, never changes
    assert srv.call("GET", f"/api/labs/{lid}", watch).json()["my_role"] == "viewer"
    assert srv.call("GET", "/api/findings", watch).json()["total"] == 2
    assert srv.call("PATCH", f"/api/labs/{lid}", watch, json={"open": False}).status_code == 403
    assert srv.call("GET", f"/api/labs/{lab_b['id']}", watch).status_code == 403
    # the admin sees every lab, and the lab-less audit entries
    assert {x["id"] for x in srv.call("GET", "/api/labs", admin).json()} == {lid, lab_b["id"]}
    assert any(e["lab_id"] is None for e in srv.call("GET", "/api/audit", admin).json())
    staff = srv.call("GET", f"/api/labs/{lid}/staff", admin).json()
    assert {(s["username"], s["lab_role"]) for s in staff} == {("doctor", "owner"), ("other", "supervisor"),
                                                               ("watch", "viewer")}
    assert srv.call("DELETE", f"/api/labs/{lid}/staff/doctor", admin).status_code == 409      # the last owner


def test_deleting_a_lab_leaves_nothing_behind(world):
    srv, admin, lab, ali, sara, *_ = world
    lid = lab["id"]
    ws_dir = srv.ctx.settings.data_dir / "workspaces" / lid
    ws_dir.mkdir(parents=True)
    out = srv.call("DELETE", f"/api/labs/{lid}", admin).json()
    assert out["deleted"] == lid and out["archived"] and not ws_dir.exists()
    assert (srv.ctx.settings.data_dir / out["archived"]).is_dir()
    assert srv.call("GET", "/api/findings", admin).json()["total"] == 0
    assert srv.call("GET", "/api/approvals", admin, params={"status": "all"}).json() == []
    assert {e["kind"] for e in srv.ctx.events.since(lid)} <= {"activity"}          # the deletion itself, audited
    from autopwn.server import jobs
    assert jobs.scans(srv.ctx) == []


# ── profiles ───────────────────────────────────────────────────────────────

def test_profile_preferences_password_and_history(world):
    srv, admin, lab, ali, sara, other, *_ = world
    me = srv.call("GET", "/api/me/profile", ali).json()
    assert me["username"] == "ali" and [x["id"] for x in me["labs"]] == [lab["id"]]
    r = srv.call("PATCH", "/api/me/profile", ali, json={"display_name": "Ali B", "email": "ali@uni.edu",
                                                        "preferences": {"model": MODEL, "mode": "hitl",
                                                                        "ui": {"theme": "dark"}}})
    assert r.status_code == 200 and r.json()["preferences"] == {"model": MODEL, "mode": "hitl",
                                                                "ui": {"theme": "dark"}}
    assert srv.call("PATCH", "/api/me/profile", ali, json={"email": "nope"}).status_code == 400
    assert srv.call("PATCH", "/api/me/profile", ali, json={"preferences": {"mode": "yolo"}}).status_code == 400
    assert srv.call("POST", "/api/me/password", ali, json={"old_password": "x", "new_password": "y"}
                    ).status_code == 403
    # staff change their password from the web
    bad = srv.call("POST", "/api/me/password", other, json={"old_password": "wrong", "new_password": "x" * 14})
    assert bad.status_code == 400
    ok = srv.call("POST", "/api/me/password", other, json={"old_password": "other has a long password",
                                                           "new_password": "a brand new passphrase"})
    assert ok.json() == {"ok": True}
    assert srv.call("POST", "/api/auth/supervisor", json={"username": "other", "password": "a brand new passphrase"}
                    ).status_code == 200
    # an admin hands out a one-time password; it must be changed first
    otp = srv.call("POST", "/api/users/other/reset-password", admin).json()["one_time_password"]
    tok = srv.call("POST", "/api/auth/supervisor", json={"username": "other", "password": otp}).json()["access_token"]
    assert "one-time password" in srv.call("GET", "/api/labs", tok).json()["detail"]
    assert srv.call("POST", "/api/me/password", tok, json={"old_password": otp, "new_password": "third passphrase!"}
                    ).json() == {"ok": True}
    assert srv.call("GET", "/api/labs", tok).status_code == 200
    # history: my own, across labs
    h = srv.call("GET", "/api/me/history", ali).json()
    assert h["totals"]["scans"] == 1 and h["totals"]["findings"] == 1
    assert [x["id"] for x in h["labs"]] == [lab["id"]] and h["labs"][0]["findings"]["total"] == 1


# ── the workspace: per-student folders, run ids only, no server paths ──────

def _workspace(srv, lab, name):
    _gateway(srv, models=(MODEL,))
    user = srv.ctx.accounts.by_username(name)
    return srv.ctx.workspaces.get(Principal(user, f"s-{name}", lab["id"], "127.0.0.1", "c"))


def test_workspace_runs_stay_in_the_students_folder_whatever_the_environment(world, monkeypatch, tmp_path):
    srv, admin, lab, *_ = world
    monkeypatch.setenv("AUTOPWN_RUN_ROOT", str(tmp_path / "shared-runs"))
    monkeypatch.setenv("AUTOPWN_DATABASE_URL", f"sqlite:///{tmp_path / 'shared.db'}")
    ali, sara = _workspace(srv, lab, "ali"), _workspace(srv, lab, "sara")
    try:
        for ws in (ali, sara):
            ws.handle("session.start", {})
            s = ws.service.session
            assert s.ctx.run_dir.parent == ws.dir / "runs"
            assert s.evidence.root == ws.dir / "evidence" and str(ws.dir) in s.database.url
            assert s.repo.scope == f"{lab['id']}/{ws.user_id}"
            memory_file = s.memory._conn.execute("PRAGMA database_list").fetchone()[2]
            assert memory_file == str(ws.dir / "memory.db")                   # long-term memory too
        assert ali.dir != sara.dir and not (tmp_path / "shared-runs").exists() and not (tmp_path / "shared.db").exists()
        stats = ali.handle("context_stats", {})
        assert stats["run_dir"] == ali.service.session.ctx.run_id                       # an id, not a server path
        assert ali.handle("offered_models", {}) == {"models": [MODEL]}
    finally:
        srv.ctx.workspaces.close()


def test_resume_takes_only_your_own_run_ids(world):
    srv, admin, lab, *_ = world
    ali, sara = _workspace(srv, lab, "ali"), _workspace(srv, lab, "sara")
    try:
        sara.handle("session.start", {})
        theirs = sara.service.session.ctx.run_dir
        sara.service.session.turns = 1
        sara.service.session.save_state()
        ali.handle("session.start", {})
        mine = ali.service.session.ctx.run_dir
        ali.service.session.turns = 1
        ali.service.session.save_state()
        for bad in (str(theirs), theirs.name, f"../{sara.user_id}/runs/{theirs.name}", "..", "/etc",
                    str(ali.dir / "runs" / ".." / ".." / sara.user_id / "runs" / theirs.name)):
            with pytest.raises(PermissionError):
                ali.handle("session.new", {"resume": bad})
        with pytest.raises(PermissionError):
            ali.handle("session.start", {"resume": theirs.name})
        listed = ali.handle("sessions", {})
        assert all("/" not in row["path"] for row in listed)
        ali.handle("session.new", {})
        out = ali.handle("session.new", {"resume": mine.name})                         # your own: fine
        assert ali.service.session.ctx.run_dir == mine and "state" in out
        assert json.dumps(ali.handle("sessions", {})).find(str(srv.ctx.settings.data_dir)) == -1
    finally:
        srv.ctx.workspaces.close()


def test_the_audit_command_cannot_forge_the_run_audit(world):
    srv, admin, lab, *_ = world
    ws = _workspace(srv, lab, "ali")
    try:
        ws.handle("session.start", {})
        ws.handle("audit", {"action": "setup", "operator": "x"})
        with pytest.raises(PermissionError):
            ws.handle("audit", {"action": "finding.verified!"})
        run_audit = (ws.service.session.ctx.run_dir / "audit.jsonl").read_text()
        assert '"setup"' not in run_audit
        assert srv.ctx.audit.entries(action="client.setup")[0]["actor"] == "ali"
    finally:
        srv.ctx.workspaces.close()


def test_preferences_are_the_workspace_defaults(world):
    srv, admin, lab, ali_tok, *_ = world
    _gateway(srv, models=("ollama/llama3.1", MODEL))
    srv.call("PATCH", "/api/me/profile", ali_tok, json={"preferences": {"model": MODEL, "mode": "hitl"}})
    ws = _workspace(srv, lab, "ali")
    _gateway(srv, models=("ollama/llama3.1", MODEL))
    try:
        st = ws.handle("session.start", {})
        assert st["model"] == MODEL and st["mode"] == "hitl"
    finally:
        srv.ctx.workspaces.close()


def test_pipeline_tools_see_only_their_own_scope(tmp_path):
    from autopwn.db import Database, Store
    from autopwn.models import Scan
    db = Database.open(tmp_path / "x.db")
    a, b = Store(db, scope_key="LAB-A/U-1"), Store(db, scope_key="LAB-A/U-2")
    scan = Scan(["10.0.0.1"])
    a.save_scan(scan)
    assert a.scan_scope(scan.id) == a.scope and b.scan_scope(scan.id) != b.scope
