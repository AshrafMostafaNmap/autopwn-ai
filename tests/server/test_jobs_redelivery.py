"""A scan task delivered twice (Celery acks late: a worker restart, a scan longer
than Redis' visibility timeout) never runs the scan again nor reopens it."""
from __future__ import annotations

import time

from autopwn.db.tables import ScanRow
from autopwn.server import jobs
from autopwn.server.worker import VISIBILITY_TIMEOUT
from tests.server.test_policy import _setup
from tests.server.test_scans import fake_stages


def _queued(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, roe={"validation_needs_approval": False}, perms={"validation": "allowed"},
                                slice_=["172.30.66.10"])
    srv.ctx.extras["stages"] = fake_stages
    srv.ctx.extras["dispatcher"] = type("Hold", (), {"send": lambda self, sid: None})()   # queued, not run yet
    sid = srv.call("POST", f"/api/labs/{lab['id']}/scans", tok, json={"targets": ["172.30.66.10"]}).json()["scan_id"]
    return srv, sid


def _set(srv, sid, status, beat=None):
    with srv.ctx.db.session() as s:
        row = s.get(ScanRow, sid)
        row.status = status
        row.data = {**(row.data or {}), **({"worker": {"beat": beat}} if beat is not None else {})}


def test_a_finished_scan_is_not_run_again(tmp_path):
    srv, sid = _queued(tmp_path)
    assert jobs.run_job(srv.ctx, sid).status.value == "completed"
    stages = len(srv.ctx.store.get_scan(sid).stages)
    again = jobs.run_job(srv.ctx, sid)                                  # the same task, delivered again
    assert again.status.value == "completed" and len(again.stages) == stages
    assert [e["data"]["result"] for e in srv.ctx.audit.entries(action="scan.redelivered")] == ["already completed"]
    assert [e["action"] for e in srv.ctx.audit.entries(action="scan.run")] == ["scan.run"]       # ran once
    for status in ("partial", "failed", "cancelled"):
        _set(srv, sid, status)
        assert jobs.run_job(srv.ctx, sid).status.value == status


def test_a_scan_running_elsewhere_is_left_alone(tmp_path):
    srv, sid = _queued(tmp_path)
    _set(srv, sid, "running", beat=time.time() - 30)                   # another worker beat 30 s ago
    assert jobs.run_job(srv.ctx, sid).status.value == "running"
    assert srv.ctx.audit.entries(action="scan.run") == []


def test_a_scan_whose_worker_died_is_closed_as_interrupted(tmp_path):
    srv, sid = _queued(tmp_path)
    _set(srv, sid, "running", beat=time.time() - jobs.WORKER_STALE - 60)   # e.g. the server rebooted mid-scan
    scan = jobs.run_job(srv.ctx, sid)
    assert scan.status.value == "failed" and srv.ctx.audit.entries(action="scan.run") == []
    assert "interrupted" in srv.ctx.audit.entries(action="scan.refused")[0]["data"]["reason"]


def test_the_claim_marks_the_scan_running_with_a_heartbeat(tmp_path):
    srv, sid = _queued(tmp_path)
    assert jobs._claim(srv.ctx, sid) == ""
    with srv.ctx.db.session() as s:
        row = s.get(ScanRow, sid)
        assert row.status == "running" and time.time() - row.data["worker"]["beat"] < 5
        assert "options" in row.data                                   # the job's options are kept
    assert jobs._claim(srv.ctx, sid) == "already running"


def test_long_scans_outlast_the_broker_visibility_timeout():
    assert VISIBILITY_TIMEOUT >= 12 * 3600
