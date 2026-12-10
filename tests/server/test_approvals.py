"""Approval routing (T6.11)."""
from __future__ import annotations

import threading

from autopwn.db import Database
from autopwn.server.approvals import Approvals
from tests.server.test_policy import _setup


def test_request_decide_and_live_events(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    a = srv.call("POST", "/api/approvals", tok, json={"what": "redis-ping on 172.30.66.13:6379",
                                                      "why": "confirm unauthenticated Redis"}).json()
    assert a["status"] == "pending" and a["requested_by"] == "ali" and a["lab_id"] == lab["id"]
    inbox = srv.call("GET", f"/api/approvals?lab_id={lab['id']}", sup).json()
    assert [x["id"] for x in inbox] == [a["id"]]
    assert srv.call("POST", f"/api/approvals/{a['id']}/decide", tok, json={"approve": True}).status_code == 403
    d = srv.call("POST", f"/api/approvals/{a['id']}/decide", sup, json={"approve": True, "note": "ok, read-only"})
    assert d.json()["status"] == "approved" and d.json()["decided_by"] == "doctor"
    again = srv.call("POST", f"/api/approvals/{a['id']}/decide", sup, json={"approve": False})
    assert again.status_code == 409 and "already approved by doctor" in again.json()["detail"]
    assert srv.call("GET", f"/api/approvals/{a['id']}", tok).json()["note"] == "ok, read-only"

    kinds = [e["kind"] for e in srv.ctx.events.since(lab["id"])]
    assert "approval.requested" in kinds and "approval.decided" in kinds
    trail = srv.ctx.audit.entries(action="approval.*")
    assert {(e["action"], e["actor"], e["result"]) for e in trail} == {("approval.request", "ali", "ok"),
                                                                       ("approval.decide", "doctor", "approved")}


def test_students_see_only_their_own_and_supervisors_cannot_request(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    a = srv.call("POST", "/api/approvals", tok, json={"what": "x"}).json()
    otp = srv.call("POST", "/api/users", sup, json={"username": "mona"}).json()["one_time_pin"]
    srv.call("POST", f"/api/labs/{lab['id']}/members", sup, json={"username": "mona"})
    mt = srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "mona", "pin": otp}).json()
    srv.call("POST", "/api/auth/pin", mt["access_token"], json={"old_pin": otp, "new_pin": "520741"})
    assert srv.call("GET", f"/api/approvals/{a['id']}", mt["access_token"]).status_code == 404
    assert srv.call("GET", "/api/approvals", mt["access_token"]).json() == []
    assert srv.call("POST", "/api/approvals", sup, json={"what": "x"}).status_code == 403
    assert srv.call("POST", "/api/approvals", tok, json={"what": "x", "kind": "rm -rf"}).status_code == 400


def test_expiry_and_wait(tmp_path):
    now = [1_800_000_000.0]
    ap = Approvals(Database.open(tmp_path / "a.db"), clock=lambda: now[0], expire_after=60)
    a = ap.request(lab_id="LAB-A", requested_by="ali", kind="validation", what="x")
    b = ap.request(lab_id="LAB-A", requested_by="ali", kind="validation", what="y")
    threading.Timer(0.2, lambda: ap.decide(b["id"], approve=False, by="doctor")).start()
    assert ap.wait(b["id"], timeout=5, poll=0.05) == "denied"
    assert ap.wait(a["id"], timeout=0.1, poll=0.05) == "pending"
    now[0] += 61
    assert ap.get(a["id"])["status"] == "expired"
