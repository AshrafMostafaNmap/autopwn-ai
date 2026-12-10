"""Central audit trail (T6.9)."""
from __future__ import annotations

from sqlalchemy import update

from autopwn.db import Database
from autopwn.db.tables import AuditRow
from autopwn.server.audit import CentralAudit, verify_export
from tests.server.test_policy import _setup


def test_chain_verifies_and_detects_tampering(tmp_path):
    db = Database.open(tmp_path / "a.db")
    audit = CentralAudit(db)
    for i in range(5):
        audit.record("scan.start", actor="ali", lab_id="LAB-A", session_id="s1", ip="10.0.0.9", n=i)
    assert audit.verify() == {"ok": True, "entries": 5, "broken_at": None}
    assert verify_export(audit.export())
    with db.session() as s:
        s.execute(update(AuditRow).where(AuditRow.seq == 2).values(actor="mona"))
    assert audit.verify() == {"ok": False, "entries": 2, "broken_at": 2}
    assert not verify_export(audit.export())


def test_deleting_an_entry_breaks_the_chain(tmp_path):
    db = Database.open(tmp_path / "a.db")
    audit = CentralAudit(db)
    for i in range(3):
        audit.record("x", actor="sys", actor_type="system", n=i)
    with db.session() as s:
        s.delete(s.query(AuditRow).filter(AuditRow.seq == 1).one())
    assert audit.verify()["broken_at"] == 2


def test_everything_is_tagged_over_http(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "ali", "pin": "000999"})
    srv.call("POST", "/api/policy/check", tok, json={"technique": "port_scan", "targets": ["8.8.8.8"]})
    trail = srv.call("GET", "/api/audit?limit=100", sup).json()
    actions = [(e["action"], e["actor"], e["actor_type"], e["result"]) for e in reversed(trail)]
    assert actions[0][:3] == ("server.start", "server", "system")
    assert ("auth.sign_in", "doctor", "user", "ok") in actions
    assert ("POST /api/labs", "doctor", "user", "201") in actions
    assert ("POST /api/labs/{lab_id}/members", "doctor", "user", "201") in actions
    assert ("auth.lab_open", "ali", "user", "ok") in actions and ("auth.lab_open", "ali", "user", "denied") in actions
    assert ("auth.pin_change", "ali", "user", "ok") in actions
    assert ("policy.denied", "ali", "rule", "scope") in actions
    opened = next(e for e in trail if e["action"] == "auth.lab_open" and e["result"] == "ok")
    assert opened["lab_id"] == lab["id"] and opened["session_id"] and opened["ip"] == "testclient"
    assert all(e["action"] != "GET /api/audit" for e in trail)               # reads are not audited

    v = srv.call("GET", "/api/audit/verify", sup).json()
    assert v["ok"] and v["entries"] == srv.ctx.audit.count()
    exp = srv.call("GET", "/api/audit/export?fmt=jsonl", sup)
    assert exp.status_code == 200 and verify_export(exp.text)
    assert srv.call("GET", "/api/audit/export?fmt=csv", sup).text.startswith("seq,ts,actor")
    assert srv.call("GET", "/api/audit", tok).status_code == 403


def test_alerts_are_audited(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    for _ in range(3):
        srv.call("POST", "/api/policy/check", tok, json={"technique": "port_scan", "targets": ["8.8.8.8"]})
    trail = srv.call("GET", "/api/audit?action=alert.*", sup).json()
    assert trail and trail[0]["action"] == "alert.scope.violations" and trail[0]["actor_type"] == "system"
