"""Upgrading a database written before per-student isolation (0003 → 0004):
nothing is lost, ownership is filled in by user id, the first supervisor
becomes admin and each lab's creator its owner. Set AUTOPWN_TEST_PG_URL to
also run against PostgreSQL."""
from __future__ import annotations

import os

import pytest
from sqlalchemy import text

from autopwn.db import Database
from autopwn.db.tables import Base

URLS = ["sqlite"] + (["pg"] if os.environ.get("AUTOPWN_TEST_PG_URL") else [])

ROWS = [
    "INSERT INTO users (id, username, role, display_name, password_hash, pin_hash, must_change, active, "
    "created_at, data) VALUES ('U-1', 'doctor', 'supervisor', '', 'h', '', false, true, 1.0, '{}'), "
    "('U-2', 'second', 'supervisor', '', 'h', '', false, true, 2.0, '{}'), "
    "('U-3', 'watcher', 'viewer', '', 'h', '', false, true, 3.0, '{}'), "
    "('U-4', 'ali', 'student', '', '', 'p', false, true, 4.0, '{}')",
    "INSERT INTO labs (id, name, open, created_by, created_at, data) VALUES "
    "('LAB-A', 'A', true, 'second', 1.0, '{}'), ('LAB-B', 'B', true, 'gone', 1.0, '{}')",
    "INSERT INTO lab_members (lab_id, user_id, added_by, added_at, data) VALUES ('LAB-A', 'U-4', 'second', 1.0, '{}')",
    "INSERT INTO scans (id, lab_id, scope_key, created_by, status, created_at, finished_at, data) VALUES "
    "('S-1', 'LAB-A', 'LAB-A', 'ali', 'completed', 1.0, 2.0, '{}')",
    "INSERT INTO stage_runs (scan_id, stage, status, items, adapters, error) VALUES ('S-1', 'scope', 'completed', 1, "
    "'{}', '')",
    "INSERT INTO raw_findings (id, scan_id, scanner, rule_id, address, port, observed_at, data) VALUES "
    "(7, 'S-1', 'nuclei', 'r', '10.0.0.1', 80, 1.0, '{}')",
    "INSERT INTO findings (id, scope_key, scan_id, fingerprint, title, address, status, severity, cvss, risk_score, "
    "remediation_status, created_at, updated_at, data) VALUES ('F-1', 'LAB-A', 'S-1', 'fp', 't', '10.0.0.1', "
    "'detected', 'high', 7.5, NULL, 'open', 1.0, 1.0, '{}')",
    "INSERT INTO finding_sources (finding_id, raw_finding_id, scanner) VALUES ('F-1', 7, 'nuclei')",
    "INSERT INTO evidence (id, scan_id, finding_id, sha256, kind, created_at, data) VALUES "
    "('E-1', 'S-1', 'F-1', 'aa', 'http', 1.0, '{}')",
    "INSERT INTO lab_findings (lab_id, owner, finding_id, source, scan_id, title, address, port, status, severity, "
    "cvss, risk_score, remediation_status, signed_off_by, signed_off_at, created_at, updated_at, data, evidence) "
    "VALUES ('LAB-A', 'ali', 'F-1', 'scan', 'S-1', 't', '10.0.0.1', 80, 'detected', 'high', 7.5, NULL, 'open', "
    "NULL, NULL, 1.0, 1.0, '{}', '[]')",
    "INSERT INTO approvals (id, lab_id, requested_by, session_id, kind, status, created_at, decided_by, decided_at, "
    "data) VALUES ('APR-1', 'LAB-A', 'ali', '', 'validation', 'pending', 1.0, '', NULL, '{}')",
    "INSERT INTO events (lab_id, seq, ts, kind, data) VALUES ('LAB-A', 1, 1.0, 'scan.queued', '{}')",
]


@pytest.fixture(params=URLS)
def old_db(request, tmp_path):
    if request.param == "pg":
        d = Database.open(os.environ["AUTOPWN_TEST_PG_URL"], migrate=False)
    else:
        d = Database.open(tmp_path / "old.db", migrate=False)
    d.migrate("0003")
    with d.engine.begin() as c:
        for sql in ROWS:
            c.execute(text(sql))
    yield d
    if request.param == "pg":
        Base.metadata.drop_all(d.engine)
        with d.engine.begin() as c:
            c.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
    d.close()


def _all(d: Database, sql: str) -> list[tuple]:
    with d.engine.connect() as c:
        return [tuple(r) for r in c.execute(text(sql))]


def test_upgrade_keeps_data_and_fills_in_ownership(old_db):
    old_db.migrate()
    assert old_db.revision() == "0004"
    roles = dict(_all(old_db, "SELECT username, role FROM users"))
    assert roles == {"doctor": "admin", "second": "supervisor", "watcher": "viewer", "ali": "student"}
    # the creator owns the lab; a lab whose creator is gone has no owner (the admin sees it)
    assert _all(old_db, "SELECT lab_id, user_id, role FROM lab_staff") == [("LAB-A", "U-2", "owner")]
    assert _all(old_db, "SELECT owner_id FROM scans") == [("U-4",)]
    assert _all(old_db, "SELECT owner_id FROM lab_findings") == [("U-4",)]
    assert _all(old_db, "SELECT requested_by_id FROM approvals") == [("U-4",)]
    assert _all(old_db, "SELECT scope_key FROM evidence") == [("LAB-A",)]
    assert _all(old_db, "SELECT audience, user_id FROM events") == [("staff", None)]
    # rebuilding tables did not cascade-delete what references them
    assert _all(old_db, "SELECT scope_key, finding_id, raw_finding_id FROM finding_sources") == [("LAB-A", "F-1", 7)]
    assert _all(old_db, "SELECT stage FROM stage_runs") == [("scope",)]
    assert _all(old_db, "SELECT user_id FROM lab_members") == [("U-4",)]
    assert _all(old_db, "SELECT email, student_number, group_name FROM users WHERE id = 'U-4'") == [("", "", "")]


def test_the_same_finding_id_in_two_scopes_is_two_rows(old_db):
    old_db.migrate()
    with old_db.engine.begin() as c:
        c.execute(text("INSERT INTO findings (id, scope_key, scan_id, fingerprint, title, address, status, severity, "
                       "cvss, risk_score, remediation_status, created_at, updated_at, data) VALUES ('F-1', "
                       "'LAB-A/U-9', NULL, 'fp', 't', '10.0.0.1', 'detected', 'high', 7.5, NULL, 'open', 1.0, 1.0, "
                       "'{}')"))
    assert len(_all(old_db, "SELECT id FROM findings WHERE id = 'F-1'")) == 2


def test_deleting_a_lab_deletes_its_scans(old_db):
    old_db.migrate()
    with old_db.engine.begin() as c:
        c.execute(text("DELETE FROM lab_members WHERE lab_id = 'LAB-A'"))
        c.execute(text("DELETE FROM labs WHERE id = 'LAB-A'"))
    assert _all(old_db, "SELECT id FROM scans") == []
    assert _all(old_db, "SELECT lab_id FROM lab_staff") == []
    assert _all(old_db, "SELECT stage FROM stage_runs") == []
