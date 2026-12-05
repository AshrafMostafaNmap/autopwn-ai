"""The v2 schema (SQLAlchemy 2.0, portable between SQLite and PostgreSQL).

Domain records are stored with their queryable fields as columns and the full
record as JSON in `data`, so new model fields need no migration until someone
must filter on them. `scope_key` partitions inventory per lab ("local" in
solo mode): the same host in two labs is two assets.

Changing a table means adding an Alembic revision under db/migrations; a test
compares these tables with the migrated database.
"""
from __future__ import annotations

from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class LabRow(Base):
    __tablename__ = "labs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    open: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(120), default="")
    created_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)                      # scope + rules of engagement


class ScanRow(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    lab_id: Mapped[str | None] = mapped_column(ForeignKey("labs.id", ondelete="CASCADE"), index=True)
    scope_key: Mapped[str] = mapped_column(String(32), index=True)
    created_by: Mapped[str] = mapped_column(String(120), default="")          # username, for display
    owner_id: Mapped[str | None] = mapped_column(String(32), index=True)      # users.id of who asked (team server)
    status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[float] = mapped_column(Float)
    finished_at: Mapped[float | None] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)                      # targets, profile, rate


class StageRunRow(Base):
    __tablename__ = "stage_runs"
    __table_args__ = (UniqueConstraint("scan_id", "stage"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    stage: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[float | None] = mapped_column(Float)
    finished_at: Mapped[float | None] = mapped_column(Float)
    items: Mapped[int] = mapped_column(Integer, default=0)
    adapters: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str] = mapped_column(Text, default="")


class StageOutputRow(Base):
    """Output of a stage that has no table of its own (e.g. Stage 1's approved targets)."""
    __tablename__ = "stage_outputs"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    stage: Mapped[str] = mapped_column(String(32), primary_key=True)
    data: Mapped[list] = mapped_column(JSON)


class AssetRow(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("scope_key", "address"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope_key: Mapped[str] = mapped_column(String(32))
    address: Mapped[str] = mapped_column(String(255))
    up: Mapped[bool] = mapped_column(Boolean, default=True)
    criticality: Mapped[str] = mapped_column(String(16))
    last_scan_id: Mapped[str | None] = mapped_column(String(32))
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)


class ServiceRow(Base):
    __tablename__ = "services"
    __table_args__ = (UniqueConstraint("scope_key", "address", "port", "protocol"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope_key: Mapped[str] = mapped_column(String(32))
    address: Mapped[str] = mapped_column(String(255), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8))
    name: Mapped[str] = mapped_column(String(64), default="")
    last_scan_id: Mapped[str | None] = mapped_column(String(32))
    seen_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)


class RawFindingRow(Base):
    __tablename__ = "raw_findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    scanner: Mapped[str] = mapped_column(String(32), index=True)
    rule_id: Mapped[str] = mapped_column(String(200))
    address: Mapped[str] = mapped_column(String(255), default="")
    port: Mapped[int | None] = mapped_column(Integer)
    observed_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)


class FindingRow(Base):
    """Keyed by (scope, finding id): finding ids are deterministic per target
    and issue, so two students who find the same issue each keep their own."""
    __tablename__ = "findings"
    scope_key: Mapped[str] = mapped_column(String(32), primary_key=True, index=True)
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    scan_id: Mapped[str | None] = mapped_column(String(32), index=True)
    fingerprint: Mapped[str] = mapped_column(String(80), default="", index=True)
    title: Mapped[str] = mapped_column(String(300))
    address: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(16), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    cvss: Mapped[float] = mapped_column(Float, default=0.0)
    risk_score: Mapped[float | None] = mapped_column(Float)
    remediation_status: Mapped[str] = mapped_column(String(16), default="open")
    created_at: Mapped[float] = mapped_column(Float)
    updated_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)                      # Finding.to_dict()


class FindingSourceRow(Base):
    """Which raw scanner reports were merged into a finding (Stage 5)."""
    __tablename__ = "finding_sources"
    __table_args__ = (ForeignKeyConstraint(["scope_key", "finding_id"], ["findings.scope_key", "findings.id"],
                                           ondelete="CASCADE"),)
    scope_key: Mapped[str] = mapped_column(String(32), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    raw_finding_id: Mapped[int] = mapped_column(ForeignKey("raw_findings.id", ondelete="CASCADE"),
                                                primary_key=True)
    scanner: Mapped[str] = mapped_column(String(32))


class EvidenceRow(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    scope_key: Mapped[str | None] = mapped_column(String(32), index=True)    # whose: the scan's / session's scope
    scan_id: Mapped[str | None] = mapped_column(String(32), index=True)
    finding_id: Mapped[str | None] = mapped_column(String(40), index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)


class AuditRow(Base):
    """Hash-chained, actor-tagged audit trail (filled from Phase 6, T6.9)."""
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_lab_seq", "lab_id", "seq"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    seq: Mapped[int] = mapped_column(Integer)
    ts: Mapped[float] = mapped_column(Float)
    actor: Mapped[str] = mapped_column(String(120))
    actor_type: Mapped[str] = mapped_column(String(16))          # user | rule | model | system
    lab_id: Mapped[str | None] = mapped_column(String(32))
    session_id: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64), index=True)
    data: Mapped[dict] = mapped_column(JSON)
    prev: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


# ── team server (Phase 6) ──────────────────────────────────────────────────

class UserRow(Base):
    """Admin / supervisor / student / viewer. Staff sign in with a password,
    students open labs with a PIN; both are stored as argon2id hashes.
    The profile (email, student number, group) and the user's preferences
    (model, AI mode, UI) carry across labs."""
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(16), index=True)
    display_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(200), default="")
    pin_hash: Mapped[str] = mapped_column(String(200), default="")
    must_change: Mapped[bool] = mapped_column(Boolean, default=False)     # one-time PIN / password
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    email: Mapped[str] = mapped_column(String(254), default="")
    student_number: Mapped[str] = mapped_column(String(64), default="")
    group_name: Mapped[str] = mapped_column(String(120), default="")
    preferences: Mapped[dict] = mapped_column(JSON, default=dict)


class LabStaffRow(Base):
    """Who runs a lab: its owner, co-supervisors and viewers. A supervisor
    or viewer sees only the labs they are staff of; an admin sees all."""
    __tablename__ = "lab_staff"
    lab_id: Mapped[str] = mapped_column(ForeignKey("labs.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True)
    role: Mapped[str] = mapped_column(String(16))                        # owner | supervisor | viewer
    added_by: Mapped[str] = mapped_column(String(64), default="")
    added_at: Mapped[float] = mapped_column(Float)


class LabMemberRow(Base):
    """A student in a lab, with that student's permissions and scope slice."""
    __tablename__ = "lab_members"
    lab_id: Mapped[str] = mapped_column(ForeignKey("labs.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    added_by: Mapped[str] = mapped_column(String(64), default="")
    added_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON, default=dict)                # permissions, scope slice, budget


class SessionRow(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    lab_id: Mapped[str | None] = mapped_column(String(32), index=True)
    client: Mapped[str] = mapped_column(String(128), default="")         # client instance id (binds the tokens)
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float)
    expires_at: Mapped[float] = mapped_column(Float)
    refresh_hash: Mapped[str] = mapped_column(String(64), default="")
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class LockoutRow(Base):
    """Failed lab logins per user per lab (T6.5)."""
    __tablename__ = "lockouts"
    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    lab_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    first_failure: Mapped[float] = mapped_column(Float, default=0.0)
    locked_until: Mapped[float] = mapped_column(Float, default=0.0)


class ApprovalRow(Base):
    __tablename__ = "approvals"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    lab_id: Mapped[str] = mapped_column(String(32), index=True)
    requested_by: Mapped[str] = mapped_column(String(64))
    requested_by_id: Mapped[str | None] = mapped_column(String(32), index=True)
    session_id: Mapped[str] = mapped_column(String(64), default="")
    kind: Mapped[str] = mapped_column(String(32))                        # validation | tool | scan
    status: Mapped[str] = mapped_column(String(16), index=True)          # pending | approved | denied | expired
    created_at: Mapped[float] = mapped_column(Float)
    decided_by: Mapped[str] = mapped_column(String(64), default="")
    decided_at: Mapped[float | None] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON, default=dict)               # what, why, note


class EventRow(Base):
    """Live events per lab with a gap-free sequence number, for resync (T6.10).
    `audience` says who may see one: "staff" (the lab's staff only), "user"
    (staff and the student `user_id`) or "lab" (everyone in the lab)."""
    __tablename__ = "events"
    __table_args__ = (UniqueConstraint("lab_id", "seq"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    lab_id: Mapped[str] = mapped_column(String(32), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    ts: Mapped[float] = mapped_column(Float)
    kind: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    audience: Mapped[str] = mapped_column(String(8), default="staff")
    user_id: Mapped[str | None] = mapped_column(String(32))


class AlertRow(Base):
    """Things the supervisor must see: lockouts, repeated scope violations, budgets."""
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    lab_id: Mapped[str | None] = mapped_column(String(32), index=True)
    ts: Mapped[float] = mapped_column(Float)
    kind: Mapped[str] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    data: Mapped[dict] = mapped_column(JSON, default=dict)


class LlmUsageRow(Base):
    __tablename__ = "llm_usage"
    __table_args__ = (Index("ix_llm_usage_user_lab", "user_id", "lab_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float)
    user_id: Mapped[str] = mapped_column(String(32))
    lab_id: Mapped[str] = mapped_column(String(32), default="")
    session_id: Mapped[str] = mapped_column(String(64), default="")
    model: Mapped[str] = mapped_column(String(120))
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    cost: Mapped[float] = mapped_column(Float, default=0.0)


class LabFindingRow(Base):
    """A finding in a lab, per student (T8.3): from a server scan or from the
    student's agent. One row per (lab, owner, finding id), so two students
    who find the same issue keep their own; supervisor sign-off and
    remediation status live here and survive later re-detections."""
    __tablename__ = "lab_findings"
    __table_args__ = (UniqueConstraint("lab_id", "owner", "finding_id"),
                      Index("ix_lab_findings_lab_severity", "lab_id", "severity"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    lab_id: Mapped[str] = mapped_column(String(32), index=True)
    owner: Mapped[str] = mapped_column(String(64), index=True)          # username, for display
    owner_id: Mapped[str | None] = mapped_column(String(32), index=True)  # users.id: what ownership checks use
    finding_id: Mapped[str] = mapped_column(String(40))
    source: Mapped[str] = mapped_column(String(16))                 # scan | agent
    scan_id: Mapped[str | None] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(300))
    address: Mapped[str] = mapped_column(String(255), default="")
    port: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    cvss: Mapped[float] = mapped_column(Float, default=0.0)
    risk_score: Mapped[float | None] = mapped_column(Float)
    remediation_status: Mapped[str] = mapped_column(String(16), default="open")
    signed_off_by: Mapped[str | None] = mapped_column(String(64))
    signed_off_at: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[float] = mapped_column(Float)
    updated_at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)                        # Finding.to_dict()
    evidence: Mapped[list] = mapped_column(JSON, default=list)      # EvidenceRecord dicts (hashes)


class FindingEventRow(Base):
    """What happened to a lab finding: found, status changes, sign-off,
    remediation steps, retests. Append-only."""
    __tablename__ = "finding_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    lab_finding_id: Mapped[int] = mapped_column(ForeignKey("lab_findings.id", ondelete="CASCADE"), index=True)
    ts: Mapped[float] = mapped_column(Float)
    actor: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(32))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
