"""Approval routing (T6.11).

A request that needs approval (validation with permission "approval", or
anything the lab's rules say a human must allow) lands in the supervisor's
inbox for that lab. The decision records who made it and when; the
requester sees it live (events) or by polling. Unanswered requests expire.
Each request is the requester's (by user id): only they and the lab's staff
see it.
"""
from __future__ import annotations

import time

from sqlalchemy import select

from ..db import Database
from ..db.tables import ApprovalRow, UserRow
from ..models import new_id

KINDS = ("validation", "tool", "scan", "export")
EXPIRE_AFTER = 30 * 60


class ApprovalError(ValueError):
    pass


def _row(r: ApprovalRow) -> dict:
    return {"id": r.id, "lab_id": r.lab_id, "requested_by": r.requested_by,
            "requested_by_id": r.requested_by_id, "session_id": r.session_id,
            "kind": r.kind, "status": r.status, "created_at": r.created_at, "decided_by": r.decided_by,
            "decided_at": r.decided_at, **{k: v for k, v in (r.data or {}).items()}}


class Approvals:
    def __init__(self, db: Database, *, events=None, audit=None, clock=time.time, expire_after: int = EXPIRE_AFTER):
        self.db, self.events, self.audit, self.clock, self.expire_after = db, events, audit, clock, expire_after

    def _emit(self, a: dict, kind: str) -> None:
        if self.events is not None:
            if a.get("requested_by_id"):
                self.events.publish(a["lab_id"], kind, audience="user", to_user=a["requested_by_id"], approval=a)
            else:
                self.events.publish(a["lab_id"], kind, approval=a)

    def request(self, *, lab_id: str, requested_by: str, kind: str, what: str, why: str = "", session_id: str = "",
                details: dict | None = None, ip: str = "", requested_by_id: str | None = None) -> dict:
        if kind not in KINDS:
            raise ApprovalError(f"kind must be one of {', '.join(KINDS)}")
        with self.db.session() as s:
            if requested_by_id is None:                   # callers that only know the username (scan jobs)
                requested_by_id = s.scalar(select(UserRow.id).where(UserRow.username == requested_by))
            row = ApprovalRow(id=new_id("APR"), lab_id=lab_id, requested_by=requested_by,
                              requested_by_id=requested_by_id, session_id=session_id,
                              kind=kind, status="pending", created_at=self.clock(), decided_by="", decided_at=None,
                              data={"what": what[:500], "why": why[:1000], "details": details or {}})
            s.add(row)
            s.flush()
            a = _row(row)
        if self.audit is not None:
            self.audit.record("approval.request", actor=requested_by, lab_id=lab_id, session_id=session_id or None,
                              ip=ip or None, approval=a["id"], kind=kind, what=a["what"])
        self._emit(a, "approval.requested")
        return a

    def get(self, approval_id: str) -> dict | None:
        self.expire()
        with self.db.session() as s:
            r = s.get(ApprovalRow, approval_id)
            return _row(r) if r else None

    def list(self, *, lab_id: str | None = None, status: str | None = "pending", requested_by: str | None = None,
             lab_ids: set[str] | None = None, requested_by_id: str | None = None) -> list[dict]:
        """Filtered requests, newest first: one lab or a set of labs (None = all)."""
        self.expire()
        with self.db.session() as s:
            q = select(ApprovalRow).order_by(ApprovalRow.created_at.desc())
            if lab_id:
                q = q.where(ApprovalRow.lab_id == lab_id)
            if lab_ids is not None:
                q = q.where(ApprovalRow.lab_id.in_(sorted(lab_ids)))
            if requested_by_id:
                q = q.where(ApprovalRow.requested_by_id == requested_by_id)
            if status:
                q = q.where(ApprovalRow.status == status)
            if requested_by:
                q = q.where(ApprovalRow.requested_by == requested_by)
            return [_row(r) for r in s.scalars(q.limit(500))]

    def decide(self, approval_id: str, *, approve: bool, by: str, note: str = "", session_id: str = "",
               ip: str = "") -> dict:
        self.expire()
        with self.db.session() as s:
            r = s.get(ApprovalRow, approval_id)
            if r is None:
                raise ApprovalError("no such request")
            if r.status != "pending":
                raise ApprovalError(f"already {r.status}" + (f" by {r.decided_by}" if r.decided_by else ""))
            r.status = "approved" if approve else "denied"
            r.decided_by, r.decided_at = by, self.clock()
            r.data = {**(r.data or {}), "note": note[:1000]}
            a = _row(r)
        if self.audit is not None:
            self.audit.record("approval.decide", actor=by, lab_id=a["lab_id"], session_id=session_id or None,
                              ip=ip or None, result=a["status"], approval=a["id"], requested_by=a["requested_by"],
                              what=a["what"], note=note[:200])
        self._emit(a, "approval.decided")
        return a

    def withdraw(self, *, lab_id: str, requested_by_id: str | None = None, why: str = "withdrawn") -> int:
        """Expire the pending requests of a lab (or of one requester in it),
        e.g. when the lab is closed or the student removed."""
        gone = []
        with self.db.session() as s:
            q = select(ApprovalRow).where(ApprovalRow.status == "pending", ApprovalRow.lab_id == lab_id)
            if requested_by_id:
                q = q.where(ApprovalRow.requested_by_id == requested_by_id)
            for r in s.scalars(q):
                r.status, r.decided_at = "expired", self.clock()
                r.data = {**(r.data or {}), "note": why}
                gone.append(_row(r))
        for a in gone:
            self._emit(a, "approval.decided")
        return len(gone)

    def expire(self) -> int:
        cutoff = self.clock() - self.expire_after
        expired = []
        with self.db.session() as s:
            for r in s.scalars(select(ApprovalRow).where(ApprovalRow.status == "pending",
                                                         ApprovalRow.created_at < cutoff)):
                r.status, r.decided_at = "expired", self.clock()
                expired.append(_row(r))
        for a in expired:
            self._emit(a, "approval.decided")
        return len(expired)

    def wait(self, approval_id: str, *, timeout: float, poll: float = 1.0, sleep=time.sleep) -> str:
        """Block (in a worker) until decided; returns the final status."""
        end = time.monotonic() + timeout
        while True:
            a = self.get(approval_id)
            if a is None or a["status"] != "pending":
                return a["status"] if a else "missing"
            if time.monotonic() >= end:
                return "pending"
            sleep(poll)
