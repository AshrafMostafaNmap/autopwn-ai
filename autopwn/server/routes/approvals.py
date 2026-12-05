"""Approval inbox (T6.11). A student sees their own requests; staff the
requests of the labs they supervise; only a lab's owner, co-supervisors or
an admin decide."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from ..approvals import ApprovalError
from ..deps import STAFF, lab_filter, lab_role, principal, require_lab_staff, supervisor
from ..sessions import Principal


class Request_(BaseModel):
    kind: str = "validation"
    what: str = Field(max_length=500)
    why: str = Field(default="", max_length=1000)
    details: dict = Field(default_factory=dict)


class Decision(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=1000)


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api/approvals", tags=["approvals"])

    def mine(p: Principal, a: dict | None) -> bool:
        if a is None:
            return False
        if p.role in STAFF:
            return lab_role(ctx, p, a["lab_id"]) is not None
        return a["lab_id"] == p.lab_id and a.get("requested_by_id") == p.user.id

    @r.post("", status_code=201)
    def ask(body: Request_, p: Principal = Depends(principal)) -> dict:
        if p.role != "student" or not p.lab_id:
            raise HTTPException(403, "approval requests come from a student's lab session")
        try:
            return ctx.approvals.request(lab_id=p.lab_id, requested_by=p.user.username, kind=body.kind,
                                         what=body.what, why=body.why, details=body.details,
                                         session_id=p.session_id, ip=p.ip, requested_by_id=p.user.id)
        except ApprovalError as e:
            raise HTTPException(400, str(e)) from e

    @r.get("")
    def inbox(lab_id: str | None = None, status: str | None = "pending", p: Principal = Depends(principal)
              ) -> list[dict]:
        status = None if status in ("", "all") else status            # "all": every request, answered or not
        if p.role == "student":                                   # a student sees their own requests
            return ctx.approvals.list(lab_id=p.lab_id, status=status, requested_by_id=p.user.id)
        lab_id, allowed = lab_filter(ctx, p, lab_id)
        return ctx.approvals.list(lab_id=lab_id, status=status, lab_ids=allowed)

    @r.get("/{approval_id}")
    def one(approval_id: str, p: Principal = Depends(principal)) -> dict:
        a = ctx.approvals.get(approval_id)
        if not mine(p, a):
            raise HTTPException(404, "no such request")
        return a

    @r.post("/{approval_id}/decide")
    def decide(approval_id: str, body: Decision, p: Principal = Depends(supervisor)) -> dict:
        a = ctx.approvals.get(approval_id)
        if not mine(p, a):
            raise HTTPException(404, "no such request")
        require_lab_staff(ctx, p, a["lab_id"], write=True)
        try:
            return ctx.approvals.decide(approval_id, approve=body.approve, by=p.user.username, note=body.note,
                                        session_id=p.session_id, ip=p.ip)
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from e

    app.include_router(r)
