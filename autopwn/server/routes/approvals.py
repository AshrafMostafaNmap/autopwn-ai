"""Approval inbox (T6.11)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from ..approvals import ApprovalError
from ..deps import principal, supervisor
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

    @r.post("", status_code=201)
    def ask(body: Request_, p: Principal = Depends(principal)) -> dict:
        if p.role != "student" or not p.lab_id:
            raise HTTPException(403, "approval requests come from a student's lab session")
        try:
            return ctx.approvals.request(lab_id=p.lab_id, requested_by=p.user.username, kind=body.kind,
                                         what=body.what, why=body.why, details=body.details,
                                         session_id=p.session_id, ip=p.ip)
        except ApprovalError as e:
            raise HTTPException(400, str(e)) from e

    @r.get("")
    def inbox(lab_id: str | None = None, status: str | None = "pending", p: Principal = Depends(principal)
              ) -> list[dict]:
        status = None if status in ("", "all") else status            # "all": every request, answered or not
        if p.role == "student":                                   # a student sees their own requests
            return ctx.approvals.list(lab_id=p.lab_id, status=status, requested_by=p.user.username)
        return ctx.approvals.list(lab_id=lab_id, status=status)

    @r.get("/{approval_id}")
    def one(approval_id: str, p: Principal = Depends(principal)) -> dict:
        a = ctx.approvals.get(approval_id)
        if a is None or (p.role == "student" and a["requested_by"] != p.user.username):
            raise HTTPException(404, "no such request")
        return a

    @r.post("/{approval_id}/decide")
    def decide(approval_id: str, body: Decision, p: Principal = Depends(supervisor)) -> dict:
        try:
            return ctx.approvals.decide(approval_id, approve=body.approve, by=p.user.username, note=body.note,
                                        session_id=p.session_id, ip=p.ip)
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from e

    app.include_router(r)
