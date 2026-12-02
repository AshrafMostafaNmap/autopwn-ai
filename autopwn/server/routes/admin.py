"""Supervisor management (T6.6): users, labs, members, alerts, sessions.
Viewers may read; only supervisors change anything."""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from ..accounts import AccountError
from ..deps import staff, supervisor
from ..labs import LabError, lab_detail
from ..sessions import Principal


class NewUser(BaseModel):
    username: str = Field(max_length=64)
    role: str = "student"
    display_name: str = ""
    password: str = ""              # supervisors / viewers
    pin: str = ""                   # students: empty = a one-time PIN is generated


class NewLab(BaseModel):
    name: str = Field(max_length=200)
    scope: dict
    roe: dict = {}


class LabChange(BaseModel):
    name: str | None = None
    scope: dict | None = None
    roe: dict | None = None
    open: bool | None = None


class AddMember(BaseModel):
    username: str
    data: dict | None = None


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["supervisor"])

    def bad(e: Exception):
        return HTTPException(400, str(e))

    # ── users ──────────────────────────────────────────────────────────
    @r.get("/users")
    def users(role: str | None = None, _: Principal = Depends(staff)) -> list[dict]:
        return [u.public() for u in ctx.accounts.list(role)]

    @r.post("/users", status_code=201)
    def create_user(body: NewUser, _: Principal = Depends(supervisor)) -> dict:
        from ..security import one_time_pin
        try:
            if body.role == "student":
                pin = body.pin or one_time_pin()
                u = ctx.accounts.create(body.username, "student", display_name=body.display_name, pin=pin,
                                        must_change=True)
                return {**u.public(), "one_time_pin": pin}
            u = ctx.accounts.create(body.username, body.role, display_name=body.display_name,
                                    password=body.password)
            return u.public()
        except AccountError as e:
            raise bad(e) from e

    @r.post("/users/import")
    def import_roster(csv: str = Body(..., media_type="text/csv"), _: Principal = Depends(supervisor)) -> list[dict]:
        return ctx.accounts.import_roster(csv)

    @r.post("/users/{username}/reset-pin")
    def reset_pin(username: str, _: Principal = Depends(supervisor)) -> dict:
        u = ctx.accounts.by_username(username)
        if u is None:
            raise HTTPException(404, "no such user")
        try:
            pin = ctx.accounts.reset_pin(u.id)
        except AccountError as e:
            raise bad(e) from e
        ctx.sessions.end_all(u.id)
        return {"username": u.username, "one_time_pin": pin}

    @r.post("/users/{username}/active")
    def set_active(username: str, active: bool = Body(..., embed=True), _: Principal = Depends(supervisor)) -> dict:
        u = ctx.accounts.by_username(username)
        if u is None:
            raise HTTPException(404, "no such user")
        ctx.accounts.set_active(u.id, active)
        if not active:
            ctx.sessions.end_all(u.id)
        return {"username": u.username, "active": active}

    # ── labs ───────────────────────────────────────────────────────────
    @r.get("/labs")
    def labs(_: Principal = Depends(staff)) -> list[dict]:
        return [{**lab_detail(lab), "members": len(ctx.labs.members(lab.id))} for lab in ctx.labs.list()]

    @r.post("/labs", status_code=201)
    def create_lab(body: NewLab, p: Principal = Depends(supervisor)) -> dict:
        try:
            return lab_detail(ctx.labs.create(body.name, scope=body.scope, roe=body.roe, created_by=p.user.username))
        except (LabError, TypeError, ValueError) as e:
            raise bad(e) from e

    def lab_or_404(lab_id: str):
        lab = ctx.labs.get(lab_id)
        if lab is None:
            raise HTTPException(404, "no such lab")
        return lab

    @r.get("/labs/{lab_id}")
    def get_lab(lab_id: str, _: Principal = Depends(staff)) -> dict:
        lab = lab_or_404(lab_id)
        return {**lab_detail(lab), "members": [m.public() for m in ctx.labs.members(lab.id)],
                "sessions": ctx.sessions.active(lab_id=lab.id)}

    @r.patch("/labs/{lab_id}")
    def change_lab(lab_id: str, body: LabChange, _: Principal = Depends(supervisor)) -> dict:
        lab_or_404(lab_id)
        try:
            lab = ctx.labs.update(lab_id, **body.model_dump(exclude_none=True))
        except (LabError, TypeError, ValueError) as e:
            raise bad(e) from e
        return lab_detail(lab)

    @r.delete("/labs/{lab_id}")
    def delete_lab(lab_id: str, _: Principal = Depends(supervisor)) -> dict:
        lab = lab_or_404(lab_id)
        for m in ctx.labs.members(lab.id):
            ctx.sessions.end_all(m.user.id, lab_id=lab.id)
        ctx.labs.delete(lab.id)
        return {"deleted": lab.id}

    @r.post("/labs/{lab_id}/members", status_code=201)
    def add_member(lab_id: str, body: AddMember, p: Principal = Depends(supervisor)) -> dict:
        lab_or_404(lab_id)
        try:
            return ctx.labs.add_member(lab_id, body.username, added_by=p.user.username, data=body.data).public()
        except LabError as e:
            raise bad(e) from e

    @r.delete("/labs/{lab_id}/members/{username}")
    def remove_member(lab_id: str, username: str, _: Principal = Depends(supervisor)) -> dict:
        lab = lab_or_404(lab_id)
        u = ctx.accounts.by_username(username)
        removed = ctx.labs.remove_member(lab.id, username)
        if u is not None:
            ctx.sessions.end_all(u.id, lab_id=lab.id)
        return {"removed": removed}

    @r.put("/labs/{lab_id}/members/{username}/permissions")
    def set_permissions(lab_id: str, username: str, body: dict = Body(...), _: Principal = Depends(supervisor)) -> dict:
        from ..permissions import PermissionError_, Permissions, effective
        lab, m = member_or_404(lab_id, username)
        try:
            perms = Permissions.from_dict({**m.data.get("permissions", {}), **body})
        except (PermissionError_, TypeError) as e:
            raise bad(e) from e
        m = ctx.labs.set_member_data(lab.id, m.user.id, permissions=perms.to_dict())
        return {**m.public(), "effective": effective(lab, m.data).to_dict()}

    @r.put("/labs/{lab_id}/members/{username}/scope")
    def set_slice(lab_id: str, username: str, targets: list[str] = Body(..., embed=True),
                  _: Principal = Depends(supervisor)) -> dict:
        from ..permissions import PermissionError_, check_slice
        lab, m = member_or_404(lab_id, username)
        try:
            sl = check_slice(lab, targets)
        except PermissionError_ as e:
            raise bad(e) from e
        return ctx.labs.set_member_data(lab.id, m.user.id, scope_slice=sl).public()

    def member_or_404(lab_id: str, username: str):
        lab = lab_or_404(lab_id)
        u = ctx.accounts.by_username(username)
        m = ctx.labs.member(lab.id, u.id) if u else None
        if m is None:
            raise HTTPException(404, f"{username} is not a member of {lab.id}")
        return lab, m

    @r.post("/labs/{lab_id}/unlock")
    def unlock(lab_id: str, username: str = Body(..., embed=True), _: Principal = Depends(supervisor)) -> dict:
        return {"unlocked": ctx.guard.unlock(username, lab_or_404(lab_id).id)}

    # ── alerts and sessions ────────────────────────────────────────────
    @r.get("/alerts")
    def alerts(lab_id: str | None = None, all: bool = False, _: Principal = Depends(staff)) -> list[dict]:
        return ctx.alerts.list(lab_id=lab_id, open_only=not all)

    @r.post("/alerts/{alert_id}/ack")
    def ack(alert_id: int, _: Principal = Depends(supervisor)) -> dict:
        return {"acknowledged": ctx.alerts.acknowledge(alert_id)}

    @r.get("/sessions")
    def sessions(lab_id: str | None = None, _: Principal = Depends(staff)) -> list[dict]:
        return ctx.sessions.active(lab_id=lab_id)

    @r.delete("/sessions/{session_id}")
    def end_session(session_id: str, _: Principal = Depends(supervisor)) -> dict:
        ctx.sessions.end(session_id)
        return {"ended": session_id}

    app.include_router(r)
