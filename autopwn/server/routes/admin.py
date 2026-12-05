"""Lab and account management (T6.6): users, labs, members, staff, alerts,
sessions.

- An admin manages every lab and every account.
- A supervisor manages the labs they own or co-supervise: create labs, add
  or import students into them, reset their students' PINs, set their
  students' number and group. Other accounts are the admin's.
- A viewer reads the labs they are attached to and changes nothing.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from ..accounts import AccountError
from ..deps import (
    admin,
    lab_filter,
    lab_manager,
    lab_reader,
    lab_writer,
    require_lab_staff,
    staff,
    supervisor,
    visible_labs,
)
from ..labs import LabError, lab_detail
from ..sessions import Principal


class NewUser(BaseModel):
    username: str = Field(max_length=64)
    role: str = "student"
    display_name: str = Field(default="", max_length=200)
    password: str = Field(default="", max_length=256)      # admins / supervisors / viewers
    pin: str = Field(default="", max_length=32)            # students: empty = a one-time PIN is generated
    email: str = Field(default="", max_length=254)
    student_number: str = Field(default="", max_length=64)
    group: str = Field(default="", max_length=120)
    lab_id: str | None = None                              # students: add to this lab too


class UserChange(BaseModel):
    display_name: str | None = Field(default=None, max_length=200)
    email: str | None = Field(default=None, max_length=254)
    student_number: str | None = Field(default=None, max_length=64)
    group: str | None = Field(default=None, max_length=120)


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


class AddStaff(BaseModel):
    username: str = Field(max_length=64)
    role: str = "supervisor"                    # owner | supervisor | viewer


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["supervisor"])

    def bad(e: Exception):
        return HTTPException(400, str(e))

    def user_or_404(username: str):
        u = ctx.accounts.by_username(username)
        if u is None:
            raise HTTPException(404, "no such user")
        return u

    def my_students(p: Principal, *, write: bool = True) -> set[str] | None:
        """Ids of the students in labs the caller runs (None = everyone: admin)."""
        if p.role == "admin":
            return None
        labs = ctx.labs.staff_labs(p.user.id, write=write)
        return {m.user.id for lab_id in labs for m in ctx.labs.members(lab_id)}

    def student_of(p: Principal, username: str):
        """A student the caller may manage, else 404 (staff of other labs learn nothing)."""
        u = user_or_404(username)
        mine = my_students(p)
        if u.role != "student" and p.role != "admin":
            raise HTTPException(403, "only an admin manages staff accounts")
        if mine is not None and u.id not in mine:
            raise HTTPException(404, "no such user in your labs")
        return u

    def with_profile(u, p: Principal) -> dict:
        out = u.profile()
        if u.role == "student":
            seen = visible_labs(ctx, p)
            out["labs"] = sorted(lab.id for lab in ctx.labs.labs_of(u.id) if seen is None or lab.id in seen)
        return out

    # ── users ──────────────────────────────────────────────────────────
    @r.get("/users")
    def users(role: str | None = None, lab_id: str | None = None, p: Principal = Depends(staff)) -> list[dict]:
        """Admin: every account. Supervisor: every student (to enrol them) and
        the staff of their labs. Viewer: the students of their labs."""
        if lab_id:
            require_lab_staff(ctx, p, lab_id)
            ids = {m.user.id for m in ctx.labs.members(lab_id)} | {s["id"] for s in ctx.labs.staff(lab_id)}
            return [u.profile() for u in ctx.accounts.list(role) if u.id in ids]
        if p.role == "admin":
            return [u.profile() for u in ctx.accounts.list(role)]
        labs = ctx.labs.staff_labs(p.user.id)
        colleagues = {s["id"] for lab in labs for s in ctx.labs.staff(lab)} | {p.user.id}
        if p.role == "viewer":
            mine = {m.user.id for lab in labs for m in ctx.labs.members(lab)}
            return [u.profile() for u in ctx.accounts.list(role) if u.id in mine | colleagues]
        return [u.profile() for u in ctx.accounts.list(role) if u.role == "student" or u.id in colleagues]

    @r.post("/users", status_code=201)
    def create_user(body: NewUser, p: Principal = Depends(supervisor)) -> dict:
        from ..security import one_time_pin
        if body.role != "student" and p.role != "admin":
            raise HTTPException(403, "only an admin creates admin, supervisor and viewer accounts")
        if body.lab_id:
            if body.role != "student":
                raise HTTPException(400, "only students are lab members (add staff under the lab's staff)")
            require_lab_staff(ctx, p, body.lab_id, write=True)
        try:
            if body.role == "student":
                pin = body.pin or one_time_pin()
                u = ctx.accounts.create(body.username, "student", display_name=body.display_name, pin=pin,
                                        must_change=True)
                out = {"one_time_pin": pin}
            else:
                u = ctx.accounts.create(body.username, body.role, display_name=body.display_name,
                                        password=body.password)
                out = {}
            if body.email or body.student_number or body.group:
                u = ctx.accounts.update_profile(u.id, email=body.email, student_number=body.student_number,
                                                group=body.group)
            if body.lab_id:
                ctx.labs.add_member(body.lab_id, u.username, added_by=p.user.username)
        except (AccountError, LabError) as e:
            raise bad(e) from e
        return {**u.profile(), **out}

    @r.post("/users/import")
    def import_roster(csv: str = Body(..., media_type="text/csv"), lab_id: str | None = None,
                      p: Principal = Depends(supervisor)) -> list[dict]:
        """A roster CSV: username[,display name[,email[,student number[,group]]]].
        A supervisor imports into one of their labs (`?lab_id=`); an admin may
        also import accounts without a lab."""
        if lab_id:
            require_lab_staff(ctx, p, lab_id, write=True)
        elif p.role != "admin":
            raise HTTPException(400, "say which of your labs the students join (?lab_id=)")
        out = ctx.accounts.import_roster(csv)
        if lab_id:
            for row in out:
                if "one_time_pin" in row:
                    try:
                        ctx.labs.add_member(lab_id, row["username"], added_by=p.user.username)
                        row["lab_id"] = ctx.labs.get(lab_id).id
                    except LabError as e:
                        row["error"] = str(e)
        return out

    @r.get("/users/{username}")
    def get_user(username: str, p: Principal = Depends(staff)) -> dict:
        u = user_or_404(username)
        if p.role != "admin":
            visible = {x["id"] for x in users(None, None, p)}
            if u.id not in visible:
                raise HTTPException(404, "no such user")
        return with_profile(u, p)

    @r.patch("/users/{username}")
    def change_user(username: str, body: UserChange, p: Principal = Depends(supervisor)) -> dict:
        """Admin: any profile field of anyone. Supervisor: the student number
        and group of a student in one of their labs."""
        u = student_of(p, username) if p.role != "admin" else user_or_404(username)
        fields = body.model_dump(exclude_none=True)
        if p.role != "admin" and set(fields) - {"student_number", "group"}:
            raise HTTPException(403, "a student edits their own name and email; you set number and group")
        try:
            return ctx.accounts.update_profile(u.id, **fields).profile()
        except AccountError as e:
            raise bad(e) from e

    @r.post("/users/{username}/reset-pin")
    def reset_pin(username: str, p: Principal = Depends(supervisor)) -> dict:
        u = student_of(p, username)
        try:
            pin = ctx.accounts.reset_pin(u.id)
        except AccountError as e:
            raise bad(e) from e
        ctx.sessions.end_all(u.id)
        return {"username": u.username, "one_time_pin": pin}

    @r.post("/users/{username}/reset-password")
    def reset_password(username: str, _: Principal = Depends(admin)) -> dict:
        """A one-time password for a staff account; they must change it at sign-in."""
        u = user_or_404(username)
        try:
            password = ctx.accounts.reset_password(u.id)
        except AccountError as e:
            raise bad(e) from e
        ctx.sessions.end_all(u.id)
        return {"username": u.username, "one_time_password": password}

    @r.post("/users/{username}/active")
    def set_active(username: str, active: bool = Body(..., embed=True), p: Principal = Depends(admin)) -> dict:
        u = user_or_404(username)
        if u.id == p.user.id and not active:
            raise HTTPException(400, "you cannot disable your own account")
        ctx.accounts.set_active(u.id, active)
        if not active:
            ctx.sessions.end_all(u.id)
            ctx.workspaces.close(user_id=u.id)
        return {"username": u.username, "active": active}

    @r.post("/users/{username}/role")
    def set_role(username: str, role: str = Body(..., embed=True), p: Principal = Depends(admin)) -> dict:
        """Change a staff account between admin, supervisor and viewer."""
        u = user_or_404(username)
        if u.role == "student" or role not in ("admin", "supervisor", "viewer"):
            raise HTTPException(400, "staff accounts move between admin, supervisor and viewer")
        if u.id == p.user.id and role != "admin":
            raise HTTPException(400, "you cannot give up your own admin role")
        try:
            ctx.accounts.set_role(u.id, role)
        except AccountError as e:
            raise bad(e) from e
        ctx.sessions.end_all(u.id)                  # tokens name the role: sign in again
        return {"username": u.username, "role": role}

    # ── labs ───────────────────────────────────────────────────────────
    @r.get("/labs")
    def labs(p: Principal = Depends(staff)) -> list[dict]:
        _, allowed = lab_filter(ctx, p, None)
        return [{**lab_detail(lab), "members": len(ctx.labs.members(lab.id)),
                 "my_role": ctx.labs.staff_role(lab.id, p.user)}
                for lab in ctx.labs.list() if allowed is None or lab.id in allowed]

    @r.post("/labs", status_code=201)
    def create_lab(body: NewLab, p: Principal = Depends(supervisor)) -> dict:
        try:
            lab = ctx.labs.create(body.name, scope=body.scope, roe=body.roe, created_by=p.user.username)
        except (LabError, TypeError, ValueError) as e:
            raise bad(e) from e
        return {**lab_detail(lab), "my_role": ctx.labs.staff_role(lab.id, p.user)}

    def lab_or_404(lab_id: str):
        lab = ctx.labs.get(lab_id)
        if lab is None:
            raise HTTPException(404, "no such lab")
        return lab

    @r.get("/labs/{lab_id}")
    def get_lab(lab_id: str, p: Principal = Depends(lab_reader)) -> dict:
        lab = lab_or_404(lab_id)
        return {**lab_detail(lab), "members": [m.public() | {"student_number": m.user.student_number,
                                                             "group": m.user.group_name}
                                               for m in ctx.labs.members(lab.id)],
                "staff": ctx.labs.staff(lab.id), "my_role": ctx.labs.staff_role(lab.id, p.user),
                "sessions": ctx.sessions.active(lab_id=lab.id)}

    @r.patch("/labs/{lab_id}")
    def change_lab(lab_id: str, body: LabChange, _: Principal = Depends(lab_writer)) -> dict:
        lab_or_404(lab_id)
        try:
            lab = ctx.labs.update(lab_id, **body.model_dump(exclude_none=True))
        except (LabError, TypeError, ValueError) as e:
            raise bad(e) from e
        if body.open is False:                      # closed: nothing may wait on a decision any more
            ctx.approvals.withdraw(lab_id=lab.id, why="the lab was closed")
        return lab_detail(lab)

    @r.delete("/labs/{lab_id}")
    def delete_lab(lab_id: str, _: Principal = Depends(lab_manager)) -> dict:
        """The lab and everything in it: members are signed out, their
        workspaces closed and archived on disk, the lab's scans, findings,
        approvals and events removed. The audit trail and LLM usage stay."""
        lab = lab_or_404(lab_id)
        for m in ctx.labs.members(lab.id):
            ctx.sessions.end_all(m.user.id, lab_id=lab.id)
        ctx.workspaces.close(lab.id)
        archived = ctx.workspaces.archive(lab.id)
        ctx.labs.delete(lab.id)
        return {"deleted": lab.id, "archived": archived}

    @r.post("/labs/{lab_id}/members", status_code=201)
    def add_member(lab_id: str, body: AddMember, p: Principal = Depends(lab_writer)) -> dict:
        lab_or_404(lab_id)
        try:
            return ctx.labs.add_member(lab_id, body.username, added_by=p.user.username, data=body.data).public()
        except LabError as e:
            raise bad(e) from e

    @r.delete("/labs/{lab_id}/members/{username}")
    def remove_member(lab_id: str, username: str, _: Principal = Depends(lab_writer)) -> dict:
        """Sign the student out of the lab, close and archive their workspace,
        and withdraw what they still wait for. Their findings stay with the
        lab (staff still see them; the student again if re-added)."""
        lab = lab_or_404(lab_id)
        u = ctx.accounts.by_username(username)
        removed = ctx.labs.remove_member(lab.id, username)
        if u is not None:
            ctx.sessions.end_all(u.id, lab_id=lab.id)
            ctx.workspaces.close(lab.id, u.id)
            ctx.workspaces.archive(lab.id, u.id)
            ctx.approvals.withdraw(lab_id=lab.id, requested_by_id=u.id, why="removed from the lab")
        return {"removed": removed}

    @r.put("/labs/{lab_id}/members/{username}/permissions")
    def set_permissions(lab_id: str, username: str, body: dict = Body(...),
                        _: Principal = Depends(lab_writer)) -> dict:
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
                  _: Principal = Depends(lab_writer)) -> dict:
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
    def unlock(lab_id: str, username: str = Body(..., embed=True),
               _: Principal = Depends(lab_writer)) -> dict:
        return {"unlocked": ctx.guard.unlock(username, lab_or_404(lab_id).id)}

    # ── lab staff: owner, co-supervisors, viewers ──────────────────────
    @r.get("/labs/{lab_id}/staff")
    def lab_staff_list(lab_id: str, _: Principal = Depends(lab_reader)) -> list[dict]:
        return ctx.labs.staff(lab_or_404(lab_id).id)

    @r.post("/labs/{lab_id}/staff", status_code=201)
    def add_staff(lab_id: str, body: AddStaff, p: Principal = Depends(lab_manager)) -> dict:
        try:
            return ctx.labs.add_staff(lab_id, body.username, body.role, added_by=p.user.username)
        except LabError as e:
            raise bad(e) from e

    @r.delete("/labs/{lab_id}/staff/{username}")
    def remove_staff(lab_id: str, username: str, _: Principal = Depends(lab_manager)) -> dict:
        lab = lab_or_404(lab_id)
        try:
            return {"removed": ctx.labs.remove_staff(lab.id, username)}
        except LabError as e:
            raise HTTPException(409, str(e)) from e

    # ── alerts and sessions ────────────────────────────────────────────
    @r.get("/alerts")
    def alerts(lab_id: str | None = None, all: bool = False, p: Principal = Depends(staff)) -> list[dict]:
        """Alerts of the caller's labs; alerts tied to no lab (staff sign-in
        lockouts) are the admin's."""
        lab_id, allowed = lab_filter(ctx, p, lab_id)
        out = ctx.alerts.list(lab_id=lab_id, open_only=not all)
        return out if allowed is None else [a for a in out if a["lab_id"] in allowed]

    @r.post("/alerts/{alert_id}/ack")
    def ack(alert_id: int, p: Principal = Depends(supervisor)) -> dict:
        a = ctx.alerts.get(alert_id)
        if a is None:
            raise HTTPException(404, "no such alert")
        if a["lab_id"]:
            require_lab_staff(ctx, p, a["lab_id"], write=True)
        elif p.role != "admin":
            raise HTTPException(404, "no such alert")
        return {"acknowledged": ctx.alerts.acknowledge(alert_id)}

    @r.get("/sessions")
    def sessions(lab_id: str | None = None, p: Principal = Depends(staff)) -> list[dict]:
        lab_id, allowed = lab_filter(ctx, p, lab_id)
        out = ctx.sessions.active(lab_id=lab_id)
        return out if allowed is None else [s for s in out if s["lab_id"] in allowed]

    @r.delete("/sessions/{session_id}")
    def end_session(session_id: str, p: Principal = Depends(supervisor)) -> dict:
        s = ctx.sessions.get(session_id)
        if s is None:
            raise HTTPException(404, "no such session")
        if s["lab_id"]:
            require_lab_staff(ctx, p, s["lab_id"], write=True)
        elif p.role != "admin":
            raise HTTPException(404, "no such session")
        ctx.sessions.end(session_id)
        return {"ended": session_id}

    app.include_router(r)
