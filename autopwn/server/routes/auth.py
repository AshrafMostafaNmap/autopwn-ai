"""Sign-in (T6.6): the public lab list, opening a lab, supervisor sign-in,
refresh, logout, PIN change."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from ..accounts import AccountError
from ..deps import CLIENT_HEADER, client_ip, principal
from ..labs import LabAuthError, lab_detail, lab_summary
from ..lockout import LockedOut, RateLimited
from ..sessions import AuthError, Principal


class LabLogin(BaseModel):
    lab_id: str = Field(max_length=32)
    username: str = Field(max_length=64)
    pin: str = Field(max_length=32)


class PasswordLogin(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class Refresh(BaseModel):
    refresh_token: str = Field(max_length=200)


class PinChange(BaseModel):
    old_pin: str = Field(max_length=32)
    new_pin: str = Field(max_length=32)


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["auth"])

    def guarded(request: Request, username: str, lab_key: str):
        ip = client_ip(request)
        try:
            ctx.limiter.hit(f"login:{ip}")
            ctx.guard.check(username, lab_key)
        except RateLimited as e:
            raise HTTPException(429, str(e), headers={"Retry-After": str(e.retry_after)}) from e
        except LockedOut as e:
            raise HTTPException(423, str(e)) from e
        return ip

    def client(request: Request) -> str:
        cid = request.headers.get(CLIENT_HEADER, "")
        if len(cid) < 16:
            raise HTTPException(400, f"send {CLIENT_HEADER}: a random id (16+ characters) made at client launch")
        return cid

    @r.get("/labs/public")
    def public_labs(request: Request, username: str | None = None) -> list[dict]:
        """Open labs, for the client's lab list: id and name only. With
        `username`, each lab also says whether that student is a member, so
        the client can grey out the others (T7.3). An unknown username looks
        like a student in no lab. Rate-limited per address."""
        labs = ctx.labs.list(open_only=True)
        if username is None:
            return [lab_summary(lab) for lab in labs]
        try:
            ctx.limiter.hit(f"labs:{client_ip(request)}")
        except RateLimited as e:
            raise HTTPException(429, str(e), headers={"Retry-After": str(e.retry_after)}) from e
        user = ctx.accounts.by_username(username.strip()[:64])
        mine = {lab.id for lab in ctx.labs.labs_of(user.id)} if user and user.role == "student" and user.active \
            else set()
        return [{**lab_summary(lab), "member": lab.id in mine} for lab in labs]

    @r.post("/auth/lab")
    def open_lab(body: LabLogin, request: Request) -> dict:
        cid = client(request)
        ip = guarded(request, body.username, body.lab_id)
        try:
            lab, user = ctx.labs.authenticate(body.lab_id, body.username, body.pin)
        except LabAuthError as e:
            staff = ctx.accounts.by_username(body.username)
            if staff is not None and staff.role in ("supervisor", "viewer") and \
                    ctx.accounts.check(body.username, body.pin, kind="password") is not None:
                # the right password, the wrong app: no token, no failure counted (T7.6)
                ctx.audit.record("auth.lab_open", actor=staff.username, ip=ip, result="staff",
                                 reason="supervisor account in the student client")
                raise HTTPException(403, "supervisor and viewer accounts use the web dashboard, not the student "
                                         "client") from e
            left = ctx.guard.failure(body.username, body.lab_id, ip=ip)
            ctx.audit.record("auth.lab_open", actor=body.username.lower()[:64], lab_id=body.lab_id.upper()[:32],
                             ip=ip, result="locked" if left == 0 else "denied", reason=str(e))
            if left == 0:
                raise HTTPException(423, "too many wrong attempts: locked for 15 minutes; the supervisor "
                                         "has been told") from e
            raise HTTPException(401, f"{e} ({left} attempt(s) left)") from e
        ctx.guard.success(body.username, body.lab_id)
        tokens = ctx.sessions.start(user, lab_id=lab.id, client=cid, ip=ip)
        ctx.audit.record("auth.lab_open", actor=user.username, lab_id=lab.id, session_id=tokens.session_id, ip=ip,
                         one_time_pin=user.must_change)
        return {**tokens.public(), "user": user.public(), "must_change_pin": user.must_change, "lab": lab_detail(lab)}

    @r.post("/auth/supervisor")
    def supervisor_login(body: PasswordLogin, request: Request) -> dict:
        cid = client(request)
        ip = guarded(request, body.username, "")
        user = ctx.accounts.check(body.username, body.password, kind="password")
        if user is None or user.role not in ("supervisor", "viewer"):
            left = ctx.guard.failure(body.username, "", ip=ip)
            ctx.audit.record("auth.sign_in", actor=body.username.lower()[:64], ip=ip,
                             result="locked" if left == 0 else "denied")
            raise HTTPException(401, f"wrong username or password ({left} attempt(s) left)")
        ctx.guard.success(body.username, "")
        tokens = ctx.sessions.start(user, lab_id=None, client=cid, ip=ip)
        ctx.audit.record("auth.sign_in", actor=user.username, session_id=tokens.session_id, ip=ip, role=user.role)
        return {**tokens.public(), "user": user.public()}

    @r.post("/auth/refresh")
    def refresh(body: Refresh, request: Request) -> dict:
        try:
            return ctx.sessions.refresh(body.refresh_token, client=client(request)).public()
        except AuthError as e:
            ctx.audit.record("auth.refresh", actor="unknown", actor_type="rule", ip=client_ip(request),
                             session_id=body.refresh_token.partition(".")[0][:64] or None, result="denied",
                             reason=str(e))
            raise HTTPException(401, str(e)) from e

    @r.post("/auth/logout")
    def logout(p: Principal = Depends(principal)) -> dict:
        ctx.sessions.end(p.session_id)
        ctx.audit.record("auth.logout", **p.tags())
        return {"ok": True}

    @r.post("/auth/pin")
    def change_pin(body: PinChange, p: Principal = Depends(principal)) -> dict:
        if p.role != "student":
            raise HTTPException(403, "only students have a PIN")
        try:
            ctx.accounts.set_pin(p.user.id, body.new_pin, old_pin=body.old_pin)
        except AccountError as e:
            ctx.audit.record("auth.pin_change", **p.tags(), result="refused", reason=str(e))
            raise HTTPException(400, str(e)) from e
        ctx.audit.record("auth.pin_change", **p.tags())
        return {"ok": True}

    @r.get("/me")
    def me(p: Principal = Depends(principal)) -> dict:
        out = {"user": p.user.public(), "session_id": p.session_id, "lab_id": p.lab_id, "ip": p.ip}
        if p.lab_id and (m := ctx.labs.member(p.lab_id, p.user.id)) is not None:
            from ...models.serde import to_dict
            from ..permissions import effective, student_scope
            lab = ctx.labs.require(p.lab_id)
            out["membership"] = m.public()
            perms = effective(lab, m.data)
            out["permissions"] = perms.to_dict()
            out["scope"] = to_dict(student_scope(lab, m.data))
            # the student view (T8.6): the rules they work under, and what is left of their budget
            out["lab"] = {"id": lab.id, "name": lab.name, "open": lab.open, "window_open": lab.roe.is_open(),
                          "roe": {"windows": to_dict(lab.roe.windows), "allowed": list(lab.roe.allowed),
                                  "rate": lab.roe.rate, "notes": lab.roe.notes,
                                  "validation_needs_approval": lab.roe.validation_needs_approval}}
            out["budget"] = ctx.llm.budget(lab_id=lab.id, user_id=p.user.id, token_budget=perms.token_budget)
        return out

    app.include_router(r)
