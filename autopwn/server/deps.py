"""Request dependencies: who is calling, and may they (T6.6).

Roles: an admin runs the server (every lab, every account); a supervisor or
viewer sees only the labs they are staff of (owner, co-supervisor or viewer
in `lab_staff`); a student only their own work in the lab they opened.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from .sessions import AuthError, Principal

CLIENT_HEADER = "X-AutoPwn-Client"
# endpoints a user with a one-time PIN / password may still call
ONE_TIME_OK = ("/api/auth/pin", "/api/auth/logout", "/api/me", "/api/me/password")
STAFF = ("admin", "supervisor", "viewer")
MANAGERS = ("admin", "supervisor")


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def ctx_of(request: Request):
    return request.app.state.ctx


def principal(request: Request) -> Principal:
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "sign in first", headers={"WWW-Authenticate": "Bearer"})
    try:
        p = ctx_of(request).sessions.verify(auth[7:].strip(), client=request.headers.get(CLIENT_HEADER, ""),
                                            ip=client_ip(request))
    except AuthError as e:
        raise HTTPException(401, str(e), headers={"WWW-Authenticate": "Bearer"}) from e
    if p.user.must_change and request.url.path not in ONE_TIME_OK:
        what = "PIN (POST /api/auth/pin)" if p.role == "student" else "password (POST /api/me/password)"
        raise HTTPException(403, f"change your one-time {what} first")
    request.state.principal = p                  # every request tagged: user, lab, session, IP
    return p


def role(*roles: str):
    def check(p: Principal = Depends(principal)) -> Principal:
        if p.role not in roles:
            raise HTTPException(403, f"needs role: {' or '.join(roles)}")
        return p
    return check


admin = role("admin")
supervisor = role(*MANAGERS)            # may manage the labs they run (and create labs)
staff = role(*STAFF)                    # may read the labs they are staff of


def lab_role(ctx, p: Principal, lab_id: str) -> str | None:
    """The caller's role in a lab: admin | owner | supervisor | viewer, or None."""
    return ctx.labs.staff_role(lab_id, p.user) if p.role in STAFF else None


def require_lab_staff(ctx, p: Principal, lab_id: str | None, *, write: bool = False, manage: bool = False) -> str:
    """The caller's role in `lab_id`, or 404 (no such lab) / 403 (not theirs).
    `write`: owner, co-supervisor or admin; `manage` (staff list, delete): owner or admin."""
    if not lab_id or ctx.labs.get(lab_id) is None:
        raise HTTPException(404, "no such lab")
    r = lab_role(ctx, p, ctx.labs.get(lab_id).id)
    if r is None:
        raise HTTPException(403, "not a lab you supervise")
    if manage and r not in ("admin", "owner"):
        raise HTTPException(403, "only the lab's owner or an admin can do this")
    if write and r not in ("admin", "owner", "supervisor"):
        raise HTTPException(403, "viewers can look, not change")
    return r


def lab_staff(*, write: bool = False, manage: bool = False):
    """Dependency for routes with a {lab_id} path parameter."""
    def check(request: Request, lab_id: str, p: Principal = Depends(principal)) -> Principal:
        if p.role not in STAFF:
            raise HTTPException(403, "needs role: " + " or ".join(STAFF))
        require_lab_staff(ctx_of(request), p, lab_id, write=write, manage=manage)
        return p
    return check


lab_reader = lab_staff()                    # any staff role in the lab
lab_writer = lab_staff(write=True)          # owner, co-supervisor, admin
lab_manager = lab_staff(manage=True)        # owner, admin


def visible_labs(ctx, p: Principal) -> set[str] | None:
    """Labs the caller may read; None means every lab (admin)."""
    if p.role == "admin":
        return None
    if p.role in STAFF:
        return ctx.labs.staff_labs(p.user.id)
    return {p.lab_id} if p.lab_id else set()


def lab_filter(ctx, p: Principal, lab_id: str | None) -> tuple[str | None, set[str] | None]:
    """For listings: (one lab, or None) and the set of labs allowed (None = all).
    Asking for a lab the caller can't see is a 403."""
    labs = visible_labs(ctx, p)
    if lab_id:
        if labs is not None and lab_id not in labs:
            raise HTTPException(403, "not a lab you supervise" if p.role in STAFF else "not your lab")
        return lab_id, None
    return None, labs
