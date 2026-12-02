"""Request dependencies: who is calling, and may they (T6.6)."""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from .sessions import AuthError, Principal

CLIENT_HEADER = "X-AutoPwn-Client"
# endpoints a student with a one-time PIN may still call
ONE_TIME_OK = ("/api/auth/pin", "/api/auth/logout", "/api/me")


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
        raise HTTPException(403, "change your one-time PIN first (POST /api/auth/pin)")
    request.state.principal = p                  # every request tagged: user, lab, session, IP
    return p


def role(*roles: str):
    def check(p: Principal = Depends(principal)) -> Principal:
        if p.role not in roles:
            raise HTTPException(403, f"needs role: {' or '.join(roles)}")
        return p
    return check


supervisor = role("supervisor")
staff = role("supervisor", "viewer")
