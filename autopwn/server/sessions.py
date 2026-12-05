"""Sessions and tokens (T6.6).

- Access token: a JWT (HS256), 10 minutes, naming the user, session, lab and
  role, and bound to the client instance: each client launch picks a random
  id and sends it as X-AutoPwn-Client; a token is refused with any other.
- Refresh token: opaque, stored only as SHA-256, rotated on every use. An
  old refresh token coming back means it was copied: the session is revoked.
- A session idle for 15 minutes is closed; logout revokes it.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

import jwt
from sqlalchemy import select, update

from ..db import Database
from ..db.tables import SessionRow
from .accounts import Accounts, User
from .security import token
from .settings import ServerSettings

ALG = "HS256"
TOUCH_EVERY = 30          # seconds between last_seen writes


class AuthError(PermissionError):
    pass


def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass
class Principal:
    """Who is making a request: every action is tagged with these (D8)."""
    user: User
    session_id: str
    lab_id: str | None
    ip: str
    client: str

    @property
    def role(self) -> str:
        return self.user.role

    def tags(self) -> dict:
        return {"actor": self.user.username, "lab_id": self.lab_id, "session_id": self.session_id, "ip": self.ip}


@dataclass
class Tokens:
    access_token: str
    refresh_token: str
    expires_in: int
    session_id: str

    def public(self) -> dict:
        return {"access_token": self.access_token, "refresh_token": self.refresh_token, "token_type": "bearer",
                "expires_in": self.expires_in, "session_id": self.session_id}


class Sessions:
    def __init__(self, db: Database, settings: ServerSettings, accounts: Accounts, *, clock=time.time):
        self.db, self.settings, self.accounts, self.clock = db, settings, accounts, clock

    def _access(self, user: User, sid: str, lab_id: str | None, client: str) -> str:
        now = int(self.clock())
        return jwt.encode({"sub": user.id, "sid": sid, "lab": lab_id, "role": user.role, "cid": _h(client)[:32],
                           "iat": now, "exp": now + self.settings.access_ttl, "typ": "access"},
                          self.settings.secret, algorithm=ALG)

    def start(self, user: User, *, lab_id: str | None, client: str, ip: str) -> Tokens:
        if not client or len(client) < 16:
            raise AuthError("the client must send its instance id (X-AutoPwn-Client, 16+ characters)")
        now = self.clock()
        sid, refresh = token(24), token(32)
        with self.db.session() as s:
            s.add(SessionRow(id=sid, user_id=user.id, lab_id=lab_id, client=_h(client), ip=ip[:64], created_at=now,
                             last_seen=now, expires_at=now + self.settings.refresh_ttl, refresh_hash=_h(refresh),
                             revoked=False))
        return Tokens(self._access(user, sid, lab_id, client), f"{sid}.{refresh}", self.settings.access_ttl, sid)

    def _live(self, row: SessionRow | None, now: float) -> SessionRow:
        if row is None or row.revoked:
            raise AuthError("session ended — sign in again")
        if now > row.expires_at:
            raise AuthError("session expired — sign in again")
        if now - row.last_seen > self.settings.idle_timeout:
            row.revoked = True
            raise AuthError("session closed after inactivity — sign in again")
        return row

    def verify(self, access_token: str, *, client: str, ip: str) -> Principal:
        try:
            claims = jwt.decode(access_token, self.settings.secret, algorithms=[ALG],
                                options={"require": ["exp", "sub", "sid"]}, leeway=5)
        except jwt.ExpiredSignatureError as e:
            raise AuthError("access token expired — refresh it") from e
        except jwt.PyJWTError as e:
            raise AuthError("invalid token") from e
        if claims.get("typ") != "access" or claims.get("cid") != _h(client or "")[:32]:
            raise AuthError("token does not belong to this client")
        now = self.clock()
        with self.db.session() as s:
            row = s.get(SessionRow, claims["sid"])
            try:
                row = self._live(row, now)
            finally:
                s.commit()                       # keep a revocation made by _live
            if now - row.last_seen >= TOUCH_EVERY:
                row.last_seen = now
        user = self.accounts.get(claims["sub"])
        if user is None or not user.active:
            raise AuthError("account disabled")
        return Principal(user, claims["sid"], claims.get("lab"), ip, client)

    def refresh(self, refresh_token: str, *, client: str) -> Tokens:
        sid, _, secret = (refresh_token or "").partition(".")
        now = self.clock()
        with self.db.session() as s:
            row = s.get(SessionRow, sid)
            if row is not None and row.refresh_hash != _h(secret):
                row.revoked = True               # an old (copied) refresh token: end the session
                s.commit()
                raise AuthError("refresh token already used — session ended for safety")
            try:
                row = self._live(row, now)
            finally:
                s.commit()
            if row.client != _h(client or ""):
                raise AuthError("refresh token does not belong to this client")
            new = token(32)
            row.refresh_hash, row.last_seen = _h(new), now
            user_id, lab_id = row.user_id, row.lab_id
        user = self.accounts.get(user_id)
        if user is None or not user.active:
            raise AuthError("account disabled")
        return Tokens(self._access(user, sid, lab_id, client), f"{sid}.{new}", self.settings.access_ttl, sid)

    def alive(self, session_id: str) -> bool:
        """Still signed in (not ended, expired or idle)? Counts as activity.
        Checked on every workspace message, since a WebSocket outlives tokens."""
        now = self.clock()
        with self.db.session() as s:
            row = s.get(SessionRow, session_id)
            try:
                row = self._live(row, now)
            except AuthError:
                s.commit()
                return False
            if now - row.last_seen >= TOUCH_EVERY:
                row.last_seen = now
            user_id = row.user_id
        user = self.accounts.get(user_id)
        return user is not None and user.active

    def end(self, session_id: str) -> None:
        with self.db.session() as s:
            s.execute(update(SessionRow).where(SessionRow.id == session_id).values(revoked=True))

    def end_all(self, user_id: str, *, lab_id: str | None = None) -> int:
        with self.db.session() as s:
            q = update(SessionRow).where(SessionRow.user_id == user_id, SessionRow.revoked.is_(False))
            if lab_id is not None:
                q = q.where(SessionRow.lab_id == lab_id)
            return s.execute(q.values(revoked=True)).rowcount

    def get(self, session_id: str) -> dict | None:
        with self.db.session() as s:
            r = s.get(SessionRow, session_id)
            return None if r is None else {"session_id": r.id, "user_id": r.user_id, "lab_id": r.lab_id,
                                           "revoked": r.revoked}

    def active(self, *, lab_id: str | None = None) -> list[dict]:
        now = self.clock()
        with self.db.session() as s:
            q = select(SessionRow).where(SessionRow.revoked.is_(False), SessionRow.expires_at > now,
                                         SessionRow.last_seen > now - self.settings.idle_timeout)
            if lab_id is not None:
                q = q.where(SessionRow.lab_id == lab_id)
            rows = list(s.scalars(q))
        return [{"session_id": r.id, "user_id": r.user_id, "lab_id": r.lab_id, "ip": r.ip, "since": r.created_at,
                 "last_seen": r.last_seen} for r in rows]
