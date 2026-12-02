"""Accounts (T6.3): supervisors (password), students (PIN), viewers.

Enrolment: the supervisor imports a roster CSV (username, display name);
each student gets a one-time PIN that must be changed at first login. A PIN
can be reset by the supervisor (again one-time).
"""
from __future__ import annotations

import csv
import io
import time
from dataclasses import dataclass, field

from sqlalchemy import select

from ..db import Database
from ..db.tables import UserRow
from ..models import new_id
from .security import USERNAME, hash_secret, needs_rehash, one_time_pin, password_problem, pin_problem, verify_secret

ROLES = ("supervisor", "student", "viewer")


class AccountError(ValueError):
    pass


@dataclass
class User:
    id: str
    username: str
    role: str
    display_name: str = ""
    must_change: bool = False
    active: bool = True
    created_at: float = 0.0
    data: dict = field(default_factory=dict)

    def public(self) -> dict:
        return {"id": self.id, "username": self.username, "role": self.role, "display_name": self.display_name,
                "must_change": self.must_change, "active": self.active}


def _user(r: UserRow) -> User:
    return User(r.id, r.username, r.role, r.display_name, r.must_change, r.active, r.created_at, dict(r.data or {}))


def clean_username(name: str) -> str:
    u = (name or "").strip().lower()
    if not USERNAME.match(u):
        raise AccountError(f"invalid username {name!r}: 3–32 of a-z 0-9 . _ - (starting with a letter or digit)")
    return u


class Accounts:
    def __init__(self, db: Database):
        self.db = db

    # ── create / read ──────────────────────────────────────────────────
    def create(self, username: str, role: str, *, display_name: str = "", password: str = "", pin: str = "",
               must_change: bool = False) -> User:
        username = clean_username(username)
        if role not in ROLES:
            raise AccountError(f"role must be one of {', '.join(ROLES)}")
        if role == "student":
            if problem := pin_problem(pin):
                raise AccountError(problem)
        elif problem := password_problem(password):
            raise AccountError(problem)
        with self.db.session() as s:
            if s.scalar(select(UserRow).where(UserRow.username == username)) is not None:
                raise AccountError(f"user {username!r} already exists")
            row = UserRow(id=new_id("U"), username=username, role=role, display_name=display_name.strip()[:200],
                          password_hash=hash_secret(password) if password else "",
                          pin_hash=hash_secret(pin) if pin else "", must_change=must_change, active=True,
                          created_at=time.time(), data={})
            s.add(row)
            return _user(row)

    def get(self, user_id: str) -> User | None:
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            return _user(r) if r else None

    def by_username(self, username: str) -> User | None:
        with self.db.session() as s:
            r = s.scalar(select(UserRow).where(UserRow.username == (username or "").strip().lower()))
            return _user(r) if r else None

    def list(self, role: str | None = None) -> list[User]:
        with self.db.session() as s:
            q = select(UserRow).order_by(UserRow.username)
            if role:
                q = q.where(UserRow.role == role)
            return [_user(r) for r in s.scalars(q)]

    def count(self, role: str | None = None) -> int:
        return len(self.list(role))

    # ── credentials ────────────────────────────────────────────────────
    def check(self, username: str, secret: str, *, kind: str) -> User | None:
        """The active user whose password (kind="password") or PIN (kind="pin")
        matches, else None. Unknown users take the same time as known ones."""
        with self.db.session() as s:
            r = s.scalar(select(UserRow).where(UserRow.username == (username or "").strip().lower()))
            stored = (r.password_hash if kind == "password" else r.pin_hash) if r else ""
            ok = verify_secret(stored, secret or "")
            if not ok or r is None or not r.active:
                return None
            if needs_rehash(stored):                           # cost parameters raised since
                setattr(r, "password_hash" if kind == "password" else "pin_hash", hash_secret(secret))
            return _user(r)

    def set_pin(self, user_id: str, pin: str, *, one_time: bool = False, old_pin: str | None = None) -> None:
        if problem := pin_problem(pin):
            raise AccountError(problem)
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None or r.role != "student":
                raise AccountError("no such student")
            if old_pin is not None and not verify_secret(r.pin_hash, old_pin):
                raise AccountError("the current PIN is wrong")
            if old_pin is not None and verify_secret(r.pin_hash, pin):
                raise AccountError("choose a PIN different from the current one")
            r.pin_hash, r.must_change = hash_secret(pin), one_time

    def set_password(self, user_id: str, password: str, *, old_password: str | None = None) -> None:
        if problem := password_problem(password):
            raise AccountError(problem)
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None or r.role == "student":
                raise AccountError("no such supervisor / viewer")
            if old_password is not None and not verify_secret(r.password_hash, old_password):
                raise AccountError("the current password is wrong")
            r.password_hash, r.must_change = hash_secret(password), False

    def reset_pin(self, user_id: str) -> str:
        """A new one-time PIN for a student (shown once to the supervisor)."""
        pin = one_time_pin()
        self.set_pin(user_id, pin, one_time=True)
        return pin

    def set_active(self, user_id: str, active: bool) -> None:
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None:
                raise AccountError("no such user")
            r.active = active

    # ── enrolment ──────────────────────────────────────────────────────
    def import_roster(self, text: str) -> list[dict]:
        """CSV with username[,display name] (header optional). Returns, per
        row, the one-time PIN or the reason it was skipped."""
        out = []
        for row in csv.reader(io.StringIO(text)):
            if not row or not row[0].strip() or row[0].strip().startswith("#"):
                continue
            if row[0].strip().lower() in ("username", "user", "login"):
                continue
            name = row[1].strip() if len(row) > 1 else ""
            try:
                pin = one_time_pin()
                u = self.create(row[0], "student", display_name=name, pin=pin, must_change=True)
                out.append({"username": u.username, "display_name": u.display_name, "one_time_pin": pin})
            except AccountError as e:
                out.append({"username": row[0].strip(), "error": str(e)})
        return out
