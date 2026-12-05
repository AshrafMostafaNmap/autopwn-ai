"""Accounts (T6.3): admins, supervisors and viewers (password), students (PIN).

Enrolment: an admin or supervisor imports a roster CSV (username, display
name); each student gets a one-time PIN that must be changed at first login.
A PIN can be reset (again one-time).

Every user has a profile (display name and email, which they edit; student
number and group, which staff set) and preferences (preferred model, AI
mode, UI) that carry across labs.
"""
from __future__ import annotations

import csv
import io
import re
import time
from dataclasses import dataclass, field

from sqlalchemy import select

from ..db import Database
from ..db.tables import UserRow
from ..models import new_id
from .security import USERNAME, hash_secret, needs_rehash, one_time_pin, password_problem, pin_problem, verify_secret

ROLES = ("admin", "supervisor", "student", "viewer")
STAFF_ROLES = ("admin", "supervisor", "viewer")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
MODEL_ID = re.compile(r"^[\w./:@+-]{1,120}$")
MODES = ("autonomous", "hitl")
THEMES = ("system", "dark", "light")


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
    email: str = ""
    student_number: str = ""
    group_name: str = ""
    preferences: dict = field(default_factory=dict)

    @property
    def is_staff(self) -> bool:
        return self.role in STAFF_ROLES

    def public(self) -> dict:
        return {"id": self.id, "username": self.username, "role": self.role, "display_name": self.display_name,
                "must_change": self.must_change, "active": self.active}

    def profile(self) -> dict:
        return {**self.public(), "email": self.email, "student_number": self.student_number,
                "group": self.group_name, "created_at": self.created_at,
                "preferences": clean_preferences(self.preferences, strict=False)}


def _user(r: UserRow) -> User:
    return User(r.id, r.username, r.role, r.display_name, r.must_change, r.active, r.created_at, dict(r.data or {}),
                r.email or "", r.student_number or "", r.group_name or "", dict(r.preferences or {}))


def clean_preferences(prefs: dict | None, *, strict: bool = True) -> dict:
    """Preferences, validated: model (a model id or ""), mode (autonomous |
    hitl), ui {theme, compact, page_size}. Bad values are refused (strict)
    or dropped."""
    prefs, out = dict(prefs or {}), {}

    def bad(msg: str) -> None:
        if strict:
            raise AccountError(msg)

    if unknown := set(prefs) - {"model", "mode", "ui"}:
        bad(f"unknown preference(s): {', '.join(sorted(unknown))}")
    model = prefs.get("model")
    if model not in (None, ""):
        if isinstance(model, str) and MODEL_ID.match(model):
            out["model"] = model
        else:
            bad("model is a model id such as provider/model-name")
    mode = prefs.get("mode")
    if mode is not None:
        if mode in MODES:
            out["mode"] = mode
        else:
            bad(f"mode is one of {', '.join(MODES)}")
    ui = prefs.get("ui")
    if ui is not None:
        if not isinstance(ui, dict):
            bad("ui is an object: {theme, compact, page_size}")
            ui = {}
        clean: dict = {}
        if ui.get("theme") is not None:
            if ui["theme"] in THEMES:
                clean["theme"] = ui["theme"]
            else:
                bad(f"theme is one of {', '.join(THEMES)}")
        if ui.get("compact") is not None:
            clean["compact"] = bool(ui["compact"])
        if ui.get("page_size") is not None:
            n = ui["page_size"]
            if isinstance(n, int) and not isinstance(n, bool) and 10 <= n <= 500:
                clean["page_size"] = n
            else:
                bad("page_size is a whole number from 10 to 500")
        if extra := set(ui) - {"theme", "compact", "page_size"}:
            bad(f"unknown ui preference(s): {', '.join(sorted(extra))}")
        out["ui"] = clean
    return out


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
                          created_at=time.time(), data={}, email="", student_number="", group_name="",
                          preferences={})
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

    def set_password(self, user_id: str, password: str, *, old_password: str | None = None,
                     one_time: bool = False) -> None:
        if problem := password_problem(password):
            raise AccountError(problem)
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None or r.role == "student":
                raise AccountError("no such admin / supervisor / viewer")
            if old_password is not None and not verify_secret(r.password_hash, old_password):
                raise AccountError("the current password is wrong")
            if old_password is not None and verify_secret(r.password_hash, password):
                raise AccountError("choose a password different from the current one")
            r.password_hash, r.must_change = hash_secret(password), one_time

    def reset_password(self, user_id: str) -> str:
        """A new one-time password for a staff account (shown once to the admin)."""
        from .security import token
        password = token(12)
        self.set_password(user_id, password, one_time=True)
        return password

    # ── profile and preferences ────────────────────────────────────────
    def update_profile(self, user_id: str, *, display_name: str | None = None, email: str | None = None,
                       student_number: str | None = None, group: str | None = None) -> User:
        if email is not None:
            email = email.strip()
            if email and not EMAIL.match(email):
                raise AccountError("that does not look like an email address")
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None:
                raise AccountError("no such user")
            if display_name is not None:
                r.display_name = display_name.strip()[:200]
            if email is not None:
                r.email = email[:254]
            if student_number is not None:
                r.student_number = student_number.strip()[:64]
            if group is not None:
                r.group_name = group.strip()[:120]
            return _user(r)

    def set_preferences(self, user_id: str, prefs: dict) -> dict:
        """Merge `prefs` into the user's preferences ("" or null removes model / mode)."""
        clean = clean_preferences(prefs)
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None:
                raise AccountError("no such user")
            merged = dict(r.preferences or {})
            for k in ("model", "mode"):
                if k in prefs:
                    if k in clean:
                        merged[k] = clean[k]
                    else:
                        merged.pop(k, None)
            if "ui" in clean:
                merged["ui"] = {**(merged.get("ui") or {}), **clean["ui"]}
            r.preferences = merged
            return clean_preferences(merged, strict=False)

    def reset_pin(self, user_id: str) -> str:
        """A new one-time PIN for a student (shown once to the supervisor)."""
        pin = one_time_pin()
        self.set_pin(user_id, pin, one_time=True)
        return pin

    def set_role(self, user_id: str, role: str) -> None:
        """Move a staff account between admin, supervisor and viewer."""
        if role not in STAFF_ROLES:
            raise AccountError(f"a staff role is one of {', '.join(STAFF_ROLES)}")
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None or r.role not in STAFF_ROLES:
                raise AccountError("no such staff account")
            r.role = role

    def set_active(self, user_id: str, active: bool) -> None:
        with self.db.session() as s:
            r = s.get(UserRow, user_id)
            if r is None:
                raise AccountError("no such user")
            r.active = active

    # ── enrolment ──────────────────────────────────────────────────────
    def import_roster(self, text: str) -> list[dict]:
        """CSV with username[,display name[,email[,student number[,group]]]]
        (header optional). Returns, per row, the one-time PIN or the reason it
        was skipped."""
        out = []
        for row in csv.reader(io.StringIO(text)):
            if not row or not row[0].strip() or row[0].strip().startswith("#"):
                continue
            if row[0].strip().lower() in ("username", "user", "login"):
                continue
            cell = [c.strip() for c in row] + [""] * 5
            try:
                pin = one_time_pin()
                u = self.create(row[0], "student", display_name=cell[1], pin=pin, must_change=True)
                if any(cell[2:5]):
                    try:
                        u = self.update_profile(u.id, email=cell[2], student_number=cell[3], group=cell[4])
                    except AccountError:
                        u = self.update_profile(u.id, student_number=cell[3], group=cell[4])   # a bad email
                out.append({"username": u.username, "display_name": u.display_name, "one_time_pin": pin})
            except AccountError as e:
                out.append({"username": row[0].strip(), "error": str(e)})
        return out
