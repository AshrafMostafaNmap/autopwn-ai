"""Labs (T6.4): an engagement the supervisor sets up and students open.

Per lab: scope (in/out, asset criticality, exposure, authorization hash),
rules of engagement (time windows, allowed techniques, rate profile,
validation approval), open/closed status, members and staff. A lab opens
only for a member student with their own username + PIN (D5, D6).

Staff (`lab_staff`): the supervisor who creates a lab owns it; the owner
(or an admin) adds co-supervisors and viewers. A supervisor or viewer sees
only the labs they are staff of; an admin sees every lab.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

from sqlalchemy import delete, func, select

from ..db import Database, Store
from ..db.tables import LabMemberRow, LabRow, LabStaffRow
from ..models import Lab, RulesOfEngagement, ScopeSpec
from ..models.serde import from_dict, to_dict
from .accounts import Accounts, User

ID_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"          # no 0/O, 1/I/L, U: easy to read out loud
RATES = ("quiet", "balanced", "aggressive")
STAFF_ROLES = ("owner", "supervisor", "viewer")


class LabError(ValueError):
    pass


class LabAuthError(PermissionError):
    """Opening a lab failed. The message never says whether the user exists."""


@dataclass
class Member:
    user: User
    added_by: str
    added_at: float
    data: dict

    def public(self) -> dict:
        return {**self.user.public(), "added_by": self.added_by, "added_at": self.added_at,
                "permissions": self.data.get("permissions", {}), "scope_slice": self.data.get("scope_slice", [])}


def new_lab_id() -> str:
    return "LAB-" + "".join(secrets.choice(ID_ALPHABET) for _ in range(6))


def lab_summary(lab: Lab, members: int | None = None) -> dict:
    """What anyone on the LAN may see in the lab list: no scope, no rules."""
    out = {"id": lab.id, "name": lab.name, "open": lab.open}
    if members is not None:
        out["members"] = members
    return out


def lab_detail(lab: Lab) -> dict:
    return {**lab_summary(lab), "created_by": lab.created_by, "created_at": lab.created_at,
            "scope": to_dict(lab.scope), "roe": to_dict(lab.roe)}


class Labs:
    def __init__(self, db: Database, accounts: Accounts | None = None):
        self.db, self.store = db, Store(db)
        self.accounts = accounts or Accounts(db)

    # ── labs ───────────────────────────────────────────────────────────
    def _validate(self, scope: ScopeSpec, roe: RulesOfEngagement) -> None:
        if not scope.in_scope:
            raise LabError("a lab needs at least one in-scope target")
        if problems := scope.problems():
            raise LabError("invalid scope: " + "; ".join(problems))
        if roe.rate not in RATES:
            raise LabError(f"rate profile must be one of {', '.join(RATES)}")
        for w in roe.windows:
            if not (len(w.start) == len(w.end) == 5 and w.start < w.end) or not set(w.days) <= set(range(7)):
                raise LabError(f"bad time window {w.start}–{w.end} on days {w.days}")
            try:
                w.contains()
            except Exception as e:
                raise LabError(f"bad time zone {w.tz!r}") from e

    def create(self, name: str, *, scope: ScopeSpec | dict, roe: RulesOfEngagement | dict | None = None,
               created_by: str = "") -> Lab:
        scope = scope if isinstance(scope, ScopeSpec) else from_dict(ScopeSpec, scope)
        roe = roe if isinstance(roe, RulesOfEngagement) else from_dict(RulesOfEngagement, roe or {})
        if not (name or "").strip():
            raise LabError("a lab needs a name")
        self._validate(scope, roe)
        for _ in range(20):
            lab_id = new_lab_id()
            if self.store.get_lab(lab_id) is None:
                break
        lab = Lab(name=name.strip()[:200], scope=scope, roe=roe, created_by=created_by, id=lab_id)
        self.store.save_lab(lab)
        owner = self.accounts.by_username(created_by) if created_by else None
        if owner is not None and owner.role in ("supervisor", "admin"):
            with self.db.session() as s:
                s.add(LabStaffRow(lab_id=lab.id, user_id=owner.id, role="owner", added_by=owner.username,
                                  added_at=time.time()))
        return lab

    def get(self, lab_id: str) -> Lab | None:
        return self.store.get_lab((lab_id or "").strip().upper())

    def require(self, lab_id: str) -> Lab:
        lab = self.get(lab_id)
        if lab is None:
            raise LabError(f"no lab {lab_id!r}")
        return lab

    def list(self, *, open_only: bool = False) -> list[Lab]:
        labs = sorted(self.store.labs(), key=lambda lab: lab.created_at)
        return [lab for lab in labs if lab.open or not open_only]

    def update(self, lab_id: str, *, name: str | None = None, scope: dict | None = None, roe: dict | None = None,
               open: bool | None = None) -> Lab:
        lab = self.require(lab_id)
        if name is not None:
            lab.name = name.strip()[:200] or lab.name
        if scope is not None:
            lab.scope = from_dict(ScopeSpec, {**to_dict(lab.scope), **scope})
        if roe is not None:
            lab.roe = from_dict(RulesOfEngagement, {**to_dict(lab.roe), **roe})
        if open is not None:
            lab.open = bool(open)
        self._validate(lab.scope, lab.roe)
        self.store.save_lab(lab)
        return lab

    def delete(self, lab_id: str) -> None:
        """The lab and everything recorded in it (members, staff, scans and
        their results, findings, approvals, events). The audit trail stays."""
        from ..db.tables import (
            AlertRow,
            ApprovalRow,
            AssetRow,
            EventRow,
            EvidenceRow,
            FindingRow,
            LabFindingRow,
            LockoutRow,
            ScanRow,
            ServiceRow,
        )
        mine = f"{lab_id}/%"
        with self.db.session() as s:
            for table in (LabFindingRow, ApprovalRow, EventRow, AlertRow, LockoutRow):
                s.execute(delete(table).where(table.lab_id == lab_id))
            for table in (FindingRow, AssetRow, ServiceRow, EvidenceRow):
                s.execute(delete(table).where((table.scope_key == lab_id) | table.scope_key.like(mine)))
            s.execute(delete(ScanRow).where(ScanRow.lab_id == lab_id))
            s.execute(delete(LabMemberRow).where(LabMemberRow.lab_id == lab_id))
            s.execute(delete(LabStaffRow).where(LabStaffRow.lab_id == lab_id))
            if (row := s.get(LabRow, lab_id)) is not None:
                s.delete(row)

    # ── staff ──────────────────────────────────────────────────────────
    def add_staff(self, lab_id: str, username: str, role: str, *, added_by: str = "") -> dict:
        lab = self.require(lab_id)
        if role not in STAFF_ROLES:
            raise LabError(f"a lab role is one of {', '.join(STAFF_ROLES)}")
        user = self.accounts.by_username(username)
        if user is None or user.role not in ("supervisor", "viewer", "admin"):
            raise LabError(f"no supervisor or viewer {username!r}")
        if user.role == "viewer" and role != "viewer":
            raise LabError(f"{user.username} is a viewer account: it can only be a lab viewer")
        with self.db.session() as s:
            row = s.get(LabStaffRow, (lab.id, user.id))
            if row is None:
                row = LabStaffRow(lab_id=lab.id, user_id=user.id, role=role, added_by=added_by, added_at=time.time())
                s.add(row)
            else:
                row.role = role
            return {**user.public(), "lab_role": role, "added_by": row.added_by, "added_at": row.added_at}

    def remove_staff(self, lab_id: str, username: str) -> bool:
        user = self.accounts.by_username(username)
        if user is None:
            return False
        with self.db.session() as s:
            row = s.get(LabStaffRow, (lab_id, user.id))
            if row is None:
                return False
            if row.role == "owner" and s.scalar(select(func.count()).select_from(LabStaffRow).where(
                    LabStaffRow.lab_id == lab_id, LabStaffRow.role == "owner")) <= 1:
                raise LabError("a lab keeps at least one owner: make someone else owner first")
            s.delete(row)
            return True

    def staff(self, lab_id: str) -> list[dict]:
        with self.db.session() as s:
            rows = list(s.scalars(select(LabStaffRow).where(LabStaffRow.lab_id == lab_id)))
        out = [{**u.public(), "lab_role": r.role, "added_by": r.added_by, "added_at": r.added_at}
               for r in rows if (u := self.accounts.get(r.user_id)) is not None]
        return sorted(out, key=lambda x: (STAFF_ROLES.index(x["lab_role"]), x["username"]))

    def staff_role(self, lab_id: str, user: User) -> str | None:
        """admin | owner | supervisor | viewer, or None. A viewer account is a
        viewer in every lab it is attached to, whatever the row says."""
        if not user.active:
            return None
        if user.role == "admin":
            return "admin"
        if user.role not in ("supervisor", "viewer"):
            return None
        with self.db.session() as s:
            row = s.get(LabStaffRow, ((lab_id or "").strip().upper(), user.id))
            r = row.role if row else None
        return "viewer" if r and user.role == "viewer" else r

    def staff_labs(self, user_id: str, *, write: bool = False) -> set[str]:
        with self.db.session() as s:
            q = select(LabStaffRow.lab_id).where(LabStaffRow.user_id == user_id)
            if write:
                q = q.where(LabStaffRow.role.in_(("owner", "supervisor")))
            return set(s.scalars(q))

    # ── members ────────────────────────────────────────────────────────
    def add_member(self, lab_id: str, username: str, *, added_by: str = "", data: dict | None = None) -> Member:
        lab = self.require(lab_id)
        if data:
            from .permissions import PermissionError_, Permissions, check_slice
            try:
                if "permissions" in data:
                    data = {**data, "permissions": Permissions.from_dict(data["permissions"]).to_dict()}
                if "scope_slice" in data:
                    data = {**data, "scope_slice": check_slice(lab, data["scope_slice"])}
            except PermissionError_ as e:
                raise LabError(str(e)) from e
        user = self.accounts.by_username(username)
        if user is None or user.role != "student":
            raise LabError(f"no student {username!r}")
        with self.db.session() as s:
            row = s.get(LabMemberRow, (lab.id, user.id))
            if row is None:
                row = LabMemberRow(lab_id=lab.id, user_id=user.id, added_by=added_by, added_at=time.time(),
                                   data=dict(data or {}))
                s.add(row)
            elif data is not None:
                row.data = {**(row.data or {}), **data}
            return Member(user, row.added_by, row.added_at, dict(row.data or {}))

    def remove_member(self, lab_id: str, username: str) -> bool:
        user = self.accounts.by_username(username)
        if user is None:
            return False
        with self.db.session() as s:
            return s.execute(delete(LabMemberRow).where(LabMemberRow.lab_id == lab_id,
                                                        LabMemberRow.user_id == user.id)).rowcount > 0

    def member(self, lab_id: str, user_id: str) -> Member | None:
        with self.db.session() as s:
            row = s.get(LabMemberRow, (lab_id, user_id))
        if row is None or (user := self.accounts.get(user_id)) is None:
            return None
        return Member(user, row.added_by, row.added_at, dict(row.data or {}))

    def set_member_data(self, lab_id: str, user_id: str, **data) -> Member:
        with self.db.session() as s:
            row = s.get(LabMemberRow, (lab_id, user_id))
            if row is None:
                raise LabError("not a member of this lab")
            row.data = {**(row.data or {}), **data}
        return self.member(lab_id, user_id)

    def members(self, lab_id: str) -> list[Member]:
        with self.db.session() as s:
            rows = list(s.scalars(select(LabMemberRow).where(LabMemberRow.lab_id == lab_id)))
        out = [Member(u, r.added_by, r.added_at, dict(r.data or {}))
               for r in rows if (u := self.accounts.get(r.user_id)) is not None]
        return sorted(out, key=lambda m: m.user.username)

    def labs_of(self, user_id: str) -> list[Lab]:
        with self.db.session() as s:
            ids = list(s.scalars(select(LabMemberRow.lab_id).where(LabMemberRow.user_id == user_id)))
        return [lab for i in ids if (lab := self.get(i)) is not None]

    # ── opening a lab ──────────────────────────────────────────────────
    def authenticate(self, lab_id: str, username: str, pin: str) -> tuple[Lab, User]:
        """The lab and student, if `username` + `pin` belong to an active
        member and the lab is open. One message for every credential failure."""
        lab = self.get(lab_id)
        user = self.accounts.check(username, pin, kind="pin")          # always pays the argon2 cost
        if lab is None:
            raise LabAuthError("no such lab")
        if user is None or user.role != "student" or self.member(lab.id, user.id) is None:
            raise LabAuthError("wrong username or PIN, or you are not a member of this lab")
        if not lab.open:
            raise LabAuthError("this lab is closed")
        return lab, user
