"""Lab findings (T8.3, T8.4): one table for everything found in a lab.

Findings come from two places and are kept per student:
- server scans (copied as each pipeline stage saves them, plus evidence);
- the student's agent session (synced after each turn).

A new detection updates what the scanner knows (status, severity, data)
but never the supervisor's part: sign-off and remediation status stay. A
finding marked fixed that is confirmed again is reopened. Every change is
an event in its history.

Remediation (T8.4):  open → in_progress → fixed;  fixed → reopened (a retest
or a new detection still sees it) → in_progress → fixed …

Ownership is by user id (`owner_id`); `owner` keeps the username for display.
"""
from __future__ import annotations

import json
import time
from typing import Any

from sqlalchemy import select

from ..core.findings import Finding, RemediationStatus, Status
from ..db import Database
from ..db.tables import FindingEventRow, LabFindingRow, UserRow
from ..models.serde import to_dict

SEVERITIES = ("critical", "high", "medium", "low", "info")
REMEDIATION = {                     # allowed moves; a retest moves fixed ↔ reopened by itself
    "open": ("in_progress", "fixed"),
    "in_progress": ("open", "fixed"),
    "fixed": ("reopened",),
    "reopened": ("in_progress", "fixed"),
}
SORTS = {"severity", "cvss", "risk", "updated", "created", "address", "status", "owner", "title"}


class FindingError(ValueError):
    pass


def _public(r: LabFindingRow, *, full: bool = False) -> dict:
    d = r.data or {}
    out = {"id": r.id, "lab_id": r.lab_id, "owner": r.owner, "owner_id": r.owner_id, "finding_id": r.finding_id,
           "source": r.source,
           "scan_id": r.scan_id, "title": r.title, "address": r.address, "port": r.port, "status": r.status,
           "severity": r.severity, "cvss": r.cvss, "risk_score": r.risk_score,
           "remediation_status": r.remediation_status, "signed_off_by": r.signed_off_by,
           "signed_off_at": r.signed_off_at, "created_at": r.created_at, "updated_at": r.updated_at,
           "cve": d.get("cve", []), "url": (d.get("target") or {}).get("url"), "evidence_count": len(r.evidence or [])}
    if full:
        out |= {"finding": d, "evidence": list(r.evidence or [])}
    return out


def _event(r: FindingEventRow) -> dict:
    return {"id": r.id, "ts": r.ts, "actor": r.actor, "kind": r.kind, "data": dict(r.data or {})}


def _ev_key(e: dict) -> str:
    return e.get("id") or e.get("sha256") or json.dumps(e, sort_keys=True, default=str)


def _same(a: Any, b: Any) -> bool:
    return json.dumps(a, sort_keys=True, default=str) == json.dumps(b, sort_keys=True, default=str)


class LabFindings:
    def __init__(self, db: Database, *, audit=None, events=None, clock=time.time):
        self.db, self.audit, self.events, self.clock = db, audit, events, clock

    # ── writing ────────────────────────────────────────────────────────
    def upsert(self, lab_id: str, owner: str, f: Finding, *, source: str, scan_id: str | None = None,
               evidence: list | None = None, actor: str | None = None, owner_id: str | None = None) -> int:
        """Add or refresh a finding; returns its row id. No-op when nothing changed."""
        now = self.clock()
        data = f.to_dict()
        ev = [to_dict(e) if not isinstance(e, dict) else e for e in evidence or []]
        with self.db.session() as s:
            if owner_id is None:                       # callers that only know the username (scan jobs)
                owner_id = s.scalar(select(UserRow.id).where(UserRow.username == owner))
            r = s.scalar(select(LabFindingRow).where(LabFindingRow.lab_id == lab_id, LabFindingRow.owner == owner,
                                                     LabFindingRow.finding_id == f.id))
            new = r is None
            if new:
                r = LabFindingRow(lab_id=lab_id, owner=owner, owner_id=owner_id, finding_id=f.id, source=source,
                                  created_at=now, remediation_status=RemediationStatus.OPEN.value, evidence=[])
                s.add(r)
            elif r.owner_id is None:
                r.owner_id = owner_id
            data["remediation_status"] = r.remediation_status          # the supervisor's, not the scanner's
            old_ev = list(r.evidence or [])
            merged = {_ev_key(e): e for e in old_ev} | {_ev_key(e): e for e in ev}
            if not new and _same(r.data, data) and len(merged) == len(old_ev):
                return r.id
            old_status, old_validated = (None, None) if new else (r.status, (r.data or {}).get("validation", {}).get("at"))
            r.scan_id = scan_id or r.scan_id
            r.title, r.address, r.port = f.title[:300], f.target.host[:255], f.port
            r.status, r.severity, r.cvss = f.status.value, f.severity.rating.value, f.severity.cvss_score
            r.risk_score = (f.risk or {}).get("score")
            r.data, r.updated_at, r.evidence = data, now, list(merged.values())
            s.flush()
            rid = r.id
            who = actor or (owner if source == "agent" else "pipeline")
            if new:
                s.add(FindingEventRow(lab_finding_id=rid, ts=now, actor=who, kind="found",
                                      data={"status": r.status, "source": source, "scan": scan_id}))
            elif old_status != r.status:
                s.add(FindingEventRow(lab_finding_id=rid, ts=now, actor=who, kind="status",
                                      data={"from": old_status, "to": r.status, "scan": scan_id}))
            # fixed, but a newer check reproduced it: back to reopened
            validated = (f.validation or {}).get("at")
            if (not new and r.remediation_status == "fixed" and r.status == Status.CONFIRMED.value
                    and validated and validated != old_validated):
                r.remediation_status = "reopened"
                r.data = {**data, "remediation_status": "reopened"}
                s.add(FindingEventRow(lab_finding_id=rid, ts=now, actor=who, kind="remediation",
                                      data={"from": "fixed", "to": "reopened", "why": "reproduced by a new check",
                                            "scan": scan_id}))
        if new and self.events is not None:
            self.events.publish(lab_id, "finding.new", to_user=owner_id, id=rid, owner=owner, title=f.title[:120],
                                severity=f.severity.rating.value, status=f.status.value)
        return rid

    def add_evidence(self, lab_id: str, finding_id: str, rec: dict, *, owner: str) -> None:
        with self.db.session() as s:
            for r in s.scalars(select(LabFindingRow).where(LabFindingRow.lab_id == lab_id, LabFindingRow.owner == owner,
                                                           LabFindingRow.finding_id == finding_id)):
                if all(_ev_key(e) != _ev_key(rec) for e in r.evidence or []):
                    r.evidence = [*(r.evidence or []), rec]

    def sign_off(self, rid: int, *, by: str, note: str = "", withdraw: bool = False) -> dict:
        now = self.clock()
        with self.db.session() as s:
            r = s.get(LabFindingRow, rid)
            if r is None:
                raise FindingError("no such finding")
            if withdraw:
                if not r.signed_off_by:
                    raise FindingError("this finding is not signed off")
                r.signed_off_by = r.signed_off_at = None
                s.add(FindingEventRow(lab_finding_id=rid, ts=now, actor=by, kind="signoff.withdrawn",
                                      data={"note": note}))
            else:
                if r.status != Status.CONFIRMED.value:
                    raise FindingError(f"only confirmed findings can be signed off (this one is {r.status})")
                if r.signed_off_by:
                    raise FindingError(f"already signed off by {r.signed_off_by}")
                r.signed_off_by, r.signed_off_at = by, now
                s.add(FindingEventRow(lab_finding_id=rid, ts=now, actor=by, kind="signoff", data={"note": note}))
            s.flush()
            out = _public(r)
        self._audit("finding.signoff" + (".withdraw" if withdraw else ""), by, out, note=note)
        return out

    def set_remediation(self, rid: int, status: str, *, by: str, note: str = "", forced: bool = False) -> dict:
        if status not in REMEDIATION:
            raise FindingError(f"remediation status is one of {', '.join(REMEDIATION)}")
        now = self.clock()
        with self.db.session() as s:
            r = s.get(LabFindingRow, rid)
            if r is None:
                raise FindingError("no such finding")
            old = r.remediation_status
            if old == status:
                return _public(r)
            if not forced and status not in REMEDIATION[old]:
                raise FindingError(f"{old.replace('_', ' ')} → {status.replace('_', ' ')} is not a step "
                                   f"(from {old.replace('_', ' ')}: {', '.join(REMEDIATION[old])})")
            r.remediation_status, r.updated_at = status, now
            r.data = {**r.data, "remediation_status": status}
            s.add(FindingEventRow(lab_finding_id=rid, ts=now, actor=by, kind="remediation",
                                  data={"from": old, "to": status, "note": note}))
            s.flush()
            out = _public(r)
        self._audit("finding.remediation", by, out, to=status, note=note)
        return out

    def record(self, rid: int, kind: str, *, by: str, **data) -> None:
        with self.db.session() as s:
            s.add(FindingEventRow(lab_finding_id=rid, ts=self.clock(), actor=by, kind=kind, data=data))

    def _audit(self, action: str, by: str, f: dict, **data) -> None:
        if self.audit is not None:
            self.audit.record(action, actor=by, lab_id=f["lab_id"], finding=f["finding_id"], owner=f["owner"],
                              row=f["id"], **data)

    # ── reading ────────────────────────────────────────────────────────
    def get(self, rid: int) -> dict | None:
        with self.db.session() as s:
            r = s.get(LabFindingRow, rid)
            if r is None:
                return None
            events = s.scalars(select(FindingEventRow).where(FindingEventRow.lab_finding_id == rid)
                               .order_by(FindingEventRow.ts, FindingEventRow.id)).all()
            return {**_public(r, full=True), "history": [_event(e) for e in events]}

    def finding(self, rid: int) -> Finding | None:
        with self.db.session() as s:
            r = s.get(LabFindingRow, rid)
            return None if r is None else Finding.from_dict(r.data)

    def list(self, *, lab_id: str | None = None, owner: str | None = None, severity: list[str] | None = None,
             status: list[str] | None = None, remediation: list[str] | None = None, address: str | None = None,
             q: str | None = None, signed_off: bool | None = None, sort: str = "severity", order: str = "desc",
             limit: int = 500, offset: int = 0, lab_ids: set[str] | None = None, owner_id: str | None = None) -> dict:
        """Filtered findings: one lab or a set of labs (None = all); `owner_id`
        pins them to one user (what a student is limited to)."""
        with self.db.session() as s:
            query = select(LabFindingRow)
            if lab_id:
                query = query.where(LabFindingRow.lab_id == lab_id)
            if lab_ids is not None:
                query = query.where(LabFindingRow.lab_id.in_(sorted(lab_ids)))
            if owner:
                query = query.where(LabFindingRow.owner == owner)
            if owner_id:
                query = query.where(LabFindingRow.owner_id == owner_id)
            if severity:
                query = query.where(LabFindingRow.severity.in_(severity))
            if status:
                query = query.where(LabFindingRow.status.in_(status))
            if remediation:
                query = query.where(LabFindingRow.remediation_status.in_(remediation))
            if address:
                query = query.where(LabFindingRow.address == address)
            if q:
                like = f"%{q.strip()[:100]}%"
                query = query.where(LabFindingRow.title.ilike(like) | LabFindingRow.address.ilike(like)
                                    | LabFindingRow.finding_id.ilike(like))
            if signed_off is not None:
                query = query.where(LabFindingRow.signed_off_by.is_not(None) if signed_off
                                    else LabFindingRow.signed_off_by.is_(None))
            rows = list(s.scalars(query))
        items = [_public(r) for r in rows]
        items = _sorted(items, sort if sort in SORTS else "severity", order != "asc")
        return {"total": len(items), "items": items[offset:offset + max(1, min(limit, 5000))]}

    def rows(self, **filters) -> list[dict]:
        """Everything matching, with the finding data (exports, reports)."""
        ids = [x["id"] for x in self.list(**filters, limit=5000)["items"]]
        with self.db.session() as s:
            by_id = {r.id: r for r in s.scalars(select(LabFindingRow).where(LabFindingRow.id.in_(ids)))} if ids else {}
            return [_public(by_id[i], full=True) for i in ids if i in by_id]

    def stats(self, *, lab_id: str | None = None, owner: str | None = None, lab_ids: set[str] | None = None,
              owner_id: str | None = None) -> dict:
        items = self.list(lab_id=lab_id, owner=owner, lab_ids=lab_ids, owner_id=owner_id, limit=5000)["items"]
        def count(key: str, order: tuple = ()) -> dict:
            c: dict[str, int] = {k: 0 for k in order}
            for x in items:
                c[x[key]] = c.get(x[key], 0) + 1
            return c
        assets: dict[str, dict] = {}
        for x in items:
            a = assets.setdefault(x["address"], {"address": x["address"], "findings": 0, "worst": "info",
                                                 "confirmed": 0})
            a["findings"] += 1
            a["confirmed"] += x["status"] == "confirmed"
            if SEVERITIES.index(x["severity"]) < SEVERITIES.index(a["worst"]):
                a["worst"] = x["severity"]
        top = sorted(assets.values(), key=lambda a: (SEVERITIES.index(a["worst"]), -a["findings"]))[:10]
        per_owner: dict[str, int] = {}
        for x in items:
            per_owner[x["owner"]] = per_owner.get(x["owner"], 0) + 1
        return {"total": len(items), "severity": count("severity", SEVERITIES),
                "status": count("status", tuple(x.value for x in Status)),
                "remediation": count("remediation_status", tuple(REMEDIATION)),
                "signed_off": sum(1 for x in items if x["signed_off_by"]),
                "assets": top, "owners": per_owner}


def _sorted(items: list[dict], sort: str, desc: bool) -> list[dict]:
    def key(x: dict):
        return {"severity": (len(SEVERITIES) - SEVERITIES.index(x["severity"]) if x["severity"] in SEVERITIES else 0,
                             x["cvss"] or 0),
                "cvss": x["cvss"] or 0, "risk": x["risk_score"] or 0, "updated": x["updated_at"],
                "created": x["created_at"], "address": x["address"], "status": x["status"], "owner": x["owner"],
                "title": x["title"].lower()}[sort]
    return sorted(items, key=key, reverse=desc)
