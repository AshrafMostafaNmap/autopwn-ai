"""Repository over the v2 schema: domain models in, domain models out.

`scope_key` partitions inventory, findings and evidence: "local" for a
single user, `owner_scope(lab, user)` for a student on the team server, so
two students in one lab never see or overwrite each other's results. A
scan's scope is fixed when its row is created; everything the scan saves
lands in that scope.
Writes are upserts written portably (read, then update or insert), so the same
code runs on SQLite and PostgreSQL. Re-discovering an asset or service merges
into the existing row instead of duplicating it.

`DbSink` plugs the store into the pipeline: every stage's state and output
lands in the database the moment the stage ends (rule B6).
"""
from __future__ import annotations

import time
from typing import Any

from sqlalchemy import select

from ..core.findings import Finding, Status
from ..models import Asset, EvidenceRecord, Lab, RawFinding, Scan, Service, StageRun, from_dict, to_dict
from .database import Database
from .tables import (
    AssetRow,
    EvidenceRow,
    FindingRow,
    FindingSourceRow,
    LabRow,
    RawFindingRow,
    ScanRow,
    ServiceRow,
    StageOutputRow,
    StageRunRow,
)

LOCAL = "local"


def owner_scope(lab_id: str, user_id: str) -> str:
    """The scope of one student's (or staff member's) work in one lab."""
    return f"{lab_id}/{user_id}"[:32]


def _merge_list(old: list, new: list) -> list:
    return list(dict.fromkeys([*old, *new]))


class Store:
    def __init__(self, db: Database, *, scope_key: str | None = None):
        """`scope_key`: the scope new scans, inventory reads and evidence
        default to (None = the scan's lab, or "local")."""
        self.db = db
        self.scope_key = scope_key

    @property
    def scope(self) -> str:
        return self.scope_key or LOCAL

    def _new_scope(self, scan: Scan) -> str:
        return self.scope_key or scan.lab_id or LOCAL

    def scan_scope(self, scan_id: str) -> str | None:
        """The scope a scan's results belong to, or None for an unknown scan."""
        with self.db.session() as s:
            row = s.get(ScanRow, scan_id)
            return row.scope_key if row else None

    # ── labs ───────────────────────────────────────────────────────────────
    def save_lab(self, lab: Lab) -> None:
        d = to_dict(lab)
        with self.db.session() as s:
            row = s.get(LabRow, lab.id) or LabRow(id=lab.id, created_at=lab.created_at)
            row.name, row.open, row.created_by = lab.name, lab.open, lab.created_by
            row.data = {"scope": d["scope"], "roe": d["roe"]}
            s.add(row)

    def get_lab(self, lab_id: str) -> Lab | None:
        with self.db.session() as s:
            row = s.get(LabRow, lab_id)
            return None if row is None else from_dict(Lab, {
                "id": row.id, "name": row.name, "open": row.open, "created_by": row.created_by,
                "created_at": row.created_at, **row.data})

    def labs(self) -> list[Lab]:
        with self.db.session() as s:
            ids = s.scalars(select(LabRow.id).order_by(LabRow.created_at)).all()
        return [lab for i in ids if (lab := self.get_lab(i)) is not None]

    # ── scans and stage runs ───────────────────────────────────────────────
    def save_scan(self, scan: Scan) -> None:
        with self.db.session() as s:
            row = s.get(ScanRow, scan.id)
            if row is None:                                   # the scope is set once, when the scan is made
                row = ScanRow(id=scan.id, created_at=scan.created_at, scope_key=self._new_scope(scan))
            row.lab_id = scan.lab_id or None
            row.created_by, row.status, row.finished_at = scan.created_by, scan.status.value, scan.finished_at
            # merge: keep keys other writers set (options, cancel, the worker heartbeat)
            row.data = {**(row.data or {}), "targets": scan.targets, "profile": scan.profile, "rate": scan.rate}
            s.add(row)
            for run in scan.stages:
                self._put_stage_run(s, scan.id, run)

    def _ensure_scan(self, s, scan: Scan) -> str:
        """Make the scan's row if missing; returns the scan's scope."""
        row = s.get(ScanRow, scan.id)
        if row is not None:
            return row.scope_key
        key = self._new_scope(scan)
        s.add(ScanRow(id=scan.id, lab_id=scan.lab_id or None, scope_key=key,
                      created_by=scan.created_by, status=scan.status.value, created_at=scan.created_at,
                      data={"targets": scan.targets, "profile": scan.profile, "rate": scan.rate}))
        s.flush()
        return key

    def save_stage_run(self, scan: Scan, run: StageRun) -> None:
        with self.db.session() as s:
            self._ensure_scan(s, scan)
            self._put_stage_run(s, scan.id, run)

    @staticmethod
    def _put_stage_run(s, scan_id: str, run: StageRun) -> None:
        row = s.scalars(select(StageRunRow).where(StageRunRow.scan_id == scan_id,
                                                  StageRunRow.stage == run.stage)).first()
        if row is None:
            row = StageRunRow(scan_id=scan_id, stage=run.stage)
            s.add(row)
        row.status, row.started_at, row.finished_at = run.status.value, run.started_at, run.finished_at
        row.items, row.adapters, row.error = run.items, dict(run.adapters), run.error

    def get_scan(self, scan_id: str) -> Scan | None:
        with self.db.session() as s:
            row = s.get(ScanRow, scan_id)
            if row is None:
                return None
            runs = s.scalars(select(StageRunRow).where(StageRunRow.scan_id == scan_id)
                             .order_by(StageRunRow.id)).all()
            return from_dict(Scan, {
                "id": row.id, "lab_id": row.lab_id or "", "created_by": row.created_by, "status": row.status,
                "created_at": row.created_at, "finished_at": row.finished_at, **row.data,
                "stages": [{"stage": r.stage, "status": r.status, "started_at": r.started_at,
                            "finished_at": r.finished_at, "items": r.items, "adapters": r.adapters,
                            "error": r.error} for r in runs]})

    # ── stage output ───────────────────────────────────────────────────────
    def save_output(self, scan: Scan, stage: str, items: list[Any]) -> None:
        """Store a stage's output in the table its records belong to."""
        with self.db.session() as s:
            key = self._ensure_scan(s, scan)
        typed: dict[type, list] = {}
        for item in items:
            typed.setdefault(type(item), []).append(item)
        other = [to_dict(i) for t, group in typed.items()
                 if t not in (Asset, Service, RawFinding, Finding, EvidenceRecord) for i in group]
        if typed.get(Asset):
            self.upsert_assets(typed[Asset], scope_key=key, scan_id=scan.id)
        if typed.get(Service):
            self.upsert_services(typed[Service], scope_key=key, scan_id=scan.id)
        if typed.get(RawFinding):
            self.add_raw_findings(scan.id, typed[RawFinding])
        for f in typed.get(Finding, []):
            self.save_finding(f, scope_key=key, scan_id=scan.id)
        for e in typed.get(EvidenceRecord, []):
            self.add_evidence(e, scan_id=scan.id, scope_key=key)
        if other or not items:
            with self.db.session() as s:
                row = s.get(StageOutputRow, (scan.id, stage)) or StageOutputRow(scan_id=scan.id, stage=stage)
                row.data = other
                s.add(row)

    def stage_output(self, scan_id: str, stage: str) -> list[dict]:
        with self.db.session() as s:
            row = s.get(StageOutputRow, (scan_id, stage))
            return list(row.data) if row else []

    # ── inventory ──────────────────────────────────────────────────────────
    def upsert_assets(self, assets: list[Asset], *, scope_key: str | None = None, scan_id: str | None = None) -> None:
        scope_key = scope_key or self.scope
        with self.db.session() as s:
            for a in assets:
                row = s.scalars(select(AssetRow).where(AssetRow.scope_key == scope_key,
                                                       AssetRow.address == a.address)).first()
                if row is None:
                    row = AssetRow(scope_key=scope_key, address=a.address, first_seen=a.first_seen, data={})
                    s.add(row)
                    merged = a
                else:
                    old = from_dict(Asset, row.data)
                    merged = Asset(**{**to_dict_shallow(a),
                                      "hostnames": _merge_list(old.hostnames, a.hostnames),
                                      "sources": _merge_list(old.sources, a.sources),
                                      "first_seen": min(old.first_seen, a.first_seen),
                                      "mac": a.mac or old.mac, "os": a.os or old.os})
                row.up, row.criticality, row.last_seen = merged.up, merged.criticality.value, merged.last_seen
                row.first_seen, row.last_scan_id, row.data = merged.first_seen, scan_id, to_dict(merged)

    def assets_of_scan(self, scan_id: str) -> list[Asset]:
        with self.db.session() as s:
            rows = s.scalars(select(AssetRow).where(AssetRow.last_scan_id == scan_id).order_by(AssetRow.id)).all()
            return [from_dict(Asset, r.data) for r in rows]

    def services_of_scan(self, scan_id: str) -> list[Service]:
        with self.db.session() as s:
            rows = s.scalars(select(ServiceRow).where(ServiceRow.last_scan_id == scan_id)
                             .order_by(ServiceRow.address, ServiceRow.port)).all()
            return [from_dict(Service, r.data) for r in rows]

    def findings_of_scan(self, scan_id: str) -> list[Finding]:
        with self.db.session() as s:
            rows = s.scalars(select(FindingRow).where(FindingRow.scan_id == scan_id).order_by(FindingRow.id)).all()
            return [Finding.from_dict(r.data) for r in rows]

    def assets(self, scope_key: str | None = None) -> list[Asset]:
        scope_key = scope_key or self.scope
        with self.db.session() as s:
            rows = s.scalars(select(AssetRow).where(AssetRow.scope_key == scope_key).order_by(AssetRow.id)).all()
            return [from_dict(Asset, r.data) for r in rows]

    def upsert_services(self, services: list[Service], *, scope_key: str | None = None,
                        scan_id: str | None = None) -> None:
        scope_key = scope_key or self.scope
        now = time.time()
        with self.db.session() as s:
            for svc in services:
                row = s.scalars(select(ServiceRow).where(
                    ServiceRow.scope_key == scope_key, ServiceRow.address == svc.address,
                    ServiceRow.port == svc.port, ServiceRow.protocol == svc.protocol)).first()
                if row is None:
                    row = ServiceRow(scope_key=scope_key, address=svc.address, port=svc.port,
                                     protocol=svc.protocol, data={})
                    s.add(row)
                    merged = svc
                else:
                    old = from_dict(Service, row.data)
                    merged = Service(**{**to_dict_shallow(svc), "cpe": _merge_list(old.cpe, svc.cpe),
                                        "product": svc.product or old.product,
                                        "version": svc.version or old.version,
                                        "name": svc.name or old.name, "banner": svc.banner or old.banner})
                row.name, row.seen_at, row.last_scan_id, row.data = merged.name, now, scan_id, to_dict(merged)

    def services(self, scope_key: str | None = None, *, address: str | None = None) -> list[Service]:
        scope_key = scope_key or self.scope
        with self.db.session() as s:
            q = select(ServiceRow).where(ServiceRow.scope_key == scope_key)
            if address:
                q = q.where(ServiceRow.address == address)
            rows = s.scalars(q.order_by(ServiceRow.address, ServiceRow.port)).all()
            return [from_dict(Service, r.data) for r in rows]

    # ── findings ───────────────────────────────────────────────────────────
    def add_raw_findings(self, scan_id: str, raws: list[RawFinding]) -> list[int]:
        with self.db.session() as s:
            rows = [RawFindingRow(scan_id=scan_id, scanner=r.scanner, rule_id=r.rule_id[:200], address=r.address,
                                  port=r.port, observed_at=r.observed_at, data=to_dict(r)) for r in raws]
            s.add_all(rows)
            s.flush()
            return [r.id for r in rows]

    def raw_findings(self, scan_id: str) -> list[tuple[int, RawFinding]]:
        with self.db.session() as s:
            rows = s.scalars(select(RawFindingRow).where(RawFindingRow.scan_id == scan_id)
                             .order_by(RawFindingRow.id)).all()
            return [(r.id, from_dict(RawFinding, r.data)) for r in rows]

    def save_finding(self, f: Finding, *, scope_key: str | None = None, scan_id: str | None = None,
                     raw_ids: list[int] | None = None) -> None:
        scope_key = scope_key or self.scope
        now = time.time()
        with self.db.session() as s:
            row = s.get(FindingRow, (scope_key, f.id)) or FindingRow(id=f.id, scope_key=scope_key, created_at=now)
            row.scan_id = scan_id or row.scan_id
            row.fingerprint, row.title, row.address = f.fingerprint, f.title[:300], f.target.host
            row.status, row.severity, row.cvss = f.status.value, f.severity.rating.value, f.severity.cvss_score
            row.risk_score = f.risk.get("score") if f.risk else None
            row.remediation_status, row.updated_at, row.data = f.remediation_status.value, now, f.to_dict()
            s.add(row)
            s.flush()
            for rid in raw_ids or []:
                if s.get(FindingSourceRow, (scope_key, f.id, rid)) is None:
                    raw = s.get(RawFindingRow, rid)
                    s.add(FindingSourceRow(scope_key=scope_key, finding_id=f.id, raw_finding_id=rid,
                                           scanner=raw.scanner if raw else ""))

    def findings(self, scope_key: str | None = None, *, status: Status | None = None,
                 fingerprint: str | None = None) -> list[Finding]:
        scope_key = scope_key or self.scope
        with self.db.session() as s:
            q = select(FindingRow).where(FindingRow.scope_key == scope_key)
            if status is not None:
                q = q.where(FindingRow.status == status.value)
            if fingerprint:
                q = q.where(FindingRow.fingerprint == fingerprint)
            rows = s.scalars(q.order_by(FindingRow.cvss.desc(), FindingRow.id)).all()
            return [Finding.from_dict(r.data) for r in rows]

    def finding_sources(self, finding_id: str, *, scope_key: str | None = None) -> list[tuple[int, str]]:
        scope_key = scope_key or self.scope
        with self.db.session() as s:
            rows = s.scalars(select(FindingSourceRow).where(FindingSourceRow.scope_key == scope_key,
                                                            FindingSourceRow.finding_id == finding_id)).all()
            return [(r.raw_finding_id, r.scanner) for r in rows]

    # ── evidence ───────────────────────────────────────────────────────────
    def add_evidence(self, rec: EvidenceRecord, *, scan_id: str | None = None, scope_key: str | None = None) -> None:
        with self.db.session() as s:
            if s.get(EvidenceRow, rec.id) is None:
                s.add(EvidenceRow(id=rec.id, scope_key=scope_key or self.scope, scan_id=scan_id,
                                  finding_id=rec.finding_id or None,
                                  sha256=rec.sha256, kind=rec.kind, created_at=rec.created_at, data=to_dict(rec)))

    def evidence(self, *, finding_id: str | None = None, scan_id: str | None = None,
                 scope_key: str | None = None) -> list[EvidenceRecord]:
        """Evidence records; a store made for one scope only returns that scope's."""
        scope_key = scope_key or self.scope_key
        with self.db.session() as s:
            q = select(EvidenceRow)
            if scope_key:
                q = q.where(EvidenceRow.scope_key == scope_key)
            if finding_id:
                q = q.where(EvidenceRow.finding_id == finding_id)
            if scan_id:
                q = q.where(EvidenceRow.scan_id == scan_id)
            return [from_dict(EvidenceRecord, r.data) for r in s.scalars(q.order_by(EvidenceRow.created_at)).all()]


def to_dict_shallow(obj) -> dict:
    """Field values as they are (no enum/dataclass conversion) for re-building."""
    from dataclasses import fields
    return {f.name: getattr(obj, f.name) for f in fields(obj)}


class DbSink:
    """The pipeline's StageSink backed by the database."""

    def __init__(self, store: Store):
        self.store = store

    def stage_changed(self, scan: Scan, run: StageRun) -> None:
        self.store.save_stage_run(scan, run)

    def save(self, scan: Scan, stage: str, items: list[Any]) -> None:
        self.store.save_output(scan, stage, items)
