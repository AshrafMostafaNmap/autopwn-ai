"""Supervisor alerts: lockouts, repeated scope violations, budgets running out."""
from __future__ import annotations

import time
from collections.abc import Callable

from sqlalchemy import select

from ..db import Database
from ..db.tables import AlertRow


class Alerts:
    def __init__(self, db: Database):
        self.db = db
        self.listeners: list[Callable[[dict], None]] = []       # live events (T6.10) subscribe here

    def raise_(self, kind: str, message: str, *, lab_id: str | None = None, **data) -> dict:
        with self.db.session() as s:
            row = AlertRow(lab_id=lab_id, ts=time.time(), kind=kind, message=message, acknowledged=False, data=data)
            s.add(row)
            s.flush()
            out = _alert(row)
        for fn in self.listeners:
            fn(out)
        return out

    def list(self, *, lab_id: str | None = None, open_only: bool = True) -> list[dict]:
        with self.db.session() as s:
            q = select(AlertRow).order_by(AlertRow.id.desc())
            if lab_id is not None:
                q = q.where(AlertRow.lab_id == lab_id)
            if open_only:
                q = q.where(AlertRow.acknowledged.is_(False))
            return [_alert(r) for r in s.scalars(q.limit(500))]

    def get(self, alert_id: int) -> dict | None:
        with self.db.session() as s:
            row = s.get(AlertRow, alert_id)
            return _alert(row) if row else None

    def acknowledge(self, alert_id: int) -> bool:
        with self.db.session() as s:
            row = s.get(AlertRow, alert_id)
            if row is None:
                return False
            row.acknowledged = True
            return True


def _alert(r: AlertRow) -> dict:
    return {"id": r.id, "lab_id": r.lab_id, "ts": r.ts, "kind": r.kind, "message": r.message,
            "acknowledged": r.acknowledged, "data": dict(r.data or {})}
