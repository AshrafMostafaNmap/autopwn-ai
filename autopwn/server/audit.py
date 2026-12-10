"""Central audit trail (T6.9): one hash chain in the server database.

Each entry: seq, time, actor and actor type (user | rule | model | system),
lab, session, IP, action, result and details. Each entry's hash covers the
previous one, so editing or deleting any row breaks `verify()`. Appends are
serialized (a process lock, plus a PostgreSQL advisory lock across server
processes), so the chain never forks.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import threading
import time

from sqlalchemy import func, select, text

from ..db import Database
from ..db.tables import AuditRow

GENESIS = "0" * 64
ACTOR_TYPES = ("user", "rule", "model", "system")
_LOCK_KEY = 0x4155544F            # "AUTO"


def _payload(seq, ts, actor, actor_type, lab_id, session_id, ip, action, data) -> str:
    return json.dumps({"seq": seq, "ts": ts, "actor": actor, "actor_type": actor_type, "lab_id": lab_id,
                       "session_id": session_id, "ip": ip, "action": action, "data": data},
                      sort_keys=True, default=str, ensure_ascii=False)


def _digest(prev: str, payload: str) -> str:
    return hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()


def _entry(r: AuditRow) -> dict:
    return {"seq": r.seq, "ts": r.ts, "actor": r.actor, "actor_type": r.actor_type, "lab_id": r.lab_id,
            "session_id": r.session_id, "ip": r.ip, "action": r.action, "result": (r.data or {}).get("result", ""),
            "data": dict(r.data or {}), "prev": r.prev, "hash": r.hash}


class CentralAudit:
    def __init__(self, db: Database, *, clock=time.time):
        self.db, self.clock = db, clock
        self._lock = threading.Lock()
        self.listeners: list = []                 # live events (T6.10)

    def record(self, action: str, *, actor: str, actor_type: str = "user", lab_id: str | None = None,
               session_id: str | None = None, ip: str | None = None, result: str = "ok", **data) -> dict:
        if actor_type not in ACTOR_TYPES:
            raise ValueError(f"actor_type must be one of {ACTOR_TYPES}")
        data = {"result": result, **data}
        with self._lock, self.db.session() as s:
            if self.db.engine.dialect.name == "postgresql":
                s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
            last = s.scalars(select(AuditRow).order_by(AuditRow.seq.desc()).limit(1)).first()
            seq, prev = (last.seq + 1, last.hash) if last else (0, GENESIS)
            ts = round(self.clock(), 3)
            payload = _payload(seq, ts, actor[:120], actor_type, lab_id, session_id, ip, action[:64], data)
            row = AuditRow(seq=seq, ts=ts, actor=actor[:120], actor_type=actor_type, lab_id=lab_id,
                           session_id=session_id, ip=ip, action=action[:64], data=data, prev=prev,
                           hash=_digest(prev, payload))
            s.add(row)
            s.flush()
            entry = _entry(row)
        for fn in self.listeners:
            fn(entry)
        return entry

    def verify(self) -> dict:
        """Recompute the whole chain: {"ok", "entries", "broken_at"}."""
        prev, n = GENESIS, 0
        with self.db.session() as s:
            for r in s.scalars(select(AuditRow).order_by(AuditRow.seq).execution_options(yield_per=1000)):
                payload = _payload(r.seq, r.ts, r.actor, r.actor_type, r.lab_id, r.session_id, r.ip, r.action,
                                   dict(r.data or {}))
                if r.seq != n or r.prev != prev or r.hash != _digest(prev, payload):
                    return {"ok": False, "entries": n, "broken_at": r.seq}
                prev, n = r.hash, n + 1
        return {"ok": True, "entries": n, "broken_at": None}

    def entries(self, *, lab_id: str | None = None, actor: str | None = None, action: str | None = None,
                since: float | None = None, limit: int = 500, lab_ids: set[str] | None = None) -> list[dict]:
        """Newest first; `lab_ids` limits to those labs (None = every entry)."""
        with self.db.session() as s:
            q = select(AuditRow).order_by(AuditRow.seq.desc())
            if lab_id is not None:
                q = q.where(AuditRow.lab_id == lab_id)
            if lab_ids is not None:
                q = q.where(AuditRow.lab_id.in_(sorted(lab_ids)))
            if actor is not None:
                q = q.where(AuditRow.actor == actor)
            if action is not None:
                q = q.where(AuditRow.action.like(action.replace("*", "%")))
            if since is not None:
                q = q.where(AuditRow.ts >= since)
            return [_entry(r) for r in s.scalars(q.limit(max(1, min(limit, 10_000))))]

    def count(self) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count()).select_from(AuditRow)) or 0

    def export(self, *, lab_id: str | None = None, fmt: str = "jsonl") -> str:
        """The trail, oldest first, with hashes, so it can be verified offline."""
        rows = list(reversed(self.entries(lab_id=lab_id, limit=10_000_000)))
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["seq", "ts", "actor", "actor_type", "lab_id", "session_id", "ip", "action", "result", "data",
                        "prev", "hash"])
            for e in rows:
                w.writerow([e["seq"], e["ts"], e["actor"], e["actor_type"], e["lab_id"] or "", e["session_id"] or "",
                            e["ip"] or "", e["action"], e["result"], json.dumps(e["data"], ensure_ascii=False),
                            e["prev"], e["hash"]])
            return buf.getvalue()
        return "".join(json.dumps(e, ensure_ascii=False, default=str) + "\n" for e in rows)


def verify_export(jsonl: str) -> bool:
    """Check an exported full trail (JSON lines) without the server."""
    prev = GENESIS
    for n, line in enumerate(x for x in jsonl.splitlines() if x.strip()):
        e = json.loads(line)
        payload = _payload(e["seq"], e["ts"], e["actor"], e["actor_type"], e["lab_id"], e["session_id"], e["ip"],
                           e["action"], e["data"])
        if e["seq"] != n or e["prev"] != prev or e["hash"] != _digest(prev, payload):
            return False
        prev = e["hash"]
    return True
