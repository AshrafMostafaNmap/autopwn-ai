"""Live events (T6.10): per-lab sequence numbers, stored for resync, pushed
to WebSocket subscribers through Redis pub/sub (or in process).

Every event is written to the `events` table first with the next sequence
number for its lab (gap-free: serialized like the audit chain), then
published. A client that reconnects sends the last sequence number it saw
and gets everything after it before live events resume, with no gap and no
duplicate.

Channel "_server" carries what is not tied to one lab (e.g. supervisor
sign-in alerts); only admins may subscribe to it.

Who sees an event (its `audience`): "staff" — the lab's staff only (the
default: activity, alerts); "user" — staff and one student (`user_id`: their
scans, findings, approvals, workspace); "lab" — everyone in the lab. An
event about a scan (`scan=` in its data) goes to that scan's owner. Readers
pass `viewer`: None for staff, the student's user id otherwise; a student's
stream simply skips what is not theirs (sequence numbers then have gaps).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time

from sqlalchemy import select, text

from ..db import Database
from ..db.tables import EventRow, ScanRow

SERVER = "_server"
CHANNEL = "autopwn:events:"
MAX_BACKLOG = 5000
AUDIENCES = ("staff", "user", "lab")


def _event(r: EventRow) -> dict:
    return {"lab_id": r.lab_id, "seq": r.seq, "ts": r.ts, "kind": r.kind, "data": dict(r.data or {}),
            "audience": r.audience or "staff", "user_id": r.user_id}


def visible(ev: dict, viewer: str | None) -> bool:
    """May `viewer` (None = the lab's staff, else a student's user id) see `ev`?"""
    if viewer is None:
        return True
    audience = ev.get("audience") or "staff"
    return audience == "lab" or (audience == "user" and ev.get("user_id") == viewer)


class EventBus:
    def __init__(self, db: Database, *, redis=None, redis_url: str = "", clock=time.time):
        self.db, self.redis, self.redis_url, self.clock = db, redis, redis_url, clock
        self._lock = threading.Lock()
        self._local: dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]]] = {}

    # ── publish ────────────────────────────────────────────────────────
    def publish(self, lab_id: str | None, kind: str, /, *, audience: str | None = None, to_user: str | None = None,
                **data) -> dict:
        """Store and push one event. `audience` / `to_user` say who sees it
        (see the module doc); left out, a scan's event goes to the scan's
        owner and anything else to staff only."""
        lab = lab_id or SERVER
        if audience is None:
            audience, to_user = ("user", to_user) if to_user else ("staff", None)
        if audience not in AUDIENCES:
            raise ValueError(f"audience is one of {AUDIENCES}")
        with self._lock, self.db.session() as s:
            if audience == "staff" and to_user is None and isinstance(data.get("scan"), str):
                owner = s.scalar(select(ScanRow.owner_id).where(ScanRow.id == data["scan"]))
                if owner:
                    audience, to_user = "user", owner
            if self.db.engine.dialect.name == "postgresql":
                key = int(hashlib.sha256(lab.encode()).hexdigest()[:15], 16)
                s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})
            last = s.scalar(select(EventRow.seq).where(EventRow.lab_id == lab).order_by(EventRow.seq.desc()).limit(1))
            row = EventRow(lab_id=lab, seq=(last or 0) + 1, ts=round(self.clock(), 3), kind=kind[:64],
                           data=json.loads(json.dumps(data, default=str)), audience=audience,
                           user_id=to_user if audience == "user" else None)
            s.add(row)
            s.flush()
            ev = _event(row)
        if self.redis is not None:
            self.redis.publish(CHANNEL + lab, json.dumps(ev))
        else:
            self._deliver(lab, ev)
        return ev

    def _deliver(self, lab: str, ev: dict) -> None:
        for loop, q in list(self._local.get(lab, ())):
            loop.call_soon_threadsafe(q.put_nowait, ev)

    # ── read ───────────────────────────────────────────────────────────
    def _rows(self, lab_id: str | None, seq: int, limit: int) -> list[dict]:
        with self.db.session() as s:
            q = (select(EventRow).where(EventRow.lab_id == (lab_id or SERVER), EventRow.seq > seq)
                 .order_by(EventRow.seq).limit(limit))
            return [_event(r) for r in s.scalars(q)]

    def since(self, lab_id: str | None, seq: int = 0, *, limit: int = MAX_BACKLOG,
              viewer: str | None = None) -> list[dict]:
        """Events after `seq` that `viewer` may see (None = staff: all)."""
        return [ev for ev in self._rows(lab_id, seq, limit) if visible(ev, viewer)]

    def last_seq(self, lab_id: str | None) -> int:
        with self.db.session() as s:
            return s.scalar(select(EventRow.seq).where(EventRow.lab_id == (lab_id or SERVER))
                            .order_by(EventRow.seq.desc()).limit(1)) or 0

    # ── subscribe (async, for WebSockets) ──────────────────────────────
    async def subscribe(self, lab_id: str | None, since: int = 0, *, viewer: str | None = None):
        """Yield the backlog after `since`, then live events, in order and
        without duplicates, keeping only what `viewer` may see. Subscribes
        before reading the backlog, so nothing published in between is lost."""
        lab = lab_id or SERVER
        queue: asyncio.Queue = asyncio.Queue()
        pump = None
        if self.redis_url:
            ready = asyncio.Event()
            pump = asyncio.create_task(self._redis_pump(lab, queue, ready))
            await asyncio.wait_for(ready.wait(), timeout=10)      # subscribed before the backlog is read
        else:
            entry = (asyncio.get_running_loop(), queue)
            self._local.setdefault(lab, set()).add(entry)
        try:
            last = since
            backlog = await asyncio.to_thread(self._rows, lab, since, MAX_BACKLOG)
            for ev in backlog:
                last = ev["seq"]
                if visible(ev, viewer):
                    yield ev
            if len(backlog) >= MAX_BACKLOG:
                yield {"lab_id": lab, "seq": last, "kind": "resync.truncated", "data": {}}
            while True:
                ev = await queue.get()
                if ev["seq"] <= last:
                    continue
                if ev["seq"] > last + 1:           # a gap (e.g. pub/sub hiccup): fill it from the table
                    for missed in await asyncio.to_thread(self._rows, lab, last, ev["seq"] - last - 1):
                        last = missed["seq"]
                        if visible(missed, viewer):
                            yield missed
                last = ev["seq"]
                if visible(ev, viewer):
                    yield ev
        finally:
            if pump is not None:
                pump.cancel()
            else:
                self._local.get(lab, set()).discard(entry)

    async def _redis_pump(self, lab: str, queue: asyncio.Queue, ready: asyncio.Event) -> None:
        import redis.asyncio as aioredis
        client = aioredis.Redis.from_url(self.redis_url)
        pubsub = client.pubsub()
        await pubsub.subscribe(CHANNEL + lab)
        ready.set()
        try:
            async for msg in pubsub.listen():
                if msg.get("type") == "message":
                    queue.put_nowait(json.loads(msg["data"]))
        finally:
            await pubsub.aclose()
            await client.aclose()
