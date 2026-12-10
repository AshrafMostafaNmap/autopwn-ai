"""The indicator store (TI.1): data/intel.sqlite.

One row per (kind, value, source, lab): the same indicator from two feeds is
two rows, so a match can name every source. Public feeds drop private and
reserved addresses (a "bogon" list would otherwise flag the lab itself); a
lab's custom feed may list them. The allowlist (Tranco top sites, CDN/cloud
ranges, the supervisor's additions) suppresses matches last.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path

from ..models import sha256_bytes
from .indicators import DEFAULT_TTL_DAYS, Category, Indicator, Kind, is_public_ip, normalize

_SCHEMA = """
CREATE TABLE IF NOT EXISTS indicator (
    kind TEXT NOT NULL, value TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL,
    confidence INTEGER, family TEXT, first_seen REAL, last_seen REAL, expires REAL, tlp TEXT,
    reference TEXT, lab TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, value, source, lab));
CREATE INDEX IF NOT EXISTS ix_indicator_value ON indicator(value);
CREATE TABLE IF NOT EXISTS allow (value TEXT PRIMARY KEY, source TEXT);
CREATE TABLE IF NOT EXISTS snapshot (source TEXT PRIMARY KEY, sha256 TEXT, records INTEGER, fetched_at REAL,
                                     license TEXT, error TEXT);
"""


class IntelStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._lock = threading.RLock()
        self.version = 0                         # bumped on every change: matchers reload

    def close(self) -> None:
        self._conn.close()

    def add(self, indicators: Iterable[Indicator], *, source: str, allow_private: bool = False,
            replace: bool = True, raw: bytes | None = None, license: str = "") -> int:
        """Import one feed's indicators. With `replace`, the source's earlier
        rows (for the same lab) are dropped first, so removed entries vanish."""
        now = time.time()
        rows, labs = [], set()
        for ind in indicators:
            norm = normalize(ind.value, ind.kind if ind.kind in (Kind.SHA256, Kind.JA3, Kind.CERT_SHA1) else None)
            if norm is None:
                continue
            kind, value = norm
            if kind in (Kind.IP, Kind.CIDR) and not allow_private and not is_public_ip(value):
                continue
            ttl = DEFAULT_TTL_DAYS.get(ind.category, 90) * 86400
            expires = ind.expires or (ind.last_seen or now) + ttl
            labs.add(ind.lab)
            rows.append((kind.value, value, ind.category.value, source, int(ind.confidence), ind.family,
                         ind.first_seen, ind.last_seen, expires, ind.tlp, ind.reference[:500], ind.lab))
        with self._lock, self._conn:
            if replace:
                for lab in labs or {""}:
                    self._conn.execute("DELETE FROM indicator WHERE source = ? AND lab = ?", (source, lab))
            self._conn.executemany("INSERT OR REPLACE INTO indicator VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            self._conn.execute("INSERT OR REPLACE INTO snapshot VALUES (?,?,?,?,?,?)",
                               (source, sha256_bytes(raw) if raw is not None else "", len(rows), now, license, ""))
            self.version += 1
        return len(rows)

    def record_error(self, source: str, error: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("INSERT INTO snapshot(source, error, fetched_at) VALUES (?,?,?) "
                               "ON CONFLICT(source) DO UPDATE SET error = excluded.error", (source, error[:300], time.time()))

    def set_allowlist(self, values: Iterable[str], *, source: str) -> int:
        rows = []
        for v in values:
            norm = normalize(v)
            if norm is not None:
                rows.append((norm[1], source))
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM allow WHERE source = ?", (source,))
            self._conn.executemany("INSERT OR REPLACE INTO allow VALUES (?,?)", rows)
            self.version += 1
        return len(rows)

    def indicators(self, *, lab: str = "") -> list[Indicator]:
        """Global indicators plus the lab's own."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM indicator WHERE lab = '' OR lab = ?", (lab,)).fetchall()
        return [Indicator(value=r[1], kind=Kind(r[0]), category=Category(r[2]), source=r[3], confidence=r[4] or 0,
                          family=r[5] or "", first_seen=r[6] or 0, last_seen=r[7] or 0, expires=r[8] or 0,
                          tlp=r[9] or "clear", reference=r[10] or "", lab=r[11] or "") for r in rows]

    def allowlist(self) -> set[str]:
        with self._lock:
            return {r[0] for r in self._conn.execute("SELECT value FROM allow")}

    def snapshots(self) -> dict[str, dict]:
        with self._lock:
            return {r[0]: {"sha256": r[1], "records": r[2], "fetched_at": r[3], "license": r[4], "error": r[5]}
                    for r in self._conn.execute("SELECT * FROM snapshot")}

    def status(self) -> dict:
        with self._lock:
            by_kind = dict(self._conn.execute("SELECT kind, COUNT(*) FROM indicator GROUP BY kind").fetchall())
            allow = self._conn.execute("SELECT COUNT(*) FROM allow").fetchone()[0]
        return {"path": str(self.path), "indicators": by_kind, "allowlisted": allow, "feeds": self.snapshots()}
