"""The offline vulnerability database: NVD CVEs with their vulnerable CPE
ranges, CISA's Known Exploited Vulnerabilities and FIRST EPSS scores.

A local SQLite file (data/vulndb.sqlite). Only what matching needs is kept:
one row per vulnerable CPE match (vendor, product, exact version or range) and
the CVE's score, vector, CWE and summary. The SHA-256 of every imported
snapshot is recorded, so evidence can say which data produced a match.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ..models import sha256_bytes
from . import cpe as cpelib

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
    id TEXT PRIMARY KEY, published TEXT, modified TEXT, cvss REAL, vector TEXT, severity TEXT,
    cwe TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS cpe_match (
    cve TEXT NOT NULL, part TEXT, vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT,
    start_incl TEXT, start_excl TEXT, end_incl TEXT, end_excl TEXT, criteria TEXT);
CREATE INDEX IF NOT EXISTS ix_cpe_match_vp ON cpe_match(vendor, product);
CREATE INDEX IF NOT EXISTS ix_cpe_match_cve ON cpe_match(cve);
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, date_added TEXT, ransomware TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL, percentile REAL);
CREATE TABLE IF NOT EXISTS snapshot (
    source TEXT PRIMARY KEY, sha256 TEXT, records INTEGER, fetched_at REAL, origin TEXT);
"""


@dataclass
class CveInfo:
    id: str
    cvss: float | None
    vector: str
    severity: str
    cwe: str
    summary: str
    kev: bool = False
    kev_added: str = ""
    ransomware: str = ""
    epss: float | None = None
    epss_percentile: float | None = None


@dataclass
class MatchRow:
    cve: str
    vendor: str
    product: str
    version: str
    start_incl: str
    start_excl: str
    end_incl: str
    end_excl: str
    criteria: str


def _score(metrics: dict) -> tuple[float | None, str, str]:
    """Best available CVSS: v3.1, then v3.0, then v2 (NVD's primary entry first)."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        if entries:
            data = entries[0].get("cvssData", {})
            sev = data.get("baseSeverity") or entries[0].get("baseSeverity", "")
            return data.get("baseScore"), data.get("vectorString", ""), str(sev).lower()
    return None, "", ""


class VulnDB:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._lock = threading.RLock()

    def close(self) -> None:
        self._conn.close()

    # ── import ─────────────────────────────────────────────────────────────
    def import_nvd(self, raw: bytes, *, origin: str = "nvd") -> int:
        """One NVD JSON 2.0 feed file (gzip or plain). Re-importing a CVE
        replaces its rows (the "modified" feed updates the yearly ones)."""
        doc = json.loads(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)
        cves, matches = [], []
        for item in doc.get("vulnerabilities", []):
            c = item.get("cve", {})
            cid = c.get("id")
            if not cid or c.get("vulnStatus") == "Rejected":
                continue
            score, vector, sev = _score(c.get("metrics", {}))
            cwe = next((d.get("value", "") for w in c.get("weaknesses", []) for d in w.get("description", [])
                        if d.get("value", "").startswith("CWE-")), "")
            summary = next((d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            cves.append((cid, c.get("published", ""), c.get("lastModified", ""), score, vector, sev, cwe,
                         summary[:2000]))
            for conf in c.get("configurations", []):
                for node in conf.get("nodes", []):
                    if node.get("negate"):
                        continue
                    for m in node.get("cpeMatch", []):
                        if not m.get("vulnerable"):
                            continue
                        p = cpelib.parse(m.get("criteria", ""))
                        if p is None:
                            continue
                        matches.append((cid, p.part, p.vendor, p.product, p.full_version,
                                        m.get("versionStartIncluding", ""), m.get("versionStartExcluding", ""),
                                        m.get("versionEndIncluding", ""), m.get("versionEndExcluding", ""),
                                        m.get("criteria", "")))
        with self._lock, self._conn:
            ids = [(c[0],) for c in cves]
            self._conn.executemany("DELETE FROM cpe_match WHERE cve = ?", ids)
            self._conn.executemany("INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?,?,?,?)", cves)
            self._conn.executemany("INSERT INTO cpe_match VALUES (?,?,?,?,?,?,?,?,?,?)", matches)
            self._snapshot(origin, raw, len(cves))
        return len(cves)

    def import_kev(self, raw: bytes, *, origin: str = "kev") -> int:
        doc = json.loads(raw)
        rows = [(v["cveID"], v.get("dateAdded", ""), v.get("knownRansomwareCampaignUse", ""),
                 v.get("vulnerabilityName", "")) for v in doc.get("vulnerabilities", []) if v.get("cveID")]
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM kev")
            self._conn.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)", rows)
            self._snapshot(origin, raw, len(rows))
        return len(rows)

    def import_epss(self, raw: bytes, *, origin: str = "epss") -> int:
        text = (gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw).decode("utf-8")
        lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
        rows = [(r["cve"], float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(io.StringIO("\n".join(lines)))
                if r.get("cve")]
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM epss")
            self._conn.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
            self._snapshot(origin, raw, len(rows))
        return len(rows)

    def _snapshot(self, source: str, raw: bytes, records: int) -> None:
        self._conn.execute("INSERT OR REPLACE INTO snapshot VALUES (?,?,?,?,?)",
                           (source, sha256_bytes(raw), records, time.time(), source))

    # ── queries ────────────────────────────────────────────────────────────
    def candidates(self, keys: Iterable[str]) -> list[MatchRow]:
        """Vulnerable CPE match rows for any of the vendor:product keys."""
        out = []
        with self._lock:
            for k in dict.fromkeys(keys):
                vendor, _, product = k.partition(":")
                cur = self._conn.execute(
                    "SELECT cve, vendor, product, version, start_incl, start_excl, end_incl, end_excl, criteria "
                    "FROM cpe_match WHERE vendor = ? AND product = ?", (vendor, product))
                out += [MatchRow(*r) for r in cur.fetchall()]
        return out

    def info(self, cve_id: str) -> CveInfo | None:
        with self._lock:
            row = self._conn.execute("SELECT id, cvss, vector, severity, cwe, summary FROM cve WHERE id = ?",
                                     (cve_id,)).fetchone()
            if row is None:
                return None
            info = CveInfo(*row)
            kev = self._conn.execute("SELECT date_added, ransomware FROM kev WHERE cve = ?", (cve_id,)).fetchone()
            if kev:
                info.kev, info.kev_added, info.ransomware = True, kev[0], kev[1]
            ep = self._conn.execute("SELECT score, percentile FROM epss WHERE cve = ?", (cve_id,)).fetchone()
            if ep:
                info.epss, info.epss_percentile = ep
        return info

    def status(self) -> dict:
        with self._lock:
            counts = {t: self._conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]  # noqa: S608 (fixed names)
                      for t in ("cve", "cpe_match", "kev", "epss")}
            snaps = {r[0]: {"sha256": r[1], "records": r[2], "fetched_at": r[3]}
                     for r in self._conn.execute("SELECT source, sha256, records, fetched_at FROM snapshot")}
        return {"path": str(self.path), **counts, "snapshots": snaps}

    @property
    def empty(self) -> bool:
        with self._lock:
            return self._conn.execute("SELECT 1 FROM cve LIMIT 1").fetchone() is None
