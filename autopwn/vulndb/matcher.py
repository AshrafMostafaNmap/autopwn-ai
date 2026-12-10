"""Stage 4b — CVE matching: service CPE + version against the offline NVD copy.

A match is DETECTED, never confirmed by itself: Linux distributions often
backport fixes without changing the version number, so the confidence is low
and the finding says so. Known-exploited (KEV) CVEs and high EPSS scores are
flagged for Stage 7, and the noisiest products are capped to the most
important CVEs per service (KEV first, then EPSS, then CVSS).
"""
from __future__ import annotations

from ..models import RawFinding, Service
from . import cpe as cpelib
from .store import VulnDB
from .version import compare, in_range

MAX_PER_SERVICE = 25
BACKPORT_NOTE = ("Matched on the reported version only: distributions often backport fixes without changing "
                 "the version, so this stays DETECTED until a safe check confirms it.")


def service_cpes(svc: Service) -> list[cpelib.Cpe]:
    """Application CPEs of a service, with the version filled in from the
    fingerprint when nmap's CPE has none."""
    out = []
    for name in svc.cpe:
        c = cpelib.parse(name)
        if c is None or c.part != "a":
            continue
        if not c.full_version and svc.version:
            c = cpelib.Cpe(c.part, c.vendor, c.product, svc.version.split()[0])
        if c.full_version:
            out.append(c)
    return out


def affected(version: str, row) -> bool:
    if row.start_incl or row.start_excl or row.end_incl or row.end_excl:
        return in_range(version, start_incl=row.start_incl, start_excl=row.start_excl,
                        end_incl=row.end_incl, end_excl=row.end_excl)
    if row.version in cpelib.ANY:
        return False            # "every version" entries are too broad to report from a version alone
    return compare(version, row.version) == 0


class CveMatcher:
    name = "cve-matcher"

    def __init__(self, db: VulnDB | None = None, *, path=None, max_per_service: int = MAX_PER_SERVICE):
        self._db, self._path, self.max_per_service = db, path, max_per_service

    @property
    def db(self) -> VulnDB:
        if self._db is None:
            from ..core.settings import data_dir
            self._db = VulnDB(self._path or data_dir() / "vulndb.sqlite")
        return self._db

    def match(self, services: list[Service], ctx=None) -> list[RawFinding]:
        if self.db.empty:
            raise RuntimeError("no vulnerability data yet — run: autopwnai data update")
        out: list[RawFinding] = []
        for svc in services:
            for c in service_cpes(svc):
                hits: dict[str, str] = {}
                for row in self.db.candidates(c.candidates()):
                    if row.cve not in hits and affected(c.full_version, row):
                        hits[row.cve] = row.criteria
                infos = [i for cid in hits if (i := self.db.info(cid)) is not None]
                infos.sort(key=lambda i: (i.kev, i.epss or 0.0, i.cvss or 0.0), reverse=True)
                for i in infos[:self.max_per_service]:
                    out.append(self._finding(svc, c, i, hits[i.id], len(infos)))
        return out

    def _finding(self, svc: Service, c: cpelib.Cpe, i, criteria: str, total: int) -> RawFinding:
        label = f"{svc.product or c.product} {c.full_version}".strip()
        return RawFinding(
            scanner=self.name, rule_id=i.id, title=f"{label}: {i.id}", address=svc.address, port=svc.port,
            protocol=svc.protocol, severity=i.severity, cvss=i.cvss, cvss_vector=i.vector, cve=[i.id], cwe=i.cwe,
            cpe=f"cpe:/a:{c.vendor}:{c.product}:{c.full_version}", confidence=0.4,
            description=f"{i.summary[:600]} {BACKPORT_NOTE}".strip(),
            remediation=f"Update {label} to a version that fixes {i.id}, or confirm the vendor backported the fix.",
            references=[f"https://nvd.nist.gov/vuln/detail/{i.id}"],
            data={"kev": i.kev, "kev_added": i.kev_added, "ransomware": i.ransomware, "epss": i.epss,
                  "epss_percentile": i.epss_percentile, "matched": criteria, "matches_for_service": total})
