"""Findings pipeline: dedup, CVSS from the class table, then validation:
DETECTED → CONFIRMED / UNCONFIRMED / INCONCLUSIVE. Only confirmed findings are
reportable.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from ..core.findings import Evidence, Finding, Severity, SeverityInfo, Status, Target
from .model import Candidate, VerifyResult
from .signatures import VULN_CLASSES


def _finding_id(candidate: Candidate) -> str:
    base = candidate.dedup_key()[:4]          # ids stay stable for findings without a key
    raw = "|".join(str(x) for x in base) + (f"|{candidate.key}" if candidate.key else "")
    return "AP-" + hashlib.sha1(raw.encode()).hexdigest()[:8].upper()


def make_finding(candidate: Candidate) -> Finding:
    """Build a DETECTED finding from a candidate, scored off the class table."""
    vc = VULN_CLASSES[candidate.class_id]
    score = candidate.cvss if candidate.cvss is not None else vc.cvss_score
    vector = vc.cvss_vector if candidate.cvss is None else ""
    return Finding(
        id=_finding_id(candidate),
        title=candidate.title or vc.title,
        target=Target(host=candidate.host, url=candidate.url or None,
                      param=candidate.param or None),
        severity=SeverityInfo(cvss_score=score, cvss_vector=vector,
                              rating=Severity.from_cvss(score)),
        owasp=vc.owasp, cwe=candidate.cwe or vc.cwe,
        evidence=Evidence(request=candidate.evidence_request,
                          response=candidate.evidence_response,
                          steps=list(candidate.steps)),
        safe_poc=candidate.note,
        detection_guidance=vc.detection_guidance,
        remediation=candidate.remediation or vc.remediation,
        confidence=candidate.confidence,
        status=Status.DETECTED,
        sources=[candidate.source] if candidate.source else [],
        cve=list(candidate.cve),
        port=_port(candidate),
    )


def _port(candidate: Candidate) -> int | None:
    try:
        return int(candidate.vdata["port"]) if candidate.vdata.get("port") else None
    except (TypeError, ValueError):
        return None


@dataclass
class _Item:
    finding: Finding
    candidate: Candidate


class FindingsPipeline:
    """Dedups candidates into findings and runs verification to promote them."""

    def __init__(self, ctx=None, store=None):
        self.ctx = ctx
        self.store = store                          # v2 database (db.Store), when the session has one
        self._items: dict[tuple, _Item] = {}        # dedup_key -> item

    def add(self, candidate: Candidate) -> Finding:
        if candidate.class_id not in VULN_CLASSES:
            raise KeyError(f"unknown vuln class: {candidate.class_id}")
        key = candidate.dedup_key()
        existing = self._items.get(key)
        if existing is not None:
            # keep the higher-confidence evidence; don't duplicate — but remember
            # every detector that reported it
            f, changed = existing.finding, False
            if candidate.confidence > existing.candidate.confidence:
                existing.candidate = candidate
                f.confidence = candidate.confidence
                changed = True
            for attr, new in (("sources", [candidate.source] if candidate.source else []), ("cve", candidate.cve)):
                merged = list(dict.fromkeys([*getattr(f, attr), *new]))
                if merged != getattr(f, attr):
                    setattr(f, attr, merged)
                    changed = True
            if changed:
                self._persist(f)
            return f
        finding = make_finding(candidate)
        self._items[key] = _Item(finding, candidate)
        self._persist(finding)
        return finding

    def add_all(self, candidates: list[Candidate]) -> list[Finding]:
        return [self.add(c) for c in candidates]

    def verify_all(self, verifier) -> list[Finding]:
        """Run the safe verifier over every finding not validated yet (DETECTED,
        or INCONCLUSIVE from an earlier round — the target may answer now).
        UNCONFIRMED findings are not re-run here: that is a retest. Returns the
        findings newly CONFIRMED."""
        confirmed: list[Finding] = []
        for item in self._items.values():
            if item.finding.status not in (Status.DETECTED, Status.INCONCLUSIVE):
                continue
            res: VerifyResult = verifier.verify(item.candidate)
            if self.ctx is not None:
                self.ctx.logger.info("verify", finding=item.finding.id,
                                     cls=item.candidate.class_id, method=res.method,
                                     verified=res.verified, status=res.outcome, note=res.note)
            self._record(item, res)
            if res.verified:
                confirmed.append(item.finding)
        return confirmed

    def _record(self, item: _Item, res: VerifyResult) -> None:
        f = item.finding
        f.status = Status(res.outcome)
        f.validation = {**f.validation, "method": res.method, "outcome": res.outcome, "note": res.note,
                        "at": round(time.time(), 3)}
        if not res.verified:
            self._persist(f)
            return
        f.confidence = max(f.confidence, 0.95)
        if res.request:
            f.evidence.request = res.request
        if res.response:
            f.evidence.response = res.response
        if res.steps:
            f.evidence.steps = list(res.steps)
        f.safe_poc = res.note or f.safe_poc
        self._persist(f)

    def all(self) -> list[Finding]:
        return [i.finding for i in self._items.values()]

    def by_status(self, *statuses: Status) -> list[Finding]:
        return [f for f in self.all() if f.status in statuses]

    def pending(self) -> list[Finding]:
        """Not validated yet: DETECTED, or INCONCLUSIVE (could not be checked)."""
        return self.by_status(Status.DETECTED, Status.INCONCLUSIVE)

    def not_confirmed(self) -> list[Finding]:
        """Everything that will not reach the report."""
        return self.by_status(Status.DETECTED, Status.INCONCLUSIVE, Status.UNCONFIRMED)

    def suspected(self) -> list[Finding]:
        """v1 name: findings that will not reach the report."""
        return self.not_confirmed()

    def reportable(self) -> list[Finding]:
        """Only confirmed findings are reportable (the FP filter), severity-sorted."""
        verified = [f for f in self.all() if f.is_reportable]
        return sorted(verified, key=lambda f: f.severity.cvss_score, reverse=True)

    def restore(self, findings: list[Finding]) -> None:
        """Reload findings saved by an earlier part of this run. Confirmed ones need
        nothing more; the others can only be re-validated by detecting them again."""
        by_title = {vc.title: vc.id for vc in VULN_CLASSES.values()}
        for f in findings:
            class_id = by_title.get(f.title)
            if class_id is None:
                continue
            cand = Candidate(class_id, host=f.target.host, url=f.target.url or "",
                             param=f.target.param or "", confidence=f.confidence,
                             method="manual", note=f.safe_poc)
            self._items[cand.dedup_key()] = _Item(f, cand)

    def adopt(self, findings: list[Finding]) -> int:
        """Take in findings produced elsewhere (the 9-stage pipeline) so the
        session's /findings and reports include them. Returns how many were new;
        known ids are updated in place."""
        new = 0
        for f in findings:
            key = ("pipeline", f.id)
            item = self._items.get(key)
            if item is None:
                self._items[key] = _Item(f, Candidate("template_finding", host=f.target.host,
                                                      url=f.target.url or "", method="manual", key=f.id))
                new += 1
            else:
                item.finding = f
            if self.ctx is not None:
                self.ctx.store.save_finding(self.ctx.run_id, f)
        return new

    def _persist(self, finding: Finding) -> None:
        if self.ctx is not None:
            self.ctx.store.save_finding(self.ctx.run_id, finding)
        if self.store is not None:
            try:
                self.store.save_finding(finding, scan_id=self.ctx.run_id if self.ctx else None)
            except Exception as e:                       # the run's own store already has it
                if self.ctx is not None:
                    self.ctx.logger.warning("db.write_failed", finding=finding.id, error=str(e)[:300])
