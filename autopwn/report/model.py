"""Report data: confirmed findings ranked by risk, the findings that were
detected but not confirmed (shown apart, rule B4), assets and evidence."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from .. import __version__
from ..core.findings import Finding, Severity

# severity → priority label + sort rank
_PRIORITY = {
    Severity.CRITICAL: ("P1", 0),
    Severity.HIGH: ("P2", 1),
    Severity.MEDIUM: ("P3", 2),
    Severity.LOW: ("P4", 3),
    Severity.INFO: ("P5", 4),
}

_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


_BANDS = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def priority_of(finding: Finding) -> str:
    return _PRIORITY.get(finding.severity.rating, ("P5", 4))[0]


def risk_label(finding: Finding) -> str:
    r = finding.risk or {}
    return f"{r['band']} {r['score']}" if "band" in r and "score" in r else "—"


def _order(f: Finding) -> tuple:
    """Stage 7's risk when it ran, else severity; then CVSS."""
    r = f.risk or {}
    if "band" in r:
        return (_BANDS.get(r["band"], 9), -float(r.get("score", 0.0)), -f.severity.cvss_score)
    return (_PRIORITY.get(f.severity.rating, ("P5", 4))[1], 0.0, -f.severity.cvss_score)


@dataclass
class ReportMeta:
    title: str = "AutoPwn AI — Security Assessment"
    run_id: str = ""
    goal: str = ""
    targets: list[str] = field(default_factory=list)
    profile: str = "safe"
    tool: str = "AutoPwn AI"
    version: str = __version__
    generated_at: str = ""
    narrative: str = ""                           # executive summary written by the AI assistant (T5.5)
    narrative_by: str = ""                        # which model wrote it

    def __post_init__(self):
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


@dataclass
class ReportData:
    meta: ReportMeta
    findings: list[Finding]                       # CONFIRMED, ranked by risk
    style: str = "technical"                      # technical | executive
    suspected_count: int = 0                      # for transparency in the summary
    not_confirmed: list[Finding] = field(default_factory=list)   # detected / unconfirmed / inconclusive
    evidence: list = field(default_factory=list)                  # EvidenceRecords (Stage 8)

    @property
    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in _SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity.rating.value] += 1
        return out

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def top_severity(self) -> str:
        for s in _SEVERITY_ORDER:
            if self.counts.get(s.value):
                return s.value
        return "none"

    @property
    def by_owasp(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            key = f.owasp or "Uncategorized"
            out[key] = out.get(key, 0) + 1
        return out

    @property
    def risk_counts(self) -> dict[str, int]:
        out = {b: 0 for b in _BANDS}
        for f in self.findings:
            if (band := (f.risk or {}).get("band")) in out:
                out[band] += 1
        return out

    @property
    def has_risk(self) -> bool:
        return any("band" in (f.risk or {}) for f in self.findings + self.not_confirmed)

    @property
    def by_asset(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for group, items in (("confirmed", self.findings), ("not_confirmed", self.not_confirmed)):
            for f in items:
                a = out.setdefault(f.target.host or "—", {"confirmed": 0, "not_confirmed": 0, "top": "—"})
                a[group] += 1
                if group == "confirmed" and a["top"] == "—":
                    a["top"] = risk_label(f) if "band" in (f.risk or {}) else f.severity.rating.value
        return dict(sorted(out.items()))

    def evidence_for(self, f: Finding) -> list:
        ids = set(f.evidence_ids)
        return [e for e in self.evidence if e.id in ids]

    def rows(self, findings: list[Finding] | None = None) -> list[dict]:
        """Flat, render-ready rows (one per finding) with derived fields."""
        rows = []
        for f in self.findings if findings is None else findings:
            d = f.to_dict()
            d["priority"] = priority_of(f)
            d["risk_label"] = risk_label(f)
            rows.append(d)
        return rows


def build_report_data(findings: list[Finding], meta: ReportMeta, *,
                      style: str = "technical", suspected_count: int = 0, evidence=None) -> ReportData:
    """Confirmed findings ranked by risk; the rest kept apart (shown, never as
    confirmed)."""
    confirmed = sorted((f for f in findings if f.is_reportable), key=_order)
    others = sorted((f for f in findings if not f.is_reportable), key=_order)
    return ReportData(meta=meta, findings=confirmed, style=style,
                      suspected_count=suspected_count or len(others), not_confirmed=others,
                      evidence=list(evidence or []))
