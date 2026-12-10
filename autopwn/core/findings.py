"""The Finding record shared by detection, storage and reports."""
from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_cvss(cls, score: float) -> Severity:
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


class Status(str, enum.Enum):
    """Where a finding stands (the doctor's rule B4: detected ≠ validated).

    DETECTED      found by a scanner or detector; not validated yet
    CONFIRMED     a safe, non-destructive check reproduced it — reportable
    UNCONFIRMED   the check ran and did not reproduce it
    INCONCLUSIVE  it could not be checked safely or automatically (manual
                  proof needed, target unreachable or throttling, no check)

    v1 names stay as aliases, and v1 values load as their v2 equivalents.
    """
    DETECTED = "detected"
    CONFIRMED = "confirmed"
    UNCONFIRMED = "unconfirmed"
    INCONCLUSIVE = "inconclusive"
    SUSPECTED = "detected"    # v1 alias
    VERIFIED = "confirmed"    # v1 alias

    @classmethod
    def _missing_(cls, value):
        legacy = {"suspected": cls.DETECTED, "verified": cls.CONFIRMED}
        return legacy.get(str(value).lower()) if value is not None else None

    @property
    def validated(self) -> bool:
        """A check reached a verdict (confirmed or unconfirmed)."""
        return self in (Status.CONFIRMED, Status.UNCONFIRMED)


class RemediationStatus(str, enum.Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    REOPENED = "reopened"


@dataclass
class Target:
    host: str
    url: str | None = None
    param: str | None = None


@dataclass
class SeverityInfo:
    cvss_score: float
    cvss_vector: str = ""
    rating: Severity = Severity.INFO

    def __post_init__(self):
        if isinstance(self.rating, str):
            self.rating = Severity(self.rating)
        # keep rating consistent with score if not explicitly meaningful
        if self.rating == Severity.INFO and self.cvss_score > 0:
            self.rating = Severity.from_cvss(self.cvss_score)


@dataclass
class Evidence:
    request: str = ""
    response: str = ""
    screenshot: str = ""
    steps: list[str] = field(default_factory=list)


@dataclass
class Finding:
    id: str
    title: str
    target: Target
    severity: SeverityInfo
    owasp: str = ""
    cwe: str = ""
    evidence: Evidence = field(default_factory=Evidence)
    safe_poc: str = ""                 # non-destructive proof description
    detection_guidance: str = ""       # 🔵 how the blue team detects it
    remediation: str = ""              # 🔵 how to fix it
    confidence: float = 0.0
    status: Status = Status.DETECTED
    # ── v2 fields (all optional; filled as the pipeline stages arrive) ──
    description: str = ""              # what the issue is (from the scanner / vulnerability data)
    fingerprint: str = ""              # Stage 5 dedup key (SHA-256), "" when ambiguous
    sources: list[str] = field(default_factory=list)       # every scanner/detector that reported it
    cve: list[str] = field(default_factory=list)
    cpe: str = ""
    port: int | None = None
    validation: dict = field(default_factory=dict)         # method, note, outcome, approved_by, at
    risk: dict = field(default_factory=dict)               # score, band, criticality, exposure
    evidence_ids: list[str] = field(default_factory=list)  # Stage 8 evidence records
    remediation_status: RemediationStatus = RemediationStatus.OPEN

    def __post_init__(self):
        if isinstance(self.status, str):
            self.status = Status(self.status)
        if isinstance(self.remediation_status, str):
            self.remediation_status = RemediationStatus(self.remediation_status)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"]["rating"] = self.severity.rating.value
        d["status"] = self.status.value
        d["remediation_status"] = self.remediation_status.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        sev = d.get("severity") or {}
        return cls(
            id=d["id"], title=d["title"], target=Target(**(d.get("target") or {"host": ""})),
            severity=SeverityInfo(cvss_score=sev.get("cvss_score", 0.0),
                                  cvss_vector=sev.get("cvss_vector", ""),
                                  rating=sev.get("rating", "info")),
            owasp=d.get("owasp", ""), cwe=d.get("cwe", ""),
            evidence=Evidence(**(d.get("evidence") or {})), safe_poc=d.get("safe_poc", ""),
            detection_guidance=d.get("detection_guidance", ""), remediation=d.get("remediation", ""),
            confidence=d.get("confidence", 0.0), status=d.get("status", "detected"),
            description=d.get("description", ""),
            fingerprint=d.get("fingerprint", ""), sources=list(d.get("sources") or []),
            cve=list(d.get("cve") or []), cpe=d.get("cpe", ""), port=d.get("port"),
            validation=dict(d.get("validation") or {}), risk=dict(d.get("risk") or {}),
            evidence_ids=list(d.get("evidence_ids") or []),
            remediation_status=d.get("remediation_status") or "open")

    @property
    def is_reportable(self) -> bool:
        """Only confirmed findings are reported — this is our FP filter."""
        return self.status == Status.CONFIRMED
