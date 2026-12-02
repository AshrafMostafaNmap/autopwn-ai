"""What the pipeline stages pass to each other and store (the doctor's §3).

    Stage 2  → Asset            a live host
    Stage 3  → Service          an open port with what runs on it
    Stage 4  → RawFinding       one scanner's report, in its own terms
    Stage 5  → Finding          (core.findings) normalized, deduplicated
    Stage 7  → RiskAssessment
    Stage 8  → EvidenceRecord   a hashed piece of proof
    Scan / StageRun             one pipeline run and the state of each stage
    Lab                         an engagement: scope + rules + members (Phase 6)
"""
from __future__ import annotations

import enum
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .scope import Criticality, Exposure, RulesOfEngagement, ScopeSpec


def new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(4).upper()}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


# ── Stage 2 / 3 ────────────────────────────────────────────────────────────

@dataclass
class Asset:
    address: str                                    # IP address (or host name when no IP is known)
    hostnames: list[str] = field(default_factory=list)
    mac: str = ""
    os: str = ""
    up: bool = True
    criticality: Criticality = Criticality.MEDIUM
    exposure: Exposure = Exposure.INTERNAL
    sources: list[str] = field(default_factory=list)          # how it was found: icmp, arp, tcp, dns…
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)


@dataclass
class Service:
    address: str
    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = ""                                  # nmap service name: http, mysql…
    product: str = ""
    version: str = ""
    extra: str = ""
    cpe: list[str] = field(default_factory=list)
    banner: str = ""
    source: str = ""                                # adapter that reported it

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.address, self.port, self.protocol)


# ── Stage 4 ────────────────────────────────────────────────────────────────

@dataclass
class RawFinding:
    """One scanner's report, before normalization. `rule_id` is the scanner's
    own identifier (nuclei template id, NVT OID, NSE script, CVE id…)."""
    scanner: str
    rule_id: str
    title: str
    address: str = ""
    port: int | None = None
    protocol: str = "tcp"
    url: str = ""
    param: str = ""
    severity: str = ""                              # the scanner's own word
    cvss: float | None = None
    cvss_vector: str = ""
    cve: list[str] = field(default_factory=list)
    cwe: str = ""
    cpe: str = ""
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    confidence: float = 0.5
    evidence_ids: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)   # anything else the scanner said
    observed_at: float = field(default_factory=time.time)


# ── Stage 7 / 8 ────────────────────────────────────────────────────────────

@dataclass
class RiskAssessment:
    score: float                                    # 0–10
    band: str                                       # critical | high | medium | low
    cvss: float
    criticality: Criticality
    exposure: Exposure
    rules: list[str] = field(default_factory=list)  # rule-based adjustments applied (e.g. "kev: +1 band")


@dataclass
class EvidenceRecord:
    sha256: str
    kind: str                                       # scanner_output | request | response | screenshot | log | feed
    path: str = ""                                  # relative to the evidence store
    source: str = ""                                # scanner / validator / browser
    stage: str = ""
    address: str = ""
    finding_id: str = ""
    size: int = 0
    note: str = ""
    id: str = field(default_factory=lambda: new_id("E"))
    created_at: float = field(default_factory=time.time)


# ── pipeline runs ──────────────────────────────────────────────────────────

class RunStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"            # finished, but an adapter failed: other results kept (rule B6)
    FAILED = "failed"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"

    @property
    def finished(self) -> bool:
        return self not in (RunStatus.QUEUED, RunStatus.RUNNING)


@dataclass
class StageRun:
    stage: str
    status: RunStatus = RunStatus.QUEUED
    started_at: float | None = None
    finished_at: float | None = None
    items: int = 0                                  # records produced
    adapters: dict[str, str] = field(default_factory=dict)   # adapter → completed | failed: reason
    error: str = ""


@dataclass
class Scan:
    targets: list[str]
    lab_id: str = ""
    created_by: str = ""
    profile: str = "full"
    rate: str = "balanced"
    status: RunStatus = RunStatus.QUEUED
    stages: list[StageRun] = field(default_factory=list)
    id: str = field(default_factory=lambda: new_id("S"))
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def stage(self, name: str) -> StageRun | None:
        return next((s for s in self.stages if s.stage == name), None)


# ── labs (used by the team server, Phase 6) ────────────────────────────────

@dataclass
class Lab:
    name: str
    scope: ScopeSpec = field(default_factory=ScopeSpec)
    roe: RulesOfEngagement = field(default_factory=RulesOfEngagement)
    open: bool = True
    created_by: str = ""
    id: str = field(default_factory=lambda: new_id("LAB"))
    created_at: float = field(default_factory=time.time)
