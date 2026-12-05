"""Scanner adapters (the doctor's rule B2): one class per external scanner.

An adapter knows exactly three things about its scanner: how to call it
(`build_argv` / `stdin`), how long it may take (`timeout_key`, rule B1) and
how to read its output (`parse`). Running it — availability, the allowlisted
runner, rate flags, timeout, failure handling — is common code here, so a new
scanner is one new class and nothing else changes.

Adapters return an AdapterResult in the shared models' terms: Assets,
Services and RawFindings, plus `rows` (the scanner's own parsed records) for
callers that want everything.

Every subprocess AutoPwn starts goes through `ScannerAdapter.run` (a test
checks no other module calls the runner directly), and `run` / `available`
below are the single place tests replace to simulate scanners.
"""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar

from ..govern.rate import DEFAULT_TIMEOUTS, RateGovernor
from ..models import Asset, RawFinding, Service
from ..recon.runner import CommandResult, available, run


@dataclass
class AdapterJob:
    targets: list[str] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class AdapterResult:
    adapter: str
    ok: bool = True
    error: str = ""
    missing: bool = False                    # the binary is not installed
    rows: list[dict] = field(default_factory=list)
    assets: list[Asset] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    findings: list[RawFinding] = field(default_factory=list)
    command: CommandResult | None = None
    partial: str = ""                        # stopped early (e.g. timed out) but these results are real

    @classmethod
    def failed(cls, adapter: str, error: str, *, missing: bool = False,
               command: CommandResult | None = None) -> AdapterResult:
        return cls(adapter, ok=False, error=error, missing=missing, command=command)


class ScannerAdapter(ABC):
    name: ClassVar[str]
    binary: ClassVar[str]
    capabilities: ClassVar[frozenset[str]]   # discovery | enumeration | vuln_scan | web_recon | dns | osint
    timeout_key: ClassVar[str]               # key in govern.rate.DEFAULT_TIMEOUTS

    def available(self) -> bool:
        return available(self.binary)       # module global: looked up per call

    @abstractmethod
    def build_argv(self, job: AdapterJob, governor: RateGovernor) -> list[str]: ...

    def stdin(self, job: AdapterJob) -> str | None:
        return None

    @abstractmethod
    def parse(self, res: CommandResult, job: AdapterJob) -> AdapterResult: ...

    def preflight(self, job: AdapterJob) -> str:
        """A reason not to run (e.g. nuclei without templates), or ""."""
        return ""

    def run(self, job: AdapterJob, *, governor: RateGovernor | None = None, vault=None) -> AdapterResult:
        gov = governor if governor is not None else RateGovernor()
        if not self.available():
            return AdapterResult.failed(self.name, f"{self.binary} is not installed — run: autopwnai tools "
                                                   f"install {self.binary}", missing=True)
        if reason := self.preflight(job):
            return AdapterResult.failed(self.name, reason)
        res = run(self.binary, self.build_argv(job, gov), input_text=self.stdin(job),
                        timeout=gov.timeout(self.timeout_key), vault=vault)
        out = self.parse(res, job)
        out.command = res
        kept = len(out.findings or out.services or out.assets or out.rows)
        if not res.ok and not kept:
            return AdapterResult.failed(self.name, failure_text(res), command=res)
        if res.timed_out:
            out.ok, out.partial = True, f"{res.error} — kept {kept} result(s)"
        return out


def failure_text(res: CommandResult) -> str:
    tail = (res.stderr or "").strip().splitlines()[-1:]
    detail = res.error or (tail[0] if tail else f"exit {res.returncode}")
    return f"{res.binary} failed: {detail}"[:400]


def jsonl(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


# ── registry ───────────────────────────────────────────────────────────────

ADAPTERS: dict[str, ScannerAdapter] = {}


def register(cls: type[ScannerAdapter]) -> type[ScannerAdapter]:
    if cls.timeout_key not in DEFAULT_TIMEOUTS:
        raise ValueError(f"adapter {cls.__name__} has no timeout '{cls.timeout_key}' (rule B1)")
    if cls.name in ADAPTERS:
        raise ValueError(f"duplicate adapter {cls.name}")
    ADAPTERS[cls.name] = cls()
    return cls


def get(name: str) -> ScannerAdapter:
    return ADAPTERS[name]


def with_capability(capability: str) -> list[ScannerAdapter]:
    return [a for a in ADAPTERS.values() if capability in a.capabilities]
