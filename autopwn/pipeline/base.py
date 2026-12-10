"""The stage contract for the doctor's 9-stage pipeline.

A Stage turns typed input into typed output (the doctor's §3): Stage 2 takes
approved targets and returns Assets, Stage 3 takes Assets and returns
Services, and so on. Everything around that is common and lives in
`run_stage`, so every stage behaves the same:

* rules of engagement — a stage whose technique the lab does not allow is
  SKIPPED; outside the lab's time window the stage does not run;
* bookkeeping — a StageRun records status, times, item count and how each
  adapter did;
* persistence — the stage's output is handed to the sink the moment the stage
  ends, before the next stage starts, so a later crash loses nothing (rule B6);
* failure — an adapter that fails makes the stage PARTIAL (the other adapters'
  results still count); an exception makes it FAILED; neither propagates.
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol

from ..adapters import AdapterJob, AdapterResult, ScannerAdapter
from ..govern.rate import RateGovernor
from ..models import RulesOfEngagement, RunStatus, Scan, ScopeSpec, StageRun

# the doctor's pipeline, in order
STAGE_ORDER = ("scope", "discovery", "enumeration", "vulnscan", "normalize", "validate", "risk", "evidence",
               "report")


class StageSink(Protocol):
    """Where stage state and output go (memory now, the database in T2.5)."""

    def stage_changed(self, scan: Scan, run: StageRun) -> None: ...

    def save(self, scan: Scan, stage: str, items: list[Any]) -> None: ...


class MemorySink:
    """Keeps everything in memory: tests and engine-local runs."""

    def __init__(self) -> None:
        self.outputs: dict[tuple[str, str], list[Any]] = {}
        self.events: list[tuple[str, str, str]] = []           # (scan id, stage, status)

    def stage_changed(self, scan: Scan, run: StageRun) -> None:
        self.events.append((scan.id, run.stage, run.status.value))

    def save(self, scan: Scan, stage: str, items: list[Any]) -> None:
        self.outputs[(scan.id, stage)] = list(items)


@dataclass
class StageContext:
    scan: Scan
    scope: ScopeSpec
    roe: RulesOfEngagement = field(default_factory=RulesOfEngagement)
    governor: RateGovernor = field(default_factory=RateGovernor)
    sink: StageSink = field(default_factory=MemorySink)
    vault: Any = None
    on_event: Callable[..., None] | None = None
    cancelled: Callable[[], bool] = lambda: False
    clock: Callable[[], float] = time.time
    evidence: Any = None                      # EvidenceStore: scanner output kept as it is collected (B5)
    intel: Any = None                         # intel.Matcher: threat intelligence for this lab (passive)
    stage: str = ""                           # the stage running now (set by run_stage)
    retries: int = 1                          # extra tries for a failing adapter (missing ones are not retried)
    backoff: float = 2.0                      # seconds before the first retry; doubles each time
    sleep: Callable[[float], None] = time.sleep
    collected: list = field(default_factory=list)   # evidence records collected by the running stage

    def emit(self, kind: str, **fields) -> None:
        if self.on_event is not None:
            self.on_event(kind, scan=self.scan.id, **fields)

    def in_scope(self, targets: Iterable[str]) -> tuple[list[str], list[str]]:
        """Re-check targets right before touching them (workers never trust
        the caller): (allowed, refused)."""
        guard = self.scope.guard()
        allowed, refused = [], []
        for t in targets:
            (allowed if guard.check_host(t).allowed else refused).append(t)
        return allowed, refused


@dataclass
class StageOutput:
    items: list[Any] = field(default_factory=list)
    adapters: dict[str, str] = field(default_factory=dict)     # adapter → completed | partial: … | failed: … | skipped: …
    note: str = ""
    error: str = ""                                            # the stage refuses to go on (FAILED)

    @property
    def status(self) -> RunStatus:
        if self.error:
            return RunStatus.FAILED
        failed = [a for a, s in self.adapters.items() if s.startswith(("failed", "partial"))]
        worked = [a for a, s in self.adapters.items() if s == "completed" or s.startswith("partial")]
        if failed and not worked and not self.items:
            return RunStatus.FAILED
        return RunStatus.PARTIAL if failed else RunStatus.COMPLETED


class Stage(ABC):
    name: ClassVar[str]
    technique: ClassVar[str | None] = None        # rules-of-engagement technique it needs

    @abstractmethod
    def execute(self, inputs: list[Any], ctx: StageContext) -> StageOutput: ...

    @staticmethod
    def run_adapters(adapters: Iterable[ScannerAdapter], job: AdapterJob,
                     ctx: StageContext) -> tuple[list[AdapterResult], dict[str, str]]:
        """Run each adapter; a missing or failing one is recorded, never raised."""
        results, statuses = [], {}
        for adapter in adapters:
            if ctx.cancelled():
                statuses[adapter.name] = "skipped: cancelled"
                continue
            res, crash = None, ""
            for attempt in range(ctx.retries + 1):
                if attempt:
                    ctx.sleep(ctx.backoff * 2 ** (attempt - 1))
                    ctx.emit("adapter.retry", stage=ctx.stage, adapter=adapter.name, attempt=attempt)
                try:
                    res, crash = adapter.run(job, governor=ctx.governor, vault=ctx.vault), ""
                except Exception as e:                   # an adapter bug must not stop the scan
                    res, crash = None, f"{type(e).__name__}: {e}"
                if res is not None and (res.ok or res.missing):
                    break
                if res is not None and res.command is not None and res.command.timed_out:
                    break                                # the same limit would stop it again: no retry
            if res is None:
                statuses[adapter.name] = f"failed: {crash}"[:300]
                continue
            if res.missing:
                statuses[adapter.name] = "skipped: not installed"
            elif not res.ok:
                statuses[adapter.name] = f"failed: {res.error}"[:300]
            else:
                statuses[adapter.name] = f"partial: {res.partial}"[:300] if res.partial else "completed"
                results.append(res)
                Stage.keep_output(adapter.name, res, job, ctx)
        return results, statuses

    @staticmethod
    def keep_output(source: str, res: AdapterResult, job: AdapterJob, ctx: StageContext) -> None:
        """Store what the scanner printed as evidence and link it to the findings
        it produced (rule B5: every finding has a traceable source)."""
        out = res.command.stdout if res.command is not None else ""
        if ctx.evidence is None or not out:
            return
        rec = ctx.evidence.put(out, kind="scanner_output", source=source, stage=ctx.stage,
                               address=",".join(job.targets)[:255], note=" ".join(res.command.argv_redacted)[:500])
        ctx.collected.append(rec)
        for f in res.findings:
            f.evidence_ids.append(rec.id)


STAGES: dict[str, type[Stage]] = {}


def register_stage(cls: type[Stage]) -> type[Stage]:
    if cls.name not in STAGE_ORDER:
        raise ValueError(f"unknown stage '{cls.name}' (stages: {', '.join(STAGE_ORDER)})")
    STAGES[cls.name] = cls
    return cls


def _stage_run(scan: Scan, name: str) -> StageRun:
    run = scan.stage(name)
    if run is None:
        run = StageRun(name)
        scan.stages.append(run)
    return run


def run_stage(stage: Stage, inputs: list[Any], ctx: StageContext) -> tuple[StageRun, StageOutput]:
    """Run one stage with the common rules (see the module docstring)."""
    run = _stage_run(ctx.scan, stage.name)
    run.error, run.adapters, run.items = "", {}, 0
    ctx.stage, ctx.collected = stage.name, []

    def finish(status: RunStatus, out: StageOutput, error: str = "") -> tuple[StageRun, StageOutput]:
        run.status, run.error, run.finished_at = status, error, ctx.clock()
        run.items, run.adapters = len(out.items), dict(out.adapters)
        ctx.sink.stage_changed(ctx.scan, run)
        ctx.emit("stage.finish", stage=stage.name, status=status.value, items=run.items, error=error)
        return run, out

    if ctx.cancelled():
        return finish(RunStatus.CANCELLED, StageOutput(), "cancelled")
    if stage.technique and not ctx.roe.allows(stage.technique):
        return finish(RunStatus.SKIPPED, StageOutput(), f"'{stage.technique}' is not allowed by the rules of engagement")
    if not ctx.roe.is_open(ctx.clock()):
        return finish(RunStatus.SKIPPED, StageOutput(), "outside the lab's testing window")

    run.status, run.started_at, run.finished_at = RunStatus.RUNNING, ctx.clock(), None
    ctx.sink.stage_changed(ctx.scan, run)
    ctx.emit("stage.start", stage=stage.name, inputs=len(inputs))
    try:
        out = stage.execute(inputs, ctx)
    except Exception as e:
        return finish(RunStatus.FAILED, StageOutput(), f"{type(e).__name__}: {e}"[:500])
    ctx.sink.save(ctx.scan, stage.name, out.items)              # before anything else can fail (rule B6)
    if ctx.collected:
        ctx.sink.save(ctx.scan, f"{stage.name}.evidence", list(ctx.collected))
    error = ""
    if out.status is RunStatus.FAILED:
        error = out.error or out.note or "; ".join(f"{a} {s}" for a, s in out.adapters.items()
                                                   if s.startswith("failed"))
    return finish(out.status, out, error)
