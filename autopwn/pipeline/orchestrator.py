"""The orchestrator (T5.1): the doctor's stages run in order as one scan.

    scope → discovery → enumeration → vulnscan → normalize → validate → risk → evidence

(Stage 9, the report, is produced on request from the stored results.)

* Every stage runs through run_stage, so the rules of engagement, scope
  re-checks, immediate persistence and PARTIAL/FAILED handling apply.
* A FAILED stage stops the scan (status FAILED, with the stage's reason); a
  stage that produces nothing ends it early as COMPLETED ("nothing left to
  do": no live hosts means nothing to enumerate).
* Resume (rule B6): with a Store, finished stages of an earlier attempt are
  not run again; their outputs are reloaded from the database and the scan
  continues from the first unfinished stage.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ..db import DbSink, Store
from ..models import ApprovedTargets, RunStatus, Scan, from_dict
from .base import StageContext, run_stage
from .stages.discovery import DiscoveryStage
from .stages.enumeration import EnumerationOptions, EnumerationStage
from .stages.evidence import EvidenceStage
from .stages.normalize import NormalizeStage
from .stages.risk import RiskStage
from .stages.scope import ScopeStage
from .stages.validate import ValidateStage
from .stages.vulnscan import VulnScanStage

ORDER = ("scope", "discovery", "enumeration", "vulnscan", "normalize", "validate", "risk", "evidence")
DONE = (RunStatus.COMPLETED, RunStatus.PARTIAL, RunStatus.SKIPPED)


@dataclass
class PipelineOptions:
    enumeration: EnumerationOptions = field(default_factory=EnumerationOptions)
    scanners: tuple[str, ...] = ("nuclei", "nse", "openvas")
    matchers: list | None = None                     # None = the default CVE matcher
    approve: Callable | None = None                  # Stage 6 approval (supervisor inbox on the server)
    stop_after: str = "evidence"                     # run only up to this stage


def build_stages(o: PipelineOptions) -> dict:
    return {"scope": ScopeStage(), "discovery": DiscoveryStage(), "enumeration": EnumerationStage(o.enumeration),
            "vulnscan": VulnScanStage(adapters=o.scanners, matchers=o.matchers), "normalize": NormalizeStage(),
            "validate": ValidateStage(approve=o.approve), "risk": RiskStage(), "evidence": EvidenceStage()}


class Orchestrator:
    def __init__(self, ctx: StageContext, *, store: Store | None = None, options: PipelineOptions | None = None,
                 stages: dict | None = None):
        self.ctx, self.store = ctx, store
        self.options = options or PipelineOptions()
        self.stages = stages or build_stages(self.options)
        if store is not None and not isinstance(ctx.sink, DbSink):
            ctx.sink = DbSink(store)

    def _reload(self, name: str) -> list:
        """A finished stage's output, read back from the database."""
        sid = self.ctx.scan.id
        if self.store is None:
            return []
        if name == "scope":
            return [from_dict(ApprovedTargets, d) for d in self.store.stage_output(sid, "scope")]
        if name == "discovery":
            return self.store.assets_of_scan(sid)
        if name == "enumeration":
            return self.store.services_of_scan(sid)
        if name == "vulnscan":
            return [raw for _, raw in self.store.raw_findings(sid)]
        return self.store.findings_of_scan(sid)

    def run(self, targets: list[str] | None = None) -> Scan:
        scan, ctx = self.ctx.scan, self.ctx
        last = ORDER.index(self.options.stop_after) if self.options.stop_after in ORDER else len(ORDER) - 1
        data: list = list(targets if targets is not None else scan.targets)
        scan.status = RunStatus.RUNNING
        self._save()
        ctx.emit("scan.start", targets=scan.targets)
        for name in ORDER[:last + 1]:
            if ctx.cancelled():
                scan.status = RunStatus.CANCELLED
                break
            previous = scan.stage(name)
            if previous is not None and previous.status in DONE and self.store is not None:
                data = self._reload(name)
                ctx.emit("stage.resumed", stage=name, items=len(data))
                continue
            run, out = run_stage(self.stages[name], data, ctx)
            if run.status in (RunStatus.FAILED, RunStatus.CANCELLED):
                scan.status = run.status
                break
            data = out.items
            if not data and name != ORDER[last]:
                ctx.emit("scan.note", note=f"{name} produced nothing: nothing left to do")
                break
        if scan.status is RunStatus.RUNNING:
            partial = any(s.status is RunStatus.PARTIAL for s in scan.stages)
            scan.status = RunStatus.PARTIAL if partial else RunStatus.COMPLETED
        scan.finished_at = ctx.clock()
        self._save()
        ctx.emit("scan.finish", status=scan.status.value)
        return scan

    def _save(self) -> None:
        if self.store is not None:
            self.store.save_scan(self.ctx.scan)


def resume(store: Store, scan_id: str, ctx_factory: Callable[[Scan], StageContext],
           options: PipelineOptions | None = None) -> Scan:
    """Continue a stored scan from its first unfinished stage."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise KeyError(f"no scan {scan_id}")
    return Orchestrator(ctx_factory(scan), store=store, options=options).run()
