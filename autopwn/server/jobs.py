"""Scan jobs (T6.2): the pipeline runs on workers, never in the API process.

    API       policy check → Scan row (queued) → dispatch
    worker    re-checks the lab (open, time window) → builds the stage context
              from the lab: student scope, rules, rate profile, evidence,
              threat intel, approvals → runs the Orchestrator → events

With Redis configured, dispatch is a Celery task on the "scans" queue and
`autopwnai server worker` processes run it (these are the only processes that
start scanners). Without Redis (one machine, development) the server runs
jobs on a small thread pool of its own.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

from sqlalchemy import select

from ..db.tables import ScanRow
from ..models import RunStatus, Scan
from ..pipeline.orchestrator import ORDER

STAGE_TECHNIQUE = {"scope": "discovery", "discovery": "discovery", "enumeration": "port_scan"}
APPROVAL_TIMEOUT = 15 * 60
SCANNERS = ("nuclei", "nse", "openvas")


@dataclass
class JobOptions:
    ports: list[int] = field(default_factory=list)
    scanners: list[str] = field(default_factory=lambda: list(SCANNERS))
    stop_after: str = "evidence"
    scan_type: str = "auto"

    @classmethod
    def from_dict(cls, d: dict | None) -> JobOptions:
        d = dict(d or {})
        o = cls(ports=[int(p) for p in d.get("ports") or [] if 0 < int(p) < 65536][:1000],
                scanners=[s for s in d.get("scanners") or SCANNERS if s in SCANNERS],
                stop_after=d.get("stop_after") if d.get("stop_after") in ORDER else "evidence",
                scan_type=d.get("scan_type") if d.get("scan_type") in ("auto", "connect", "syn") else "auto")
        return o

    def technique(self) -> str:
        """The permission the deepest requested stage needs."""
        return STAGE_TECHNIQUE.get(self.stop_after, "vuln_scan")


def cancel(ctx, scan_id: str) -> bool:
    with ctx.db.session() as s:
        row = s.get(ScanRow, scan_id)
        if row is None:
            return False
        row.data = {**(row.data or {}), "cancel": True}
        if row.status == RunStatus.QUEUED.value:
            row.status, row.finished_at = RunStatus.CANCELLED.value, time.time()
        return True


def cancel_requested(ctx, scan_id: str) -> bool:
    with ctx.db.session() as s:
        row = s.get(ScanRow, scan_id)
        return row is None or bool((row.data or {}).get("cancel"))


def scans(ctx, *, lab_id: str | None = None, created_by: str | None = None, limit: int = 200) -> list[dict]:
    with ctx.db.session() as s:
        q = select(ScanRow).order_by(ScanRow.created_at.desc())
        if lab_id:
            q = q.where(ScanRow.lab_id == lab_id)
        if created_by:
            q = q.where(ScanRow.created_by == created_by)
        return [{"id": r.id, "lab_id": r.lab_id, "created_by": r.created_by, "status": r.status,
                 "created_at": r.created_at, "finished_at": r.finished_at, "targets": (r.data or {}).get("targets", [])}
                for r in s.scalars(q.limit(limit))]


def submit(ctx, *, lab_id: str, requested_by: str, targets: list[str], options: JobOptions, rate: str) -> Scan:
    scan = Scan(targets=list(targets), lab_id=lab_id, created_by=requested_by, rate=rate)
    ctx.store.save_scan(scan)
    with ctx.db.session() as s:
        row = s.get(ScanRow, scan.id)
        row.data = {**row.data, "options": asdict(options)}
    ctx.events.publish(lab_id, "scan.queued", scan=scan.id, by=requested_by, targets=targets[:50])
    dispatcher(ctx).send(scan.id)
    return scan


# ── dispatch ───────────────────────────────────────────────────────────────

class _ThreadDispatcher:
    def __init__(self, ctx, workers: int = 2):
        self.ctx, self.pool = ctx, ThreadPoolExecutor(workers, thread_name_prefix="autopwn-job")

    def send(self, scan_id: str) -> None:
        self.pool.submit(run_job, self.ctx, scan_id)


class _CeleryDispatcher:
    def __init__(self, ctx):
        from .worker import celery_app
        self.app = celery_app(ctx.settings)

    def send(self, scan_id: str) -> None:
        self.app.send_task("autopwn.scan", args=[scan_id], queue="scans")


def dispatcher(ctx):
    d = ctx.extras.get("dispatcher")
    if d is None:
        d = ctx.extras["dispatcher"] = _CeleryDispatcher(ctx) if ctx.settings.redis_url else _ThreadDispatcher(ctx)
    return d


# ── the worker side ────────────────────────────────────────────────────────

def _fail(ctx, scan: Scan, reason: str) -> Scan:
    scan.status, scan.finished_at = RunStatus.FAILED, time.time()
    ctx.store.save_scan(scan)
    ctx.events.publish(scan.lab_id, "scan.failed", scan=scan.id, reason=reason)
    ctx.audit.record("scan.refused", actor="worker", actor_type="rule", lab_id=scan.lab_id, result="refused",
                     scan=scan.id, reason=reason)
    return scan


def run_job(ctx, scan_id: str) -> Scan | None:
    """Run one queued scan to the end (or to its stop stage)."""
    from ..govern.rate import PROFILES, RateGovernor
    from ..intel import open_matcher
    from ..models import RulesOfEngagement
    from ..pipeline.base import StageContext
    from ..pipeline.evidence import EvidenceStore
    from ..pipeline.orchestrator import Orchestrator, PipelineOptions
    from ..pipeline.stages.enumeration import EnumerationOptions
    from .permissions import effective, student_scope

    scan = ctx.store.get_scan(scan_id)
    if scan is None or scan.status not in (RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.PARTIAL):
        return scan
    if cancel_requested(ctx, scan_id):
        return scan
    with ctx.db.session() as s:
        opts = JobOptions.from_dict(((s.get(ScanRow, scan_id).data) or {}).get("options"))
    lab = ctx.labs.get(scan.lab_id)
    # the world may have changed while the job was queued: check again
    if lab is None or not lab.open:
        return _fail(ctx, scan, "the lab is closed")
    if not lab.roe.is_open():
        return _fail(ctx, scan, "outside the lab's testing window")
    user = ctx.accounts.by_username(scan.created_by)
    if user is None or not user.active:
        return _fail(ctx, scan, "the requesting account is disabled")
    member = ctx.labs.member(lab.id, user.id) if user.role == "student" else None
    if user.role == "student" and member is None:
        return _fail(ctx, scan, "the student is no longer a member of this lab")
    data = member.data if member else {}
    perms = effective(lab, data) if member else None
    scope = student_scope(lab, data) if member else lab.scope
    stop = opts.stop_after
    if perms is not None and perms.validation == "off" and ORDER.index(stop) >= ORDER.index("validate"):
        stop = "normalize"                     # no validation for this student: findings stay detected

    def approve(finding, recipe):
        a = ctx.approvals.request(lab_id=lab.id, requested_by=scan.created_by, kind="validation",
                                  what=f"{recipe.get('validator', 'check')} on {finding.target.host}"
                                       f"{':' + str(finding.port) if finding.port else ''}",
                                  why=finding.title, details={"finding": finding.id, "scan": scan.id})
        if ctx.approvals.wait(a["id"], timeout=APPROVAL_TIMEOUT) != "approved":
            return False                       # denied, expired or never answered: the check is skipped
        return (ctx.approvals.get(a["id"]) or {}).get("decided_by") or True

    # effective() already applies the lab's rule; a supervisor's own scan needs no request to themselves
    needs_approval = perms is not None and perms.validation == "approval"
    roe = RulesOfEngagement(windows=lab.roe.windows, allowed=lab.roe.allowed, rate=lab.roe.rate,
                            validation_needs_approval=needs_approval, notes=lab.roe.notes)
    last_check = [0.0, False]

    def cancelled() -> bool:
        if time.monotonic() - last_check[0] > 2:
            last_check[:] = [time.monotonic(), cancel_requested(ctx, scan_id)]
        return last_check[1]

    sctx = StageContext(scan=scan, scope=scope, roe=roe, governor=RateGovernor(PROFILES[lab.roe.rate]),
                        evidence=EvidenceStore(ctx.settings.data_dir / "evidence", audit=None),
                        intel=open_matcher(ctx.settings.data_dir / "intel.sqlite", lab=lab.id),
                        on_event=lambda kind, **f: ctx.events.publish(lab.id, kind, **f), cancelled=cancelled)
    options = PipelineOptions(enumeration=EnumerationOptions(ports=opts.ports, scan_type=opts.scan_type),
                              scanners=tuple(opts.scanners), approve=approve, stop_after=stop)
    stages = ctx.extras["stages"](options) if "stages" in ctx.extras else None      # tests swap in fakes
    ctx.audit.record("scan.run", actor="worker", actor_type="system", lab_id=lab.id, scan=scan.id,
                     requested_by=scan.created_by, targets=scan.targets[:20], stop_after=stop)
    try:
        scan = Orchestrator(sctx, store=ctx.store, options=options, stages=stages).run()
    except Exception as e:                     # never leave a job "running" forever
        return _fail(ctx, scan, f"{type(e).__name__}: {e}"[:300])
    if cancel_requested(ctx, scan_id) and scan.status is not RunStatus.COMPLETED:
        scan.status = RunStatus.CANCELLED
        ctx.store.save_scan(scan)
    ctx.events.publish(lab.id, "scan.finished", scan=scan.id, status=scan.status.value)
    ctx.audit.record("scan.finish", actor="worker", actor_type="system", lab_id=lab.id, scan=scan.id,
                     result=scan.status.value)
    return scan
