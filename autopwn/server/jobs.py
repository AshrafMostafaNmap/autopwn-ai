"""Scan jobs (T6.2): the pipeline runs on workers, never in the API process.

    API       request(): policy check → Scan row (queued) → dispatch
    worker    re-checks the lab (open, time window) → builds the stage context
              from the lab: student scope, rules, rate profile, evidence,
              threat intel, approvals → runs the Orchestrator → events

Every queued scan comes through request(): the dashboard, the HTTP API and the
agent's start_scan in a lab workspace (T9.14). With Redis configured, dispatch
is a Celery task on the "scans" queue and `autopwnai server worker` processes
run it, each job in its own working directory (scratch(), T9.13). Without
Redis (one machine, development) the server runs jobs on a small thread pool
of its own. The agent's single-tool calls (network_scan, template_scan, the
browser, …) are not jobs: they run in the API process, in the student's
workspace work/ folder.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select

from ..db.store import DbSink
from ..db.tables import ScanRow
from ..models import RunStatus, Scan
from ..pipeline.orchestrator import ORDER
from ..recon.runner import working_dir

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


def scans(ctx, *, lab_id: str | None = None, created_by: str | None = None, limit: int = 200,
          owner_id: str | None = None, lab_ids: set[str] | None = None) -> list[dict]:
    with ctx.db.session() as s:
        q = select(ScanRow).order_by(ScanRow.created_at.desc())
        if lab_id:
            q = q.where(ScanRow.lab_id == lab_id)
        if lab_ids is not None:
            q = q.where(ScanRow.lab_id.in_(sorted(lab_ids)))
        if created_by:
            q = q.where(ScanRow.created_by == created_by)
        if owner_id:
            q = q.where(ScanRow.owner_id == owner_id)
        return [{"id": r.id, "lab_id": r.lab_id, "created_by": r.created_by, "owner_id": r.owner_id,
                 "status": r.status, "created_at": r.created_at, "finished_at": r.finished_at,
                 "targets": (r.data or {}).get("targets", [])}
                for r in s.scalars(q.limit(limit))]


def owner_of(ctx, scan_id: str) -> str | None:
    with ctx.db.session() as s:
        return s.scalar(select(ScanRow.owner_id).where(ScanRow.id == scan_id))


class Refused(Exception):
    """The lab policy refused a scan before it was queued; `decision` says why."""

    def __init__(self, decision):
        super().__init__(decision.reason)
        self.decision = decision


def request(ctx, p, *, lab_id: str, targets: list[str], options: JobOptions) -> tuple[Scan, Any]:
    """The one way a person's scan is asked for — the HTTP route and the
    agent's start_scan in a lab workspace alike: the lab policy for the
    deepest stage asked for (identity, lab open, permission, window, scope;
    refusals audited as policy.denied), then the scan is queued as `p`'s own
    (owner, lab, scope). The worker re-checks the lab and applies its rules
    of engagement and validation approvals. Returns (scan, decision)."""
    d = ctx.policy.check(p, lab_id=lab_id, technique=options.technique(), targets=targets)
    if not d.allowed:
        ctx.audit.record("policy.denied", actor=p.user.username, actor_type="rule", lab_id=lab_id,
                         session_id=p.session_id, ip=p.ip, result=d.step, technique=options.technique(),
                         reason=d.reason, rejected=d.rejected[:20])
        raise Refused(d)
    scan = submit(ctx, lab_id=lab_id, requested_by=p.user.username, targets=targets, options=options,
                  rate=d.rate, owner_id=p.user.id)
    return scan, d


def submit(ctx, *, lab_id: str, requested_by: str, targets: list[str], options: JobOptions, rate: str,
           owner_id: str | None = None) -> Scan:
    """Queue a scan. Its results land in the requester's own scope in the lab
    (owner_scope), so two students scanning the same host never collide."""
    from ..db.store import Store, owner_scope
    scan = Scan(targets=list(targets), lab_id=lab_id, created_by=requested_by, rate=rate)
    Store(ctx.db, scope_key=owner_scope(lab_id, owner_id) if owner_id else None).save_scan(scan)
    with ctx.db.session() as s:
        row = s.get(ScanRow, scan.id)
        row.data = {**row.data, "options": asdict(options)}
        row.owner_id = owner_id
    ctx.events.publish(lab_id, "scan.queued", scan=scan.id, by=requested_by, targets=targets[:50])
    dispatcher(ctx).send(scan.id)
    return scan


# ── dispatch ───────────────────────────────────────────────────────────────

class _ThreadDispatcher:
    def __init__(self, ctx, workers: int = 2):
        self.ctx, self.pool = ctx, ThreadPoolExecutor(workers, thread_name_prefix="autopwn-job")

    def send(self, scan_id: str) -> None:
        self.pool.submit(run_job, self.ctx, scan_id)

    def retest(self, row_id: int, by: str) -> None:
        self.pool.submit(run_retest, self.ctx, row_id, by)


class _CeleryDispatcher:
    def __init__(self, ctx):
        from .worker import celery_app
        self.app = celery_app(ctx.settings)

    def send(self, scan_id: str) -> None:
        self.app.send_task("autopwn.scan", args=[scan_id], queue="scans")

    def retest(self, row_id: int, by: str) -> None:
        self.app.send_task("autopwn.retest", args=[row_id, by], queue="scans")


def dispatcher(ctx):
    d = ctx.extras.get("dispatcher")
    if d is None:
        d = ctx.extras["dispatcher"] = _CeleryDispatcher(ctx) if ctx.settings.redis_url else _ThreadDispatcher(ctx)
    return d


# ── the worker side ────────────────────────────────────────────────────────

WORKER_BEAT, WORKER_STALE = 60.0, 300.0         # seconds: a running scan's heartbeat, and when it is lost


def scratch(ctx, kind: str, name: str) -> Path:
    """A job's own working directory under <server dir>/work/: scanners run
    there (cwd and TMPDIR, see recon.runner.working_dir), never in the
    worker's cwd. Removed when the job ends; results live in the database
    and the evidence store."""
    return ctx.settings.data_dir / "work" / kind / name


def _claim(ctx, scan_id: str) -> str:
    """Take a queued scan for this worker, under a row lock. "" = run it, else
    why not: Celery acknowledges late, so a task can arrive twice (a worker
    restart, a scan longer than the broker's visibility timeout) and must never
    run a scan again or reopen a finished one. "interrupted": it was running
    but its worker stopped beating (WORKER_STALE)."""
    with ctx.db.session() as s:
        row = s.get(ScanRow, scan_id, with_for_update=True)
        if row is None:
            return "missing"
        data, now = dict(row.data or {}), time.time()
        if row.status == RunStatus.RUNNING.value:
            beat = float((data.get("worker") or {}).get("beat") or 0)
            return "already running" if now - beat < WORKER_STALE else "interrupted"
        if row.status != RunStatus.QUEUED.value:
            return f"already {row.status}"
        row.status, row.data = RunStatus.RUNNING.value, {**data, "worker": {"beat": now}}
        return ""


@contextmanager
def _heartbeat(ctx, scan_id: str):
    """Mark the claimed scan alive every WORKER_BEAT seconds while it runs."""
    stop = threading.Event()

    def beat() -> None:
        while not stop.wait(WORKER_BEAT):
            try:
                with ctx.db.session() as s:
                    if (row := s.get(ScanRow, scan_id, with_for_update=True)) is not None:
                        row.data = {**(row.data or {}), "worker": {"beat": time.time()}}
            except Exception:              # a missed beat is harmless; the next one retries
                pass
    threading.Thread(target=beat, name=f"beat-{scan_id}", daemon=True).start()
    try:
        yield
    finally:
        stop.set()


def _fail(ctx, scan: Scan, reason: str) -> Scan:
    scan.status, scan.finished_at = RunStatus.FAILED, time.time()
    ctx.store.save_scan(scan)
    ctx.events.publish(scan.lab_id, "scan.failed", scan=scan.id, reason=reason)
    ctx.audit.record("scan.refused", actor="worker", actor_type="rule", lab_id=scan.lab_id, result="refused",
                     scan=scan.id, reason=reason)
    return scan


class LabSink(DbSink):
    """The pipeline's sink for a lab scan: the store, plus the per-student
    findings table (T8.3) so two students' results never overwrite each other."""

    def __init__(self, store, findings, lab_id: str, owner: str):
        super().__init__(store)
        self.findings, self.lab_id, self.owner = findings, lab_id, owner

    def save(self, scan, stage: str, items: list) -> None:
        from ..core.findings import Finding
        from ..models import EvidenceRecord
        from ..models.serde import to_dict
        super().save(scan, stage, items)
        evidence: dict[str, list] = {}
        for e in items:
            if isinstance(e, EvidenceRecord) and e.finding_id:
                evidence.setdefault(e.finding_id, []).append(to_dict(e))
        done = set()
        for f in items:
            if isinstance(f, Finding):
                self.findings.upsert(self.lab_id, self.owner, f, source="scan", scan_id=scan.id,
                                     evidence=evidence.get(f.id))
                done.add(f.id)
        for fid, recs in evidence.items():
            if fid not in done:
                for rec in recs:
                    self.findings.add_evidence(self.lab_id, fid, rec, owner=self.owner)


def run_job(ctx, scan_id: str) -> Scan | None:
    """Run one queued scan to the end (or to its stop stage)."""
    from ..govern.rate import PROFILES, RateGovernor, env_timeouts
    from ..intel import open_matcher
    from ..models import RulesOfEngagement
    from ..pipeline.base import StageContext
    from ..pipeline.evidence import EvidenceStore
    from ..pipeline.orchestrator import Orchestrator, PipelineOptions
    from ..pipeline.stages.enumeration import EnumerationOptions
    from .permissions import effective, student_scope

    scan = ctx.store.get_scan(scan_id)
    if scan is None or cancel_requested(ctx, scan_id):
        return scan
    if why := _claim(ctx, scan_id):            # a redelivered task: never run a scan twice
        ctx.audit.record("scan.redelivered", actor="worker", actor_type="system", lab_id=scan.lab_id,
                         scan=scan.id, result=why)
        if why == "interrupted":
            return _fail(ctx, scan, "interrupted: its worker stopped during the scan — start it again")
        return ctx.store.get_scan(scan_id)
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

    sctx = StageContext(scan=scan, scope=scope, roe=roe,
                        governor=RateGovernor(PROFILES[lab.roe.rate], timeouts=env_timeouts(lab.roe)),
                        evidence=EvidenceStore(ctx.settings.data_dir / "evidence", audit=None),
                        intel=open_matcher(lab=lab.id),     # data_dir()/intel.sqlite, where `intel update` writes
                        on_event=lambda kind, **f: ctx.events.publish(lab.id, kind, **f), cancelled=cancelled,
                        sink=LabSink(ctx.store, ctx.findings, lab.id, scan.created_by))
    options = PipelineOptions(enumeration=EnumerationOptions(ports=opts.ports, scan_type=opts.scan_type),
                              scanners=tuple(opts.scanners), approve=approve, stop_after=stop)
    stages = ctx.extras["stages"](options) if "stages" in ctx.extras else None      # tests swap in fakes
    ctx.audit.record("scan.run", actor="worker", actor_type="system", lab_id=lab.id, scan=scan.id,
                     requested_by=scan.created_by, targets=scan.targets[:20], stop_after=stop)
    try:
        with _heartbeat(ctx, scan_id), working_dir(scratch(ctx, "scans", scan_id), cleanup=True):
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


def run_retest(ctx, row_id: int, by: str) -> dict:
    """Replay a lab finding's stored safe check (T8.4), on the owner's scope and
    the lab's rules. The supervisor who pressed Retest is the approval.
        still vulnerable → confirmed; fixed / in progress → reopened
        fixed            → unconfirmed; remediation fixed
        cannot confirm   → inconclusive; remediation unchanged"""
    from ..core.findings import Finding
    from ..govern.rate import PROFILES, RateGovernor, env_timeouts
    from ..models import RulesOfEngagement
    from ..pipeline.base import StageContext
    from ..pipeline.evidence import EvidenceStore
    from ..pipeline.retest import FIXED, STILL, UNKNOWN, retest
    from .permissions import effective, student_scope

    row = ctx.findings.get(row_id)
    if row is None:
        return {"verdict": UNKNOWN, "note": "no such finding"}

    def done(verdict: str, note: str) -> dict:
        ctx.findings.record(row_id, "retest", by=by, verdict=verdict, note=note[:500])
        ctx.events.publish(row["lab_id"], "finding.retest", to_user=row.get("owner_id"), id=row_id, verdict=verdict,
                           by=by)
        ctx.audit.record("finding.retest", actor=by, lab_id=row["lab_id"], finding=row["finding_id"],
                         owner=row["owner"], row=row_id, result=verdict, note=note[:200])
        return {"verdict": verdict, "note": note}

    lab = ctx.labs.get(row["lab_id"])
    if lab is None or not lab.open:
        return done(UNKNOWN, "the lab is closed")
    owner = ctx.accounts.by_username(row["owner"])
    member = ctx.labs.member(lab.id, owner.id) if owner is not None and owner.role == "student" else None
    data = member.data if member else {}
    if member is not None and effective(lab, data).validation == "off":
        return done(UNKNOWN, f"validation is off for {row['owner']}")
    finding = Finding.from_dict(row["finding"])
    scope = student_scope(lab, data) if member else lab.scope
    roe = RulesOfEngagement(windows=lab.roe.windows, allowed=lab.roe.allowed, rate=lab.roe.rate,
                            validation_needs_approval=False, notes=lab.roe.notes)
    scan = Scan(targets=[finding.target.host], lab_id=lab.id, created_by=by, rate=lab.roe.rate)
    evidence = EvidenceStore(ctx.settings.data_dir / "evidence", audit=None)
    sctx = StageContext(scan=scan, scope=scope, roe=roe,
                        governor=RateGovernor(PROFILES[lab.roe.rate], timeouts=env_timeouts(lab.roe)),
                        evidence=evidence, on_event=lambda kind, **f: ctx.events.publish(lab.id, kind, **f))
    try:
        with working_dir(scratch(ctx, "retests", f"{row_id}-{time.time_ns()}"), cleanup=True):
            result = retest([finding], sctx)[0]
    except Exception as e:
        return done(UNKNOWN, f"{type(e).__name__}: {e}"[:300])
    from ..models.serde import to_dict
    ctx.findings.upsert(lab.id, row["owner"], finding, source=row["source"], actor=by,
                        evidence=[to_dict(e) for e in sctx.collected])
    current = (ctx.findings.get(row_id) or {}).get("remediation_status")
    if result.verdict == STILL and current in ("fixed", "in_progress"):
        ctx.findings.set_remediation(row_id, "reopened", by=by, note="retest: still vulnerable", forced=True)
    elif result.verdict == FIXED and current != "fixed":
        ctx.findings.set_remediation(row_id, "fixed", by=by, note="retest: the check no longer reproduces it",
                                     forced=True)
    return done(result.verdict, result.note)
