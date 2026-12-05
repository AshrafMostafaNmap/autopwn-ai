"""Orchestrator (T5.1): stage order, early stop, failure, resume, retries."""
from __future__ import annotations

from autopwn.adapters import AdapterJob, AdapterResult, ScannerAdapter
from autopwn.db import Database, Store
from autopwn.models import Asset, RawFinding, RunStatus, Scan, ScopeSpec, Service
from autopwn.pipeline import StageContext, StageOutput
from autopwn.pipeline.base import Stage
from autopwn.pipeline.orchestrator import ORDER, Orchestrator, PipelineOptions, resume
from autopwn.pipeline.stages.normalize import NormalizeStage
from autopwn.pipeline.stages.risk import RiskStage
from autopwn.pipeline.stages.scope import ScopeStage
from autopwn.recon.runner import CommandResult

CALLS: list[str] = []


class Fake(Stage):
    def __init__(self, name, make, *, fail=False):
        self.name, self.make, self.fail = name, make, fail

    def execute(self, inputs, ctx):
        CALLS.append(self.name)
        if self.fail:
            raise RuntimeError(f"{self.name} worker died")
        return StageOutput(self.make(inputs))


def _stages(fail_at=None, empty_at=None):
    real = {"scope": ScopeStage(), "normalize": NormalizeStage(), "risk": RiskStage()}
    makers = {
        "discovery": lambda i: [Asset("10.0.0.5")],
        "enumeration": lambda i: [Service("10.0.0.5", 21, name="ftp")],
        "vulnscan": lambda i: [RawFinding("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed",
                                          address="10.0.0.5", port=21, cvss=5.3)],
        "validate": lambda i: i, "evidence": lambda i: i}
    out = {}
    for name in ORDER:
        if name in real:
            out[name] = real[name]
        else:
            out[name] = Fake(name, (lambda i: []) if name == empty_at else makers[name], fail=name == fail_at)
    return out


def _ctx(scan=None):
    return StageContext(scan=scan or Scan(["10.0.0.0/24"]), scope=ScopeSpec(["10.0.0.0/24"]))


def test_runs_every_stage_in_order_and_saves_the_scan(tmp_path):
    CALLS.clear()
    store = Store(Database.open(tmp_path / "o.db"))
    events = []
    ctx = _ctx()
    ctx.on_event = lambda kind, **f: events.append(kind)
    scan = Orchestrator(ctx, store=store, stages=_stages()).run()
    assert scan.status is RunStatus.COMPLETED and [s.stage for s in scan.stages] == list(ORDER)
    assert CALLS == ["discovery", "enumeration", "vulnscan", "validate", "evidence"]
    stored = store.get_scan(scan.id)
    assert stored.status is RunStatus.COMPLETED and stored.finished_at
    assert store.findings_of_scan(scan.id)[0].risk["band"] == "low"          # 5.3 × medium × internal
    assert events[0] == "scan.start" and events[-1] == "scan.finish"


def test_a_failed_stage_stops_the_scan_and_resume_continues_from_it(tmp_path):
    CALLS.clear()
    store = Store(Database.open(tmp_path / "r.db"))
    first = Orchestrator(_ctx(), store=store, stages=_stages(fail_at="vulnscan")).run()
    assert first.status is RunStatus.FAILED and first.stage("vulnscan").error == "RuntimeError: vulnscan worker died"
    assert first.stage("normalize") is None
    CALLS.clear()
    stages = _stages()
    again = Orchestrator(_ctx(store.get_scan(first.id)), store=store, stages=stages).run()
    assert again.status is RunStatus.COMPLETED
    assert CALLS == ["vulnscan", "validate", "evidence"]                       # discovery etc. reloaded, not rerun
    assert [s.stage for s in again.stages] == list(ORDER)


def test_resume_helper_reloads_the_scan(tmp_path):
    store = Store(Database.open(tmp_path / "h.db"))
    first = Orchestrator(_ctx(), store=store, stages=_stages(fail_at="enumeration")).run()
    assert first.status is RunStatus.FAILED
    done = resume(store, first.id, _ctx, options=PipelineOptions(scanners=(), matchers=[], stop_after="discovery"))
    assert done.status is RunStatus.COMPLETED


def test_nothing_found_ends_the_scan_early():
    CALLS.clear()
    scan = Orchestrator(_ctx(), stages=_stages(empty_at="discovery")).run()
    assert scan.status is RunStatus.COMPLETED and CALLS == ["discovery"]


def test_stop_after_and_cancel():
    CALLS.clear()
    scan = Orchestrator(_ctx(), options=PipelineOptions(stop_after="enumeration"), stages=_stages()).run()
    assert [s.stage for s in scan.stages] == ["scope", "discovery", "enumeration"]
    ctx = _ctx()
    ctx.cancelled = lambda: True
    assert Orchestrator(ctx, stages=_stages()).run().status is RunStatus.CANCELLED


class Flaky(ScannerAdapter):
    name, binary, timeout_key, capabilities = "flaky", "nmap", "nmap", frozenset()

    def __init__(self, failures, missing=False):
        self.failures, self.missing, self.calls = failures, missing, 0

    def build_argv(self, job, governor):
        return []

    def parse(self, res, job):
        return AdapterResult(self.name)

    def run(self, job, *, governor=None, vault=None):
        self.calls += 1
        if self.missing:
            return AdapterResult.failed(self.name, "not installed", missing=True)
        if self.calls <= self.failures:
            raise ConnectionError("scanner crashed")
        return AdapterResult(self.name, rows=[{"ok": 1}])


def test_failing_adapters_are_retried_with_backoff():
    waits = []
    ctx = _ctx()
    ctx.sleep, ctx.retries = waits.append, 2
    recovers = Flaky(failures=2)
    _, st = Stage.run_adapters([recovers], AdapterJob(["x"]), ctx)
    assert st == {"flaky": "completed"} and recovers.calls == 3 and waits == [2.0, 4.0]
    broken, waits[:] = Flaky(failures=9), []
    _, st = Stage.run_adapters([broken], AdapterJob(["x"]), ctx)
    assert st["flaky"].startswith("failed: ConnectionError") and broken.calls == 3
    absent = Flaky(0, missing=True)
    _, st = Stage.run_adapters([absent], AdapterJob(["x"]), ctx)
    assert st["flaky"] == "skipped: not installed" and absent.calls == 1


class Slow(ScannerAdapter):
    """A scanner that always hits its time limit, with or without output."""
    name, binary, timeout_key, capabilities = "slow", "nmap", "nmap", frozenset()

    def __init__(self, kept: int):
        self.kept, self.calls = kept, 0

    def build_argv(self, job, governor):
        return []

    def parse(self, res, job):
        return None

    def run(self, job, *, governor=None, vault=None):
        self.calls += 1
        cmd = CommandResult(ok=False, binary="nmap", argv_redacted=["nmap"], timed_out=True,
                            error="timed out after 900.0s")
        if self.kept:
            return AdapterResult(self.name, rows=[{"n": i} for i in range(self.kept)], command=cmd,
                                 partial=f"timed out after 900.0s — kept {self.kept} result(s)")
        return AdapterResult.failed(self.name, "nmap failed: timed out after 900.0s", command=cmd)


def test_a_timeout_is_not_retried_and_partial_results_count():
    ctx = _ctx()
    ctx.sleep, ctx.retries = (lambda s: None), 2
    empty = Slow(kept=0)
    _, st = Stage.run_adapters([empty], AdapterJob(["x"]), ctx)
    assert st == {"slow": "failed: nmap failed: timed out after 900.0s"} and empty.calls == 1
    some = Slow(kept=3)
    results, st = Stage.run_adapters([some], AdapterJob(["x"]), ctx)
    assert some.calls == 1 and len(results) == 1
    assert st == {"slow": "partial: timed out after 900.0s — kept 3 result(s)"}
    assert StageOutput([1, 2, 3], st).status is RunStatus.PARTIAL
    assert StageOutput([1], {"slow": st["slow"], "fast": "failed: boom"}).status is RunStatus.PARTIAL
