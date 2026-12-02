"""Stage contract (T2.3): rules of engagement, bookkeeping, immediate
persistence and failure handling are the same for every stage."""
from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from autopwn.adapters import AdapterJob, AdapterResult, ScannerAdapter
from autopwn.models import RulesOfEngagement, RunStatus, Scan, ScopeSpec, TimeWindow
from autopwn.pipeline import STAGE_ORDER, MemorySink, Stage, StageContext, StageOutput, register_stage, run_stage


class Fake(ScannerAdapter):
    binary, timeout_key, capabilities = "nmap", "nmap", frozenset({"enumeration"})

    def __init__(self, name, *, ok=True, missing=False, boom=False, items=1):
        self.name, self._ok, self._missing, self._boom, self._items = name, ok, missing, boom, items

    def build_argv(self, job, governor):
        return []

    def parse(self, res, job):
        return AdapterResult(self.name)

    def run(self, job, *, governor=None, vault=None):
        if self._boom:
            raise RuntimeError("adapter bug")
        if self._missing:
            return AdapterResult.failed(self.name, "not installed", missing=True)
        if not self._ok:
            return AdapterResult.failed(self.name, "exit 1")
        return AdapterResult(self.name, rows=[{"n": i} for i in range(self._items)])


class Collect(Stage):
    name, technique = "enumeration", "port_scan"

    def __init__(self, adapters):
        self.adapters = adapters

    def execute(self, inputs, ctx):
        results, statuses = self.run_adapters(self.adapters, AdapterJob(inputs), ctx)
        return StageOutput([row for r in results for row in r.rows], statuses)


def _ctx(**kw):
    return StageContext(scan=Scan(["10.0.0.0/28"]), scope=ScopeSpec(["10.0.0.0/24"], ["10.0.0.1"]), **kw)


def test_completed_stage_is_saved_and_recorded():
    ctx, events = _ctx(), []
    ctx.on_event = lambda kind, **f: events.append((kind, f["stage"]))
    run, out = run_stage(Collect([Fake("a", items=2), Fake("b", items=1)]), ["10.0.0.5"], ctx)
    assert run.status is RunStatus.COMPLETED and run.items == 3 and run.started_at and run.finished_at
    assert run.adapters == {"a": "completed", "b": "completed"}
    assert ctx.sink.outputs[(ctx.scan.id, "enumeration")] == out.items
    assert [e for e, _ in events] == ["stage.start", "stage.finish"]
    assert ctx.sink.events == [(ctx.scan.id, "enumeration", "running"), (ctx.scan.id, "enumeration", "completed")]
    assert ctx.scan.stage("enumeration") is run


def test_one_failing_adapter_makes_the_stage_partial_and_keeps_the_rest():
    ctx = _ctx()
    run, out = run_stage(Collect([Fake("a", items=2), Fake("b", ok=False), Fake("c", boom=True),
                                  Fake("d", missing=True)]), [], ctx)
    assert run.status is RunStatus.PARTIAL and len(out.items) == 2
    assert run.adapters["b"].startswith("failed: exit 1") and "adapter bug" in run.adapters["c"]
    assert run.adapters["d"] == "skipped: not installed"
    assert ctx.sink.outputs[(ctx.scan.id, "enumeration")] == out.items


def test_all_adapters_failing_fails_the_stage():
    run, _ = run_stage(Collect([Fake("a", ok=False)]), [], _ctx())
    assert run.status is RunStatus.FAILED and "a failed: exit 1" in run.error


def test_exceptions_in_a_stage_are_contained():
    class Broken(Stage):
        name = "discovery"

        def execute(self, inputs, ctx):
            raise ValueError("bad input")
    ctx = _ctx()
    run, out = run_stage(Broken(), [], ctx)
    assert run.status is RunStatus.FAILED and "bad input" in run.error and out.items == []
    assert (ctx.scan.id, "discovery") not in ctx.sink.outputs


def test_rules_of_engagement_gate_the_stage():
    ctx = _ctx(roe=RulesOfEngagement(allowed=["discovery"]))
    run, _ = run_stage(Collect([Fake("a")]), [], ctx)
    assert run.status is RunStatus.SKIPPED and "port_scan" in run.error
    saturday = datetime(2026, 12, 5, 10, 0, tzinfo=ZoneInfo("UTC")).timestamp()
    closed = _ctx(roe=RulesOfEngagement(windows=[TimeWindow([0, 1, 2, 3, 4])]), clock=lambda: saturday)
    run, _ = run_stage(Collect([Fake("a")]), [], closed)
    assert run.status is RunStatus.SKIPPED and "testing window" in run.error


def test_cancellation_stops_before_and_between_adapters():
    run, _ = run_stage(Collect([Fake("a")]), [], _ctx(cancelled=lambda: True))
    assert run.status is RunStatus.CANCELLED
    flags = iter([False, False, True])                   # cancelled after the first adapter
    ctx = _ctx(cancelled=lambda: next(flags))
    run, out = run_stage(Collect([Fake("a"), Fake("b")]), [], ctx)
    assert run.adapters == {"a": "completed", "b": "skipped: cancelled"}


def test_workers_recheck_scope():
    allowed, refused = _ctx().in_scope(["10.0.0.5", "10.0.0.1", "10.0.0.0/8", "evil.example"])
    assert allowed == ["10.0.0.5"] and refused == ["10.0.0.1", "10.0.0.0/8", "evil.example"]


def test_stage_registry_only_knows_the_nine_stages():
    assert len(STAGE_ORDER) == 9
    with pytest.raises(ValueError):
        register_stage(type("Odd", (Collect,), {"name": "exploitation"}))


def test_rerunning_a_stage_resets_its_record():
    ctx = _ctx()
    run_stage(Collect([Fake("a", ok=False)]), [], ctx)
    run, _ = run_stage(Collect([Fake("a")]), [], ctx)
    assert run.status is RunStatus.COMPLETED and run.error == "" and len(ctx.scan.stages) == 1
    assert isinstance(ctx.sink, MemorySink)
