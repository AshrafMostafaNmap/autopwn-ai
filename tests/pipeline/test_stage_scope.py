"""Stage 1 (T3.1): authorization and scope."""
from __future__ import annotations

from autopwn.models import RulesOfEngagement, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.scope import ScopeStage


def _run(targets, scope, **kw):
    ctx = StageContext(scan=Scan(targets), scope=scope, **kw)
    events = []
    ctx.on_event = lambda kind, **f: events.append((kind, f))
    run, out = run_stage(ScopeStage(), targets, ctx)
    return ctx, run, out, events


def test_approves_in_scope_targets_and_explains_rejections():
    ctx, run, out, events = _run(["10.10.0.0/24", "evil.example", "10.10.0.20"],
                                 ScopeSpec(["10.10.0.0/24"], ["10.10.0.1"], authorization_sha256="ab" * 32))
    (approved,) = out.items
    assert run.status is RunStatus.COMPLETED and "10.10.0.20" in approved.approved
    assert "10.10.0.1" not in approved.approved and len(approved.approved) == 9      # 8 pieces + the host
    assert [r.target for r in approved.rejected] == ["evil.example"]
    assert ("scope.rejected", {"scan": ctx.scan.id, "target": "evil.example",
                               "reason": approved.rejected[0].reason}) in events
    assert ctx.sink.outputs[(ctx.scan.id, "scope")] == [approved]


def test_rules_of_engagement_set_the_rate():
    ctx, run, *_ = _run(["10.10.0.5"], ScopeSpec(["10.10.0.0/24"]), roe=RulesOfEngagement(rate="quiet"))
    assert ctx.governor.profile.name == "quiet" and ctx.scan.rate == "quiet"


def test_nothing_in_scope_fails_the_stage():
    _, run, out, _ = _run(["8.8.8.8"], ScopeSpec(["10.10.0.0/24"]))
    assert run.status is RunStatus.FAILED and run.error == "none of the requested targets is in scope"
    assert out.items[0].rejected[0].target == "8.8.8.8"                 # still saved: the reason matters


def test_an_invalid_or_empty_scope_fails_the_stage():
    _, run, *_ = _run(["10.0.0.5"], ScopeSpec(["10.0.0.0/33"]))
    assert run.status is RunStatus.FAILED and "invalid" in run.error
    _, run, *_ = _run(["10.0.0.5"], ScopeSpec())
    assert run.status is RunStatus.FAILED and "no targets in scope" in run.error


def test_missing_authorization_document_is_noted():
    _, run, out, _ = _run(["10.10.0.5"], ScopeSpec(["10.10.0.0/24"]))
    assert run.status is RunStatus.COMPLETED and "no authorization document" in out.note
