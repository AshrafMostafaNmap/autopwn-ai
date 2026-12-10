"""The pipeline as agent tools (T5.3/T5.4)."""
from __future__ import annotations

import json

import pytest

import autopwn.pipeline.orchestrator as orch
from autopwn.core.findings import Finding, SeverityInfo, Status, Target
from autopwn.llm.provider import ToolCall
from autopwn.models import Asset, Service
from autopwn.pipeline import StageOutput
from autopwn.pipeline.base import Stage
from tests.conftest import ScriptedLLM, call
from tests.pipeline.test_stage_validate import ftp


class Emit(Stage):
    def __init__(self, name, make):
        self.name, self.make = name, make

    def execute(self, inputs, ctx):
        return StageOutput(self.make(inputs, ctx))


def _confirmed(inputs, ctx):
    f = Finding(id="F-FTP", title="Anonymous FTP login allowed", target=Target(host="10.0.0.6"),
                severity=SeverityInfo(5.3), port=21, sources=["nse"], status="confirmed",
                validation={"rules": ["nse:ftp-anon"], "recipe": {"validator": "anonymous-ftp",
                                                                  "params": {"host": "10.0.0.6", "port": 21}}})
    return [f]


@pytest.fixture
def fake_pipeline(monkeypatch):
    original = orch.build_stages

    def build(o):
        stages = original(o)
        stages.update({"discovery": Emit("discovery", lambda i, c: [Asset("10.0.0.6", sources=["tcp"])]),
                       "enumeration": Emit("enumeration", lambda i, c: [Service("10.0.0.6", 21, name="ftp")]),
                       "vulnscan": Emit("vulnscan", lambda i, c: i),
                       "normalize": Emit("normalize", _confirmed),
                       "validate": Emit("validate", lambda i, c: i)})
        return stages
    monkeypatch.setattr(orch, "build_stages", build)


def _session(make_session, targets=("10.0.0.0/24",)):
    s = make_session(targets=list(targets))
    s.set_scope(authorized=True)
    return s


def _call(s, name, **args):
    return s.registry.dispatch(ToolCall("1", name, args), s.ctx)


def test_start_scan_runs_the_pipeline_and_findings_join_the_session(make_session, fake_pipeline):
    s = _session(make_session)
    r = _call(s, "start_scan", targets=["10.0.0.0/28"])
    assert r.ok, r.error
    assert r.data["status"] == "completed" and r.data["findings"]["confirmed"] == 1
    assert list(r.data["stages"]) == list(orch.ORDER)
    assert r.data["confirmed"][0]["risk"] == "low" and r.data["confirmed"][0]["title"].startswith("Anonymous")
    assert [f.id for f in s.findings()] == ["F-FTP"] and s.pipeline.reportable()
    assert _call(s, "list_assets").data["assets"][0]["services"][0].startswith("21/tcp ftp")
    assert _call(s, "scan_status", scan_id=r.data["scan_id"]).data["stages"]["risk"]["status"] == "completed"


def test_scope_and_authorization_still_apply(make_session, fake_pipeline):
    s = _session(make_session)
    blocked = _call(s, "start_scan", targets=["192.168.1.0/24"])
    assert not blocked.ok and blocked.data.get("blocked")
    s.set_scope(authorized=False)
    assert "not authorized" in _call(s, "start_scan", targets=["10.0.0.5"]).error


def test_hitl_validation_goes_through_the_approval_gate(make_session):
    s = _session(make_session)
    f = _confirmed([], None)[0]
    asked = []
    s.set_approver(lambda c, t: asked.append((c.name, c.arguments["check"])) or False)
    s.set_mode("hitl")
    assert s.approve_validation(f, {"validator": "anonymous-ftp", "params": {}}) is False
    assert asked == [("validate", "anonymous-ftp")]
    audit = [json.loads(x) for x in (s.ctx.run_dir / "audit.jsonl").read_text().splitlines()]
    assert any(e["action"] == "validation.approval" and e["approved"] is False for e in audit)


def test_retest_findings_replays_the_stored_check(make_session):
    s = _session(make_session, targets=("127.0.0.1",))
    port = ftp(True)
    f = Finding(id="F-1", title="Anonymous FTP login allowed", target=Target(host="127.0.0.1"),
                severity=SeverityInfo(5.3), port=port, status="unconfirmed",
                validation={"recipe": {"validator": "anonymous-ftp", "params": {"host": "127.0.0.1", "port": port}}})
    s.pipeline.adopt([f])
    r = _call(s, "retest_findings")
    assert r.ok and r.data["results"][0]["verdict"] == "still vulnerable"
    assert s.findings()[0].status is Status.CONFIRMED and s.repo.findings()[0].status is Status.CONFIRMED
    assert "nothing to retest" in _call(make_session(), "retest_findings").error


def test_the_agent_can_drive_a_scan(make_session, fake_pipeline):
    llm = ScriptedLLM([call("start_scan", targets=["10.0.0.0/28"])])
    s = make_session(llm, targets=["10.0.0.0/24"])
    s.set_scope(authorized=True)
    s.chat("scan the lab range")
    tool_msg = next(m.content for m in s.agent.conversation.messages if m.role == "tool")
    assert "scan S-" in tool_msg and "confirmed" in tool_msg
    assert "start_scan" in llm.tools_seen[0]                               # offered in recon
