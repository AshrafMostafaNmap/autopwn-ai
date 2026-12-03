"""One result shape for every tool (T1.10)."""
from __future__ import annotations

import json

from autopwn.agent.tools import ToolResult
from autopwn.detect.model import Candidate
from autopwn.llm.provider import ToolCall


def test_shape_is_summary_data_evidence_next():
    r = ToolResult(content="2 found", data={"n": 2}, evidence=["E-1"], next=["verify_findings"])
    assert json.loads(r.render()) == {"summary": "2 found", "n": 2, "evidence": ["E-1"], "next": ["verify_findings"]}
    assert json.loads(ToolResult.fail("boom", code=3).render()) == {"error": "boom", "code": 3}
    assert json.loads(ToolResult(content="ok", next=["x"]).render()) == {"summary": "ok", "next": ["x"]}
    assert ToolResult(content="plain").render() == "plain"                     # unchanged when there is nothing more


def test_methodology_tools_say_what_comes_next(make_session):
    s = make_session(targets=["app.lab"])
    s.pipeline.add(Candidate("sqli", host="app.lab", url="http://app.lab/?id=1", param="id", method="manual"))
    r = s.registry.dispatch(ToolCall("1", "verify_findings", {}), s.ctx)
    doc = json.loads(r.render())
    assert any("by hand" in step for step in doc["next"])
