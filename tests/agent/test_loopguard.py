"""Loop detector: identical (tool, arguments, result) calls within a turn get a
runtime note, then stop the turn; calls whose result changes never count."""
from __future__ import annotations

import pytest

from autopwn.agent.loop import Agent
from autopwn.agent.loopguard import STOP_AT, WARN_AT, LoopGuard, fingerprint
from autopwn.agent.tools import ToolRegistry, ToolResult
from autopwn.core.config import Config
from tests.conftest import ScriptedLLM, call


def test_verdicts_by_repeat_count():
    g = LoopGuard()
    verdicts = [g.record("probe", {"a": 1}, "same")[0] for _ in range(STOP_AT)]
    assert verdicts == ["ok"] * (WARN_AT - 1) + ["warn"] * (STOP_AT - WARN_AT) + ["stop"]


def test_argument_order_does_not_matter_but_values_do():
    assert fingerprint("t", {"a": 1, "b": 2}, "r") == fingerprint("t", {"b": 2, "a": 1}, "r")
    assert fingerprint("t", {"a": 1}, "r") != fingerprint("t", {"a": 2}, "r")
    assert fingerprint("t", {"a": 1}, "r") != fingerprint("t", {"a": 1}, "r2")


def test_changing_results_never_count():
    g = LoopGuard()
    assert all(g.record("scan_status", {"id": 1}, f"progress {i}/9")[0] == "ok" for i in range(9))


def test_reset_clears_counts():
    g = LoopGuard()
    for _ in range(WARN_AT):
        g.record("probe", {}, "x")
    g.reset()
    assert g.record("probe", {}, "x") == ("ok", 1)


def test_bad_thresholds_are_rejected():
    with pytest.raises(ValueError):
        LoopGuard(warn_at=5, stop_at=5)


def _agent(script, result="ok"):
    cfg = Config()
    cfg.logging.console = False
    reg = ToolRegistry()
    reg.add("probe", "p", lambda a, c: ToolResult(content=result if not callable(result) else result()))
    return Agent(ScriptedLLM(script), reg, config=cfg)


def test_agent_warns_then_stops_a_stuck_turn():
    agent = _agent([call("probe", cid=f"c{i}") for i in range(10)])
    res = agent.run("go")
    assert res.reason == "loop" and "`probe`" in res.error and str(STOP_AT) in res.error
    tool_msgs = [m.content for m in agent.conversation.messages if m.role == "tool"]
    assert len(tool_msgs) == STOP_AT
    assert "[runtime note]" not in tool_msgs[WARN_AT - 2]
    assert "[runtime note]" in tool_msgs[WARN_AT - 1]
    # the note sits after the frame, never inside the untrusted data
    assert tool_msgs[WARN_AT - 1].index("<<<END_TOOL_OUTPUT") < tool_msgs[WARN_AT - 1].index("[runtime note]")


def test_stop_answers_every_pending_call():
    from autopwn.llm.provider import LLMResponse, ToolCall, Usage
    batch = LLMResponse(content=None, usage=Usage(total_tokens=1),
                        tool_calls=[ToolCall(f"b{i}", "probe", {}) for i in range(STOP_AT + 2)])
    agent = _agent([batch])
    assert agent.run("go").reason == "loop"
    answered = {m.tool_call_id for m in agent.conversation.messages if m.role == "tool"}
    assert answered == {f"b{i}" for i in range(STOP_AT + 2)}


def test_next_turn_starts_fresh():
    agent = _agent([call("probe", cid=f"c{i}") for i in range(STOP_AT)] + [call("probe", cid="n1")])
    assert agent.run("go").reason == "loop"
    assert agent.run("again").reason == "stop"         # one call, then the scripted final answer


def test_polling_with_progress_is_not_a_loop():
    counter = iter(range(100))
    agent = _agent([call("probe", cid=f"c{i}") for i in range(8)], result=lambda: f"progress {next(counter)}")
    assert agent.run("poll").reason == "stop"
