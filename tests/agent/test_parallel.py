"""Parallel read-only tool calls (T1.9)."""
from __future__ import annotations

import threading
import time

from autopwn.agent.loop import Agent
from autopwn.agent.modes import ApprovalGate, Mode
from autopwn.agent.tools import ToolRegistry, ToolResult
from autopwn.agent.toolsets import PARALLEL_SAFE
from autopwn.core.config import Config
from autopwn.llm.provider import LLMResponse, ToolCall, Usage
from tests.conftest import ScriptedLLM


def _agent(calls, gate=None):
    running, peak, order = [0], [0], []
    lock = threading.Lock()

    def slow(name):
        def h(a, c):
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            time.sleep(0.25)
            with lock:
                running[0] -= 1
                order.append(name)
            return ToolResult(content=f"{name}:{a.get('n')}")
        return h
    reg = ToolRegistry()
    for name, parallel in (("look", True), ("act", False)):
        reg.add(name, "t", slow(name))
        reg.get(name).parallel = parallel
    cfg = Config()
    cfg.logging.console = False
    resp = LLMResponse(content=None, usage=Usage(total_tokens=1),
                       tool_calls=[ToolCall(f"c{i}", n, {"n": i}) for i, n in enumerate(calls)])
    agent = Agent(ScriptedLLM([resp]), reg, config=cfg, gate=gate)
    return agent, peak, order


def _results(agent):
    return [m.content for m in agent.conversation.messages if m.role == "tool"]


def test_read_only_calls_run_together_and_answer_in_order():
    agent, peak, _ = _agent(["look", "look", "look"])
    t = time.monotonic()
    agent.run("go")
    assert time.monotonic() - t < 0.6 and peak[0] == 3
    assert [r.split("\n")[1] for r in _results(agent)] == ["look:0", "look:1", "look:2"]


def test_nothing_runs_ahead_of_an_earlier_call():
    agent, peak, order = _agent(["act", "look", "look", "act", "look"])
    agent.run("go")
    assert [r.split("\n")[1] for r in _results(agent)] == ["act:0", "look:1", "look:2", "act:3", "look:4"]
    assert order[0] == "act" and order[3] == "act" and order[1:3] == ["look", "look"] and order[4] == "look"
    assert peak[0] == 2                                   # only the two adjacent lookups overlapped


def test_human_in_the_loop_runs_nothing_concurrently():
    agent, peak, _ = _agent(["look", "look"], gate=ApprovalGate(Mode.HITL, lambda c, t: True))
    agent.run("go")
    assert peak[0] == 1 and len(_results(agent)) == 2


def test_session_marks_only_read_only_tools(make_session):
    s = make_session()
    marked = {t.name for t in s.registry.tools() if t.parallel}
    assert marked == PARALLEL_SAFE & set(s.registry.names())
    assert not ({"browser_open", "start_scan", "advance_phase", "verify_findings"} & marked)
