"""The engine's service boundary (T5.2): JSON commands and events between the
student's client and the engine on the team server."""
from __future__ import annotations

import ast
import dataclasses
import json
import re
import threading
from pathlib import Path

import pytest

from autopwn.server.workspace import STUDENT_COMMANDS
from autopwn.service import COMMANDS, EngineClient, ServiceError
from autopwn.service import types as wire
from tests.conftest import ScriptedLLM, call, say
from tests.service.lab import LabTransport

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_ONLY = {"offered_models"}                 # answered by the lab workspace itself


def _client(make_session, llm=None, **kw):
    t = LabTransport(lambda resume=None: make_session(llm or ScriptedLLM(), resume=resume, **kw))
    client = EngineClient(t)
    client.start()
    return t, client


def test_every_client_command_is_a_student_command_and_frames_are_json(make_session):
    used = set(re.findall(r'self\.call\("([a-z_.]+)"', (ROOT / "autopwn/service/client.py").read_text()))
    assert used and used - WORKSPACE_ONLY <= set(COMMANDS) & STUDENT_COMMANDS, used - set(STUDENT_COMMANDS)
    t, client = _client(make_session)
    client.state()
    assert t.frames and all(isinstance(f, str) and json.loads(f)["cmd"] for f in t.frames)


def test_solo_commands_are_gone_from_the_service():
    for gone in ("connect_provider", "disconnect_provider", "set_scope", "set_rate_profile", "set_fallbacks",
                 "update_settings", "add_mcp_server", "add_mcp_preset", "remove_mcp_server", "connect_mcp",
                 "disconnect_mcp", "connect_enabled_mcp", "mcp_presets"):
        assert gone not in COMMANDS
    import autopwn.service as service
    assert not hasattr(service, "LocalTransport")


def test_a_turn_through_the_boundary(make_session):
    t, client = _client(make_session, ScriptedLLM([say("hello from the engine")]))
    events = []
    client.subscribe(events.append)
    result = client.chat("hi")
    assert isinstance(result, wire.AgentResult)
    assert result.final == "hello from the engine" and result.reason in ("stop", "finish")
    st = client.state()
    assert st["turns"] == 1 and st["title"] == "hi" and st["busy"] is False
    assert client.last_answer == "hello from the engine" and client.answer_count() == 1
    assert [m.role for m in client.conversation()][-1] == "assistant"
    assert any(e.get("kind") == "llm.result" for e in events)
    assert all(json.loads(json.dumps(e)) == e for e in events)              # events are plain JSON


def test_errors_keep_their_type(make_session):
    t, client = _client(make_session)
    with pytest.raises(PermissionError):
        client.call("set_scope", targets=["10.0.0.1"], authorized=True)       # the lab sets the scope
    with pytest.raises(PermissionError):
        client.set_model("ollama/llama3.1")                                  # not offered in this lab
    with pytest.raises(ServiceError) as e:
        EngineClient(_Raw(t)).call("no_such_command")
    assert "unknown command" in str(e.value)


class _Raw:
    """The service without the workspace's filter: unknown commands reach it."""

    def __init__(self, t: LabTransport):
        self.t = t

    def request(self, cmd, args):
        return json.loads(self.t.service.handle_frame(json.dumps({"id": 1, "cmd": cmd, "args": args})))


def test_offered_models_come_from_the_server(make_session):
    t, client = _client(make_session)
    assert client.offered_models() == list(t.models)
    state = client.set_model("openai/gpt-4.1-mini")
    assert isinstance(state, wire.ReadyState) and state.ok and client.model == "openai/gpt-4.1-mini"


def test_approvals_are_events_answered_by_command(make_session):
    t, client = _client(make_session, ScriptedLLM([call("recall_target", host="x"), say("done")]))
    client.set_mode("hitl")
    asked = []

    def on_event(ev):
        if ev.get("kind") == "approval.request":
            asked.append(ev)
            threading.Thread(target=client.answer_approval, args=(ev["id"], True)).start()
    client.subscribe(on_event)
    client.chat("recall")
    assert asked and asked[0]["tool"] == "recall_target" and asked[0]["arguments"] == {"host": "x"}
    tool_msg = next(m.content for m in client.conversation() if m.role == "tool")
    assert '"declined": true' not in tool_msg


def test_closing_refuses_pending_approvals(make_session):
    t, client = _client(make_session, ScriptedLLM([call("recall_target", host="x"), say("done")]))
    client.set_mode("hitl")
    asked = threading.Event()
    client.subscribe(lambda ev: ev.get("kind") == "approval.request" and asked.set())
    th = threading.Thread(target=client.chat, args=("recall",))
    th.start()
    assert asked.wait(10)
    client.close()                                                           # nobody will answer now
    th.join(10)
    assert not th.is_alive()


def test_new_session_and_resume(make_session):
    t, client = _client(make_session, ScriptedLLM([say("one")]))
    client.chat("map app.lab")
    first = t.session
    saved = client.new_session()
    assert t.session is not first and isinstance(saved, dict)
    assert client.state()["turns"] == 0
    resumed = client.new_session(resume=str(first.ctx.run_dir))
    assert isinstance(resumed, dict) and client.state()["turns"] == 1


def test_wire_types_match_the_engine():
    """The client's standard-library copies keep the engine's fields."""
    from autopwn.agent.loop import AgentResult
    from autopwn.llm.provider import Message, ToolCall
    from autopwn.session.engine import ReadyState

    def fields(cls, skip=()):
        return [(f.name, f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING)
                for f in dataclasses.fields(cls) if f.name not in skip]
    assert fields(wire.ReadyState) == fields(ReadyState)
    assert fields(wire.AgentResult) == fields(AgentResult)
    assert fields(wire.ToolCall) == fields(ToolCall)
    assert fields(wire.Message) == fields(Message, skip=("tokens",))
    m = Message.assistant("hi", [ToolCall("c1", "recall_target", {"host": "x"})])
    assert wire.Message.from_dict(m.to_dict()) == wire.Message("assistant", "hi",
                                                               [wire.ToolCall("c1", "recall_target", {"host": "x"})])


def test_the_tui_only_uses_the_client():
    """No TUI module reaches the engine: no session object, no engine import."""
    for path in (ROOT / "autopwn/tui").glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "session":
                pytest.fail(f"{path.name}: {ast.unparse(node)}")
            if isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.endswith(("engine", "agent.loop", "llm.provider", "llm.catalog")), \
                    f"{path.name} imports {node.module}"
