"""The engine's service boundary (T5.2): JSON commands and events, embedded."""
from __future__ import annotations

import ast
import json
import re
import threading
from pathlib import Path

import pytest

from autopwn.service import COMMANDS, EngineClient, EngineService, LocalTransport, ServiceError
from tests.conftest import ScriptedLLM, call, say

ROOT = Path(__file__).resolve().parent.parent


def _client(make_session, llm=None, **kw):
    svc = EngineService(lambda resume=None: make_session(llm or ScriptedLLM(), resume=resume, **kw))
    client = EngineClient(LocalTransport(svc))
    client.start()
    return svc, client


def test_every_client_command_exists_and_frames_are_json(make_session):
    used = set(re.findall(r'self\.call\("([a-z_.]+)"', (ROOT / "autopwn/service/client.py").read_text()))
    assert used and used <= set(COMMANDS), used - set(COMMANDS)
    svc, client = _client(make_session)
    frames = []
    original = svc.handle_frame
    svc.handle_frame = lambda f: frames.append(f) or original(f)
    client.state()
    assert frames and all(isinstance(f, str) and json.loads(f)["cmd"] for f in frames)


def test_a_turn_through_the_boundary(make_session):
    svc, client = _client(make_session, ScriptedLLM([say("hello from the engine")]))
    events = []
    client.subscribe(events.append)
    result = client.chat("hi")
    assert result.final == "hello from the engine" and result.reason in ("stop", "finish")
    st = client.state()
    assert st["turns"] == 1 and st["title"] == "hi" and st["busy"] is False
    assert client.last_answer == "hello from the engine" and client.answer_count() == 1
    assert [m.role for m in client.conversation()][-1] == "assistant"
    assert any(e.get("kind") == "llm.result" for e in events)
    assert all(json.loads(json.dumps(e)) == e for e in events)              # events are plain JSON


def test_errors_keep_their_type(make_session):
    svc, client = _client(make_session)
    with pytest.raises(ValueError):
        client.set_scope(targets=["10.0.0.1-50"], authorized=True)               # nmap ranges are refused
    with pytest.raises(ServiceError) as e:
        client.call("no_such_command")
    assert "unknown command" in str(e.value)
    with pytest.raises(ValueError):
        client.update_settings(model="x")                                    # not changeable this way


def test_approvals_are_events_answered_by_command(make_session):
    svc, client = _client(make_session, ScriptedLLM([call("recall_target", host="x"), say("done")]))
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
    svc, client = _client(make_session, ScriptedLLM([call("recall_target", host="x"), say("done")]))
    client.set_mode("hitl")
    asked = threading.Event()
    client.subscribe(lambda ev: ev.get("kind") == "approval.request" and asked.set())
    t = threading.Thread(target=client.chat, args=("recall",))
    t.start()
    assert asked.wait(10)
    client.close()                                                           # nobody will answer now
    t.join(10)
    assert not t.is_alive()


def test_new_session_and_resume(make_session):
    svc, client = _client(make_session, ScriptedLLM([say("one")]))
    client.chat("map app.lab")
    first = svc.session
    saved = client.new_session()
    assert svc.session is not first and isinstance(saved, dict)
    assert client.state()["turns"] == 0
    resumed = client.new_session(resume=str(first.ctx.run_dir))
    assert isinstance(resumed, dict) and client.state()["turns"] == 1


def test_the_tui_only_uses_the_client():
    """No TUI module reaches the engine except the one factory that builds it."""
    for path in (ROOT / "autopwn/tui").glob("*.py"):
        src = path.read_text()
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "session":
                owner = ast.unparse(node.value)
                assert owner in ("self.service",), f"{path.name}: {owner}.session"
            if isinstance(node, ast.ImportFrom) and node.module and node.module.endswith("engine"):
                assert path.name == "app.py", f"{path.name} imports the engine"
