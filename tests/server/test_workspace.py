"""The lab workspace (T7.4): the student's agent on the server, reached over
TLS + WebSocket with the pinned certificate, fenced in by the lab policy."""
from __future__ import annotations

import json
import socket
import threading
import time

import pytest
import uvicorn

from autopwn.client import connect
from autopwn.client.api import ApiClient
from autopwn.client.remote import Closed, RemoteTransport
from autopwn.server.tls import ensure_certificate
from autopwn.service import EngineClient
from tests.conftest import ScriptedLLM, call, say
from tests.server.test_auth import SCOPE, Server
from tests.server.test_llm import _gateway

MODEL = "anthropic/claude-sonnet-5-5"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Live:
    """The real server app (uvicorn, TLS) next to a TestClient for supervisor setup."""

    def __init__(self, tmp_path, perms=None):
        self.srv = Server(tmp_path)
        sup = self.sup = self.srv.supervisor()
        self.lab = self.srv.call("POST", "/api/labs", sup, json={"name": "Week 3", "scope": SCOPE}).json()
        otp = self.srv.call("POST", "/api/users", sup, json={"username": "ali"}).json()["one_time_pin"]
        self.srv.call("POST", f"/api/labs/{self.lab['id']}/members", sup,
                      json={"username": "ali", "data": {"permissions": perms or {"port_scan": False}}})
        tok = self.srv.call("POST", "/api/auth/lab", json={"lab_id": self.lab["id"], "username": "ali",
                                                           "pin": otp}).json()["access_token"]
        self.srv.call("POST", "/api/auth/pin", tok, json={"old_pin": otp, "new_pin": "520741"})
        cert, key, self.fp = ensure_certificate(self.srv.ctx.settings)
        self.port = _free_port()
        self.server = uvicorn.Server(uvicorn.Config(self.srv.app, host="127.0.0.1", port=self.port, log_level="error",
                                                    ssl_certfile=str(cert), ssl_keyfile=str(key), lifespan="off"))
        threading.Thread(target=self.server.run, daemon=True).start()
        end = time.time() + 10
        while not self.server.started and time.time() < end:
            time.sleep(0.05)

    def student(self, tmp_path):
        conn = connect.open_connection(f"127.0.0.1:{self.port}", known=connect.KnownServers(tmp_path / "k.json"),
                                       confirm=lambda fp, a: fp == self.fp)
        api = ApiClient(conn.base_url, ssl_context=conn.ssl)
        api.open_lab(self.lab["id"], "ali", "520741")
        t = RemoteTransport(api, downloads=tmp_path / "downloads", ssl_context=conn.ssl)
        t.connect()
        return api, t, EngineClient(t)

    def stop(self):
        self.srv.ctx.workspaces.close()
        self.server.should_exit = True


@pytest.fixture
def live(tmp_path):
    lv = Live(tmp_path)
    yield lv
    lv.stop()


def _wait(cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_chat_runs_on_the_server_inside_the_lab_policy(live, tmp_path):
    llm = ScriptedLLM([call("network_scan", "c1", host="172.30.66.10"),       # port scan: not allowed for ali
                       call("dns_lookup", "c2", host="example.org"),          # outside the lab's scope
                       say("nothing I may do here")])
    _gateway(live.srv, models=(MODEL,), student=100_000)
    live.srv.ctx.llm._provider_factory = lambda m: llm
    api, t, client = live.student(tmp_path)
    events = []
    client.subscribe(events.append)
    state = client.start()
    assert state["targets"] == ["172.30.66.0/24"] and state["model"] == MODEL and state["authorized"]
    result = client.chat("scan the lab")
    assert result.final == "nothing I may do here"
    tools = [m.content for m in client.conversation() if m.role == "tool"]
    assert "refused by the lab policy: port scan is not allowed" in tools[0]
    assert "refused by the lab policy: target(s) outside your scope" in tools[1]
    audit = live.srv.ctx.audit.entries(lab_id=live.lab["id"], limit=200)
    acts = [(e["action"], e["data"].get("tool"), e["result"]) for e in audit]
    assert ("tool.call", "network_scan", "refused") in acts and ("tool.call", "dns_lookup", "refused") in acts
    assert any(a == "llm.chat" for a, _, _ in acts) and any(a == "workspace.attach" for a, _, _ in acts)
    assert any(e.get("kind") == "tool.blocked" for e in events)
    budget = live.srv.ctx.llm.budget(lab_id=live.lab["id"], user_id=live.srv.ctx.accounts.by_username("ali").id,
                                     token_budget=0)
    assert budget["student_used"] > 0
    t.close()


def test_student_commands_are_fenced(live, tmp_path):
    _gateway(live.srv, models=(MODEL,))
    api, t, client = live.student(tmp_path)
    client.start()
    for cmd, args in [("set_scope", {"targets": ["10.0.0.0/8"]}), ("connect_provider", {"provider_id": "openai",
                                                                                     "key": "sk-x"}),
                      ("add_mcp_server", {"config": {}}), ("update_settings", {"operator": "bob"}),
                      ("set_rate_profile", {"name": "aggressive"})]:
        with pytest.raises(PermissionError):
            client.call(cmd, **args)
    with pytest.raises(PermissionError, match="not offered"):
        client.call("set_model", model_id="openai/gpt-5")
    path = client.export_chat("md")                                         # made on the server, saved here
    assert path.parent == tmp_path / "downloads" and path.read_text().strip()
    t.close()


def test_reconnect_keeps_the_session_and_sign_out_is_reported(live, tmp_path):
    llm = ScriptedLLM([say("first answer")])
    _gateway(live.srv, models=(MODEL,))
    live.srv.ctx.llm._provider_factory = lambda m: llm
    api, t, client = live.student(tmp_path)
    client.start()
    client.chat("hello")
    t.close()                                                                 # the laptop sleeps
    t.connect()
    client.start()                                                            # reattach, not a new session
    assert client.turns == 1 and client.chat_entries()
    events = []
    client.subscribe(events.append)
    live.srv.call("DELETE", f"/api/sessions/{api.session_id}", live.sup)                # the supervisor ends the session
    with pytest.raises(Exception, match="lost|paused"):
        client.state()
    assert _wait(lambda: {"kind": "connection.signed_out"} in events)


def test_validation_needs_the_supervisor(tmp_path):
    from autopwn.core.findings import Finding, SeverityInfo, Target
    from autopwn.server.sessions import Principal
    lv = Live(tmp_path, perms={"validation": "approval"})
    try:
        ali = lv.srv.ctx.accounts.by_username("ali")
        ws = lv.srv.ctx.workspaces.get(Principal(ali, "s1", lv.lab["id"], "127.0.0.1", "c"))
        f = Finding(id="F-1", title="Anonymous FTP", target=Target(host="172.30.66.10"),
                severity=SeverityInfo(5.0), port=21)
        got = []
        th = threading.Thread(target=lambda: got.append(ws._validation_gate(f, {"validator": "anonymous-ftp"})))
        th.start()
        assert _wait(lambda: lv.srv.call("GET", "/api/approvals", lv.sup).json())
        a = lv.srv.call("GET", "/api/approvals", lv.sup).json()[0]
        assert a["what"] == "anonymous-ftp on 172.30.66.10:21" and a["requested_by"] == "ali"
        lv.srv.call("POST", f"/api/approvals/{a['id']}/decide", lv.sup, json={"approve": True})
        th.join(10)
        assert got == ["doctor"]
        lv.srv.call("PUT", f"/api/labs/{lv.lab['id']}/members/ali/permissions", lv.sup, json={"validation": "off"})
        assert ws._validation_gate(f, {"validator": "anonymous-ftp"}) is False
    finally:
        lv.stop()


class FakeWS:
    def __init__(self, script):
        self.script, self.sent, self.closed = list(script), [], False

    def send(self, text):
        self.sent.append(json.loads(text))

    def recv(self):
        while not self.script:
            if self.closed:
                raise Closed(1000)
            time.sleep(0.01)
        item = self.script.pop(0)
        if isinstance(item, Closed):
            raise item
        return json.dumps(item)

    def close(self):
        self.closed = True


def test_transport_pauses_offline_and_restores(tmp_path, monkeypatch):
    import autopwn.client.remote as remote
    monkeypatch.setattr(remote, "BACKOFF", (0.05,))
    api = ApiClient("https://127.0.0.1:1")
    api.access, api.refresh_token = "tok", "r.t"
    hello = {"type": "hello", "lab_id": "LAB-1", "user": "ali"}
    sockets = [FakeWS([hello, Closed(1006)]), FakeWS([hello])]
    events = []
    t = RemoteTransport(api, downloads=tmp_path, opener=lambda url, ssl: sockets.pop(0))
    assert t.url == "wss://127.0.0.1:1/api/workspace"
    t.subscribe(events.append)
    t.connect()
    assert _wait(lambda: {"kind": "connection.restored"} in events)
    assert events[0] == {"kind": "connection.lost"} and t.online
    signed = [FakeWS([hello, {"type": "signed_out"}, Closed(4401)])]
    t2 = RemoteTransport(api, downloads=tmp_path, opener=lambda url, ssl: signed.pop(0))
    ev2 = []
    t2.subscribe(ev2.append)
    t2.connect()
    assert _wait(lambda: ev2 == [{"kind": "connection.signed_out"}])
    out = t2.request("state", {})
    assert not out["ok"] and "paused" in out["error"]["message"]


async def test_the_app_in_team_mode(live, tmp_path, monkeypatch):
    from textual.widgets import Input

    from autopwn.tui.app import AutoPwnApp, EngineEvent
    from autopwn.tui.team import LockScreen
    monkeypatch.setenv("AUTOPWN_HOME", str(tmp_path / "home"))
    _gateway(live.srv, models=(MODEL,))
    live.srv.ctx.llm._provider_factory = lambda m: ScriptedLLM([say("hello from the lab")])
    conn = connect.open_connection(f"127.0.0.1:{live.port}", known=connect.KnownServers(tmp_path / "k.json"),
                                   confirm=lambda *a: True)
    api = ApiClient(conn.base_url, ssl_context=conn.ssl)
    api.open_lab(live.lab["id"], "ali", "520741")
    app = AutoPwnApp(team={"api": api, "idle_lock": 3600})

    async def until(pilot, cond, timeout=10.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if cond():
                return True
            await pilot.pause(0.05)
        return False

    async with app.run_test(size=(120, 40)) as pilot:
        assert await until(pilot, lambda: app.main is not None and app.main.is_mounted and app.client is not None)
        assert app.session is None and app.team_label == "Week 3 · ali"          # nothing runs locally
        prompt = app.main.query_one("#prompt", Input)
        prompt.value = "hi"
        prompt.focus()
        await pilot.press("enter")
        assert await until(pilot, lambda: not app.client.busy and app.client.turns == 1)

        app.post_message(EngineEvent({"kind": "connection.lost"}))
        assert await until(pilot, lambda: app.offline)
        prompt.value = "are you there?"
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert prompt.value == "are you there?" and app.client.turns == 1       # paused, text kept
        app.offline = False

        app.idle_lock = 0.01
        await pilot.pause(0.05)
        app._check_idle()
        assert await until(pilot, lambda: isinstance(app.screen, LockScreen))
        assert not app.transport.online and await until(pilot, lambda: api.access is None)
        app.screen.query_one("#lock-pin", Input).value = "520741"
        app.idle_lock = 3600
        await pilot.press("enter")
        assert await until(pilot, lambda: not app._locked and app.transport.online)
        assert app.client.turns == 1                                             # the same session on the server


def test_supervisor_sees_pauses_and_stops_a_workspace(live, tmp_path):
    llm = ScriptedLLM([say("first answer"), say("second answer")])
    _gateway(live.srv, models=(MODEL,), student=1_000_000)
    live.srv.ctx.llm._provider_factory = lambda m: llm
    api, t, client = live.student(tmp_path)
    events = []
    client.subscribe(events.append)
    client.start()
    client.chat("what is in scope?")
    lab, sup = live.lab["id"], live.sup
    rows = live.srv.call("GET", f"/api/labs/{lab}/workspaces", sup).json()
    ali = next(r for r in rows if r["username"] == "ali")
    assert ali["workspace"]["online"] and ali["workspace"]["turns"] == 1 and ali["sessions"]
    view = live.srv.call("GET", f"/api/labs/{lab}/workspaces/ali", sup).json()
    assert [m["role"] for m in view["messages"]] == ["user", "assistant"]
    assert view["messages"][1]["content"] == "first answer"

    r = live.srv.call("POST", f"/api/labs/{lab}/workspaces/ali/pause", sup, json={"paused": True})
    assert r.json()["paused"]["by"] == "doctor"
    with pytest.raises(PermissionError, match="paused by your supervisor"):
        client.chat("keep going")
    assert client.chat_entries() is not None                                    # reading still works
    assert _wait(lambda: any(e.get("kind") == "notice" and "paused" in e.get("text", "") for e in events))
    live.srv.call("POST", f"/api/labs/{lab}/workspaces/ali/pause", sup, json={"paused": False})
    assert client.chat("keep going").final == "second answer"

    out = live.srv.call("POST", f"/api/labs/{lab}/workspaces/ali/stop", sup).json()
    assert out["closed"] and out["sessions_ended"] >= 1
    with pytest.raises(Exception, match="lost|paused"):
        client.state()
    assert _wait(lambda: {"kind": "connection.signed_out"} in events)
    assert live.srv.call("POST", f"/api/labs/{lab}/workspaces/ali/pause", sup, json={"paused": True}).status_code == 409
