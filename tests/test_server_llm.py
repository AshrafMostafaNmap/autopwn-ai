"""LLM gateway (T6.12): server-held keys, model allow-lists, budgets, cost."""
from __future__ import annotations

import json
import stat
import threading

from autopwn.llm.provider import LLMResponse, ToolCall, Usage
from autopwn.server.llm import GatewayConfig
from tests.test_server_policy import _setup

CALLS: list = []


class FakeProvider:
    def __init__(self, model, fail=False):
        self.model, self.fail = model, fail

    def complete(self, messages, tools=None, **extra):
        CALLS.append((self.model, [m.role for m in messages], [t.name for t in tools or []], extra))
        if self.fail:
            raise RuntimeError("upstream 503")
        return LLMResponse("hi", [ToolCall("c1", "network_scan", {"target": "172.30.66.10"})], "tool_calls",
                           Usage(1000, 200, 1200, None), model=self.model)


def _gateway(srv, *, models=("anthropic/claude-sonnet-5-5", "ollama/llama3.1"), student=5000, lab=0, fail=False):
    gw = srv.ctx.llm
    gw.config = GatewayConfig(models={m: {"api_key_env": "SECRET_KEY_ENV"} for m in models},
                              keys={"SECRET_KEY_ENV": "sk-very-secret"}, student_budget=student, lab_budget=lab)
    gw._provider_factory = lambda m: FakeProvider(m, fail)
    return gw


MSG = [{"role": "system", "content": "be careful"}, {"role": "user", "content": "scan the ftp box"}]
TOOLS = [{"name": "network_scan", "description": "nmap", "parameters": {"type": "object", "properties": {}}}]


def test_chat_through_the_gateway_records_usage_and_cost(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    _gateway(srv)
    CALLS.clear()
    r = srv.call("POST", "/api/llm/chat", tok, json={"model": "anthropic/claude-sonnet-5-5", "messages": MSG,
                                                     "tools": TOOLS, "max_tokens": 500})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["tool_calls"][0]["name"] == "network_scan" and out["usage"]["prompt_tokens"] == 1000
    assert out["budget"]["student_used"] == 1200 and out["budget"]["student_left"] == 3800
    assert CALLS == [("anthropic/claude-sonnet-5-5", ["system", "user"], ["network_scan"], {"max_tokens": 500})]
    usage = srv.call("GET", f"/api/llm/usage?lab_id={lab['id']}", sup).json()
    assert usage[0]["username"] == "ali" and usage[0]["calls"] == 1 and usage[0]["cost_usd"] > 0     # catalog price
    audit = srv.ctx.audit.entries(action="llm.chat")[0]
    assert audit["actor"] == "anthropic/claude-sonnet-5-5" and audit["actor_type"] == "model"
    assert audit["data"]["user"] == "ali" and audit["data"]["tools"] == ["network_scan"]
    assert "sk-very-secret" not in r.text and "sk-very-secret" not in json.dumps(srv.ctx.audit.entries())


def test_student_budget_and_lab_budget(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, perms={"token_budget": 3000})
    _gateway(srv, student=100_000)                                  # the member's own budget wins
    body = {"model": "ollama/llama3.1", "messages": MSG, "max_tokens": 700}   # ~730 reserved per call
    assert srv.call("POST", "/api/llm/chat", tok, json=body).status_code == 200            # 1200 used
    assert srv.call("POST", "/api/llm/chat", tok, json=body).status_code == 200            # 2400 used
    r = srv.call("POST", "/api/llm/chat", tok, json=body)
    assert r.status_code == 429 and "2,400 of 3,000" in r.json()["detail"]
    assert any(a["kind"] == "llm.budget" for a in srv.call("GET", "/api/alerts", sup).json())

    assert srv.call("PUT", f"/api/llm/budget/{lab['id']}", sup, json={"tokens": 2000}).status_code == 200
    srv.ctx.labs.set_member_data(lab["id"], srv.ctx.accounts.by_username("ali").id,
                                 permissions={"token_budget": 1_000_000})
    r = srv.call("POST", "/api/llm/chat", tok, json=body)
    assert r.status_code == 429 and "lab's token budget" in r.json()["detail"]
    saved = json.loads((srv.ctx.settings.data_dir / "llm.json").read_text())
    assert saved["lab_budgets"] == {lab["id"]: 2000}
    assert stat.S_IMODE((srv.ctx.settings.data_dir / "llm.json").stat().st_mode) == 0o600


def test_reservations_hold_under_concurrency(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    gw = _gateway(srv, student=6000)
    gate = threading.Event()

    class Slow(FakeProvider):
        def complete(self, *a, **k):
            gate.wait(5)
            return super().complete(*a, **k)
    gw._provider_factory = lambda m: Slow(m)
    results = []
    body = {"model": "ollama/llama3.1", "messages": MSG, "max_tokens": 2000}
    threads = [threading.Thread(target=lambda: results.append(
        srv.call("POST", "/api/llm/chat", tok, json=body).status_code)) for _ in range(5)]
    for t in threads:
        t.start()
    threading.Timer(0.5, gate.set).start()
    for t in threads:
        t.join(10)
    assert sorted(results) == [200, 200, 429, 429, 429]                 # ~2000+ reserved each: only two fit


def test_models_allowed_and_failures(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, perms={"models": ["ollama/llama3.1"]})
    _gateway(srv)
    listed = srv.call("GET", "/api/llm/models", tok).json()
    assert listed["models"] == ["ollama/llama3.1"] and listed["budget"]["student_limit"] == 5000
    assert srv.call("GET", "/api/llm/models", sup).json()["models"] == ["anthropic/claude-sonnet-5-5",
                                                                        "ollama/llama3.1"]
    r = srv.call("POST", "/api/llm/chat", tok, json={"model": "anthropic/claude-sonnet-5-5", "messages": MSG})
    assert r.status_code == 403 and r.json()["detail"]["step"] == "permission"
    r = srv.call("POST", "/api/llm/chat", tok, json={"model": "openai/gpt-x", "messages": MSG})
    assert r.status_code == 403                                                # not allowed for this student
    assert srv.call("POST", "/api/llm/chat", sup, json={"model": "ollama/llama3.1", "messages": MSG}).status_code == 403
    _gateway(srv, fail=True)
    r = srv.call("POST", "/api/llm/chat", tok, json={"model": "ollama/llama3.1", "messages": MSG})
    assert r.status_code == 502 and "upstream 503" in r.json()["detail"]
    assert srv.ctx.llm.used(lab_id=lab["id"]) == 0                             # a failed call costs nothing


def test_config_from_file_and_env(tmp_path, monkeypatch):
    p = tmp_path / "llm.json"
    p.write_text(json.dumps({"models": {"anthropic/claude-sonnet-5-5": {"api_key_env": "ANTHROPIC_API_KEY"}},
                             "keys": {"ANTHROPIC_API_KEY": "sk-x"}, "student_budget": 10}))
    monkeypatch.setenv("AUTOPWN_SERVER_MODELS", "ollama/llama3.1, ")
    cfg = GatewayConfig.load(p)
    assert sorted(cfg.models) == ["anthropic/claude-sonnet-5-5", "ollama/llama3.1"] and cfg.student_budget == 10
    assert "sk-x" not in repr(cfg)
