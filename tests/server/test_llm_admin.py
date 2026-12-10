"""Admin Models page (T8.8): models, keys and default budgets from the dashboard.

Only an admin; keys go in once and never come back (not in a response, the
audit trail or a log); llm.json stays mode 600 and is shared with
`autopwn-server models`; every process sees a change without a restart."""
from __future__ import annotations

import json
import stat
from types import SimpleNamespace

import litellm
import pytest

from autopwn.server.llm import LlmGateway
from autopwn.server.sessions import Principal
from tests.server.test_isolation import staff_account
from tests.server.test_policy import _setup

SECRET = "sk-ant-admin-page-secret-9f3c"
MODEL = "anthropic/claude-sonnet-5-5"


@pytest.fixture
def world(tmp_path, monkeypatch):
    for v in ("AUTOPWN_SERVER_MODELS", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(v, raising=False)
    srv, admin, lab, student = _setup(tmp_path)
    sup = staff_account(srv, admin, "sup")
    viewer = staff_account(srv, admin, "watch", "viewer")
    return srv, admin, lab, student, sup, viewer


def path_of(srv):
    return srv.ctx.settings.data_dir / "llm.json"


def everything_said(srv, *responses) -> str:
    """Every response, the whole audit trail and the server's view, as text."""
    return "\n".join([*(r.text for r in responses), json.dumps(srv.ctx.audit.entries(limit=10_000)),
                      json.dumps(srv.ctx.llm.admin_view())])


def test_admin_manages_models_keys_and_defaults(world):
    srv, admin, lab, *_ = world
    path_of(srv).parent.mkdir(parents=True, exist_ok=True)
    path_of(srv).write_text(json.dumps({"models": {}, "lab_budgets": {lab["id"]: 777}, "note": "kept"}))
    said = []

    cfg = srv.call("GET", "/api/llm/config", admin).json()
    assert cfg["models"] == [] and cfg["keys"] == []
    anthropic = next(p for p in cfg["providers"] if p["id"] == "anthropic")
    assert anthropic["env_var"] == "ANTHROPIC_API_KEY" and MODEL in anthropic["featured"]
    assert next(p for p in cfg["providers"] if p["id"] == "ollama")["requires_key"] is False

    r = srv.call("PUT", f"/api/llm/models/{MODEL}", admin, json={})
    assert r.status_code == 200 and r.json()["api_key_env"] == "ANTHROPIC_API_KEY"    # the provider's default
    said.append(r)
    m = srv.call("GET", "/api/llm/config", admin).json()["models"][0]
    assert (m["id"], m["provider"], m["key_set"], m["key_required"]) == (MODEL, "anthropic", False, True)

    r = srv.call("PUT", "/api/llm/keys/ANTHROPIC_API_KEY", admin, json={"value": SECRET})
    assert r.status_code == 200 and r.json() == {"name": "ANTHROPIC_API_KEY", "set": True}
    said.append(r)
    cfg = srv.call("GET", "/api/llm/config", admin)
    said.append(cfg)
    key = cfg.json()["keys"][0]
    assert key == {"name": "ANTHROPIC_API_KEY", "set": True, "source": "server", "hint": "…9f3c",
                   "used_by": [MODEL]}
    assert cfg.json()["models"][0]["key_set"] is True

    r = srv.call("PUT", "/api/llm/models/ollama/llama3.1", admin, json={"api_base": "http://ollama:11434"})
    assert r.json() == {"id": "ollama/llama3.1", "api_base": "http://ollama:11434"}
    r = srv.call("PUT", "/api/llm/defaults", admin, json={"student_budget": 1234, "lab_budget": 50_000})
    assert r.json() == {"student_budget": 1234, "lab_budget": 50_000}
    assert srv.call("PUT", "/api/llm/defaults", admin, json={"student_budget": -1}).status_code == 422

    on_disk = json.loads(path_of(srv).read_text())
    assert on_disk["keys"] == {"ANTHROPIC_API_KEY": SECRET} and on_disk["student_budget"] == 1234
    assert on_disk["lab_budgets"] == {lab["id"]: 777} and on_disk["note"] == "kept"    # not ours: kept
    assert stat.S_IMODE(path_of(srv).stat().st_mode) == 0o600
    assert not list(path_of(srv).parent.glob(".llm-*.tmp"))                        # no temp file left

    r = srv.call("DELETE", "/api/llm/keys/ANTHROPIC_API_KEY", admin)
    assert r.json() == {"name": "ANTHROPIC_API_KEY", "set": False}
    cfg = srv.call("GET", "/api/llm/config", admin).json()
    assert cfg["models"][0]["key_set"] is False and cfg["keys"][0]["set"] is False
    assert srv.call("DELETE", "/api/llm/keys/ANTHROPIC_API_KEY", admin).status_code == 404
    assert srv.call("DELETE", "/api/llm/models/ollama/llama3.1", admin).json() == {"ok": True}
    assert srv.call("DELETE", "/api/llm/models/ollama/llama3.1", admin).status_code == 404
    assert srv.ctx.llm.offered() == [MODEL]

    actions = [e["action"] for e in srv.ctx.audit.entries(limit=1000) if e["action"].startswith("llm.")]
    assert {"llm.model.set", "llm.key.set", "llm.key.remove", "llm.model.remove", "llm.defaults"} <= set(actions)
    key_set = next(e for e in srv.ctx.audit.entries(action="llm.key.set"))
    assert key_set["actor"] == "doctor" and key_set["data"] == {"result": "ok", "name": "ANTHROPIC_API_KEY"}
    assert SECRET not in everything_said(srv, *said)


def test_only_an_admin(world):
    srv, admin, lab, student, sup, viewer = world
    calls = [("GET", "/api/llm/config", None), ("PUT", f"/api/llm/models/{MODEL}", {}),
             ("DELETE", f"/api/llm/models/{MODEL}", None), ("PUT", "/api/llm/keys/ANTHROPIC_API_KEY",
                                                              {"value": SECRET}),
             ("DELETE", "/api/llm/keys/ANTHROPIC_API_KEY", None), ("PUT", "/api/llm/defaults", {"lab_budget": 1}),
             ("POST", "/api/llm/test", {"model": MODEL})]
    for tok in (sup, viewer, student):
        for method, url, body in calls:
            r = srv.call(method, url, tok, **({"json": body} if body is not None else {}))
            assert r.status_code == 403, (method, url, r.text)
    assert srv.call("GET", "/api/llm/config").status_code == 401
    assert not path_of(srv).exists() and srv.ctx.llm.offered() == []


def test_a_new_model_is_offered_at_once_everywhere(world):
    srv, admin, lab, student, *_ = world
    other_process = LlmGateway(srv.ctx.db, path_of(srv))           # e.g. a second API worker
    ali = srv.ctx.accounts.by_username("ali")
    ws = srv.ctx.workspaces.get(Principal(ali, "s-ali", lab["id"], "127.0.0.1", "c"))
    try:
        assert ws.handle("offered_models", {}) == {"models": []}
        assert srv.call("PUT", f"/api/llm/models/{MODEL}", admin, json={}).status_code == 200
        assert ws.handle("offered_models", {}) == {"models": [MODEL]}
        assert srv.call("GET", "/api/llm/models", student).json()["models"] == [MODEL]
        assert srv.call("GET", "/api/me/profile", admin).json()["offered_models"] == [MODEL]
        assert other_process.offered() == [MODEL]

        # `autopwn-server models llm.json` writes the same file: picked up without a restart
        data = json.loads(path_of(srv).read_text())
        data["models"]["openai/gpt-5.5"] = {"api_key_env": "OPENAI_API_KEY"}
        path_of(srv).write_text(json.dumps(data))
        assert ws.handle("offered_models", {}) == {"models": ["anthropic/claude-sonnet-5-5", "openai/gpt-5.5"]}
        assert other_process.offered() == srv.ctx.llm.offered()

        # a broken hand edit doesn't take the models away
        path_of(srv).write_text("{not json")
        assert srv.ctx.llm.offered() == ["anthropic/claude-sonnet-5-5", "openai/gpt-5.5"]
    finally:
        srv.ctx.workspaces.close()


def test_environment_models_stay_out_of_the_file(world, monkeypatch):
    srv, admin, *_ = world
    monkeypatch.setenv("AUTOPWN_SERVER_MODELS", "ollama/llama3.1")
    gw = LlmGateway(srv.ctx.db, path_of(srv))
    srv.ctx.__dict__["llm"] = gw
    assert srv.call("PUT", "/api/llm/defaults", admin, json={"student_budget": 10}).status_code == 200
    assert json.loads(path_of(srv).read_text())["models"] == {}
    assert srv.call("GET", "/api/llm/config", admin).json()["models"][0]["source"] == "environment"
    assert srv.call("DELETE", "/api/llm/models/ollama/llama3.1", admin).status_code == 409


@pytest.mark.parametrize("model,body", [
    ("claude", {}), ("unknown/model-x", {}), ("anthropic/../etc", {}), ("anthropic/a b", {}),
    ("openai_compatible/qwen", {}), ("azure/gpt-5", {}),                         # need an API base
    ("ollama/llama3.1", {"api_base": "ftp://ollama"}), ("ollama/llama3.1", {"api_key_env": "BAD-NAME"}),
])
def test_bad_model_ids_and_settings_are_refused(world, model, body):
    srv, admin, *_ = world
    r = srv.call("PUT", f"/api/llm/models/{model}", admin, json=body)
    assert r.status_code in (400, 404), r.text
    assert srv.ctx.llm.offered() == []


def test_bad_key_names_and_values_are_refused_without_an_echo(world):
    srv, admin, *_ = world
    for name in ("BAD-NAME", "1ABC", "A", "x" * 70):
        assert srv.call("PUT", f"/api/llm/keys/{name}", admin, json={"value": SECRET}).status_code == 400
    for value in ("", "  ", f"{SECRET} {SECRET}", "k" * 5000):
        r = srv.call("PUT", "/api/llm/keys/GOOD_KEY", admin, json={"value": value})
        assert r.status_code == 400 and (not value.strip() or value not in r.text)
    assert SECRET not in r.text
    assert srv.call("PUT", "/api/llm/models/openai_compatible/qwen", admin,
                    json={"api_base": "http://vllm:8000/v1", "api_key_env": "VLLM_KEY"}).status_code == 200
    assert srv.call("GET", "/api/llm/config", admin).json()["keys"] == [
        {"name": "VLLM_KEY", "set": False, "source": "", "hint": "", "used_by": ["openai_compatible/qwen"]}]


def _fake_response(**_kw):
    msg = SimpleNamespace(content="ok", tool_calls=None)
    return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")],
                           usage=SimpleNamespace(prompt_tokens=12, completion_tokens=1, total_tokens=13),
                           model=MODEL, _hidden_params={})


def test_test_sends_a_tiny_prompt_through_the_gateway(world, monkeypatch):
    srv, admin, *_ = world
    srv.call("PUT", f"/api/llm/models/{MODEL}", admin, json={})
    r = srv.call("POST", "/api/llm/test", admin, json={"model": MODEL})
    assert r.json()["ok"] is False and "no API key" in r.json()["error"]          # caught before any call

    srv.call("PUT", "/api/llm/keys/ANTHROPIC_API_KEY", admin, json={"value": SECRET})
    seen = {}
    monkeypatch.setattr(litellm, "completion", lambda **kw: seen.update(kw) or _fake_response())
    ok = srv.call("POST", "/api/llm/test", admin, json={"model": MODEL})
    out = ok.json()
    assert out["ok"] is True and out["reply"] == "ok" and out["latency_ms"] >= 0
    assert out["usage"] == {"prompt_tokens": 12, "completion_tokens": 1}
    assert seen["model"] == MODEL and seen["api_key"] == SECRET and seen["num_retries"] == 0
    assert seen["max_tokens"] == 16

    def refuse(**kw):
        raise litellm.AuthenticationError(f"invalid x-api-key {kw['api_key']}", llm_provider="anthropic",
                                          model=MODEL)
    monkeypatch.setattr(litellm, "completion", refuse)
    bad = srv.call("POST", "/api/llm/test", admin, json={"model": MODEL})
    assert bad.status_code == 200 and bad.json()["ok"] is False and bad.json()["error"]
    audit = srv.ctx.audit.entries(action="llm.test")[0]
    assert audit["result"] == "error" and audit["data"]["model"] == MODEL
    assert SECRET not in everything_said(srv, ok, bad)
    assert srv.call("POST", "/api/llm/test", admin, json={"model": "openai/none"}).status_code == 404
    assert srv.ctx.llm.used(lab_id=world[2]["id"]) == 0                         # a test is not a student's usage
