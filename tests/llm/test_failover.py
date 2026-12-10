"""Model failover: a busy or broken model hands the turn to the next one; a
request that is itself wrong is not retried elsewhere."""
from __future__ import annotations

import json

import pytest

from autopwn.llm.failover import COOLDOWN, FailoverProvider, switchable
from autopwn.llm.provider import LLMError, LLMProvider
from tests.conftest import ScriptedLLM, say


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def busy(kind="RateLimitError"):
    return LLMError(f"{kind} from provider", kind=kind)


def _chain(primary_script, fallback_script, events=None, clock=None):
    primary, fb = ScriptedLLM(primary_script), ScriptedLLM(fallback_script)
    built = []
    p = FailoverProvider(primary, [("b/model", lambda: (built.append(1), fb)[1])], primary_model="a/model",
                         on_event=(lambda k, **f: events.append((k, f))) if events is not None else None,
                         clock=clock or Clock())
    return p, primary, fb, built


def test_rate_limit_moves_to_the_next_model():
    events = []
    p, primary, fb, built = _chain([busy()], [say("from b")], events)
    assert p.complete([]).content == "from b"
    assert p.active_model == "b/model" and built == [1]
    kinds = [k for k, _ in events]
    assert kinds == ["llm.model_failed", "llm.failover"]
    assert events[1][1] == {"model": "b/model", "previous": "a/model", "skipped": ["a/model"]}


def test_fallback_is_built_only_when_needed():
    p, _, _, built = _chain([say("fine")], [])
    assert p.complete([]).content == "fine" and built == []


@pytest.mark.parametrize("kind", ["ContextWindowExceededError", "BadRequestError", "ContentPolicyViolationError"])
def test_request_errors_are_not_retried_elsewhere(kind):
    p, _, fb, built = _chain([busy(kind)], [say("never")])
    with pytest.raises(LLMError) as e:
        p.complete([])
    assert e.value.kind == kind and built == []


def test_failed_model_cools_down_then_is_tried_again():
    clock = Clock()
    p, primary, fb, _ = _chain([busy(), say("primary back")], [say("b1"), say("b2")], clock=clock)
    assert p.complete([]).content == "b1"
    assert p.complete([]).content == "b2"           # primary skipped while cooling
    assert len(primary.calls) == 1
    clock.t += COOLDOWN + 1
    assert p.complete([]).content == "primary back"
    assert p.active_model == "a/model"


def test_every_model_failing_reports_all():
    p, *_ = _chain([busy()], [busy("ServiceUnavailableError")])
    with pytest.raises(LLMError) as e:
        p.complete([])
    assert "every model failed (a/model, b/model)" in str(e.value) and e.value.kind == "ServiceUnavailableError"


def test_all_cooling_still_tries_everything():
    clock = Clock()
    p, *_ = _chain([busy(), say("a ok")], [busy("Timeout")], clock=clock)
    with pytest.raises(LLMError):
        p.complete([])
    assert p.complete([]).content == "a ok"          # nothing is ready, so both are tried again


def test_provider_errors_carry_their_kind(monkeypatch):
    from autopwn.core.config import LLMConfig

    class RateLimitError(Exception):
        pass
    prov = LLMProvider(LLMConfig(model="openai/gpt-4o"))
    monkeypatch.setattr(prov._litellm, "completion", lambda **kw: (_ for _ in ()).throw(RateLimitError("429")))
    with pytest.raises(LLMError) as e:
        prov.complete([])
    assert e.value.kind == "RateLimitError" and switchable(e.value)
    assert LLMError("x").kind == "LLMError" and not switchable(LLMError("x"))


# ── through the session ────────────────────────────────────────────────────

def _session_with(make_session, primary, fallback, fb_model="openai/gpt-4o"):
    def factory(cfg):
        return fallback if cfg.model == fb_model else primary
    return make_session(factory)


def test_session_turn_survives_a_rate_limited_model(make_session):
    s = _session_with(make_session, ScriptedLLM([busy()]), ScriptedLLM([say("answered by the fallback")]))
    s.set_fallbacks(["openai/gpt-4o"])
    seen = []
    s.subscribe(lambda rec: seen.append(rec.get("kind")))
    res = s.chat("hello")
    assert res.reason == "stop" and res.final == "answered by the fallback"
    assert "llm.failover" in seen


def test_fallback_uses_its_own_provider_settings(make_session):
    s = make_session()
    s.creds.set("openai", "sk-test-openai")
    llm = s._llm_config_for("openai/gpt-4o")
    assert llm.provider == "openai" and llm.api_key_env == "OPENAI_API_KEY"
    assert llm.api_key() == "sk-test-openai" and llm.fallbacks == []
    assert s.config.llm.model != "openai/gpt-4o"      # the session's own config is untouched


def test_set_fallbacks_validates_and_persists(make_session, monkeypatch):
    import autopwn.session.engine as eng
    s = make_session()
    monkeypatch.setattr(eng, "model_info", lambda m: {"supports_function_calling": m != "x/no-tools"})
    with pytest.raises(ValueError, match="cannot call tools"):
        s.set_fallbacks(["x/no-tools"])
    assert s.set_fallbacks(["openai/gpt-4o", s.model, "openai/gpt-4o", "groq/llama"]) == []
    assert s.fallback_models == ["openai/gpt-4o", "groq/llama"]        # own model and duplicates dropped
    saved = json.loads(s.settings._path.read_text())
    assert saved["fallbacks"] == ["openai/gpt-4o", "groq/llama"]
    s.set_fallbacks(["openai/o3"], persist=False)
    assert json.loads(s.settings._path.read_text())["fallbacks"] == ["openai/gpt-4o", "groq/llama"]
    s.set_fallbacks([])
    assert s.fallback_models == [] and s.context_stats()["fallbacks"] == []


def test_unknown_models_warn_but_are_allowed(make_session, monkeypatch):
    import autopwn.session.engine as eng
    s = make_session()
    monkeypatch.setattr(eng, "model_info", lambda m: None)
    assert "unverified" in s.set_fallbacks(["local/new-model"])[0]
