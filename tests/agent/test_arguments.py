"""Tool-argument validation before dispatch: malformed or invalid arguments
never reach the handler, obvious slips are corrected, and the model gets a
message it can act on."""
from __future__ import annotations

import pytest

from autopwn.agent.arguments import ArgumentChecker
from autopwn.agent.tools import ToolRegistry, ToolResult
from autopwn.llm.provider import ToolCall
from tests.conftest import ScriptedLLM, call

SCHEMA = {"type": "object", "properties": {
    "url": {"type": "string"},
    "depth": {"type": "integer", "minimum": 1, "maximum": 3},
    "ratio": {"type": "number"},
    "full": {"type": "boolean"},
    "tags": {"type": "array", "items": {"type": "string"}},
    "mode": {"type": "string", "enum": ["fast", "deep"]}},
    "required": ["url"]}


@pytest.fixture
def reg():
    seen: list[dict] = []
    r = ToolRegistry()
    r.add("probe", "test tool", lambda a, c: (seen.append(a), ToolResult(content="ok"))[1], parameters=SCHEMA)
    r.seen = seen
    return r


def _run(reg, args):
    return reg.dispatch(ToolCall("1", "probe", args))


def test_valid_call_reaches_the_handler(reg):
    assert _run(reg, {"url": "http://a.lab", "depth": 2}).ok
    assert reg.seen == [{"url": "http://a.lab", "depth": 2}]


@pytest.mark.parametrize("args,needle", [
    ({}, "'url' is a required property"),
    ({"url": 5}, "url: 5 is not of type 'string'"),
    ({"url": "x", "mode": "turbo"}, "mode: 'turbo' is not one of"),
    ({"url": "x", "depth": "deep"}, "depth: 'deep' is not of type 'integer'"),
])
def test_invalid_arguments_are_refused_with_a_clear_message(reg, args, needle):
    r = _run(reg, args)
    assert not r.ok and needle in r.error and r.data["invalid_arguments"] is True
    assert r.data["expected"]["url"] == "string (required)"
    assert "one of fast, deep" in r.data["expected"]["mode"]
    assert reg.seen == []


def test_malformed_json_is_refused(reg):
    r = _run(reg, {"_raw": '{"url": "http://a.lab",'})
    assert not r.ok and "not a valid JSON object" in r.error and '"url"' in r.data["received"]
    assert reg.seen == []


def test_non_object_arguments_are_refused(reg):
    assert not reg.dispatch(ToolCall("1", "probe", ["http://a.lab"])).ok
    assert reg.seen == []


def test_obvious_slips_are_corrected(reg):
    assert _run(reg, {"url": "x", "depth": "2", "ratio": "0.5", "full": "TRUE", "tags": "cve, exposure"}).ok
    assert reg.seen[-1] == {"url": "x", "depth": 2, "ratio": 0.5, "full": True, "tags": ["cve", "exposure"]}


def test_numeric_bounds_are_clamped(reg):
    _run(reg, {"url": "x", "depth": 9})
    _run(reg, {"url": "x", "depth": -4})
    _run(reg, {"url": "x", "depth": 2.0})
    assert [a["depth"] for a in reg.seen] == [3, 1, 2]


def test_booleans_are_not_mistaken_for_numbers():
    assert ArgumentChecker(SCHEMA).coerce({"depth": True}) == {"depth": True}


def test_unusable_schema_lets_the_call_through():
    r = ToolRegistry()
    r.add("odd", "mcp tool with a broken schema", lambda a, c: ToolResult(content="ran"),
          parameters={"type": "not-a-type"})
    assert not ArgumentChecker({"type": "not-a-type"}).active
    assert r.dispatch(ToolCall("1", "odd", {"anything": 1})).ok


def test_scope_gate_sees_corrected_arguments(make_session):
    s = make_session(targets=["app.lab"])
    s.set_scope(authorized=True)
    # one string where an array is expected: corrected to a list, then the gate checks every entry
    r = s.registry.dispatch(ToolCall("1", "template_scan", {"targets": "http://app.lab, http://evil.example"}),
                            s.ctx)
    assert not r.ok and "evil.example" in r.error and r.data.get("blocked")


def test_model_gets_the_error_back_through_the_loop(make_session):
    llm = ScriptedLLM([call("web_recon"), call("dns_lookup", host=["not", "a", "string"])])
    s = make_session(llm, targets=["app.lab"])
    s.chat("recon it")
    msgs = [m.content for m in s.agent.conversation.messages if m.role == "tool"]
    assert "'url' is a required property" in msgs[0]
    assert "host: ['not', 'a', 'string'] is not of type 'string'" in msgs[1]
