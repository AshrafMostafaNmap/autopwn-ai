"""Tool visibility: every native tool is classified, each phase offers what
the prompt tells the agent to use, and load_tools brings in a category."""
from __future__ import annotations

from autopwn.agent.tools import ToolRegistry, ToolResult
from autopwn.agent.toolsets import ALL_PHASES, LOADABLE, TOOLSETS, apply_toolsets
from autopwn.llm.provider import ToolCall
from tests.conftest import ScriptedLLM, call


def _names(s, phase):
    return {x.name for x in s.registry.specs(phase=phase)}


def test_every_native_tool_is_classified(make_session):
    s = make_session()
    assert apply_toolsets(s.registry) == []
    assert all(t.category for t in s.registry.tools() if t.source == "native")


def test_table_names_are_real_tools(make_session):
    s = make_session()
    listed = {n for _, names in TOOLSETS.values() for n in names}
    assert listed <= set(s.registry.names())
    assert len(listed) == sum(len(names) for _, names in TOOLSETS.values())     # no tool in two categories


def test_core_tools_are_offered_in_every_phase(make_session):
    s = make_session()
    for phase in ALL_PHASES:
        assert set(TOOLSETS["core"][1]) <= _names(s, phase), phase


def test_prompted_tools_are_where_the_prompt_uses_them(make_session):
    s = make_session()
    assert "web_deep_scan" in _names(s, "recon")           # "start with web_deep_scan"
    assert {"browser_open", "browser_network", "browser_click"} <= _names(s, "detection")   # "go deeper by hand"
    assert "detect_web" not in _names(s, "recon")           # methodology still holds by default
    assert "generate_report" in _names(s, "report") and "generate_report" not in _names(s, "detection")


def test_load_tools_unlocks_a_category_in_every_phase(make_session):
    s = make_session()
    r = s.registry.dispatch(ToolCall("1", "load_tools", {"category": "detection"}), s.ctx)
    assert r.ok and "detect_web" in r.data["tools"]
    assert "detect_web" in _names(s, "recon") and "detect_web" in _names(s, "report")


def test_load_tools_lists_categories_and_rejects_unknown(make_session):
    s = make_session()
    listing = s.registry.dispatch(ToolCall("1", "load_tools", {}), s.ctx)
    cats = listing.data["categories"]
    assert set(cats) == set(LOADABLE) and listing.data["phase"] == "recon"
    assert cats["scanners"]["offered_now"] is True and cats["report"]["offered_now"] is False
    bad = s.registry.dispatch(ToolCall("2", "load_tools", {"category": "core"}), s.ctx)
    assert not bad.ok                                       # rejected by the schema enum


def test_multi_phase_tools_and_untagged_tools():
    reg = ToolRegistry()
    reg.add("a", "d", lambda a, c: ToolResult(), phase=("recon", "detection"))
    reg.add("b", "d", lambda a, c: ToolResult(), phase="report", category="report")
    reg.add("mcp__x", "d", lambda a, c: ToolResult(), source="mcp:x")
    assert {s.name for s in reg.specs("detection")} == {"a", "mcp__x"}
    assert {s.name for s in reg.specs(None)} == {"a", "b", "mcp__x"}
    reg.unlocked.add("report")
    assert "b" in {s.name for s in reg.specs("recon")}


def test_agent_sees_new_tools_after_load_tools(make_session):
    llm = ScriptedLLM([call("load_tools", category="detection"), call("record_observation", note="x")])
    s = make_session(llm, targets=["app.lab"])
    s.chat("check http://app.lab/?q=1 for xss")
    assert "detect_web" not in llm.tools_seen[0] and "detect_web" in llm.tools_seen[1]


def test_tools_info_shows_phases_and_category(make_session):
    info = {t["name"]: t for t in make_session().tools_info()}
    assert info["browser_open"]["phase"] == "recon/detection/verify"
    assert info["remember"]["phase"] == "any" and info["remember"]["category"] == "core"
