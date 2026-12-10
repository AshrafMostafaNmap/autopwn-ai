"""Which tools the agent sees, and when.

Sending every tool spec on every step costs tokens and invites the model to
skip methodology steps, so tools are offered by phase. But a strict phase
split hid tools exactly where they are needed: the recon prompt said "start
with web_deep_scan" while that tool was detection-only, browser exploration
vanished during detection, and memory tools were recon-only.

This table is the single place that says, for every native tool, its
category and the phases it is offered in. `apply_toolsets` stamps it onto
the registry once every tool is registered (a test fails if a native tool is
missing). Untagged tools (CORE, MCP tools) are always offered, and
`load_tools(category)` brings another category into every phase for the rest
of the session, e.g. a direct "check this URL for XSS" during recon.
"""
from __future__ import annotations

from typing import Any

from .tools import ToolRegistry, ToolResult

ALL_PHASES = ("recon", "planning", "detection", "verify", "report")

# category → (phases it is offered in, tool names); phases None = always
TOOLSETS: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {
    "core": (None, ("advance_phase", "record_observation", "finish", "read_output", "load_tools",
                    "remember", "recall_target", "lookup_technique", "get_playbook",
                    "list_findings", "coverage_status", "scan_status", "list_assets")),
    "pipeline": (("recon", "planning", "detection", "verify"), ("start_scan",)),
    "retest": (("verify", "report"), ("retest_findings",)),
    "intel": (("recon", "detection", "verify", "report"), ("intel_lookup", "intel_matches", "intel_feed_status")),
    "recon": (("recon",), ("web_recon", "dns_lookup", "network_scan", "tls_inspect", "apk_inventory")),
    "scanners": (("recon",), ("http_probe", "subdomain_discovery", "dns_records", "known_urls", "crawl",
                              "content_discovery")),
    "browser": (("recon", "detection", "verify"),
                ("browser_open", "browser_snapshot", "browser_click", "browser_fill", "browser_press",
                 "browser_login", "browser_dom", "browser_console", "browser_sources", "browser_network",
                 "browser_performance", "browser_application", "browser_security", "browser_screenshot",
                 "browser_crawl")),
    "workflow": (("recon", "planning", "detection"), ("web_deep_scan",)),
    "detection": (("detection",), ("template_scan", "browser_audit", "browser_dom_xss", "detect_web",
                                   "detect_network", "detect_server", "detect_mobile")),
    "verify": (("detection", "verify"), ("verify_findings", "plan_validation", "validate_findings")),
    "report": (("report",), ("generate_report", "write_executive_summary")),
}
LOADABLE = tuple(c for c in TOOLSETS if c != "core")

# Read-only tools that share no state with each other (no browser, no
# findings or phase changes): several in one step may run at the same time.
PARALLEL_SAFE = frozenset({
    "plan_validation",
    "recall_target", "lookup_technique", "get_playbook", "list_findings", "coverage_status", "scan_status",
    "list_assets", "read_output", "intel_lookup", "intel_matches", "intel_feed_status", "dns_lookup", "dns_records", "tls_inspect", "subdomain_discovery", "known_urls",
})


def apply_toolsets(registry: ToolRegistry) -> list[str]:
    """Stamp category + phases onto every native tool. Returns the names of
    native tools the table does not know (should be empty)."""
    owner = {name: (cat, phases) for cat, (phases, names) in TOOLSETS.items() for name in names}
    unknown = []
    for tool in registry.tools():
        if tool.source != "native":
            continue
        if tool.name not in owner:
            unknown.append(tool.name)
            continue
        tool.category, tool.phase = owner[tool.name][0], owner[tool.name][1]
        tool.parallel = tool.name in PARALLEL_SAFE
    return unknown


def register_toolset_tools(registry: ToolRegistry, current_phase=lambda: None) -> None:
    def load_tools(args: dict[str, Any], _ctx) -> ToolResult:
        cats = registry.categories()
        category = (args.get("category") or "").strip().lower()
        phase = current_phase()
        if not category:
            listing = {c: {"tools": names,
                           "offered_now": bool(names) and registry.visible(registry.get(names[0]), phase)}
                       for c, names in cats.items() if c in LOADABLE}
            return ToolResult(content="tool categories (load one with load_tools(category))",
                              data={"phase": phase, "categories": listing})
        if category not in LOADABLE or category not in cats:
            return ToolResult.fail(f"unknown category '{category}'", available=[c for c in LOADABLE if c in cats])
        registry.unlocked.add(category)
        return ToolResult(content=f"{category} tools are now available in every phase",
                          data={"category": category, "tools": cats[category]})

    registry.add(
        "load_tools",
        "Make another category of tools available now, without changing phase (e.g. 'detection' to test "
        "a URL the operator asked about during recon). Call with no category to list the categories.",
        load_tools,
        parameters={"type": "object", "properties": {
            "category": {"type": "string", "enum": list(LOADABLE)}}},
    )
