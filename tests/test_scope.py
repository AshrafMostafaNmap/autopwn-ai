"""The hard scope gate: no native tool may touch a target outside scope, and
active tools need the operator's authorization."""
from __future__ import annotations

import pytest

from autopwn.govern.scope import ScopeGuard, host_of, matches, validate_entry
from autopwn.llm.provider import ToolCall


@pytest.mark.parametrize("host,entry,ok", [
    ("app.lab", "app.lab", True),
    ("app.lab", "http://app.lab:8080/x", True),
    ("api.app.lab", "app.lab", False),
    ("api.app.lab", "*.app.lab", True),
    ("app.lab", "*.app.lab", True),
    ("evilapp.lab", "*.app.lab", False),
    ("10.0.5.7", "10.0.5.0/24", True),
    ("10.0.6.7", "10.0.5.0/24", False),
    ("10.0.5.7", "10.0.5.7", True),
])
def test_matching(host, entry, ok):
    assert matches(host, entry) is ok


def test_host_extraction():
    assert host_of("https://App.Lab:8443/login?x=1") == "app.lab"
    assert host_of("app.lab:80") == "app.lab"
    assert host_of("10.0.0.1") == "10.0.0.1"
    assert host_of("") == ""


def _guard(scope, out=(), authorized=True):
    return ScopeGuard(lambda: list(scope), lambda: list(out), lambda: authorized)


def test_guard_decisions():
    g = _guard(["*.app.lab", "10.0.5.0/24"], out=["admin.app.lab"])
    assert g.check({"url": "https://www.app.lab/"}, active=True).allowed
    assert not g.check({"url": "https://admin.app.lab/"}, active=True).allowed
    assert "not in scope" in g.check({"host": "example.com"}, active=True).reason
    assert not g.check({"targets": ["www.app.lab", "evil.com"]}, active=True).allowed
    assert g.check({"note": "no target here"}, active=True).allowed
    assert "not authorized" in _guard(["app.lab"], authorized=False).check({"host": "app.lab"}, active=True).reason
    assert _guard(["app.lab"], authorized=False).check({"host": "app.lab"}, active=False).allowed
    assert "no targets are in scope" in _guard([]).check({"host": "app.lab"}, active=False).reason
    inside, outside = g.filter_hosts(["a.app.lab", "admin.app.lab", "x.com"])
    assert inside == ["a.app.lab"] and outside == ["admin.app.lab", "x.com"]


def test_session_blocks_out_of_scope_tool_calls(make_session):
    s = make_session(targets=["app.lab"])
    blocked = s.registry.dispatch(ToolCall("1", "web_recon", {"url": "http://app.lab"}), s.ctx)
    assert not blocked.ok and "not authorized" in blocked.error          # not authorized yet
    s.set_scope(authorized=True)
    out = s.registry.dispatch(ToolCall("2", "network_scan", {"host": "evil.example"}), s.ctx)
    assert not out.ok and "not in scope" in out.error and out.data["blocked"]
    s.set_scope(out_of_scope=["app.lab"])
    again = s.registry.dispatch(ToolCall("3", "web_recon", {"url": "http://app.lab"}), s.ctx)
    assert "OUT of scope" in again.error


def test_every_target_touching_tool_is_gated(make_session):
    s = make_session(targets=["app.lab"])
    touching = {"web_recon", "network_scan", "tls_inspect", "browser_open", "dns_lookup",
                "detect_web", "detect_network", "detect_server"}
    for name in touching:
        assert s.registry.get(name).scoped, name


# ── target ranges: a CIDR target must lie fully inside the scope ──────────

@pytest.mark.parametrize("target,ok,why", [
    ("10.0.0.0/8", False, "addresses"),            # was allowed: the prefix was dropped
    ("10.0.0.0/16", False, "overlaps out-of-scope"),   # exclusions are checked first
    ("10.0.8.0/24", False, "not fully in scope"),
    ("10.0.5.0/24", True, ""),
    ("10.0.5.128/25", True, ""),
    ("10.0.5.7/32", True, ""),
    ("10.0.6.0/24", True, ""),                     # covered by two adjacent /25 entries
    ("10.0.5.0/23", False, "not fully in scope"),  # 10.0.4.0/24 is outside
    ("10.0.7.0/24", False, "overlaps out-of-scope"),
    ("10.0.7.0/26", True, ""),                     # stays clear of the excluded host
    ("10.0.0.0/33", False, "not a valid CIDR"),
    ("10.0.5.1-50", False, "as CIDR"),
    ("10.0.5.*", False, "as CIDR"),
    ("0.0.0.0/0", False, "addresses"),
])
def test_range_targets(target, ok, why):
    g = _guard(["10.0.5.0/24", "10.0.6.0/25", "10.0.6.128/25", "10.0.7.0/24"], out=["10.0.7.200"])
    d = g.check({"host": target}, active=True)
    assert d.allowed is ok, d.reason
    assert why in d.reason


def test_range_respects_excluded_subnet():
    g = _guard(["10.0.0.0/24"], out=["10.0.0.128/25"])
    assert not g.check({"targets": ["10.0.0.0/24"]}, active=True).allowed
    assert g.check({"targets": ["10.0.0.0/25"]}, active=True).allowed


def test_host_with_path_is_not_a_range():
    g = _guard(["10.0.5.0/24"])
    assert g.check({"url": "10.0.5.7/admin"}, active=True).allowed
    assert g.check({"url": "http://10.0.5.7/a/b"}, active=True).allowed


def test_ipv6_ranges():
    g = _guard(["fd00::/120"])
    assert g.check({"host": "fd00::/124"}, active=True).allowed
    assert not g.check({"host": "fd00::/64"}, active=True).allowed          # too large
    assert _guard(["fd00::/64"]).check({"host": "fd00::/112"}, active=True).allowed   # exactly the limit


@pytest.mark.parametrize("entry,bad", [
    ("10.0.0.0/24", False), ("fd00::/64", False), ("*.app.lab", False), ("app.lab", False),
    ("http://app.lab:8080/x", False), ("10.0.0.7", False),
    ("10.0.0.0/33", True), ("10.0.0.1-50", True), ("10.0.0.*", True), ("bad host!", True), ("", True),
])
def test_validate_entry(entry, bad):
    assert bool(validate_entry(entry)) is bad


def test_set_scope_rejects_invalid_entries_and_changes_nothing(make_session):
    s = make_session(targets=["app.lab"])
    with pytest.raises(ValueError, match="not a valid CIDR"):
        s.set_scope(targets=["10.0.0.0/33"], out_of_scope=["x.lab"])
    assert s.targets == ["app.lab"] and s.config.scope.out_of_scope == []


def test_range_target_through_a_real_tool_call(make_session):
    s = make_session(targets=["10.0.5.0/24"])
    s.set_scope(authorized=True)
    out = s.registry.dispatch(ToolCall("1", "network_scan", {"host": "10.0.0.0/8"}), s.ctx)
    assert not out.ok and out.data["blocked"]
