"""External lookup policy (TI.7): off by default, public indicators only."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from autopwn.agent.tools import ToolRegistry
from autopwn.core.config import IntelConfig, load_config
from autopwn.intel.external import ExternalPolicy, lookup, refusal
from autopwn.intel.tools import register_intel_tools

ON = ExternalPolicy(enabled=True)


def test_off_by_default():
    assert IntelConfig().external_lookups is False
    reason, _ = refusal("8.8.8.8", ExternalPolicy())
    assert "off" in reason


@pytest.mark.parametrize("value,why", [
    ("10.0.0.5", "private"), ("172.30.66.66", "private"), ("127.0.0.1", "private"), ("100.64.1.1", "private"),
    ("185.220.101.0/24", "ranges"), ("c2.lab.invalid", "reserved"), ("fileserver.corp", "reserved"),
    ("shop.student-target.com", "scope"), ("api.shop.student-target.com", "scope"), ("nonsense value", "not an"),
])
def test_never_sent(value, why):
    in_scope = lambda v: v == "shop.student-target.com" or v.endswith(".shop.student-target.com")  # noqa: E731
    reason, sent = refusal(value, ON, in_scope)
    assert why in reason and sent == ""


def test_urls_are_reduced_to_their_host():
    assert refusal("https://evil.example.org/reset?user=alice&token=abc", ON) == ("", "evil.example.org")


def test_lookup_calls_each_provider_with_its_key_and_records_it():
    calls, recorded = [], []

    def get(url, headers):
        calls.append((url, headers))
        if "virustotal" in url:
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1}}}}
        if "abuseipdb" in url:
            return {"data": {"abuseConfidenceScore": 100, "totalReports": 42}}
        return {"pulse_info": {"count": 3}}

    res = lookup("hxxp://45.9.148.10/x", ON, get=get, record=lambda **f: recorded.append(f),
                 keys={"virustotal": "vk", "abuseipdb": "ak", "otx": "ok"})
    assert res["sent"] and res["value"] == "45.9.148.10"
    assert {p: r["verdict"] for p, r in res["results"].items()} == {"virustotal": "malicious",
                                                                    "abuseipdb": "malicious", "otx": "suspicious"}
    assert [h for _, h in calls][0] == {"x-apikey": "vk"} and all("/x" not in u for u, _ in calls)
    assert [r["provider"] for r in recorded] == ["virustotal", "abuseipdb", "otx"]


def test_missing_keys_and_errors_do_not_raise():
    def boom(url, headers):
        raise TimeoutError("slow")
    res = lookup("evil.example.org", ON, get=boom, keys={"virustotal": "k"})
    assert res["results"]["virustotal"]["verdict"] == "error"
    assert "no API key" in res["results"]["otx"]["detail"]
    assert res["results"]["abuseipdb"]["verdict"] == "n/a"


def test_agent_tool_follows_the_policy(tmp_path):
    def session(enabled):
        return SimpleNamespace(intel=None, findings=list, targets=["10.10.0.0/24", "shop.student-target.com"],
                               audit=None, config=SimpleNamespace(intel=IntelConfig(external_lookups=enabled)))
    reg = ToolRegistry()
    register_intel_tools(reg, session=session(False))
    r = reg.get("intel_lookup").handler({"value": "8.8.8.8", "external": True}, None)
    assert r.ok and not r.data["sent"] and "off" in r.content
    reg = ToolRegistry()
    register_intel_tools(reg, session=session(True))
    r = reg.get("intel_lookup").handler({"value": "www.shop.student-target.com", "external": True}, None)
    assert not r.data["sent"] and "scope" in r.data["reason"]


def test_config_section(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('[intel]\nexternal_lookups = true\nproviders = ["otx"]\n')
    c = load_config(cfg)
    assert c.intel.external_lookups is True and c.intel.providers == ["otx"]
