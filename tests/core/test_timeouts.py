"""Timeouts (doctor's rule B1): every network operation and scanner run is
time-boxed, the limits are configurable per profile, and the code cannot add
a scanner run without one."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

import autopwn
import autopwn.adapters.base as ab
from autopwn.core.config import load_config
from autopwn.govern.rate import DEFAULT_TIMEOUTS, PROFILES, SCANNER_TIMEOUTS, RateGovernor, clean_timeouts
from autopwn.llm.provider import ToolCall
from autopwn.recon.runner import ALLOWED_BINARIES, CommandResult

PKG = Path(autopwn.__file__).parent


def test_defaults_and_quiet_stretches_scanner_runs_only():
    bal, quiet = RateGovernor(PROFILES["balanced"]), RateGovernor(PROFILES["quiet"])
    assert bal.timeout("nuclei") == 900 and quiet.timeout("nuclei") == 1800
    assert quiet.timeout("http") == bal.timeout("http") == 15       # per-request limits never stretch


def test_overrides_are_exact():
    g = RateGovernor(PROFILES["quiet"], timeouts={"nuclei": 60, "http": 5})
    assert g.timeout("nuclei") == 60 and g.timeout("http") == 5
    assert g.describe()["timeouts"]["nuclei"] == 60


@pytest.mark.parametrize("raw,problem", [
    ({"nucleii": 10}, "unknown timeout"),
    ({"nuclei": "soon"}, "not a number"),
    ({"nuclei": 0}, "between 0"),
    ({"nuclei": 10 ** 9}, "between 0"),
])
def test_bad_overrides_are_dropped(raw, problem):
    kept, problems = clean_timeouts(raw)
    assert kept == {} and problem in problems[0]


def test_config_table_reaches_the_governor(tmp_path):
    cfg_file = tmp_path / "config.toml"
    cfg_file.write_text('[run]\nprofile = "safe"\n[profiles.safe]\nrate = "quiet"\n'
                        '[profiles.safe.timeouts]\nnuclei = 120\nhttp = 7\n')
    prof = load_config(cfg_file).active_profile()
    g = RateGovernor(PROFILES[prof.rate], timeouts=prof.timeouts)
    assert g.timeout("nuclei") == 120 and g.timeout("http") == 7 and g.timeout("katana") == 400


def test_every_scanner_timeout_is_a_known_binary():
    assert SCANNER_TIMEOUTS - {"openvas"} <= ALLOWED_BINARIES          # openvas speaks GMP, no binary
    assert SCANNER_TIMEOUTS <= set(DEFAULT_TIMEOUTS)


def test_every_adapter_declares_a_timeout():
    from autopwn.adapters import ADAPTERS
    assert len(ADAPTERS) >= 9
    for name, adapter in ADAPTERS.items():
        assert adapter.timeout_key in DEFAULT_TIMEOUTS, name
        assert adapter.binary in ALLOWED_BINARIES or (adapter.binary == "" and name == "openvas"), name


def test_only_adapters_start_scanners():
    """Every scanner run goes through ScannerAdapter.run, which always passes the
    governor's timeout: no other module may import the subprocess runner's run."""
    allowed = {Path("adapters/base.py"), Path("recon/runner.py"), Path("recon/__init__.py"),
               Path("recon/installer.py")}      # the installer fetches tools, it does not scan
    offenders = []
    for path in PKG.rglob("*.py"):
        rel = path.relative_to(PKG)
        if rel in allowed:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("runner") \
                    and any(a.name == "run" for a in node.names):
                offenders.append(str(rel))
    assert offenders == []


def test_scanner_tools_use_the_session_timeouts(make_session, monkeypatch):
    seen: dict[str, float] = {}

    def fake_run(binary, args, **kw):
        seen[binary] = kw["timeout"]
        return CommandResult(ok=True, binary=binary, argv_redacted=[binary], returncode=0, stdout="")
    monkeypatch.setattr(ab, "run", fake_run)
    monkeypatch.setattr(ab, "available", lambda b: True)
    from autopwn.recon import installer
    monkeypatch.setattr(installer, "template_count", lambda: 10)

    s = make_session(targets=["app.lab", "*.app.lab"])
    s.set_scope(authorized=True)
    s.set_rate_profile("quiet")
    calls = {"template_scan": {"targets": ["http://app.lab"]}, "crawl": {"url": "http://app.lab"},
             "content_discovery": {"url": "http://app.lab"}, "http_probe": {"targets": ["app.lab"]},
             "subdomain_discovery": {"domain": "app.lab"}, "dns_records": {"hosts": ["app.lab"]},
             "known_urls": {"domain": "app.lab"}}
    for name, args in calls.items():
        s.registry.dispatch(ToolCall("x", name, args), s.ctx)
    sized = {"nuclei", "ffuf"}                       # these size their limit from the job, never below it
    assert seen and all(seen[b] == s.governor.timeout(b) for b in seen if b not in sized)
    assert all(seen[b] >= s.governor.timeout(b) for b in sized)
    assert s.governor.timeout("nuclei") == 1800      # quiet stretches the default
