"""Rate governor (doctor's rule B1): per-host pacing, back-off on 429/503,
scanner flags from the profile, and the verifier never confirming on a
throttled response."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import httpx
import pytest

import autopwn.adapters.base as ab
import autopwn.recon.network as net
import autopwn.recon.scanners as sc
from autopwn.core.config import Config, ProfileConfig
from autopwn.detect.model import Candidate
from autopwn.detect.verify import SafeVerifier
from autopwn.govern.rate import PROFILES, RateGovernor, governed_client, profile_named, retry_after_seconds
from autopwn.llm.provider import ToolCall
from autopwn.recon.runner import CommandResult


class FakeTime:
    def __init__(self):
        self.now = 1000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.slept.append(s)
        self.now += s


def _gov(name="balanced", rng=lambda: 0.0, events=None):
    t = FakeTime()
    g = RateGovernor(PROFILES[name], clock=t.clock, sleep=t.sleep, rng=rng,
                     on_event=(lambda kind, **f: events.append((kind, f))) if events is not None else None)
    return g, t


# ── pacing ─────────────────────────────────────────────────────────────────

def test_burst_then_steady_rate():
    g, t = _gov("balanced")                       # 5 req/s, burst 10
    waits = [g.wait("app.lab") for _ in range(12)]
    assert waits[:10] == [0.0] * 10               # the burst goes straight through
    assert waits[10] == pytest.approx(0.2) and waits[11] == pytest.approx(0.2)   # then 1/rps apart


def test_hosts_are_paced_independently():
    g, _ = _gov("quiet")                          # burst 4
    for _ in range(4):
        g.wait("a.lab")
    assert g.wait("a.lab") > 0
    assert g.wait("b.lab") == 0.0


def test_tokens_refill_over_time():
    g, t = _gov("quiet")                          # 2 req/s, burst 4
    for _ in range(4):
        g.wait("a.lab")
    t.now += 10                                   # idle: bucket refills (capped at the burst)
    assert [g.wait("a.lab") for _ in range(4)] == [0.0] * 4


def test_jitter_stretches_waits_within_bounds():
    g, _ = _gov("quiet", rng=lambda: 1.0)         # maximum jitter
    for _ in range(4):
        g.wait("a.lab")
    assert g.wait("a.lab") == pytest.approx(0.5 * 1.2)    # 1/2 s + 20 %


def test_port_probes_use_the_port_rate():
    g, _ = _gov("quiet")                          # 50 probes/s, burst 50
    assert all(g.wait("a.lab", kind="port") == 0.0 for _ in range(50))
    assert g.wait("a.lab", kind="port") == pytest.approx(1 / 50)
    assert g.wait("a.lab") == 0.0                 # HTTP bucket untouched


# ── back-off ───────────────────────────────────────────────────────────────

def test_retry_after_seconds_is_honoured():
    events = []
    g, _ = _gov(events=events)
    assert g.observe("a.lab", 429, {"retry-after": "7"}) == 7
    assert g.wait("a.lab") == pytest.approx(7)
    assert events[0][0] == "rate.backoff" and events[0][1]["host"] == "a.lab"


def test_retry_after_http_date_and_cap():
    later = format_datetime(datetime.now(UTC) + timedelta(seconds=30), usegmt=True)
    assert 25 <= retry_after_seconds(later) <= 31
    assert retry_after_seconds("soon") is None and retry_after_seconds(None) is None
    g, _ = _gov()
    assert g.observe("a.lab", 503, {"Retry-After": "86400"}) == 300      # capped at 5 minutes


def test_exponential_backoff_without_header_and_reset():
    g, _ = _gov()
    assert [g.observe("a.lab", 429) for _ in range(3)] == [2, 4, 8]
    g.observe("a.lab", 200)
    assert g.observe("a.lab", 429) == 2           # strikes cleared by a normal response


def test_backoff_also_pauses_port_probes():
    g, _ = _gov()
    g.observe("a.lab", 429, {"retry-after": "5"})
    assert g.wait("a.lab", kind="port") == pytest.approx(5)


def test_set_profile_resets_buckets():
    g, _ = _gov("quiet")
    for _ in range(5):
        g.wait("a.lab")
    g.set_profile(PROFILES["aggressive"])
    assert g.profile.name == "aggressive" and g.wait("a.lab") == 0.0


# ── profiles & config ──────────────────────────────────────────────────────

def test_profile_named_and_override():
    assert profile_named(None).name == "balanced"
    assert profile_named("QUIET").rps == 2
    o = profile_named("quiet", rps_override=8)
    assert o.rps == 8 and o.burst == 16 and o.nmap_timing == "-T2"
    with pytest.raises(ValueError, match="unknown rate profile"):
        profile_named("ludicrous")


def test_session_uses_config_rate_and_can_switch(make_session):
    s = make_session(targets=["app.lab"])
    assert s.rate_profile == "balanced"               # the default 'safe' profile
    s.set_rate_profile("quiet")
    assert s.governor.profile.rps == 2 and s.context_stats()["rate"] == "quiet"
    with pytest.raises(ValueError):
        s.set_rate_profile("nope")
    assert any(e.get("action") == "rate.profile" for e in _audit(s))


def test_rate_limit_rps_overrides_profile():
    cfg = Config(profiles={"safe": ProfileConfig(rate="quiet", rate_limit_rps=3)})
    prof = cfg.active_profile()
    assert profile_named(prof.rate, rps_override=prof.rate_limit_rps).rps == 3


def test_rate_profile_survives_resume(make_session):
    s = make_session(targets=["app.lab"])
    s.set_rate_profile("aggressive")
    s.save_state()
    assert make_session(resume=s.ctx.run_dir).rate_profile == "aggressive"


def _audit(s):
    import json
    return [json.loads(line) for line in (s.ctx.run_dir / "audit.jsonl").read_text().splitlines() if line]


# ── HTTP clients ───────────────────────────────────────────────────────────

def test_governed_client_paces_and_observes():
    g, t = _gov("quiet")
    replies = iter([200, 200, 200, 200, 429, 200])
    transport = httpx.MockTransport(lambda req: httpx.Response(next(replies), headers={"retry-after": "3"}))
    with governed_client(g, transport=transport) as c:
        codes = [c.get("http://app.lab/").status_code for _ in range(6)]
    assert codes == [200, 200, 200, 200, 429, 200]
    assert t.slept[0] == pytest.approx(0.5)            # 5th request waited for a token
    assert t.slept[-1] == pytest.approx(3, abs=0.6)    # 6th honoured Retry-After


def test_governed_client_without_governor_is_plain():
    with governed_client(None, transport=httpx.MockTransport(lambda r: httpx.Response(200))) as c:
        assert c.get("http://x.lab/").status_code == 200


def _verifier_with(responses, governor=None):
    v = SafeVerifier(governor=governor)
    it = iter(responses)
    v._client = governed_client(governor, transport=httpx.MockTransport(lambda req: next(it)))
    return v


def test_verifier_never_confirms_on_throttled_response():
    # baseline + TRUE look the same, FALSE is a 429 page: without the guard
    # this "diverges" and would be confirmed as boolean SQLi
    page = "<html>" + "product list " * 50 + "</html>"
    v = _verifier_with([httpx.Response(200, text=page), httpx.Response(200, text=page),
                        httpx.Response(429, text="Too Many Requests")])
    c = Candidate(class_id="sqli", host="app.lab", url="http://app.lab/p?id=1", param="id", method="boolean")
    res = v.verify(c)
    assert not res.verified and "rate-limiting" in res.note


def test_time_check_ignores_governor_wait():
    # the governor makes the delayed request wait 10 s, but the response itself is instant:
    # timing must come from response.elapsed, so nothing is confirmed
    g, t = _gov("quiet")
    v = _verifier_with([httpx.Response(200, text="ok"), httpx.Response(200, text="ok")], governor=g)
    real_sleep_calls = []
    g._sleep = lambda s: real_sleep_calls.append(s)    # pretend to wait without waiting
    for _ in range(4):
        g.wait("app.lab")                              # drain the burst: next request must wait
    c = Candidate(class_id="sqli", host="app.lab", url="http://app.lab/p?id=1", param="id", method="time")
    res = v.verify(c)
    assert real_sleep_calls and not res.verified


# ── scanners and nmap get the profile's flags ──────────────────────────────

@pytest.fixture
def fake_run(monkeypatch):
    calls = []

    def run(binary, args, **kw):
        calls.append((binary, list(args)))
        return CommandResult(ok=True, binary=binary, argv_redacted=[binary, *args], returncode=0, stdout="")
    monkeypatch.setattr(ab, "run", run)
    monkeypatch.setattr(ab, "available", lambda b: True)
    from autopwn.recon import installer
    monkeypatch.setattr(installer, "template_count", lambda: 10)
    return calls


def _flag(argv, name):
    return argv[argv.index(name) + 1]


def test_scanner_flags_follow_the_session_profile(make_session, fake_run):
    s = make_session(targets=["app.lab"])
    s.set_scope(authorized=True)
    s.set_rate_profile("quiet")
    for name, args in (("template_scan", {"targets": ["http://app.lab"]}), ("crawl", {"url": "http://app.lab"}),
                       ("content_discovery", {"url": "http://app.lab"}), ("http_probe", {"targets": ["app.lab"]})):
        s.registry.dispatch(ToolCall("x", name, args), s.ctx)
    argv = {b: a for b, a in fake_run}
    assert _flag(argv["nuclei"], "-rl") == "2"
    assert _flag(argv["katana"], "-rl") == "2" and _flag(argv["katana"], "-c") == "1"
    assert _flag(argv["ffuf"], "-rate") == "2" and _flag(argv["ffuf"], "-t") == "1"
    assert _flag(argv["httpx"], "-rate-limit") == "2"
    s.set_rate_profile("aggressive")
    s.registry.dispatch(ToolCall("y", "crawl", {"url": "http://app.lab"}), s.ctx)
    assert _flag(fake_run[-1][1], "-rl") == "20"


def test_nmap_uses_profile_timing_and_honours_ports(fake_run):
    g, _ = _gov("quiet")
    net.nmap_scan("10.0.5.7", ports=[22, 80], governor=g)
    argv = fake_run[-1][1]
    assert "-T2" in argv and _flag(argv, "--max-rate") == "50"
    assert _flag(argv, "-p") == "22,80" and "--top-ports" not in argv
    net.nmap_scan("10.0.5.7")
    assert "-T3" in fake_run[-1][1] and "--top-ports" in fake_run[-1][1]


def test_naabu_uses_port_rate(fake_run):
    sc.port_discovery_naabu("10.0.5.7", governor=_gov("aggressive")[0])
    assert _flag(fake_run[-1][1], "-rate") == "1000"


def test_connect_scan_is_paced(monkeypatch):
    g, t = _gov("quiet")

    class Sock:
        def __init__(self, *a): pass
        def settimeout(self, t): pass
        def connect_ex(self, addr): return 1
        def close(self): pass
    monkeypatch.setattr(net.socket, "socket", Sock)
    net.tcp_connect_scan("10.0.5.7", list(range(1, 61)), governor=g)   # 60 probes, burst 50
    assert len(t.slept) == 10


# ── browser navigations ────────────────────────────────────────────────────

def test_browser_paces_navigations_only():
    from autopwn.browser.engine import BrowserEngine
    g, t = _gov("quiet")
    b = BrowserEngine(governor=g)

    class Req:
        def __init__(self, url, nav): self.url, self._nav = url, nav
        def is_navigation_request(self): return self._nav

    class Route:
        def __init__(self): self.done = []
        def continue_(self): self.done.append("continue")

    for i in range(6):
        b._route(Route(), Req(f"http://app.lab/page{i}", True))
    for i in range(20):
        b._route(Route(), Req(f"http://app.lab/img{i}.png", False))
    assert len(t.slept) == 2                           # 6 navigations, burst 4; sub-resources unpaced


# ── nuclei: per-host rate over many hosts, job-sized timeouts (server scans) ──

def test_nuclei_rate_is_per_host_times_the_hosts_worked_in_parallel():
    g, _ = _gov("balanced")
    flags = g.scanner_flags("nuclei", hosts=3)
    assert _flag(flags, "-rl") == "15" and _flag(flags, "-bs") == "3" and _flag(flags, "-c") == "6"
    many = g.scanner_flags("nuclei", hosts=250)
    assert _flag(many, "-rl") == "50" and _flag(many, "-bs") == "10"       # at most 10 hosts at once
    assert _flag(g.scanner_flags("nuclei"), "-rl") == "5"                  # one host: the profile's rate


def test_sized_timeout_grows_with_the_job_within_bounds():
    g, _ = _gov("balanced")
    assert g.sized_timeout("nuclei", hosts=1, requests_per_host=100) == 900        # never below the default
    one = g.sized_timeout("nuclei", hosts=1, requests_per_host=4000)
    assert one == round(4000 / 5 * 1.5 + 120)
    assert g.sized_timeout("nuclei", hosts=10, requests_per_host=4000) == one       # 10 hosts run side by side
    assert g.sized_timeout("nuclei", hosts=11, requests_per_host=4000) > one        # ... then a second wave
    assert g.sized_timeout("nuclei", hosts=500, requests_per_host=20000) == 7200    # capped
    quiet = RateGovernor(PROFILES["quiet"])
    assert quiet.sized_timeout("nuclei", hosts=500, requests_per_host=20000) == 14400
    fixed = RateGovernor(PROFILES["balanced"], timeouts={"nuclei": 60})
    assert fixed.sized_timeout("nuclei", hosts=500, requests_per_host=20000) == 60  # an override always wins


def test_server_timeouts_come_from_the_environment_and_the_lab(monkeypatch):
    from types import SimpleNamespace

    from autopwn.govern.rate import env_timeouts
    monkeypatch.setenv("AUTOPWN_TIMEOUTS", "nuclei=3600, openvas=10800,bogus=5,nmap=soon")
    assert env_timeouts() == {"nuclei": 3600.0, "openvas": 10800.0}
    assert env_timeouts(SimpleNamespace(timeouts={"nuclei": 1200})) == {"nuclei": 1200.0, "openvas": 10800.0}
    monkeypatch.delenv("AUTOPWN_TIMEOUTS")
    assert env_timeouts(SimpleNamespace(windows=[])) == {}
