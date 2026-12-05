"""Threat intel in the pipeline (TI.4)."""
from __future__ import annotations

import time

from autopwn.core.findings import Status
from autopwn.intel import Category, Indicator, IntelStore, Kind, Matcher
from autopwn.intel.pipeline import ThreatIntelMatcher, raw_finding
from autopwn.models import RawFinding, RunStatus, Scan, ScopeSpec, Service
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.evidence import EvidenceStore
from autopwn.pipeline.stages.normalize import NormalizeStage
from autopwn.pipeline.stages.risk import RiskStage
from autopwn.pipeline.stages.scope import ScopeStage
from autopwn.pipeline.stages.validate import ValidateStage
from autopwn.pipeline.stages.vulnscan import VulnScanStage


def _intel(tmp_path, *rows):
    st = IntelStore(tmp_path / "i.sqlite")
    for value, cat, src, conf, age in rows:
        kind = Kind.IP
        st.add([Indicator(value, kind, cat, confidence=conf, last_seen=time.time() - age * 86400)], source=src,
               allow_private=True, raw=b"feed")
    return Matcher(st)


def _ctx(tmp_path, intel, **kw):
    return StageContext(scan=Scan(["10.10.0.0/24"]), scope=ScopeSpec(["10.10.0.0/24"]), intel=intel,
                        evidence=EvidenceStore(tmp_path / "ev"), **kw)


def test_stage1_warns_about_listed_targets(tmp_path):
    ctx = _ctx(tmp_path, _intel(tmp_path, ("10.10.0.30", Category.C2, "lab", 95, 0)))
    events = []
    ctx.on_event = lambda k, **f: events.append(k)
    _, out = run_stage(ScopeStage(), ["10.10.0.30", "10.10.0.31"], ctx)
    assert "intel.target_listed" in events and "10.10.0.30 is itself listed as c2" in out.note


def test_stage4_reports_listed_hosts_with_evidence(tmp_path):
    ctx = _ctx(tmp_path, _intel(tmp_path, ("10.10.0.30", Category.C2, "feodo", 95, 1),
                                ("10.10.0.30", Category.BOTNET, "et", 60, 1)))
    quiet = ThreatIntelMatcher(pages=False, certs=False, dns=False, ptr=False)
    run, out = run_stage(VulnScanStage(adapters=(), matchers=[quiet]),
                         [Service("10.10.0.30", 443), Service("10.10.0.31", 22)], ctx)
    (f,) = out.items
    assert f.scanner == "threat-intel" and f.rule_id == "ioc:c2:10.10.0.30" and f.cvss == 8.0
    assert f.data["intel"]["sources"] == ["et", "feodo"] and "never contacted" in f.description
    (rec,) = ctx.collected
    assert f.evidence_ids == [rec.id] and rec.kind == "intel_match"
    assert b"feed_sha256" in ctx.evidence.read(rec)


def test_passive_validation_never_touches_the_indicator(tmp_path):
    intel = _intel(tmp_path, ("10.10.0.30", Category.C2, "feodo", 95, 1), ("10.10.0.40", Category.C2, "x", 50, 50),
                   ("10.10.0.50", Category.C2, "a", 50, 1))
    intel.store.add([Indicator("10.10.0.50", Kind.IP, Category.C2, confidence=50)], source="b", allow_private=True)
    raws = [raw_finding(a, intel.match(a)) for a in ("10.10.0.30", "10.10.0.40", "10.10.0.50")]
    ctx = _ctx(tmp_path, intel)
    from autopwn.models import RulesOfEngagement
    ctx.roe = RulesOfEngagement(validation_needs_approval=False)
    _, norm = run_stage(NormalizeStage(), raws, ctx)
    _, val = run_stage(ValidateStage(), norm.items, ctx)
    by = {f.target.host: f for f in val.items}
    assert by["10.10.0.30"].status is Status.CONFIRMED and "high-confidence" in by["10.10.0.30"].validation["note"]
    assert by["10.10.0.50"].status is Status.CONFIRMED and "2 sources" in by["10.10.0.50"].validation["note"]
    assert by["10.10.0.40"].status is Status.INCONCLUSIVE                     # one old, low-confidence listing
    intel.store.add([], source="feodo")                                       # dropped from the feed
    by["10.10.0.30"].status = Status.DETECTED
    run_stage(ValidateStage(), [by["10.10.0.30"]], ctx)
    assert by["10.10.0.30"].status is Status.UNCONFIRMED


def test_active_c2_communication_is_critical_and_raises_the_host(tmp_path):
    intel = _intel(tmp_path, ("172.30.66.66", Category.C2, "lab", 95, 0))
    comm = raw_finding("10.10.0.20", intel.match("172.30.66.66"), extra={"c2_communication": True},
                       title="10.10.0.20 contacted known C2 172.30.66.66")
    other = RawFinding("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", address="10.10.0.20", port=21,
                       cvss=5.3)
    ctx = _ctx(tmp_path, intel)
    _, norm = run_stage(NormalizeStage(), [comm, other], ctx)
    run, ranked = run_stage(RiskStage(), norm.items, ctx)
    assert run.status is RunStatus.COMPLETED
    c2 = next(f for f in ranked.items if "contacted" in f.title)
    ftp = next(f for f in ranked.items if "FTP" in f.title)
    assert c2.risk["band"] == "critical" and "active communication" in c2.risk["rules"][0]
    assert ftp.risk["band"] == "medium" and "talks to a known C2" in ftp.risk["rules"][0]   # low → medium


class FakeNet(ThreatIntelMatcher):
    """Stage 4e with the network replaced: what the target serves is given."""
    def __init__(self, **kw):
        super().__init__(**kw)
        self.fetched = []

    def fetch_page(self, url, ctx):
        self.fetched.append(url)
        return ('<a href="/about">x</a><script src="https://cdn.skim.example/s.js"></script>'
                '<iframe src="//miner.example/c"></iframe><form action="http://phish.example/login"></form>')

    def cert_sha1(self, address, port):
        return "50651a66977ae38a8f2c99440d2d80d11f691eb4"

    def reverse_name(self, address):
        return "host.botnet.example"

    def dns_records(self, domains, ctx):
        return [("shop.example", "MX", "mx.spamhost.example."), ("shop.example", "SPF", "_spf.good.example")]


def test_stage4e_checks_ptr_cert_dns_pages_and_browser(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    rows = [("skim.example", Kind.DOMAIN, Category.MALWARE), ("miner.example", Kind.DOMAIN, Category.MALWARE),
            ("http://phish.example/login", Kind.URL, Category.PHISHING), ("botnet.example", Kind.DOMAIN, Category.BOTNET),
            ("50651a66977ae38a8f2c99440d2d80d11f691eb4", Kind.CERT_SHA1, Category.C2),
            ("spamhost.example", Kind.DOMAIN, Category.SPAM), ("redirect.example", Kind.DOMAIN, Category.MALWARE)]
    st.add([Indicator(v, k, c, confidence=90) for v, k, c in rows], source="feed", raw=b"x")
    ctx = StageContext(scan=Scan(["shop.example"]), scope=ScopeSpec(["shop.example", "10.10.0.0/24"]),
                       intel=Matcher(st), evidence=EvidenceStore(tmp_path / "ev"))
    m = FakeNet(observed=lambda: [{"page": "http://10.10.0.5/", "url": "https://redirect.example/go"},
                                  {"page": "http://10.10.0.5/", "url": "http://10.10.0.5/app.js"}])
    _, out = run_stage(VulnScanStage(adapters=(), matchers=[m]), [Service("10.10.0.5", 443, name="https")], ctx)
    where = {(f.data["where"], f.data["intel"]["value"]) for f in out.items}
    assert where == {("ptr", "botnet.example"), ("cert", "50651a66977ae38a8f2c99440d2d80d11f691eb4"),
                     ("page", "skim.example"), ("page", "miner.example"), ("page", "http://phish.example/login"),
                     ("dns", "spamhost.example"), ("browser", "redirect.example")}
    assert m.fetched == ["https://10.10.0.5/"]                     # only the in-scope target is contacted
    assert all(f.evidence_ids for f in out.items) and all(f.port is None for f in out.items)
    page = next(f for f in out.items if f.data["intel"]["value"] == "skim.example")
    assert page.title.startswith("10.10.0.5: page links to https://cdn.skim.example/s.js")

    _, norm = run_stage(NormalizeStage(), out.items + out.items[:1], ctx)          # duplicates merge
    assert len(norm.items) == len(out.items)
    assert all(f.risk["class"] == "ioc_match" and f.detection_guidance for f in norm.items)


def test_nothing_is_checked_without_intel_data(tmp_path):
    m = FakeNet()
    ctx = StageContext(scan=Scan(["10.10.0.5"]), scope=ScopeSpec(["10.10.0.5"]),
                       intel=Matcher(indicators=[]))
    assert m.match([Service("10.10.0.5", 80, name="http")], ctx) == [] and m.fetched == []


def test_scans_read_the_database_that_intel_update_writes(monkeypatch, tmp_path):
    """`autopwnai intel update` writes data_dir()/intel.sqlite; server scans
    (open_matcher with no path) read that same file."""
    from autopwn.core.settings import data_dir
    from autopwn.intel import open_matcher
    monkeypatch.setenv("AUTOPWN_HOME", str(tmp_path))
    assert open_matcher(lab="LAB-1") is None
    store = IntelStore(data_dir() / "intel.sqlite")
    store.add([Indicator("172.30.66.66", Kind.IP, Category.C2, source="lab-feed")], source="lab-feed",
              allow_private=True)
    m = open_matcher(lab="LAB-1")
    assert m is not None and len(m) == 1 and ThreatIntelMatcher().skip_reason(StageContext(
        scan=Scan(["x"]), scope=ScopeSpec(["x"]), intel=m)) == ""
