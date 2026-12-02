"""Domain models (T2.1): every record round-trips through dicts, Stage 1
approval reuses the hard scope gate, and criticality/time-window rules hold."""
from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from autopwn.models import (
    Asset,
    Criticality,
    EvidenceRecord,
    Exposure,
    Lab,
    RawFinding,
    RiskAssessment,
    RulesOfEngagement,
    RunStatus,
    Scan,
    ScopeSpec,
    Service,
    StageRun,
    TimeWindow,
    from_dict,
    sha256_bytes,
    sha256_file,
    to_dict,
)


def _ts(y, m, d, hh, mm, tz="UTC"):
    return datetime(y, m, d, hh, mm, tzinfo=ZoneInfo(tz)).timestamp()


@pytest.mark.parametrize("obj", [
    Asset("10.10.0.20", hostnames=["db.lab"], criticality=Criticality.HIGH, sources=["arp", "icmp"]),
    Service("10.10.0.20", 3306, name="mysql", product="MySQL", version="5.5.62",
            cpe=["cpe:/a:mysql:mysql:5.5.62"], source="nmap"),
    RawFinding("nuclei", "git-config", "Git config exposed", address="10.10.0.30", port=80,
               cve=["CVE-2020-1"], data={"matcher": "word"}),
    RiskAssessment(5.25, "medium", 7.5, Criticality.HIGH, Exposure.INTERNAL, ["kev: +1 band"]),
    EvidenceRecord(sha256="ab" * 32, kind="scanner_output", source="nmap", stage="enumeration"),
    Scan(["10.10.0.0/25"], lab_id="LAB-1", stages=[StageRun("discovery", RunStatus.COMPLETED, items=5,
                                                            adapters={"nmap": "completed"})]),
    Lab("Network Pentest 101",
        scope=ScopeSpec(["10.10.0.0/24"], ["10.10.0.1"], criticality={"10.10.0.20": Criticality.HIGH},
                        exposure=Exposure.ISOLATED),
        roe=RulesOfEngagement(windows=[TimeWindow([0, 1], "09:00", "17:00", "Africa/Cairo")], rate="quiet")),
])
def test_records_round_trip(obj):
    data = to_dict(obj)
    assert from_dict(type(obj), data) == obj
    assert isinstance(data, dict) and "_" not in "".join(k[0] for k in data)


def test_unknown_keys_are_ignored_and_enums_rebuilt():
    s = from_dict(StageRun, {"stage": "discovery", "status": "partial", "from_the_future": 1})
    assert s.status is RunStatus.PARTIAL and s.status.finished
    assert not RunStatus.RUNNING.finished


def test_ids_are_prefixed_and_unique():
    a, b = Scan(["x"]), Scan(["x"])
    assert a.id.startswith("S-") and a.id != b.id and Lab("l").id.startswith("LAB-")
    assert EvidenceRecord(sha256="0", kind="log").id.startswith("E-")


def test_stage1_approval_uses_the_scope_gate():
    spec = ScopeSpec(["10.10.0.0/24", "*.lab.local"], ["10.10.0.1"])
    out = spec.approve(["10.10.0.0/25", "10.10.0.128/26", "db.lab.local", "10.10.0.1", "10.0.0.0/8",
                        "evil.example", "10.10.0.5", "10.10.0.5", "", "10.10.0.1-9"])
    # the /25 holds the excluded router: approved as the 7 ranges around it
    assert out.approved[:7] == ["10.10.0.0/32", "10.10.0.2/31", "10.10.0.4/30", "10.10.0.8/29", "10.10.0.16/28",
                                "10.10.0.32/27", "10.10.0.64/26"]
    assert out.approved[7:] == ["10.10.0.128/26", "db.lab.local", "10.10.0.5"]
    assert out.notes == ["10.10.0.0/25 split around excluded 10.10.0.1 into 7 range(s)"]
    reasons = {r.target: r.reason for r in out.rejected}
    assert "10.10.0.0/25" not in reasons
    assert "OUT of scope" in reasons["10.10.0.1"]
    assert "addresses" in reasons["10.0.0.0/8"] and "not in scope" in reasons["evil.example"]
    assert "as CIDR" in reasons["10.10.0.1-9"]


def test_scope_problems_are_reported():
    spec = ScopeSpec(["10.0.0.0/33"], ["ok.lab"], criticality={"bad host!": Criticality.HIGH})
    problems = spec.problems()
    assert any("not a valid CIDR" in p for p in problems) and any(p.startswith("criticality:") for p in problems)


def test_most_specific_criticality_wins():
    spec = ScopeSpec(["10.10.0.0/24"], criticality={
        "10.10.0.0/24": Criticality.LOW, "10.10.0.16/28": Criticality.MEDIUM, "10.10.0.20": Criticality.HIGH,
        "*.lab.local": Criticality.LOW, "*.db.lab.local": Criticality.HIGH})
    assert spec.criticality_of("10.10.0.20") is Criticality.HIGH
    assert spec.criticality_of("10.10.0.21") is Criticality.MEDIUM
    assert spec.criticality_of("10.10.0.99") is Criticality.LOW
    assert spec.criticality_of("http://pg.db.lab.local:5432/") is Criticality.HIGH
    assert spec.criticality_of("www.lab.local") is Criticality.LOW
    assert spec.criticality_of("192.168.1.1") is Criticality.MEDIUM      # default


def test_weights_match_the_documented_scales():
    assert [c.weight for c in Criticality] == [0.4, 0.7, 1.0]
    assert [e.weight for e in Exposure] == [0.4, 0.7, 1.0]


def test_rules_of_engagement_time_windows():
    weekdays = RulesOfEngagement(windows=[TimeWindow([0, 1, 2, 3, 4], "09:00", "17:00", "Africa/Cairo")])
    assert weekdays.is_open(_ts(2026, 12, 2, 10, 0, "Africa/Cairo"))          # Wednesday 10:00
    assert not weekdays.is_open(_ts(2026, 12, 2, 17, 0, "Africa/Cairo"))      # end is exclusive
    assert not weekdays.is_open(_ts(2026, 12, 5, 10, 0, "Africa/Cairo"))      # Saturday
    assert RulesOfEngagement().is_open()                                       # no window = any time
    roe = RulesOfEngagement(allowed=["discovery", "port_scan"])
    assert roe.allows("discovery") and not roe.allows("validation")


def test_hashing_helpers(tmp_path):
    f = tmp_path / "out.xml"
    f.write_bytes(b"<nmaprun/>")
    assert sha256_file(f) == sha256_bytes(b"<nmaprun/>") and len(sha256_bytes(b"")) == 64


def test_split_never_includes_an_excluded_address():
    import ipaddress
    spec = ScopeSpec(["10.20.0.0/24"], ["10.20.0.1", "10.20.0.128/26", "10.20.0.200"])
    out = spec.approve(["10.20.0.0/24", "10.20.0.128/27"])
    covered = {ip for r in out.approved for ip in ipaddress.ip_network(r)}
    banned = {ipaddress.ip_address("10.20.0.1"), ipaddress.ip_address("10.20.0.200"),
              *ipaddress.ip_network("10.20.0.128/26")}
    assert covered == set(ipaddress.ip_network("10.20.0.0/24")) - banned
    assert [r.target for r in out.rejected] == ["10.20.0.128/27"]          # entirely excluded
    assert spec.guard().check({"targets": out.approved}, active=True).allowed
