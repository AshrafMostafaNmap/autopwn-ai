"""Communications ingest (TI.5): Zeek, Suricata, firewall, CSV, pcap."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from autopwn.cli import main
from autopwn.core.findings import Status
from autopwn.intel import Category, Indicator, IntelStore, Kind, Matcher
from autopwn.intel.comms import ingest, raw_findings, read_events
from autopwn.models import RulesOfEngagement, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.evidence import EvidenceStore
from autopwn.pipeline.stages.normalize import NormalizeStage
from autopwn.pipeline.stages.risk import RiskStage
from autopwn.pipeline.stages.validate import ValidateStage

DATA = Path(__file__).parent / "data" / "comms"
LAB = ["172.30.66.0/24"]


@pytest.fixture
def intel(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    st.add([Indicator("50.16.16.211", Kind.IP, Category.C2, confidence=95, family="Emotet"),
            Indicator("1.10.16.0/20", Kind.CIDR, Category.SPAM, confidence=95),
            Indicator("skim.example", Kind.DOMAIN, Category.MALWARE, confidence=80),
            Indicator("b386946a5a44d1ddcc843bc75336dfce", Kind.JA3, Category.MALWARE, confidence=70, family="Dridex")],
           source="feed", raw=b"f")
    st.add([Indicator("c2.lab.invalid", Kind.DOMAIN, Category.C2, confidence=95, lab="LAB-1")], source="lab",
           allow_private=True)
    return Matcher(st, lab="LAB-1")


@pytest.mark.parametrize("name,fmt,count", [("conn.log", "zeek-conn", 4), ("dns.log", "zeek-dns", 2),
                                            ("eve.json", "suricata-eve", 5), ("fw.log", "firewall", 2),
                                            ("flows.csv", "csv", 1)])
def test_formats_are_detected(name, fmt, count):
    got_fmt, events = read_events(DATA / name, year=2026)
    assert (got_fmt, len(events)) == (fmt, count)


def test_contacts_from_every_source(intel):
    res = ingest(sorted(DATA.iterdir()), intel, LAB)
    got = {(c.src, c.indicator): c for c in res["contacts"]}
    assert set(got) == {("172.30.66.20", "50.16.16.211"), ("172.30.66.21", "c2.lab.invalid"),
                        ("172.30.66.22", "skim.example"), ("172.30.66.22", "b386946a5a44d1ddcc843bc75336dfce"),
                        ("172.30.66.23", "1.10.16.0/20"), ("172.30.66.24", "50.16.16.211")}
    c = got[("172.30.66.20", "50.16.16.211")]
    assert c.count == 2                                      # 203.0.113.50 is outside the lab: ignored
    assert c.sentence() == ("host 172.30.66.20 contacted indicator 50.16.16.211 (c2, feed) 2 times between "
                            "2025-12-02 10:06:40 and 2025-12-02 10:07:40 UTC")
    assert got[("172.30.66.22", "skim.example")].kinds == {"sni", "dns"}
    assert got[("172.30.66.21", "c2.lab.invalid")].sample[0].startswith("1764670010.0")


def test_traffic_contacts_flow_through_stages_5_to_7(intel, tmp_path):
    res = ingest([DATA / "conn.log", DATA / "eve.json"], intel, LAB)
    ev = EvidenceStore(tmp_path / "ev")
    raws = raw_findings(res["contacts"], evidence=ev)
    ctx = StageContext(scan=Scan(LAB), scope=ScopeSpec(LAB), intel=intel, evidence=ev,
                       roe=RulesOfEngagement(validation_needs_approval=False))
    _, norm = run_stage(NormalizeStage(), raws, ctx)
    _, val = run_stage(ValidateStage(), norm.items, ctx)
    assert all(f.status is Status.CONFIRMED and "traffic" in f.validation["note"] for f in val.items)
    _, ranked = run_stage(RiskStage(), val.items, ctx)
    c2 = next(f for f in ranked.items if f.target.host == "172.30.66.20")
    assert c2.risk["band"] == "critical" and c2.evidence_ids
    skim = next(f for f in ranked.items if "skim" in f.title)
    assert skim.risk["band"] != "critical"                   # malware download, not C2


def test_unreadable_files_are_reported(intel, tmp_path):
    bad = tmp_path / "x.pcap"
    bad.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    res = ingest([bad], intel, LAB)
    if not shutil.which("tshark"):
        assert "tshark" in res["files"][str(bad)]["error"]


def test_cli_ingest(tmp_path, capsys):
    db = str(tmp_path / "c.sqlite")
    st = IntelStore(db)
    st.add([Indicator("50.16.16.211", Kind.IP, Category.C2, confidence=95)], source="feodo")
    st.close()
    with pytest.raises(SystemExit) as e:
        main(["intel", "ingest", str(DATA / "conn.log"), str(DATA / "flows.csv"), "--scope", *LAB, "--db", db])
    out = capsys.readouterr().out
    assert e.value.code == 1 and "host 172.30.66.20 contacted indicator 50.16.16.211" in out
    assert "172.30.66.24" in out
