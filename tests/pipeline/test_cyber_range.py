"""Stages 1–4 against the cyber range (T3.8, doctor's rule B7).

    docker compose -f deploy/lab/docker-compose.yml up -d --build
    AUTOPWN_LAB=1 pytest tests/pipeline/test_cyber_range.py -v

Compares what each stage finds with deploy/lab/ground_truth.json. nuclei and
CVE expectations are checked only when nuclei templates / NVD data are there.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from autopwn.core.findings import Finding, SeverityInfo, Status, Target
from autopwn.db import Database, DbSink, Store
from autopwn.govern.rate import PROFILES, RateGovernor
from autopwn.models import RulesOfEngagement, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.discovery import DiscoveryStage
from autopwn.pipeline.stages.enumeration import EnumerationOptions, EnumerationStage
from autopwn.pipeline.stages.normalize import NormalizeStage
from autopwn.pipeline.stages.scope import ScopeStage
from autopwn.pipeline.stages.validate import ValidateStage
from autopwn.pipeline.stages.vulnscan import VulnScanStage

ROOT = Path(__file__).resolve().parents[2]
GT = json.loads((ROOT / "deploy" / "lab" / "ground_truth.json").read_text())

pytestmark = pytest.mark.skipif(os.environ.get("AUTOPWN_LAB") != "1",
                                reason="cyber range not requested (AUTOPWN_LAB=1)")


def _extras():
    adapters, matchers = ["nse"], []
    from autopwn.recon import installer
    from autopwn.recon.runner import which
    if which("nuclei") and installer.template_count():
        adapters.append("nuclei")
    from autopwn.core.settings import data_dir
    from autopwn.vulndb import CveMatcher, VulnDB
    real = Path(os.environ.get("AUTOPWN_VULNDB", data_dir() / "vulndb.sqlite"))
    if real.is_file() and not VulnDB(real).empty:
        matchers.append(CveMatcher(path=real))
    return tuple(adapters), matchers


def _wait_for_services(timeout: float = 120.0) -> None:
    """The machines start in seconds, but MariaDB initializes its data first:
    wait until every expected port accepts connections."""
    import socket
    import time
    pending = {(a, p) for a, h in GT["hosts"].items() for p in h["tcp"]}
    end = time.monotonic() + timeout
    while pending and time.monotonic() < end:
        for addr, port in list(pending):
            with socket.socket() as s:
                s.settimeout(1)
                if s.connect_ex((addr, port)) == 0:
                    pending.discard((addr, port))
        if pending:
            time.sleep(2)
    assert not pending, f"lab services not up: {sorted(pending)}"


def test_stages_1_to_4_find_the_planted_problems(tmp_path):
    _wait_for_services()
    store = Store(Database.open(tmp_path / "lab.db"))
    scan = Scan([GT["subnet"]], created_by="lab-test")
    ctx = StageContext(scan=scan, scope=ScopeSpec([GT["subnet"]], authorization_sha256="lab" * 21 + "x"),
                       governor=RateGovernor(PROFILES["aggressive"]), sink=DbSink(store))
    expected = GT["hosts"]

    run1, s1 = run_stage(ScopeStage(), [GT["subnet"]], ctx)
    assert run1.status is RunStatus.COMPLETED

    run2, s2 = run_stage(DiscoveryStage(), s1.items, ctx)
    found = {a.address for a in s2.items}
    assert set(expected) <= found, f"missed hosts: {set(expected) - found}"

    ports = sorted({p for h in expected.values() for p in h["tcp"]})
    run3, s3 = run_stage(EnumerationStage(EnumerationOptions(ports=ports, scan_type="connect")),
                         [a for a in s2.items if a.address in expected], ctx)
    open_ports = {(s.address, s.port) for s in s3.items}
    for addr, h in expected.items():
        for p in h["tcp"]:
            assert (addr, p) in open_ports, f"{h['name']}: port {p} not found"
    versions = {(s.address, s.port): (s.product, s.version, s.cpe) for s in s3.items}
    assert versions[("172.30.66.10", 80)][0] == "nginx"

    adapters, matchers = _extras()
    run4, s4 = run_stage(VulnScanStage(adapters=adapters, matchers=matchers), s3.items, ctx)
    assert run4.status in (RunStatus.COMPLETED, RunStatus.PARTIAL), run4.adapters
    titles = {(f.address, f.title) for f in s4.items}
    for addr, h in expected.items():
        for t in h.get("nse", []):
            assert (addr, t) in titles, f"{h['name']}: NSE finding '{t}' missing"
    rules = {(f.address, f.rule_id) for f in s4.items}
    if "nuclei" in adapters:
        for addr, h in expected.items():
            for t in h.get("nuclei_templates", []):
                assert (addr, t) in rules
    if matchers:
        for addr, h in expected.items():
            for cve in h.get("cves", []):
                assert (addr, cve) in rules, f"{h['name']}: {cve} not matched"

    run5, s5 = run_stage(NormalizeStage(), s4.items, ctx)
    by_title = {(f.target.host, f.title): f for f in s5.items}
    ctx.roe = RulesOfEngagement(validation_needs_approval=False)
    # the web host's leaked .git is found by nuclei when installed; add it by hand otherwise
    git = Finding(id="F-LAB-GIT", title="Git config exposure", target=Target(host="172.30.66.10",
                  url="http://172.30.66.10/.git/config"), severity=SeverityInfo(5.3), port=80,
                  validation={"rules": ["nuclei:git-config"]})
    run6, s6 = run_stage(ValidateStage(), [*s5.items, git], ctx)
    assert run6.status is RunStatus.COMPLETED
    for host, title in (("172.30.66.11", "Anonymous FTP login allowed"), ("172.30.66.13", "Redis without authentication"),
                        ("172.30.66.12", "Weak SSH algorithms offered")):
        f = by_title[(host, title)]
        assert f.status is Status.CONFIRMED, (title, f.validation)
    assert git.status is Status.CONFIRMED and "[core]" in git.evidence.response

    stored = store.get_scan(scan.id)                       # rule B6: every stage persisted
    assert [s.stage for s in stored.stages] == ["scope", "discovery", "enumeration", "vulnscan", "normalize",
                                                "validate"]
    assert {f.status for f in store.findings()} >= {Status.CONFIRMED}
    assert {a.address for a in store.assets()} >= set(expected)
    assert len(store.raw_findings(scan.id)) == len(s4.items)


def test_orchestrator_runs_the_whole_pipeline_on_the_range(tmp_path):
    from autopwn.pipeline.evidence import EvidenceStore
    from autopwn.pipeline.orchestrator import Orchestrator, PipelineOptions
    _wait_for_services()
    store = Store(Database.open(tmp_path / "full.db"))
    adapters, matchers = _extras()
    ctx = StageContext(scan=Scan([GT["subnet"]]), scope=ScopeSpec([GT["subnet"]]),
                       roe=RulesOfEngagement(validation_needs_approval=False),
                       governor=RateGovernor(PROFILES["aggressive"]), evidence=EvidenceStore(tmp_path / "evidence"))
    ports = sorted({p for h in GT["hosts"].values() for p in h["tcp"]})
    opts = PipelineOptions(enumeration=EnumerationOptions(ports=ports, scan_type="connect"), scanners=adapters,
                           matchers=matchers)
    scan = Orchestrator(ctx, store=store, options=opts).run()
    assert scan.status in (RunStatus.COMPLETED, RunStatus.PARTIAL), [(s.stage, s.status, s.error) for s in scan.stages]
    assert [s.stage for s in scan.stages][-1] == "evidence"
    confirmed = [f for f in store.findings_of_scan(scan.id) if f.status is Status.CONFIRMED]
    assert {f.title for f in confirmed} >= {"Anonymous FTP login allowed", "Redis without authentication",
                                            "Weak SSH algorithms offered"}
    assert all(f.risk.get("band") for f in confirmed) and all(f.evidence_ids for f in confirmed)
    assert store.evidence(scan_id=scan.id)


def test_beacon_simulation_is_found(tmp_path):
    """TI.9: workstation .20 beacons to the fake C2 .66; the lab feed lists it.
    Traffic analysis (TI.5) and Stage 4e (TI.4) must both find it."""
    import subprocess
    import time

    from autopwn.intel import IntelStore, Matcher
    from autopwn.intel.comms import ingest
    from autopwn.intel.custom import import_file
    from autopwn.intel.pipeline import ThreatIntelMatcher
    from autopwn.models import Service

    truth = GT["intel"]
    store = IntelStore(tmp_path / "intel.sqlite")
    import_file(store, ROOT / truth["feed"], lab="LAB-RANGE")
    intel = Matcher(store, lab="LAB-RANGE")

    log = tmp_path / "flows.csv"
    for _ in range(12):                                   # beacons every 5 s
        out = subprocess.run(["docker", "compose", "-f", str(ROOT / "deploy" / "lab" / "docker-compose.yml"),
                              "exec", "-T", "c2", "cat", "/var/log/c2/flows.csv"], capture_output=True, text=True)
        if out.stdout.count("\n") >= 3:
            break
        time.sleep(5)
    log.write_text(out.stdout)
    res = ingest([log], intel, [GT["subnet"]])
    contacts = {(c.src, c.indicator): c for c in res["contacts"]}
    for b in truth["beacons"]:
        c = contacts.get((b["src"], b["indicator"]))
        assert c is not None and c.category == b["category"] and c.count >= 2, res
        assert "dns" in contacts[(b["src"], b["domain"])].kinds          # the name it called, too

    ctx = StageContext(scan=Scan([GT["subnet"]]), scope=ScopeSpec([GT["subnet"]]), intel=intel)
    quiet = ThreatIntelMatcher(pages=False, certs=False, dns=False, ptr=False)
    found = quiet.match([Service(a, 80) for a in truth["listed_hosts"]], ctx)
    assert {(f.address, f.data["intel"]["category"]) for f in found} == set(truth["listed_hosts"].items())


@pytest.mark.skipif(not os.environ.get("AUTOPWN_GMP_PASSWORD"),
                    reason="needs Greenbone running (deploy/openvas) and AUTOPWN_GMP_SOCKET / AUTOPWN_GMP_PASSWORD")
def test_openvas_finds_the_planted_weaknesses():
    """T3.7 against the real Greenbone CE (about 10 minutes). The nginx CVE is
    not expected here: Greenbone's only network check for it is a version
    banner with QoD 30, below our min_qod 70; Stage 4c's version matcher
    reports it instead."""
    from autopwn.adapters.base import AdapterJob
    from autopwn.adapters.openvas import OpenVasAdapter
    truth = GT["hosts"]
    hosts = sorted(truth)
    ports = sorted({p for h in truth.values() for p in h["tcp"]})
    res = OpenVasAdapter().run(AdapterJob(hosts, {"ports": ports}), governor=RateGovernor(PROFILES["balanced"]))
    assert res.ok, res.error
    found = {(f.address, f.port, f.title) for f in res.findings}
    expected = {("172.30.66.13", 6379, "Redis Server No Password (TCP)"),
                ("172.30.66.11", 21, "Anonymous FTP Login Reporting"),
                ("172.30.66.12", 22, "Weak Key Exchange (KEX) Algorithm(s) Supported (SSH)"),
                ("172.30.66.10", 80, "Source Control Management (SCM) Files/Folders Accessible (HTTP)")}
    assert expected <= found
    assert all(f.rule_id.startswith("1.3.6.1.4.1.25623.") and f.data.get("qod") for f in res.findings)
    assert not any(f.address == "172.30.66.14" and f.cvss >= 4 for f in res.findings)   # the db has nothing planted
