"""v2 storage (T2.5): migrations, the schema/table match, and the repository
round-tripping every domain record. Set AUTOPWN_TEST_PG_URL to also run
against PostgreSQL."""
from __future__ import annotations

import os

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext

from autopwn.core.findings import Finding, SeverityInfo, Status, Target
from autopwn.db import Database, DbSink, Store
from autopwn.db.tables import Base
from autopwn.models import (
    ApprovedTargets,
    Asset,
    Criticality,
    EvidenceRecord,
    Lab,
    RawFinding,
    Rejection,
    RunStatus,
    Scan,
    ScopeSpec,
    Service,
)
from autopwn.pipeline import Stage, StageContext, StageOutput, run_stage

URLS = ["sqlite"] + (["pg"] if os.environ.get("AUTOPWN_TEST_PG_URL") else [])


@pytest.fixture(params=URLS)
def db(request, tmp_path):
    if request.param == "pg":
        d = Database.open(os.environ["AUTOPWN_TEST_PG_URL"])
        yield d
        Base.metadata.drop_all(d.engine)
        with d.engine.begin() as c:
            c.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
    else:
        d = Database.open(tmp_path / "autopwn.db")
        yield d
    d.close()


def _head() -> str:
    from importlib import resources

    from alembic.script import ScriptDirectory
    return ScriptDirectory(str(resources.files("autopwn.db").joinpath("migrations"))).get_current_head()


def test_open_migrates_to_head_and_is_idempotent(tmp_path):
    d = Database.open(tmp_path / "a.db")
    assert d.revision() == _head() and _head() >= "0002"
    d.close()
    again = Database.open(tmp_path / "a.db")
    assert again.revision() == _head() and again.url.startswith("sqlite:///")


def test_migrations_match_the_tables(db):
    with db.engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], "tables.py changed without an Alembic revision"


def test_labs_round_trip(db):
    st = Store(db)
    lab = Lab("Network Pentest 101", scope=ScopeSpec(["10.10.0.0/24"], criticality={"10.10.0.20": Criticality.HIGH}),
              created_by="doctor")
    st.save_lab(lab)
    assert st.get_lab(lab.id) == lab and st.labs() == [lab] and st.get_lab("LAB-NOPE") is None


def test_scans_and_stage_runs_round_trip(db):
    st = Store(db)
    scan = Scan(["10.10.0.0/25"], created_by="ahmed.s")
    st.save_scan(scan)
    class Two(Stage):
        name = "discovery"

        def execute(self, inputs, ctx):
            return StageOutput([Asset("10.10.0.5", sources=["icmp"]), Asset("10.10.0.9", sources=["arp"])])
    run_stage(Two(), ["10.10.0.0/25"], StageContext(scan=scan, scope=ScopeSpec(["10.10.0.0/24"]),
                                                    sink=DbSink(st)))
    got = st.get_scan(scan.id)
    assert got.targets == ["10.10.0.0/25"] and got.created_by == "ahmed.s"
    (run,) = got.stages
    assert run.stage == "discovery" and run.status is RunStatus.COMPLETED and run.items == 2
    assert [a.address for a in st.assets()] == ["10.10.0.5", "10.10.0.9"]


def test_sink_saves_stage_state_even_when_the_scan_row_is_new(db):
    st = Store(db)
    scan = Scan(["x"])
    class Fails(Stage):
        name = "enumeration"

        def execute(self, inputs, ctx):
            raise RuntimeError("worker died")
    run_stage(Fails(), [], StageContext(scan=scan, scope=ScopeSpec(["x"]), sink=DbSink(st)))
    assert st.get_scan(scan.id).stage("enumeration").status is RunStatus.FAILED


def test_rediscovered_assets_merge_and_labs_are_separate(db):
    st = Store(db)
    st.upsert_assets([Asset("10.0.0.5", hostnames=["a.lab"], sources=["icmp"], first_seen=100, last_seen=100)])
    st.upsert_assets([Asset("10.0.0.5", hostnames=["b.lab"], sources=["arp"], os="Linux",
                            first_seen=200, last_seen=200)])
    (a,) = st.assets()
    assert a.hostnames == ["a.lab", "b.lab"] and a.sources == ["icmp", "arp"]
    assert a.first_seen == 100 and a.last_seen == 200 and a.os == "Linux"
    st.upsert_assets([Asset("10.0.0.5")], scope_key="LAB-2")
    assert len(st.assets()) == 1 and len(st.assets("LAB-2")) == 1


def test_services_merge_keeps_what_was_known(db):
    st = Store(db)
    st.upsert_services([Service("10.0.0.5", 3306, name="mysql", product="MySQL", version="5.5.62",
                                 cpe=["cpe:/a:mysql:mysql:5.5.62"])])
    st.upsert_services([Service("10.0.0.5", 3306, source="naabu"), Service("10.0.0.5", 22, name="ssh")])
    svcs = {s.port: s for s in st.services(address="10.0.0.5")}
    assert svcs[3306].product == "MySQL" and svcs[3306].cpe == ["cpe:/a:mysql:mysql:5.5.62"]
    assert sorted(svcs) == [22, 3306]


def test_findings_with_sources_and_filters(db):
    st = Store(db)
    scan = Scan(["10.0.0.5"])
    st.save_scan(scan)
    ids = st.add_raw_findings(scan.id, [RawFinding("nuclei", "mysql-detect", "MySQL", address="10.0.0.5"),
                                        RawFinding("cve-matcher", "CVE-2020-1", "MySQL CVE", address="10.0.0.5",
                                                   cve=["CVE-2020-1"])])
    assert [r.scanner for _, r in st.raw_findings(scan.id)] == ["nuclei", "cve-matcher"]
    f = Finding(id="F-1", title="Outdated MySQL", target=Target(host="10.0.0.5"), severity=SeverityInfo(7.5),
                fingerprint="sha256:abc", sources=["nuclei", "cve-matcher"], cve=["CVE-2020-1"], port=3306,
                risk={"score": 5.25, "band": "medium"}, status="confirmed")
    st.save_finding(f, scan_id=scan.id, raw_ids=ids)
    st.save_finding(f, scan_id=scan.id, raw_ids=ids)                        # idempotent
    assert st.findings() == [f]
    assert st.findings(status=Status.CONFIRMED) == [f] and st.findings(status=Status.DETECTED) == []
    assert st.findings(fingerprint="sha256:abc") == [f]
    assert sorted(st.finding_sources("F-1")) == sorted(zip(ids, ["nuclei", "cve-matcher"], strict=True))


def test_evidence_and_other_stage_output(db):
    st = Store(db)
    scan = Scan(["10.0.0.0/24"])
    ev = EvidenceRecord(sha256="ab" * 32, kind="scanner_output", source="nmap", finding_id="F-9")
    st.save_output(scan, "evidence", [ev])
    st.save_output(scan, "evidence", [ev])
    assert st.evidence(finding_id="F-9") == [ev] and st.evidence(scan_id=scan.id) == [ev]
    approved = ApprovedTargets(["10.0.0.0/25"], [Rejection("10.0.0.1", "explicitly OUT of scope")])
    st.save_output(scan, "scope", [approved])
    assert st.stage_output(scan.id, "scope") == [{"approved": ["10.0.0.0/25"],
                                                  "rejected": [{"target": "10.0.0.1",
                                                                "reason": "explicitly OUT of scope"}],
                                                  "notes": []}]


def test_saving_a_scan_keeps_what_other_writers_put_in_its_data(db):
    from autopwn.db.tables import ScanRow
    st = Store(db)
    scan = Scan(["10.0.0.5"])
    st.save_scan(scan)
    with db.session() as s:                              # the API asks to cancel; the worker beats
        row = s.get(ScanRow, scan.id)
        row.data = {**row.data, "cancel": True, "options": {"full": True}, "heartbeat": 1}
    st.save_scan(scan)                                   # the orchestrator saves its progress
    with db.session() as s:
        data = s.get(ScanRow, scan.id).data
    assert data["cancel"] is True and data["options"] == {"full": True} and data["targets"] == ["10.0.0.5"]
