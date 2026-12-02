"""Stage 8 (T4.4): content-addressed evidence, captured during the stages,
linked to findings and to the audit chain, and verifiable."""
from __future__ import annotations

import json
import os

import pytest

from autopwn.adapters import AdapterJob, AdapterResult, ScannerAdapter
from autopwn.cli import main
from autopwn.core.findings import Evidence, Finding, SeverityInfo, Target
from autopwn.govern.audit import AuditLog
from autopwn.models import EvidenceRecord, RawFinding, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, StageOutput, run_stage
from autopwn.pipeline.base import Stage
from autopwn.pipeline.evidence import EvidenceStore
from autopwn.pipeline.stages.evidence import EvidenceStage
from autopwn.recon.runner import CommandResult


def test_store_is_content_addressed_and_write_once(tmp_path):
    st = EvidenceStore(tmp_path)
    a = st.put("<nmaprun/>", kind="scanner_output", source="nmap")
    b = st.put("<nmaprun/>", kind="scanner_output", source="nmap")
    assert a.sha256 == b.sha256 and a.path == f"{a.sha256[:2]}/{a.sha256}.txt" and a.size == 10
    assert st.read(a) == b"<nmaprun/>" and st.verify(a)
    assert not os.access(tmp_path / a.path, os.W_OK)
    assert st.verify_all() == (1, [])


def test_tampering_is_detected(tmp_path, capsys):
    st = EvidenceStore(tmp_path)
    rec = st.put("original output", kind="proof")
    p = tmp_path / rec.path
    p.chmod(0o644)
    p.write_text("edited output")
    assert not st.verify(rec) and st.verify_all() == (1, [rec.path])
    with pytest.raises(SystemExit) as e:
        main(["evidence", "verify", "--dir", str(tmp_path)])
    assert e.value.code == 1 and "were modified" in capsys.readouterr().out


def test_every_record_enters_the_audit_chain(tmp_path):
    audit = AuditLog.open(tmp_path / "audit.jsonl")
    rec = EvidenceStore(tmp_path / "ev", audit=audit).put("x", kind="proof", finding_id="F-1")
    entries = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert entries[-1]["action"] == "evidence" and entries[-1]["sha256"] == rec.sha256
    assert entries[-1]["finding"] == "F-1" and AuditLog.verify(tmp_path / "audit.jsonl")


class Scanner(ScannerAdapter):
    name, binary, timeout_key, capabilities = "fake", "nmap", "nmap", frozenset()

    def build_argv(self, job, governor):
        return []

    def parse(self, res, job):
        return AdapterResult(self.name)

    def run(self, job, *, governor=None, vault=None):
        cmd = CommandResult(ok=True, binary="nmap", argv_redacted=["nmap", "-sV", "10.0.0.5"], returncode=0,
                            stdout="<nmaprun>…heartbleed…</nmaprun>")
        return AdapterResult(self.name, findings=[RawFinding("fake", "r1", "Heartbleed", address="10.0.0.5")],
                             command=cmd)


class Scan4(Stage):
    name = "vulnscan"

    def execute(self, inputs, ctx):
        results, st = self.run_adapters([Scanner()], AdapterJob(["10.0.0.5"]), ctx)
        return StageOutput([f for r in results for f in r.findings], st)


def test_scanner_output_is_kept_and_linked_while_the_stage_runs(tmp_path):
    ctx = StageContext(scan=Scan(["10.0.0.5"]), scope=ScopeSpec(["10.0.0.5"]), evidence=EvidenceStore(tmp_path))
    run, out = run_stage(Scan4(), [], ctx)
    (raw,) = out.items
    (rec,) = ctx.sink.outputs[(ctx.scan.id, "vulnscan.evidence")]
    assert raw.evidence_ids == [rec.id] and rec.source == "fake" and rec.stage == "vulnscan"
    assert rec.note == "nmap -sV 10.0.0.5" and ctx.evidence.read(rec).startswith(b"<nmaprun>")


def _finding(fid, proof=""):
    return Finding(id=fid, title="Heartbleed", target=Target(host="10.0.0.5"), severity=SeverityInfo(7.5),
                   evidence=Evidence(response=proof), sources=["nse"])


def test_stage8_stores_proofs_and_links_them(tmp_path):
    ctx = StageContext(scan=Scan(["10.0.0.5"]), scope=ScopeSpec(["10.0.0.5"]), evidence=EvidenceStore(tmp_path))
    with_proof, without = _finding("F-1", "State: VULNERABLE"), _finding("F-2")
    run, out = run_stage(EvidenceStage(), [with_proof, without], ctx)
    records = [i for i in out.items if isinstance(i, EvidenceRecord)]
    assert run.status is RunStatus.COMPLETED and len(records) == 1
    assert with_proof.evidence_ids == [records[0].id] and records[0].finding_id == "F-1"
    assert "F-2" in out.note


def test_stage8_needs_an_evidence_store():
    run, _ = run_stage(EvidenceStage(), [_finding("F-1", "x")],
                       StageContext(scan=Scan(["x"]), scope=ScopeSpec(["x"])))
    assert run.status is RunStatus.FAILED and "evidence store" in run.error


def test_evidence_lands_in_the_database(tmp_path):
    from autopwn.db import Database, DbSink, Store
    store = Store(Database.open(tmp_path / "e.db"))
    ctx = StageContext(scan=Scan(["10.0.0.5"]), scope=ScopeSpec(["10.0.0.5"]), evidence=EvidenceStore(tmp_path / "ev"),
                       sink=DbSink(store))
    run_stage(EvidenceStage(), [_finding("F-1", "proof")], ctx)
    (rec,) = store.evidence(finding_id="F-1")
    assert rec.kind == "proof" and store.findings()[0].evidence_ids == [rec.id]
