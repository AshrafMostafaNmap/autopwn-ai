"""Finding status v2 (doctor's rule B4): detected ≠ validated, and validation
ends CONFIRMED, UNCONFIRMED or INCONCLUSIVE. v1 data keeps loading."""
from __future__ import annotations

import httpx

from autopwn.core.findings import Finding, RemediationStatus, SeverityInfo, Status, Target
from autopwn.core.store import StateStore
from autopwn.detect.model import Candidate, VerifyResult
from autopwn.detect.pipeline import FindingsPipeline
from autopwn.detect.verify import SafeVerifier
from autopwn.llm.provider import ToolCall


def test_v1_names_and_values_still_work():
    assert Status.SUSPECTED is Status.DETECTED and Status.VERIFIED is Status.CONFIRMED
    assert Status("suspected") is Status.DETECTED and Status("verified") is Status.CONFIRMED
    assert Status.CONFIRMED.validated and Status.UNCONFIRMED.validated
    assert not Status.DETECTED.validated and not Status.INCONCLUSIVE.validated


def test_v1_finding_dict_loads_and_saves_as_v2():
    old = {"id": "AP-1", "title": "SQL Injection", "target": {"host": "app.lab"},
           "severity": {"cvss_score": 9.8, "rating": "critical"}, "status": "verified"}
    f = Finding.from_dict(old)
    assert f.status is Status.CONFIRMED and f.is_reportable
    assert f.remediation_status is RemediationStatus.OPEN and f.sources == [] and f.fingerprint == ""
    d = f.to_dict()
    assert d["status"] == "confirmed" and d["remediation_status"] == "open"


def test_v2_fields_round_trip():
    f = Finding(id="F-1", title="t", target=Target(host="10.0.0.5"), severity=SeverityInfo(7.5),
                fingerprint="sha256:abc", sources=["nuclei", "cve-matcher"], cve=["CVE-2020-1"],
                cpe="cpe:/a:mysql:mysql:5.5.62", port=3306, validation={"outcome": "confirmed"},
                risk={"score": 5.25, "band": "medium"}, evidence_ids=["E-1"],
                remediation_status="in_progress", status="unconfirmed")
    again = Finding.from_dict(f.to_dict())
    assert again == f and again.status is Status.UNCONFIRMED and not again.is_reportable


class Scripted:
    """A verifier that answers from a list."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls = 0

    def verify(self, c):
        self.calls += 1
        return self.results.pop(0)


def _pipe(n=1):
    p = FindingsPipeline()
    for i in range(n):
        p.add(Candidate("sqli", host="app.lab", url=f"http://app.lab/p{i}?id=1", param="id", method="boolean"))
    return p


def test_outcomes_map_to_statuses():
    p = _pipe(3)
    v = Scripted(VerifyResult(True, "boolean"), VerifyResult(False, "boolean", conclusive=True),
                 VerifyResult(False, "manual", note="needs a human"))
    confirmed = p.verify_all(v)
    assert [f.status for f in p.all()] == [Status.CONFIRMED, Status.UNCONFIRMED, Status.INCONCLUSIVE]
    assert confirmed == p.reportable() and len(p.not_confirmed()) == 2
    assert p.all()[2].validation["note"] == "needs a human" and p.all()[2].validation["outcome"] == "inconclusive"


def test_only_detected_and_inconclusive_are_rechecked():
    p = _pipe(3)
    p.verify_all(Scripted(VerifyResult(True, "x"), VerifyResult(False, "x", conclusive=True),
                          VerifyResult(False, "x")))
    second = Scripted(VerifyResult(True, "x"))
    p.verify_all(second)
    assert second.calls == 1                                  # only the inconclusive one
    assert [f.status for f in p.all()] == [Status.CONFIRMED, Status.UNCONFIRMED, Status.CONFIRMED]


def test_verifier_classifies_its_own_negatives():
    def verifier(*responses):
        v = SafeVerifier()
        it = iter(responses)
        v._client = httpx.Client(transport=httpx.MockTransport(lambda r: next(it)))
        return v
    page = "<p>" + "items " * 40 + "</p>"
    same = [httpx.Response(200, text=page) for _ in range(5)]
    c = Candidate("sqli", host="app.lab", url="http://app.lab/p?id=1", param="id", method="boolean")
    assert verifier(*same).verify(c).outcome == "unconfirmed"               # ran, no differential
    throttled = verifier(httpx.Response(429))
    assert throttled.verify(c).outcome == "inconclusive"                     # could not check
    manual = Candidate("sqli", host="app.lab", method="manual")
    assert SafeVerifier().verify(manual).outcome == "inconclusive"
    assert SafeVerifier().verify(Candidate("sqli", method="nope")).outcome == "inconclusive"


def test_store_reports_v1_and_v2_confirmed_rows():
    s = StateStore.in_memory()
    s.record_run("r", goal="g", targets=[], profile="safe", model="m")
    f = Finding(id="F-2", title="t", target=Target(host="h"), severity=SeverityInfo(5.0), status="confirmed")
    s.save_finding("r", f)
    s.execute("UPDATE findings SET status='verified' WHERE id='F-2'")      # as v1 wrote it
    s.save_finding("r", Finding(id="F-3", title="t", target=Target(host="h"), severity=SeverityInfo(5.0),
                                status="confirmed"))
    assert {row["id"] for row in s.reportable_findings("r")} == {"F-2", "F-3"}


def test_tools_speak_v2(make_session):
    s = make_session(targets=["app.lab"])
    s.pipeline.add(Candidate("sqli", host="app.lab", url="http://app.lab/?id=1", param="id", method="manual"))
    r = s.registry.dispatch(ToolCall("1", "verify_findings", {}), s.ctx)
    assert r.ok and r.data["inconclusive"] == 1 and r.data["confirmed"]["count"] == 0
    for status, n in (("inconclusive", 1), ("confirmed", 0), ("detected", 0), ("suspected", 1), ("all", 1)):
        got = s.registry.dispatch(ToolCall("2", "list_findings", {"status": status}), s.ctx)
        assert got.data["count"] == n, status
    assert s.context_stats()["by_status"]["inconclusive"] == 1
