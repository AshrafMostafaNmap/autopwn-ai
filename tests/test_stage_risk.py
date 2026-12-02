"""Stage 7 (T4.3): Risk = CVSS × criticality × exposure, bands and rules."""
from __future__ import annotations

from autopwn.core.findings import Finding, SeverityInfo, Status, Target
from autopwn.models import Criticality, Exposure, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.risk import RiskStage, assess, band_of


def F(host, cvss, status="confirmed", **kw):
    return Finding(id=f"F-{host}-{cvss}", title="t", target=Target(host=host), severity=SeverityInfo(cvss),
                   status=status, **kw)


SCOPE = ScopeSpec(["10.10.0.0/24"], criticality={"10.10.0.20": Criticality.HIGH, "10.10.0.30": Criticality.LOW},
                  exposure=Exposure.INTERNAL)


def test_the_doctors_worked_example():
    r = assess(F("10.10.0.20", 7.5), SCOPE)                       # MySQL on the database host
    assert r["score"] == 5.25 and r["band"] == "medium" and r["criticality"] == "high"
    assert r["exposure"] == "internal" and r["rules"] == []


def test_bands_and_scales():
    assert [band_of(x) for x in (9.0, 8.99, 7.0, 4.0, 3.99, 0)] == ["critical", "high", "high", "medium", "low", "low"]
    internet = ScopeSpec(["10.10.0.0/24"], criticality={"10.10.0.20": Criticality.HIGH}, exposure=Exposure.INTERNET)
    assert assess(F("10.10.0.20", 9.8), internet)["band"] == "critical"
    assert assess(F("10.10.0.30", 9.8), SCOPE)["score"] == 2.74                     # low × internal


def test_kev_moves_up_one_band_and_unconfirmed_is_flagged():
    r = assess(F("10.10.0.20", 7.5, risk={"kev": True, "epss": 0.9}), SCOPE)
    assert r["band"] == "high" and "CISA KEV" in r["rules"][0] and r["epss"] == 0.9
    d = assess(F("10.10.0.20", 7.5, status="detected"), SCOPE)
    assert any("not confirmed (detected)" in x for x in d["rules"])


def test_stage7_ranks_by_band_then_confirmation_then_score():
    items = [F("10.10.0.30", 9.8), F("10.10.0.20", 7.5, status="detected"), F("10.10.0.20", 7.5),
             F("10.10.0.20", 9.8)]
    run, out = run_stage(RiskStage(), items, StageContext(scan=Scan(["x"]), scope=SCOPE))
    assert run.status is RunStatus.COMPLETED
    assert [(f.severity.cvss_score, f.status.value, f.risk["band"]) for f in out.items] == [
        (9.8, "confirmed", "medium"), (7.5, "confirmed", "medium"), (7.5, "detected", "medium"),
        (9.8, "confirmed", "low")]
    assert "medium" in out.note and all(f.status is Status(f.status.value) for f in out.items)
