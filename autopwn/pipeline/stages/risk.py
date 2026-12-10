"""Stage 7 — Risk assessment and prioritization (the doctor's §3).

Input: findings (validated or not), the lab's asset criticality and exposure.
Processing:
  score  = CVSS base × asset criticality × exposure        (0–10)
           criticality: low 0.4 · medium 0.7 · high 1.0 (set per asset)
           exposure:    isolated 0.4 · internal 0.7 · internet 1.0
  band   = critical ≥ 9 · high ≥ 7 · medium ≥ 4 · low < 4
  rules  = a known-exploited (CISA KEV) vulnerability moves up one band;
           findings not CONFIRMED keep their rank but are flagged.
As the doctor's specification says, this is a project-specific
prioritization model, not an official CVSS formula.
Output: the findings ranked, each with Finding.risk filled in.
"""
from __future__ import annotations

from ...core.findings import Finding, Status
from ...models import Criticality, Exposure, ScopeSpec
from ..base import Stage, StageContext, StageOutput, register_stage

BANDS = ("low", "medium", "high", "critical")


def band_of(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def assess(f: Finding, scope: ScopeSpec, *, c2_hosts: frozenset[str] = frozenset()) -> dict:
    crit: Criticality = scope.criticality_of(f.target.host)
    exp: Exposure = scope.exposure
    cvss = f.severity.cvss_score
    score = round(cvss * crit.weight * exp.weight, 2)
    band, rules = band_of(score), []
    if f.risk.get("kev") and band != "critical":
        band = BANDS[BANDS.index(band) + 1]
        rules.append("known exploited (CISA KEV): +1 band")
    if f.risk.get("c2_communication"):
        band = "critical"
        rules.append("active communication with a known C2: critical")
    elif f.target.host in c2_hosts and band != "critical":
        band = BANDS[BANDS.index(band) + 1]
        rules.append("host talks to a known C2: +1 band")
    if f.status is not Status.CONFIRMED:
        rules.append(f"not confirmed ({f.status.value}): ranked, but needs validation")
    return {**f.risk, "score": score, "band": band, "cvss": cvss, "criticality": crit.value,
            "exposure": exp.value, "rules": rules}


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (BANDS.index(f.risk.get("band", "low")), f.status is Status.CONFIRMED,
                                           f.risk.get("score", 0.0), f.risk.get("epss") or 0.0), reverse=True)


@register_stage
class RiskStage(Stage):
    name = "risk"

    def execute(self, inputs: list, ctx: StageContext) -> StageOutput:
        findings = [f for f in inputs if isinstance(f, Finding)]
        c2_hosts = frozenset(f.target.host for f in findings if f.risk.get("c2_communication"))
        for f in findings:
            f.risk = assess(f, ctx.scope, c2_hosts=c2_hosts)
        ranked = rank(findings)
        counts = {b: sum(1 for f in ranked if f.risk["band"] == b) for b in reversed(BANDS)}
        return StageOutput(ranked, note=" · ".join(f"{n} {b}" for b, n in counts.items() if n) or "no findings")
