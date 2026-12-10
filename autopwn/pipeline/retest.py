"""Retest (T4.5): replay a finding's stored validation recipe after the
defender says it is fixed.

    still vulnerable → CONFIRMED;   a finding marked fixed is REOPENED
    fixed            → UNCONFIRMED; remediation FIXED
    cannot confirm   → INCONCLUSIVE; remediation unchanged

The same rules as Stage 6 apply: in scope, "validation" allowed by the rules
of engagement, and the approval callback when the lab requires it.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.findings import Finding, RemediationStatus, Status
from .base import StageContext
from .validators import run_recipe

STILL, FIXED, UNKNOWN = "still vulnerable", "fixed", "cannot confirm"


@dataclass
class RetestResult:
    finding_id: str
    verdict: str
    note: str


def retest(findings: list[Finding], ctx: StageContext, *, approve=None) -> list[RetestResult]:
    out: list[RetestResult] = []
    allowed, _ = ctx.in_scope(dict.fromkeys(f.target.host for f in findings))
    for f in findings:
        recipe = f.validation.get("recipe")
        if not recipe:
            out.append(RetestResult(f.id, UNKNOWN, "no stored check: validate it first"))
            continue
        if f.target.host not in allowed or not ctx.roe.allows("validation") or not ctx.roe.is_open(ctx.clock()):
            out.append(RetestResult(f.id, UNKNOWN, "not allowed now (scope, technique or testing window)"))
            continue
        if ctx.roe.validation_needs_approval and not (approve and approve(f, recipe)):
            out.append(RetestResult(f.id, UNKNOWN, "awaiting approval"))
            continue
        res = run_recipe(f, recipe, ctx)
        history = list(f.validation.get("retests", []))
        if res.verified:
            verdict = STILL
            f.status = Status.CONFIRMED
            if f.remediation_status in (RemediationStatus.FIXED, RemediationStatus.IN_PROGRESS):
                f.remediation_status = RemediationStatus.REOPENED
        elif res.conclusive:
            verdict = FIXED
            f.status, f.remediation_status = Status.UNCONFIRMED, RemediationStatus.FIXED
        else:
            verdict = UNKNOWN
            f.status = Status.INCONCLUSIVE
        history.append({"at": round(ctx.clock(), 3), "verdict": verdict, "note": res.note})
        f.validation = {**f.validation, "retests": history[-20:], "outcome": f.status.value, "note": res.note}
        ctx.emit("retest", finding=f.id, verdict=verdict)
        out.append(RetestResult(f.id, verdict, res.note))
    if out:
        ctx.sink.save(ctx.scan, "retest", findings)
    return out
