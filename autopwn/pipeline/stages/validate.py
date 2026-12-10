"""Stage 6 — Safe vulnerability validation (the doctor's §3).

Input: normalized findings (DETECTED, or INCONCLUSIVE from an earlier try).
Processing: for each finding, the matching read-only check from
pipeline/validators.py — response verification (FTP/Redis/memcached
greetings, an HTTP GET), configuration verification (TLS certificate, the SSH
key-exchange offer) or a rule-based recheck with the original safe NSE script
or nuclei template. Never unrestricted exploitation.
  * The rules of engagement must allow "validation".
  * When the lab requires approval, every check goes to `approve(finding,
    recipe)` first (the supervisor's inbox on the team server). Without an
    approval the target is not touched and the finding stays DETECTED.
  * The check's recipe is stored on the finding so a retest can replay it.
Output: each finding CONFIRMED, UNCONFIRMED or INCONCLUSIVE.
"""
from __future__ import annotations

from collections.abc import Callable

from ...core.findings import Finding, Status
from ..base import Stage, StageContext, StageOutput, register_stage
from ..validators import Validator, pick

# approve(finding, recipe) -> who approved (str), True, or False / None to refuse
Approver = Callable[[Finding, dict], "str | bool | None"]


def check_one(f: Finding, v: Validator | None, ctx: StageContext, approve: Approver | None, *,
              proposed: dict | None = None) -> str:
    """Run one safe check on one finding, through the approval gate.
    `proposed` records who chose the check and why (the agent, T5.5).
    Returns the outcome key: confirmed / unconfirmed / inconclusive /
    not approved."""
    if v is None:
        f.status = Status.INCONCLUSIVE
        f.validation = {**f.validation, "outcome": "inconclusive",
                        "note": "no safe automatic check for this issue: verify it by hand"}
        return "inconclusive"
    recipe = {"validator": v.name, "params": v.params(f)}
    extra = {"proposed": proposed} if proposed else {}
    approved_by = "rules of engagement"
    if ctx.roe.validation_needs_approval:
        decision = approve(f, recipe) if approve is not None else None
        if not decision:
            f.validation = {**f.validation, "recipe": recipe, **extra,
                            "note": "awaiting approval" if decision is None else "validation declined"}
            return "not approved"
        approved_by = decision if isinstance(decision, str) else "approved"
    ctx.emit("validate.check", finding=f.id, validator=v.name, **({"proposed_by": proposed["by"]} if proposed else {}))
    res = v.check(f, {**recipe["params"], "_name": v.name}, ctx)
    f.status = Status(res.outcome)
    f.validation = {**f.validation, "recipe": recipe, "method": res.method, "outcome": res.outcome,
                    "note": res.note, "approved_by": approved_by, "at": round(ctx.clock(), 3), **extra}
    if res.verified:
        f.confidence = max(f.confidence, 0.95)
        f.safe_poc = res.note
        if res.request:
            f.evidence.request = res.request
        if res.response:
            f.evidence.response = res.response
    return res.outcome


@register_stage
class ValidateStage(Stage):
    name = "validate"
    technique = "validation"

    def __init__(self, approve: Approver | None = None):
        self.approve = approve

    def execute(self, inputs: list, ctx: StageContext) -> StageOutput:
        findings = [f for f in inputs if isinstance(f, Finding)]
        allowed, _ = ctx.in_scope(dict.fromkeys(f.target.host for f in findings))
        counts: dict[str, int] = {}
        for f in findings:
            if ctx.cancelled():
                break
            if f.status not in (Status.DETECTED, Status.INCONCLUSIVE):
                continue
            if f.target.host not in allowed:
                f.validation = {**f.validation, "note": "target not in scope: not checked"}
                continue
            key = check_one(f, pick(f), ctx, self.approve)
            counts[key] = counts.get(key, 0) + 1
        return StageOutput(findings, note=", ".join(f"{n} {k}" for k, n in counts.items()) or "nothing to validate")
