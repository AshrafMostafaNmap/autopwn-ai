"""Stage 1 — User input and authorization (the doctor's §3).

Input: the requested targets (IPs, ranges, domains). The lab's ScopeSpec and
rules of engagement come with the context.
Processing: validate the scope itself, check every target against it (ranges
are split around excluded hosts), and fix the scan's rate from the rules of
engagement.
Output: one ApprovedTargets (approved list + each rejection and why).
"""
from __future__ import annotations

from ...govern.rate import profile_named
from ..base import Stage, StageContext, StageOutput, register_stage


@register_stage
class ScopeStage(Stage):
    name = "scope"

    def execute(self, inputs: list[str], ctx: StageContext) -> StageOutput:
        if problems := ctx.scope.problems():
            return StageOutput(error="the lab's scope is invalid: " + "; ".join(problems))
        if not ctx.scope.in_scope:
            return StageOutput(error="the lab has no targets in scope")
        approved = ctx.scope.approve([str(t) for t in inputs])
        for r in approved.rejected:
            ctx.emit("scope.rejected", target=r.target, reason=r.reason)
        if not approved.approved:
            return StageOutput([approved], error="none of the requested targets is in scope")
        if ctx.roe.rate and ctx.roe.rate != ctx.governor.profile.name:
            ctx.governor.set_profile(profile_named(ctx.roe.rate))
        ctx.scan.rate = ctx.governor.profile.name
        notes = list(approved.notes)
        if ctx.intel is not None:
            for t in approved.approved:
                if hits := ctx.intel.match(t):
                    ctx.emit("intel.target_listed", target=t, category=hits[0].indicator.category.value,
                             sources=sorted({h.indicator.source for h in hits}))
                    notes.append(f"{t} is itself listed as {hits[0].indicator.category.value} in threat feeds")
        if not ctx.scope.authorization_sha256:
            notes.append("no authorization document recorded for this scope")
        return StageOutput([approved], note="; ".join(notes))
