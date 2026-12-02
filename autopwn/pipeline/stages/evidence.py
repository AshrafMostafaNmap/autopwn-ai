"""Stage 8 — Evidence collection and storage (the doctor's §3).

Evidence is captured while the earlier stages run (each scanner's output is
stored and linked to its findings as it arrives). This stage organizes it:
each finding's own proof (the request/response or script output that shows
the issue) is stored too, every record is linked to its finding, and the
findings and records are saved together.
Output: the findings (with evidence_ids) and their evidence records.
"""
from __future__ import annotations

from ...core.findings import Finding
from ..base import Stage, StageContext, StageOutput, register_stage


@register_stage
class EvidenceStage(Stage):
    name = "evidence"

    def execute(self, inputs: list, ctx: StageContext) -> StageOutput:
        findings = [f for f in inputs if isinstance(f, Finding)]
        if ctx.evidence is None:
            return StageOutput(findings, error="no evidence store configured")
        records = []
        for f in findings:
            proof = "\n\n".join(x for x in (f.evidence.request, f.evidence.response, "\n".join(f.evidence.steps)) if x)
            if proof:
                rec = ctx.evidence.put(proof, kind="proof", source=",".join(f.sources), stage=self.name,
                                       address=f.target.host, finding_id=f.id, note=f.title[:200])
                if rec.id not in f.evidence_ids:
                    f.evidence_ids.append(rec.id)
                records.append(rec)
        missing = [f.id for f in findings if not f.evidence_ids]
        note = f"{len(records)} proof record(s) stored"
        if missing:
            note += f"; {len(missing)} finding(s) have no evidence yet: {', '.join(missing[:5])}"
        return StageOutput([*findings, *records], note=note)
