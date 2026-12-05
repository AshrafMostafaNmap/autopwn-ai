"""The 9-stage pipeline as agent tools (T5.3).

The agent drives the same stages a supervisor's scan does, through the same
checks: the scope gate and authorization (start_scan is an active, scoped
tool), the rules of engagement, and — for Stage 6 — the session's approval:
in human-in-the-loop mode the operator approves each validation check.
Pipeline findings join the session's findings, so /findings and reports
include them.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..agent.tools import ToolRegistry, ToolResult
from ..core.findings import Status
from ..models import RulesOfEngagement, Scan, ScopeSpec
from .base import StageContext
from .orchestrator import ORDER, Orchestrator, PipelineOptions
from .retest import retest
from .stages.enumeration import EnumerationOptions


def register_pipeline_tools(registry: ToolRegistry, *, session) -> None:
    """`session` is the EngineSession (scope, governor, repo, approvals, findings)."""

    def scope_spec() -> ScopeSpec:
        return ScopeSpec(list(session.targets), list(session.config.scope.out_of_scope))

    def context(scan: Scan, approve: Callable | None) -> StageContext:
        # ask before each check in HITL mode, or when the team server gates validation
        hitl = session.mode == "hitl" or getattr(session, "validation_gate", None) is not None
        return StageContext(scan=scan, scope=scope_spec(), governor=session.governor, vault=session.vault,
                            roe=RulesOfEngagement(validation_needs_approval=hitl, rate=session.rate_profile),
                            evidence=session.evidence, intel=getattr(session, "intel", None), on_event=lambda kind, **f: session.ctx.logger.info(kind, **f),
                            cancelled=lambda: session.agent.cancelled)

    def matchers() -> list:
        """CVE matching plus threat intel; the intel check also reads what the
        session's browser loaded, when a browser is open."""
        from ..intel.pipeline import ThreatIntelMatcher
        from ..vulndb import CveMatcher

        def observed() -> list[dict]:
            browser = getattr(session, "_browser", None)
            if browser is None:
                return []
            return [{"page": r.get("page", ""), "url": r["url"]} for r in browser.network_log(limit=2000)["requests"]]
        from ..intel.classifier import default_model
        return [CveMatcher(), ThreatIntelMatcher(observed=observed, classifier=default_model())]

    def approver() -> Callable:
        return lambda finding, recipe: session.approve_validation(finding, recipe)

    def summary(scan: Scan) -> dict:
        found = session.repo.findings_of_scan(scan.id) if session.repo else []
        confirmed = [f for f in found if f.status is Status.CONFIRMED]
        return {
            "scan_id": scan.id, "status": scan.status.value,
            "stages": {s.stage: {"status": s.status.value, "items": s.items, **({"error": s.error} if s.error else {}),
                                 **({"adapters": s.adapters} if s.adapters else {})} for s in scan.stages},
            "findings": {st.value: sum(1 for f in found if f.status is st) for st in Status
                         if st.value in ("detected", "confirmed", "unconfirmed", "inconclusive")},
            "confirmed": [{"id": f.id, "title": f.title, "host": f.target.host, "port": f.port,
                           "risk": f.risk.get("band"), "score": f.risk.get("score")} for f in confirmed[:15]],
        }

    def start_scan(args: dict[str, Any], _ctx) -> ToolResult:
        if session.repo is None:
            return ToolResult.fail("the v2 database is not available — scans need it (see db.unavailable)")
        targets = [t for t in args.get("targets") or [] if t]
        if not targets:
            return ToolResult.fail("'targets' is required")
        opts = PipelineOptions(
            enumeration=EnumerationOptions(ports=[int(p) for p in args.get("ports") or []]), matchers=matchers(),
            scanners=tuple(args.get("scanners") or ("nuclei", "nse", "openvas")),
            approve=approver(), stop_after=args.get("stop_after") or "evidence")
        scan = Scan(targets, created_by=session.settings.operator or "operator", rate=session.rate_profile)
        scan = Orchestrator(context(scan, opts.approve), store=session.repo, options=opts).run(targets)
        found = session.repo.findings_of_scan(scan.id)
        session.pipeline.adopt(found)
        data = summary(scan)
        head = f"scan {scan.id}: {scan.status.value}; " + ", ".join(f"{n} {k}" for k, n in data["findings"].items() if n)
        steps = ["explain the confirmed findings in risk order", "generate_report"] if data["confirmed"] else []
        if data["findings"].get("inconclusive"):
            steps.append("say what a human should check for the inconclusive findings")
        failed = [s for s, v in data["stages"].items() if v["status"] in ("failed", "partial")]
        if failed:
            steps.append(f"tell the operator which stage(s) did not finish cleanly: {', '.join(failed)}")
        evidence = sorted({e for f in found for e in f.evidence_ids})[:20]
        return ToolResult(content=head if found else f"scan {scan.id}: {scan.status.value}; no findings", data=data,
                          next=steps, evidence=evidence)

    registry.add(
        "start_scan",
        "Run the full assessment pipeline on in-scope hosts or ranges: authorization check → host discovery → "
        "port/service enumeration → vulnerability scanning (nuclei, safe nmap scripts, OpenVAS, CVE matching) → "
        "normalization → safe validation → risk → evidence. Best for networks, servers and IP ranges.",
        start_scan,
        parameters={"type": "object", "properties": {
            "targets": {"type": "array", "items": {"type": "string"}, "description": "IPs, CIDR ranges or host names"},
            "ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535},
                      "description": "only these TCP ports (default: the rate profile's top ports)"},
            "scanners": {"type": "array", "items": {"type": "string", "enum": ["nuclei", "nse", "openvas"]}},
            "stop_after": {"type": "string", "enum": list(ORDER)}},
            "required": ["targets"]})

    def scan_status(args: dict[str, Any], _ctx) -> ToolResult:
        if session.repo is None:
            return ToolResult.fail("the v2 database is not available")
        scan_id = str(args.get("scan_id") or "")
        # only this session's own scans: one in another scope (another student's) does not exist here
        scan = session.repo.get_scan(scan_id) if session.repo.scan_scope(scan_id) == session.repo.scope else None
        if scan is None:
            return ToolResult.fail(f"no scan '{args.get('scan_id')}'")
        return ToolResult(content=f"scan {scan.id}: {scan.status.value}", data=summary(scan))

    registry.add("scan_status", "Status of a pipeline scan: each stage, its item count and how each scanner did.",
                 scan_status, parameters={"type": "object", "properties": {"scan_id": {"type": "string"}},
                                          "required": ["scan_id"]})

    def list_assets(args: dict[str, Any], _ctx) -> ToolResult:
        if session.repo is None:
            return ToolResult.fail("the v2 database is not available")
        services = session.repo.services()                  # the session's own scope only
        by_host: dict[str, list] = {}
        for s in services:
            by_host.setdefault(s.address, []).append(f"{s.port}/{s.protocol} {s.name} {s.product} {s.version}".strip())
        assets = [{"address": a.address, "hostnames": a.hostnames, "found_by": a.sources,
                   "criticality": a.criticality.value, "services": by_host.get(a.address, [])}
                  for a in session.repo.assets()]
        return ToolResult(content=f"{len(assets)} host(s), {len(services)} open service(s)", data={"assets": assets})

    registry.add("list_assets", "Hosts and open services found by pipeline scans so far.", list_assets)

    def retest_findings(args: dict[str, Any], _ctx) -> ToolResult:
        wanted = set(args.get("ids") or [])
        findings = [f for f in session.findings() if f.validation.get("recipe") and (not wanted or f.id in wanted)]
        if not findings:
            return ToolResult.fail("nothing to retest: only findings with a stored validation check can be retested")
        results = retest(findings, context(Scan([f.target.host for f in findings]), approver()),
                         approve=approver())
        for f in findings:
            if session.repo is not None:
                session.repo.save_finding(f)
        session.pipeline.adopt(findings)
        return ToolResult(content=", ".join(f"{r.finding_id}: {r.verdict}" for r in results),
                          data={"results": [r.__dict__ for r in results]})

    registry.add("retest_findings",
                 "Replay the stored safe check of findings (all retestable ones, or the given ids) after a fix: "
                 "each comes back 'still vulnerable', 'fixed' or 'cannot confirm'.",
                 retest_findings, parameters={"type": "object", "properties": {
                     "ids": {"type": "array", "items": {"type": "string"}}}})

    # ── AI-assisted validation and narrative (T5.5) ────────────────────
    from ..core.findings import Finding
    from ..report import narrative
    from .stages.validate import check_one
    from .validators import DOES, applicable

    def open_findings(ids: set[str] | None = None) -> list[Finding]:
        return [f for f in session.findings() if f.status in (Status.DETECTED, Status.INCONCLUSIVE)
                and (not ids or f.id in ids)]

    def plan_validation(args: dict[str, Any], _ctx) -> ToolResult:
        found = open_findings(set(args.get("ids") or []))
        if not found:
            return ToolResult(content="nothing waiting for validation: no detected or inconclusive findings",
                              data={"findings": []})
        allowed, _ = context(Scan([]), None).in_scope(dict.fromkeys(f.target.host for f in found))
        rows = []
        for f in sorted(found, key=lambda f: -(f.risk.get("score") or f.severity.cvss_score or 0)):
            checks = [{"check": v.name, "does": DOES.get(v.name, ""), "default": i == 0}
                      for i, v in enumerate(applicable(f))]
            rows.append({"id": f.id, "title": f.title, "host": f.target.host, "port": f.port,
                         "status": f.status.value, "severity": f.severity.rating.value,
                         "risk": f.risk.get("score"), "found_by": f.sources, "in_scope": f.target.host in allowed,
                         "checks": checks or [], **({} if checks else {"note": "no safe automatic check: "
                                                                               "a human verifies this one"})})
        checkable = sum(1 for r in rows if r["checks"] and r["in_scope"])
        return ToolResult(
            content=f"{len(rows)} finding(s) waiting; {checkable} have a safe check in scope",
            data={"findings": rows},
            next=["propose a plan to the operator: which findings to validate first (highest risk, most "
                  "exposed), which check for each and why; skip what needs a human",
                  "then validate_findings with that plan"])

    registry.add(
        "plan_validation",
        "List detected findings that can still be validated, each with the safe read-only checks that fit it "
        "(and what each check sends). Use it to propose which findings to validate, how and in what order.",
        plan_validation, parameters={"type": "object", "properties": {
            "ids": {"type": "array", "items": {"type": "string"}, "description": "only these findings"}}})

    def validate_findings(args: dict[str, Any], _ctx) -> ToolResult:
        plan = [p for p in args.get("plan") or [] if isinstance(p, dict) and p.get("id")]
        if not plan:
            return ToolResult.fail("'plan' is required: [{id, check, reason}] from plan_validation")
        by_id = {f.id: f for f in open_findings()}
        ctx = context(Scan(sorted({by_id[p["id"]].target.host for p in plan if p["id"] in by_id})), approver())
        if not ctx.roe.allows("validation"):
            return ToolResult.fail("the rules of engagement do not allow validation")
        allowed, _ = ctx.in_scope(dict.fromkeys(f.target.host for f in by_id.values()))
        results, changed = [], []
        for step in plan[:50]:
            if ctx.cancelled():
                break
            f = by_id.get(step["id"])
            if f is None:
                results.append({"id": step["id"], "result": "skipped: not a finding waiting for validation"})
                continue
            if f.status not in (Status.DETECTED, Status.INCONCLUSIVE):      # e.g. listed twice in one plan
                results.append({"id": f.id, "result": f"skipped: already {f.status.value}"})
                continue
            fits = {v.name: v for v in applicable(f)}
            check = step.get("check") or next(iter(fits), "")
            if check not in fits:
                results.append({"id": f.id, "result": f"refused: '{check}' does not fit this finding "
                                                      f"(fits: {', '.join(fits) or 'none'})"})
                continue
            if f.target.host not in allowed:
                results.append({"id": f.id, "result": "refused: target not in scope"})
                continue
            reason = str(step.get("reason") or "")[:300]
            outcome = check_one(f, fits[check], ctx, approver(),
                                proposed={"by": f"agent ({session.model})", "reason": reason})
            session.audit.record("validation.agent", finding=f.id, check=check, outcome=outcome, reason=reason)
            results.append({"id": f.id, "title": f.title, "check": check, "result": outcome,
                            "note": f.validation.get("note", "")})
            changed.append(f)
        for f in changed:
            if session.repo is not None:
                session.repo.save_finding(f)
        session.pipeline.adopt(changed)
        counts: dict[str, int] = {}
        for r in results:
            key = r["result"].split(":")[0]
            counts[key] = counts.get(key, 0) + 1
        steps = ["explain each outcome to the operator"]
        if counts.get("confirmed"):
            steps.append("write_executive_summary, then generate_report (style executive)")
        return ToolResult(content=", ".join(f"{n} {k}" for k, n in counts.items()) or "nothing was checked",
                          data={"results": results}, next=steps)

    registry.add(
        "validate_findings",
        "Run your validation plan: for each finding, the safe read-only check you chose from plan_validation "
        "and why. Checks that don't fit a finding, or out-of-scope targets, are refused; in human-in-the-loop "
        "mode the operator approves each check and sees your reason.",
        validate_findings, parameters={"type": "object", "properties": {"plan": {"type": "array", "items": {
            "type": "object", "properties": {
                "id": {"type": "string"}, "check": {"type": "string", "description": "a check name from "
                                                                                       "plan_validation"},
                "reason": {"type": "string", "description": "why this finding, and why this check"}},
            "required": ["id", "check", "reason"]}}}, "required": ["plan"]})

    def write_executive_summary(args: dict[str, Any], _ctx) -> ToolResult:
        text = str(args.get("text") or "")
        confirmed = [f for f in session.findings() if f.status is Status.CONFIRMED]
        bad = narrative.problems(text, confirmed)
        if bad:
            return ToolResult.fail("summary not saved: " + "; ".join(bad[:10]),
                                   confirmed=[{"id": f.id, "title": f.title, "host": f.target.host, "cve": f.cve}
                                              for f in confirmed[:30]])
        narrative.save(session.ctx.run_dir, text, by=session.model, findings=[f.id for f in confirmed])
        session.audit.record("report.narrative", chars=len(text.strip()), findings=len(confirmed))
        return ToolResult(content=f"executive summary saved ({len(text.strip())} characters, "
                                  f"{len(confirmed)} confirmed finding(s))",
                          next=["generate_report with style executive"])

    registry.add(
        "write_executive_summary",
        "Save the executive summary for reports: 2–4 short paragraphs for a non-technical reader — overall "
        "risk, the most important confirmed issues and their business impact, and what to fix first. Use only "
        "confirmed findings; a summary naming a CVE or address that isn't confirmed is refused.",
        write_executive_summary, parameters={"type": "object", "properties": {
            "text": {"type": "string", "description": "the summary, plain text, paragraphs separated by a "
                                                      "blank line"}}, "required": ["text"]})

    registry.mark_scoped(active=("start_scan",))
