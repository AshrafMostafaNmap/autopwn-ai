"""Report renderers: JSON, Markdown, HTML (Jinja2) and PDF (WeasyPrint), in a
technical or executive style.
"""
from __future__ import annotations

import json
import re

from .model import ReportData, priority_of, risk_label

SCHEMA = "autopwn.report/1"
_PURPLE = "🔵"


def to_json(data: ReportData, *, indent: int = 2) -> str:
    doc = {
        "schema": SCHEMA,
        "tool": {"name": data.meta.tool, "version": data.meta.version},
        "run": {
            "id": data.meta.run_id, "goal": data.meta.goal,
            "targets": data.meta.targets, "profile": data.meta.profile,
            "generated_at": data.meta.generated_at,
        },
        "summary": {
            "total": data.total,
            "top_severity": data.top_severity,
            "by_severity": data.counts,
            "by_owasp": data.by_owasp,
            "suspected_not_reported": data.suspected_count,
            "by_risk": data.risk_counts if data.has_risk else {},
            **({"narrative": {"text": data.meta.narrative, "written_by": data.meta.narrative_by or "AI assistant"}}
               if data.meta.narrative else {}),
        },
        "findings": data.rows(),
        "not_confirmed": data.rows(data.not_confirmed),
        "assets": data.by_asset,
        "evidence": [{k: getattr(e, k) for k in ("id", "sha256", "kind", "source", "stage", "address",
                                                 "finding_id", "path", "size", "created_at")} for e in data.evidence],
    }
    return json.dumps(doc, indent=indent, ensure_ascii=False, default=str)


def to_markdown(data: ReportData) -> str:
    m = data.meta
    L: list[str] = []
    L.append(f"# {m.title}")
    L.append("")
    L.append(f"**Run:** `{m.run_id}`  ·  **Generated:** {m.generated_at}  ·  "
             f"**Profile:** {m.profile}")
    L.append(f"**Targets:** {', '.join(m.targets) or '—'}")
    if m.goal:
        L.append(f"**Objective:** {m.goal}")
    L.append("")
    L.append("## Summary")
    L.append("")
    if m.narrative:
        L.append(m.narrative.strip())
        L.append("")
        L.append(f"_Summary written by the AI assistant ({m.narrative_by or 'model'}) from the confirmed "
                 f"findings below; the figures and findings that follow are the record._")
        L.append("")
    c = data.counts
    L.append(f"**{data.total} confirmed finding(s)** — "
             f"{c['critical']} critical · {c['high']} high · {c['medium']} medium · "
             f"{c['low']} low · {c['info']} info.")
    if data.suspected_count:
        L.append(f"_({data.suspected_count} detected item(s) were not confirmed — not reproduced, or "
                 f"not checkable safely — and are intentionally excluded: the false-positive filter.)_")
    L.append("")
    if data.has_risk:
        rc = data.risk_counts
        L.append(f"**By risk:** {rc['critical']} critical · {rc['high']} high · {rc['medium']} medium · "
                 f"{rc['low']} low (risk = CVSS × asset criticality × exposure).")
    L.append("")
    L.append("| # | Priority | Risk | Severity | CVSS | Finding | Location |")
    L.append("|---|---|---|---|---|---|---|")
    for i, f in enumerate(data.findings, 1):
        where = f.target.url or f.target.host
        if f.target.param:
            where += f" (`{f.target.param}`)"
        L.append(f"| {i} | {priority_of(f)} | {risk_label(f)} | {f.severity.rating.value} | "
                 f"{f.severity.cvss_score} | {f.title} | {where} |")
    L.append("")
    L.append("## Findings")
    for i, f in enumerate(data.findings, 1):
        L.append("")
        L.append(f"### {i}. {f.title}  — {f.severity.rating.value.upper()} "
                 f"(CVSS {f.severity.cvss_score}, {priority_of(f)})")
        L.append("")
        L.append(f"- **Target:** {f.target.url or f.target.host}"
                 + (f" · param `{f.target.param}`" if f.target.param else ""))
        meta_bits = [b for b in (f.owasp, f.cwe) if b]
        if meta_bits:
            L.append(f"- **Mapping:** {' · '.join(meta_bits)}")
        if f.severity.cvss_vector:
            L.append(f"- **CVSS vector:** `{f.severity.cvss_vector}`")
        L.append(f"- **Status:** {f.status.value} · confidence {f.confidence:.0%}")
        if "band" in (f.risk or {}):
            r = f.risk
            L.append(f"- **Risk:** {r['band']} {r['score']} (CVSS {r.get('cvss')} × {r.get('criticality')} "
                     f"criticality × {r.get('exposure')} exposure)"
                     + (f" — {'; '.join(r['rules'])}" if r.get("rules") else ""))
        if f.validation.get("method"):
            L.append(f"- **Validated by:** {f.validation['method']} — {f.validation.get('note', '')}"
                     + (f" (approved by {f.validation['approved_by']})" if f.validation.get("approved_by") else ""))
        if f.cve:
            L.append(f"- **CVE:** {', '.join(f.cve)}")
        if f.port:
            L.append(f"- **Port:** {f.port}")
        if f.sources:
            L.append(f"- **Reported by:** {', '.join(f.sources)}")
        if f.safe_poc:
            L.append(f"- **Safe proof:** {f.safe_poc}")
        if data.style != "executive":
            if f.evidence.request:
                L.append(f"- **Request:** `{_oneline(f.evidence.request)}`")
            if f.evidence.response:
                L.append("- **Response (excerpt):**")
                L.append("  ```")
                L.append("  " + _oneline(f.evidence.response)[:500])
                L.append("  ```")
            if f.evidence.steps:
                L.append("- **Steps:** " + " → ".join(f.evidence.steps))
            for e in data.evidence_for(f):
                L.append(f"- **Evidence {e.id}:** {e.kind} from {e.source or '—'} · sha256 `{e.sha256}`")
        L.append(f"- {_PURPLE} **Detection (blue team):** {f.detection_guidance}")
        L.append(f"- {_PURPLE} **Remediation:** {f.remediation}")
    if data.not_confirmed:
        L.append("")
        L.append("## Detected, not confirmed")
        L.append("")
        L.append("Not part of the findings above: no safe check reproduced them, or none could be run. "
                 "They are listed so a person can follow up.")
        L.append("")
        L.append("| Status | Severity | Finding | Location | Why |")
        L.append("|---|---|---|---|---|")
        for f in data.not_confirmed:
            why = _oneline(f.validation.get("note", "") or "not validated yet")[:160]
            L.append(f"| {f.status.value} | {f.severity.rating.value} | {f.title} | "
                     f"{f.target.url or f.target.host} | {why} |")
    if data.by_asset:
        L.append("")
        L.append("## Assets")
        L.append("")
        L.append("| Host | Confirmed | Not confirmed | Highest |")
        L.append("|---|---|---|---|")
        for host, a in data.by_asset.items():
            L.append(f"| {host} | {a['confirmed']} | {a['not_confirmed']} | {a['top']} |")
    if data.evidence and data.style != "executive":
        L.append("")
        L.append("## Evidence index")
        L.append("")
        L.append("Every file is stored under its SHA-256; `autopwnai evidence verify` re-checks them.")
        L.append("")
        L.append("| Id | Kind | Source | Finding | SHA-256 |")
        L.append("|---|---|---|---|---|")
        for e in data.evidence:
            L.append(f"| {e.id} | {e.kind} | {e.source or '—'} | {e.finding_id or '—'} | `{e.sha256}` |")
    L.append("")
    L.append(f"---\n_Generated by {m.tool} {m.version} · non-destructive, "
             f"safe-verification only._")
    return "\n".join(L)


def _oneline(s: str) -> str:
    return " ".join((s or "").split())


_STYLES = {"technical", "executive"}


def _env():
    from pathlib import Path

    from jinja2 import Environment, FileSystemLoader, select_autoescape

    from .model import priority_of, risk_label
    env = Environment(
        loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
        autoescape=select_autoescape(["html"]),
    )
    env.filters["priority"] = priority_of
    env.filters["risk"] = risk_label
    return env


def to_html(data: ReportData) -> str:
    style = data.style if data.style in _STYLES else "technical"
    env = _env()
    return env.get_template(f"{style}.html").render(data=data)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(data: ReportData) -> str:
    """SARIF 2.1.0 — readable by GitHub code scanning, Azure DevOps, DefectDojo and
    most CI security dashboards. One rule per finding class/title, one result each."""
    from .. import __version__
    rules: dict[str, dict] = {}
    results = []
    for f in data.findings:
        rule_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", f.title).strip("-").lower() or f.id
        rules.setdefault(rule_id, {
            "id": rule_id, "name": f.title,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.safe_poc or f.title},
            "help": {"text": f"Remediation: {f.remediation}\nDetection: {f.detection_guidance}",
                     "markdown": f"**Remediation** — {f.remediation}\n\n**Detection** — {f.detection_guidance}"},
            "properties": {"tags": [t for t in ("security", f.cwe, f.owasp) if t],
                           "security-severity": f"{f.severity.cvss_score:.1f}"},
        })
        uri = f.target.url or f"https://{f.target.host}/"
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.severity.rating.value, "warning"),
            "message": {"text": f"{f.title} on {f.target.url or f.target.host}"
                                + (f" (parameter {f.target.param})" if f.target.param else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {"autopwnFindingId": f.id},
            "properties": {"cvss": f.severity.cvss_score, "cvssVector": f.severity.cvss_vector,
                           "status": f.status.value, "confidence": f.confidence},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AutoPwn AI", "version": __version__,
                                "informationUri": "https://github.com/AshrafMostafaNmap/autopwn-ai",
                                "rules": list(rules.values())}},
            "automationDetails": {"id": f"autopwn/{data.meta.run_id}"},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


class PDFUnavailable(RuntimeError):
    """WeasyPrint (and its system libs) are not available."""


def pdf_available() -> bool:
    try:
        import weasyprint  # noqa: F401
        return True
    except Exception:
        return False


def to_pdf(data: ReportData) -> bytes:
    """Render the HTML report to PDF bytes. Raises PDFUnavailable if WeasyPrint
    (or its native deps) can't load — callers fall back to HTML."""
    try:
        from weasyprint import HTML
    except Exception as e:                           # missing lib or native deps
        raise PDFUnavailable(
            "PDF needs WeasyPrint. Install with `pip install autopwn-ai[pdf]` "
            f"(plus its system libraries: pango, cairo). import failed: {e}"
        ) from e
    html = to_html(data)
    return HTML(string=html).write_pdf()
