"""Lab reports and exports (T8.5).

- Technical and executive reports, HTML or PDF, for a lab or one student,
  from the lab findings table (the same templates as the single-user tool).
- Aggregates (per severity and status, per student, per asset) and CSV
  exports, computed with pandas.

Everything is made on the server and handed to the browser; nothing is
sent anywhere else (D16).
"""
from __future__ import annotations

import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from ..core.findings import Finding
from ..models import EvidenceRecord
from ..models.serde import from_dict
from .findings import SEVERITIES

COLUMNS = ["lab_id", "owner", "finding_id", "title", "severity", "cvss", "risk_score", "status",
           "remediation_status", "signed_off_by", "signed_off_at", "address", "port", "url", "cve", "source",
           "scan_id", "created_at", "updated_at"]
STATUSES = ["detected", "confirmed", "unconfirmed", "inconclusive"]
REMEDIATION = ["open", "in_progress", "fixed", "reopened"]


class ReportUnavailable(RuntimeError):
    pass


def _pandas():
    try:
        import pandas as pd
    except ImportError as e:                       # the server extra brings it
        raise ReportUnavailable("aggregates and CSV need pandas: pip install 'autopwn-ai[server]'") from e
    return pd


def _iso(ts) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


def frame(rows: list[dict]):
    """The findings as a DataFrame, one row per (student, finding)."""
    pd = _pandas()
    recs = [{**{k: r.get(k) for k in COLUMNS}, "cve": " ".join(r.get("cve") or []),
             "signed_off_at": _iso(r.get("signed_off_at")), "created_at": _iso(r.get("created_at")),
             "updated_at": _iso(r.get("updated_at"))} for r in rows]
    df = pd.DataFrame(recs, columns=COLUMNS)
    df["severity"] = pd.Categorical(df["severity"], categories=list(SEVERITIES), ordered=True)
    return df.sort_values(["severity", "cvss"], ascending=[True, False], kind="stable")


def to_csv(rows: list[dict]) -> str:
    df = frame(rows)
    # a cell starting with = + - @ would run as a formula in a spreadsheet
    text = df.select_dtypes(include="object").columns
    df[text] = df[text].apply(lambda col: col.map(lambda v: f"'{v}" if isinstance(v, str) and v[:1] in "=+-@\t\r"
                                                  else v))
    return df.to_csv(index=False)


def aggregates(rows: list[dict]) -> dict:
    """The numbers the dashboard charts and the supervisor's overview use."""
    pd = _pandas()
    df = frame(rows)
    if df.empty:
        return {"total": 0, "matrix": [], "students": [], "assets": [], "remediation": {k: 0 for k in REMEDIATION},
                "fix_rate": None}
    matrix = (pd.crosstab(df["severity"], pd.Categorical(df["status"], categories=STATUSES), dropna=False)
              .reindex(list(SEVERITIES), fill_value=0))
    is_conf = df["status"].eq("confirmed")
    df = df.assign(confirmed=is_conf, critical_high=df["severity"].isin(["critical", "high"]) & is_conf,
                   signed=df["signed_off_by"].notna() & df["signed_off_by"].ne(""),
                   fixed=df["remediation_status"].eq("fixed"))
    students = (df.groupby("owner", sort=True)
                .agg(findings=("finding_id", "size"), confirmed=("confirmed", "sum"),
                     critical_high=("critical_high", "sum"), signed_off=("signed", "sum"), fixed=("fixed", "sum"),
                     assets=("address", "nunique"), mean_cvss=("cvss", "mean"), max_cvss=("cvss", "max"))
                .reset_index())
    assets = (df.groupby("address", sort=False)
              .agg(findings=("finding_id", "size"), distinct=("finding_id", "nunique"), students=("owner", "nunique"),
                   confirmed=("confirmed", "sum"), max_cvss=("cvss", "max"),
                   worst=("severity", "min"))
              .reset_index().sort_values(["worst", "max_cvss"], ascending=[True, False]))
    real = int((is_conf | df["fixed"]).sum())          # confirmed at some point: still, or fixed since
    return {
        "total": int(len(df)),
        "matrix": [{"severity": sev, **{st: int(matrix.loc[sev, st]) for st in STATUSES}} for sev in SEVERITIES],
        "students": [_clean(r) for r in students.to_dict("records")],
        "assets": [_clean(r) for r in assets.head(50).to_dict("records")],
        "remediation": {k: int(df["remediation_status"].eq(k).sum()) for k in REMEDIATION},
        "fix_rate": round(int(df["fixed"].sum()) / real, 3) if real else None,   # of the real issues, fixed
    }


def _clean(rec: dict) -> dict:
    out = {}
    for k, v in rec.items():
        if hasattr(v, "item"):
            v = v.item()
        if isinstance(v, float):
            v = None if v != v else round(v, 2)                  # NaN → None
        out[k] = v
    return out


def lab_report(ctx, lab, rows: list[dict], *, style: str, fmt: str, owner: str | None = None,
               by: str = "") -> tuple[bytes, str]:
    """A technical or executive report (HTML or PDF) of these lab findings."""
    from ..report import ReportBuilder
    from ..report.model import ReportMeta
    if style not in ("technical", "executive") or fmt not in ("html", "pdf"):
        raise ValueError("style is technical or executive; format is html or pdf")
    findings = [Finding.from_dict(r["finding"]) for r in rows]
    evidence = [from_dict(EvidenceRecord, e) for r in rows for e in r.get("evidence") or []]
    who = f" — {owner}" if owner else ""
    meta = ReportMeta(title=f"{lab.name}{who}", run_id=lab.id, goal=f"lab {lab.name}", targets=list(lab.scope.in_scope),
                      profile=lab.roe.rate, tool=f"AutoPwn AI team server{f' (for {by})' if by else ''}")
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{lab.id}{'-' + owner if owner else ''}-{style}").strip("-")
    with tempfile.TemporaryDirectory(prefix="autopwn-report-") as tmp:
        out = ReportBuilder(Path(tmp)).build(findings, meta, formats=[fmt], style=style, basename=base,
                                             evidence=evidence)[fmt]
        if not out.get("ok"):
            raise ReportUnavailable(out.get("error") or f"could not make the {fmt} report")
        return Path(out["path"]).read_bytes(), f"{base}.{fmt}"
