"""The executive narrative (T5.5): written by the agent, kept honest by checks.

The agent writes the summary in plain language; this module refuses it
when it names a CVE or an address that is not in the confirmed findings (a
model must not invent or carry over facts into a client report). An
accepted narrative is stored with the run and printed in executive reports,
labelled as written by the AI assistant.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from ..core.findings import Finding

FILE = "narrative.json"
MAX_CHARS = 4000
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")


def problems(text: str, confirmed: list[Finding]) -> list[str]:
    """Why this narrative can't go into a report (empty = fine)."""
    text = (text or "").strip()
    if not text:
        return ["the summary is empty"]
    if len(text) > MAX_CHARS:
        return [f"the summary is {len(text)} characters; keep it under {MAX_CHARS}"]
    if not confirmed:
        return ["there are no confirmed findings to summarise yet"]
    cves = {c.upper() for f in confirmed for c in f.cve}
    hosts = {f.target.host for f in confirmed}
    out = []
    for c in sorted({m.upper() for m in _CVE.findall(text)} - cves):
        out.append(f"{c} is not in any confirmed finding")
    for ip in sorted({m.split("/")[0] for m in _IPV4.findall(text)} - hosts):
        out.append(f"{ip} is not the host of any confirmed finding")
    return out


def save(run_dir: Path, text: str, *, by: str, findings: list[str]) -> dict:
    rec = {"text": text.strip(), "by": by, "at": time.time(), "findings": findings}
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / FILE).write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
    return rec


def load(run_dir: Path | None) -> dict:
    if run_dir is None:
        return {}
    try:
        return json.loads((run_dir / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
