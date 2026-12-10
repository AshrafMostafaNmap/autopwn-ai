"""Stage 5 — Vulnerability normalization and deduplication (the doctor's §3).

Input: raw findings from every scanner (Stage 4).
Processing:
  * common format — each report becomes a Finding tied to its asset and port,
    with CVE / CWE / CPE, the scanners that reported it, and its evidence;
  * rule-based correlation — reports on the same asset and port are one issue
    when they share a CVE, or when CORRELATION says their rules describe the
    same problem (nmap's ftp-anon, OpenVAS's anonymous-FTP NVT and nuclei's
    ftp-anonymous-login are all "anonymous FTP");
  * hash-based deduplication — fingerprint = SHA-256(asset | port | issue |
    path | param). It is also the finding's id, so the same issue found again
    in a later scan updates the existing finding instead of adding one. When
    the issue cannot be identified, the fingerprint stays "" and the report is
    never merged with anything.
Output: unique, DETECTED findings.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from ...core.findings import Evidence, Finding, Severity, SeverityInfo, Status, Target
from ...models import RawFinding
from ..base import Stage, StageContext, StageOutput, register_stage

# issue key → rule ids (scanner:rule) that report it
CORRELATION: dict[str, tuple[str, ...]] = {
    "anonymous-ftp": ("nse:ftp-anon", "openvas:1.3.6.1.4.1.25623.1.0.900600", "nuclei:ftp-anonymous-login"),
    "redis-unauthenticated": ("nse:redis-info", "nuclei:redis-default-logins", "nuclei:unauth-redis",
                              "nuclei:exposed-redis", "openvas:1.3.6.1.4.1.25623.1.0.140153",
                              "openvas:1.3.6.1.4.1.25623.1.0.105291"),
    "smb-signing-not-required": ("nse:smb2-security-mode", "nse:smb-security-mode",
                                 "openvas:1.3.6.1.4.1.25623.1.0.102011"),
    "git-exposure": ("nuclei:git-config", "nuclei:git-exposure", "openvas:1.3.6.1.4.1.25623.1.0.111084"),
    "weak-ssh-algorithms": ("nse:ssh2-enum-algos", "openvas:1.3.6.1.4.1.25623.1.0.105610",
                            "openvas:1.3.6.1.4.1.25623.1.0.105611", "openvas:1.3.6.1.4.1.25623.1.0.150713",
                            "nuclei:ssh-weakkey-exchange-algo", "nuclei:ssh-weak-mac-algo",
                            "nuclei:ssh-cbc-mode-ciphers", "nuclei:ssh-sha1-hmac-algo"),
    "vnc-unauthenticated": ("nse:vnc-info", "nuclei:vnc-unauth"),
    "mongodb-unauthenticated": ("nse:mongodb-info", "nuclei:mongodb-unauth"),
}
SEVERITY_SCORE = {"critical": 9.5, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0}
# which scanner's title reads best when reports merge (lower = preferred)
TITLE_RANK = {"openvas": 0, "nuclei": 1, "nse": 2, "cve-matcher": 3}
_RULE_INDEX = {r: issue for issue, rules in CORRELATION.items() for r in rules}


def _rule_key(raw: RawFinding) -> str:
    """scanner:rule, with NSE's per-finding suffix dropped (nse:ftp-anon:anonymous-… → nse:ftp-anon)."""
    rule = raw.rule_id
    if raw.scanner == "nse" and rule.startswith("nse:"):
        rule = rule.split(":")[1]
    elif rule.startswith(f"{raw.scanner}:"):
        rule = rule[len(raw.scanner) + 1:]
    return f"{raw.scanner}:{rule}"


def _port(raw: RawFinding) -> int | None:
    if raw.port:
        return raw.port
    if raw.url:
        u = urlsplit(raw.url)
        return u.port or {"http": 80, "https": 443}.get(u.scheme)
    return None


def _cves(raw: RawFinding) -> list[str]:
    return sorted({c.upper() for c in raw.cve if re.fullmatch(r"(?i)CVE-\d{4}-\d{4,}", c)})


def issue_of(raw: RawFinding) -> str:
    """The issue a report is about: a correlated issue key, else its CVE(s),
    else the scanner's own rule — "" when none is known."""
    if issue := _RULE_INDEX.get(_rule_key(raw)):
        return issue
    if cves := _cves(raw):
        return cves[0] if len(cves) == 1 else "+".join(cves)
    return _rule_key(raw) if raw.rule_id else ""


def fingerprint(address: str, port: int | None, issue: str, path: str = "", param: str = "") -> str:
    if not address or not issue:
        return ""
    canon = "|".join([address.strip().lower(), str(port or ""), issue.lower(), path.rstrip("/") or "", param])
    return "sha256:" + hashlib.sha256(canon.encode()).hexdigest()


class _Groups:
    """Union-find over raw reports: same asset + port and (shared CVE or same issue)."""

    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        self.parent[self.find(a)] = self.find(b)


def normalize(raws: list[RawFinding]) -> list[Finding]:
    raws = [r for r in raws if (r.severity or "").lower() not in ("info", "log", "unknown") or r.cve]
    groups = _Groups(len(raws))
    by_key: dict[tuple, int] = {}
    services: dict[tuple, list[tuple[int, bool]]] = {}
    for i, r in enumerate(raws):
        where = (r.address.lower(), _port(r), urlsplit(r.url).path.rstrip("/") if r.url else "", r.param)
        keys = [issue_of(r)] + _cves(r)
        for k in keys:
            if not k:
                continue
            if (where, k) in by_key:
                groups.union(i, by_key[(where, k)])
            else:
                by_key[(where, k)] = i
            if k in CORRELATION:
                services.setdefault((where[:2], k), []).append((i, bool(where[2] or where[3])))
    # A correlated issue reported without a path (OpenVAS on the service) is the same issue as
    # the one a scanner located (nuclei's /.git/config); reports at different paths stay apart.
    for reports in services.values():
        located = [i for i, has_path in reports if has_path]
        for i, has_path in reports:
            if not has_path:
                groups.union(i, located[0] if located else reports[0][0])
    clusters: dict[int, list[RawFinding]] = {}
    for i, r in enumerate(raws):
        clusters.setdefault(groups.find(i), []).append(r)
    return [_merge(c) for c in clusters.values()]


def _merge(group: list[RawFinding]) -> Finding:
    lead = sorted(group, key=lambda r: (TITLE_RANK.get(r.scanner, 5), -r.confidence))[0]
    scored = [r.cvss for r in group if r.cvss is not None]
    score = max(scored) if scored else SEVERITY_SCORE.get((lead.severity or "").lower(), 0.0)
    vector = next((r.cvss_vector for r in group if r.cvss == score and r.cvss_vector), "")
    cves = sorted({c for r in group for c in _cves(r)})
    port = _port(lead)
    # the located report's path and parameter, whichever scanner's title leads: the id stays the same
    path = next((urlsplit(r.url).path for r in group if r.url and urlsplit(r.url).path.rstrip("/")),
                urlsplit(lead.url).path if lead.url else "")
    param = next((r.param for r in group if r.param), lead.param)
    if "intel" in lead.data:              # ioc_match: asset │ indicator │ category, wherever it was seen
        fp = fingerprint(lead.address, None, f"ioc_match|{lead.data['intel']['value']}|{lead.data['intel']['category']}")
    else:
        fp = fingerprint(lead.address, port, issue_of(lead), path, param)
    fid = ("F-" + fp.split(":", 1)[1][:12].upper()) if fp else "F-" + hashlib.sha256(
        f"{lead.scanner}|{lead.rule_id}|{lead.address}|{lead.observed_at}".encode()).hexdigest()[:12].upper()
    return Finding(
        id=fid, title=lead.title, target=Target(host=lead.address, url=next((r.url for r in group if r.url), lead.url) or None,
                      param=param or None),
        severity=SeverityInfo(cvss_score=score, cvss_vector=vector, rating=Severity.from_cvss(score)),
        cwe=next((r.cwe for r in group if r.cwe), ""), description=lead.description,
        evidence=Evidence(request=str(lead.data.get("request", ""))[:2000],
                          response=str(lead.data.get("response") or lead.data.get("output") or "")[:2000]),
        remediation=next((r.remediation for r in group if r.remediation), ""),
        confidence=max(r.confidence for r in group), status=Status.DETECTED, fingerprint=fp,
        sources=list(dict.fromkeys(r.scanner for r in group)), cve=cves,
        cpe=next((r.cpe for r in group if r.cpe), ""), port=port,
        evidence_ids=list(dict.fromkeys(e for r in group for e in r.evidence_ids)),
        validation={"rules": sorted({_rule_key(r) for r in group})},
        risk={"kev": any(r.data.get("kev") for r in group),                 # Stage 7 inputs
              "epss": max((r.data.get("epss") or 0.0 for r in group), default=0.0),
              **({"c2_communication": True} if any(r.data.get("c2_communication") for r in group) else {}),
              **({"seen_in_traffic": True} if any(r.data.get("where") == "traffic" for r in group) else {}),
              **({"intel": lead.data["intel"], "class": "ioc_match"} if "intel" in lead.data else {})},
        detection_guidance=str(lead.data.get("detection", "")))


@register_stage
class NormalizeStage(Stage):
    name = "normalize"

    def execute(self, inputs: list, ctx: StageContext) -> StageOutput:
        raws = [r for r in inputs if isinstance(r, RawFinding)]
        findings = normalize(raws)
        merged = len(raws) - len(findings)
        return StageOutput(findings, note=f"{len(raws)} raw report(s) → {len(findings)} finding(s); {merged} merged "
                                          "or informational")
