"""Stage 4 — Vulnerability scanning (the doctor's §3).

Input: the open services from Stage 3.
Processing: compare services, versions and configurations against detection
rules and vulnerability data, with every source that applies:
  4a nuclei     signature templates in two runs (intrusive tags excluded):
                HTTP services as URLs with the web templates (focused tags,
                nothing informational), the rest as host:port with the
                network ones (TCP, TLS, JavaScript) — no template meets a port
                that cannot speak its protocol
  4b CVE match  CPE + version against the offline NVD/KEV/EPSS copy (T3.5)
  4c NSE        curated `safe` nmap scripts on the open ports
  4d OpenVAS    Greenbone scan of the same hosts and ports (T3.7)
Sources that need no external program (the CVE matcher) are ServiceMatchers.
Output: raw findings, each in its scanner's own terms (Stage 5 normalizes).
"""
from __future__ import annotations

from typing import Protocol

from ...adapters import AdapterJob, get
from ...adapters.web import (
    NUCLEI_NETWORK_PROTOCOLS,
    NUCLEI_NETWORK_TAGS,
    NUCLEI_WEB_PROTOCOLS,
    NUCLEI_WEB_SEVERITY,
    NUCLEI_WEB_TAGS,
    WEB_PORTS,
)
from ...models import RawFinding, Service
from ..base import Stage, StageContext, StageOutput, register_stage

HTTP_NAMES = {"http", "https", "http-proxy", "http-alt", "https-alt", "ssl/http", "http-mgmt", "upnp"}
HTTP_PORTS = set(WEB_PORTS)
TLS_PORTS = {443, 8443}
NUCLEI_TAGS = NUCLEI_WEB_TAGS          # the web run's tags (the network run uses NUCLEI_NETWORK_TAGS)
BATCH = 16


class ServiceMatcher(Protocol):
    """Optionally also `skip_reason(ctx) -> str`: why it cannot run ("" = it can)."""
    name: str

    def match(self, services: list[Service], ctx: StageContext) -> list[RawFinding]: ...


def http_url(svc: Service) -> str | None:
    """The URL of a web service, or None."""
    if svc.protocol != "tcp":
        return None
    web = svc.name in HTTP_NAMES or svc.name.startswith("http") or (not svc.name and svc.port in HTTP_PORTS)
    if not web:
        return None
    tls = svc.name in ("https", "https-alt", "ssl/http") or (svc.port in TLS_PORTS and svc.name != "http")
    scheme = "https" if tls else "http"
    default = 443 if tls else 80
    host = f"[{svc.address}]" if ":" in svc.address else svc.address
    return f"{scheme}://{host}" + ("" if svc.port == default else f":{svc.port}")


@register_stage
class VulnScanStage(Stage):
    name = "vulnscan"
    technique = "vuln_scan"

    def __init__(self, *, adapters: tuple[str, ...] = ("nuclei", "nse", "openvas"), matchers: list | None = None,
                 nuclei_tags: str = NUCLEI_TAGS, full: bool = False):
        self.adapters = adapters
        if matchers is None:
            from ...intel.pipeline import ThreatIntelMatcher
            from ...vulndb import CveMatcher
            matchers = [CveMatcher(), ThreatIntelMatcher()]
        self.matchers: list[ServiceMatcher] = list(matchers)
        self.nuclei_tags, self.full = nuclei_tags, full

    def execute(self, inputs: list, ctx: StageContext) -> StageOutput:
        services = [s for s in inputs if isinstance(s, Service)]
        allowed, refused = ctx.in_scope(dict.fromkeys(s.address for s in services))
        for t in refused:
            ctx.emit("scope.refused", stage=self.name, target=t)
        services = [s for s in services if s.address in set(allowed)]
        if not services:
            return StageOutput(note="no open services to scan")

        findings: list[RawFinding] = []
        statuses: dict[str, str] = {}
        for name in self.adapters:
            for label, job in self._jobs(name, services):
                results, st = self.run_adapters([get(name)], job, ctx)
                statuses[label] = st[name]
                for res in results:
                    findings += res.findings
        for m in self.matchers:
            if ctx.cancelled():
                statuses[m.name] = "skipped: cancelled"
                continue
            if reason := (m.skip_reason(ctx) if hasattr(m, "skip_reason") else ""):
                statuses[m.name] = f"skipped: {reason}"        # nothing to match against: not "completed"
                continue
            try:
                findings += m.match(services, ctx)
                statuses[m.name] = "completed"
            except Exception as e:
                statuses[m.name] = f"failed: {type(e).__name__}: {e}"[:300]
        return StageOutput(findings, statuses, note=f"{len(findings)} raw finding(s) on {len(allowed)} host(s)")

    def _jobs(self, name: str, services: list[Service]) -> list[tuple[str, AdapterJob]]:
        if name == "nuclei":
            urls = [u for s in services if (u := http_url(s))]
            others = [f"[{s.address}]:{s.port}" if ":" in s.address else f"{s.address}:{s.port}"
                      for s in services if s.protocol == "tcp" and not http_url(s)]
            full, jobs = self.full, []
            if urls := list(dict.fromkeys(urls)):
                jobs.append(("nuclei[web]", AdapterJob(urls, {
                    "protocols": NUCLEI_WEB_PROTOCOLS, "full": full, "tags": None if full else self.nuclei_tags,
                    "severity": None if full else NUCLEI_WEB_SEVERITY})))
            if others := list(dict.fromkeys(others)):
                jobs.append(("nuclei[network]", AdapterJob(others, {
                    "protocols": NUCLEI_NETWORK_PROTOCOLS, "full": full,
                    "tags": None if full else NUCLEI_NETWORK_TAGS})))
            return jobs
        if name in ("nse", "openvas"):
            by_host: dict[str, set[int]] = {}
            for s in services:
                if s.protocol == "tcp":
                    by_host.setdefault(s.address, set()).add(s.port)
            hosts = list(by_host)
            batches = [hosts[i:i + BATCH] for i in range(0, len(hosts), BATCH)]
            jobs = []
            for n, batch in enumerate(batches):
                ports = sorted(set().union(*(by_host[h] for h in batch)))
                label = name if len(batches) == 1 else f"{name}[{n + 1}/{len(batches)}]"
                jobs.append((label, AdapterJob(batch, {"ports": ports})))
            return jobs
        return [(name, AdapterJob(sorted({s.address for s in services})))]
