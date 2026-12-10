"""Agent tools over the external scanners: ProjectDiscovery's httpx, subfinder,
katana, dnsx and nuclei, plus ffuf and gau.

Every run is rate-limited and time-boxed, and intrusive behaviour is switched
off: nuclei excludes DoS, fuzzing, brute-force, RCE, LFI, upload and takeover
templates, and web URLs and other host:port services get separate runs (HTTP
templates vs network ones); ffuf uses the server's SecLists word list (else a
short bundled one) at a low rate. Targets pass the scope gate before any of
these run (see govern/scope.py).

Calling and parsing each scanner is its adapter's job (autopwn/adapters);
these handlers turn adapter results into what the agent sees.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from ..adapters import AdapterJob, AdapterResult, get
from ..adapters.web import MAX_ITEMS, NUCLEI_CVSS, NUCLEI_DEFAULT_TAGS, NUCLEI_EXCLUDED_TAGS, nuclei_jobs, wordlist_path
from ..agent.tools import ToolRegistry, ToolResult
from ..detect.model import Candidate
from ..govern.scope import host_of
from .target_model import Service, Surface

__all__ = ["NUCLEI_CVSS", "NUCLEI_DEFAULT_TAGS", "NUCLEI_EXCLUDED_TAGS", "port_discovery_naabu",
           "register_scanner_tools", "wordlist_path"]


def _targets(args: dict, *keys: str) -> list[str]:
    vals: list[str] = []
    for k in keys:
        v = args.get(k)
        if isinstance(v, str):
            vals += [x for x in v.replace(",", " ").split() if x]
        elif isinstance(v, list):
            vals += [str(x) for x in v if str(x).strip()]
    return list(dict.fromkeys(vals))


def _scan(name: str, targets: list[str], *, governor=None, vault=None, **options) -> AdapterResult:
    return get(name).run(AdapterJob(targets, options), governor=governor, vault=vault)


def _fail(res: AdapterResult) -> ToolResult:
    if res.missing:
        return ToolResult.fail(res.error, missing=get(res.adapter).binary)
    return ToolResult.fail(res.error)


def _ffuf_input(row: dict) -> str:
    """ffuf's JSON output base64-encodes the inputs; the URL is the fallback."""
    import base64
    raw = str((row.get("input") or {}).get("FUZZ", ""))
    try:
        decoded = base64.b64decode(raw, validate=True).decode("utf-8")
        if decoded.isprintable():
            return decoded.lstrip("/")
    except (ValueError, UnicodeDecodeError):
        pass
    url = str(row.get("url") or "")
    return urlsplit(url).path.lstrip("/") if url else raw



def register_scanner_tools(registry: ToolRegistry, *, ctx=None, vault=None, redactor=None,
                           target_model=None, pipeline=None, governor=None) -> None:
    guard = lambda: registry.guard  # noqa: E731 — read at call time (set after registration)

    def store(name: str, payload: Any) -> str | None:
        if ctx is None:
            return None
        safe = redactor.scrub_obj(payload) if redactor is not None else payload
        path = ctx.artifact_path(f"{name}-{ctx.run_id}.json")
        path.write_text(json.dumps(safe, indent=2, default=str), encoding="utf-8")
        rel = str(path.relative_to(ctx.run_dir))
        ctx.store.add_artifact(ctx.run_id, kind="scan", path=rel, meta={"tool": name})
        return rel

    def observe(surface: Surface) -> None:
        if target_model is not None:
            target_model.observe(surface)

    def http_probe(args: dict, _ctx) -> ToolResult:
        targets = _targets(args, "targets", "url", "host")
        if not targets:
            return ToolResult.fail("'targets' is required")
        res = _scan("httpx", targets, governor=governor, vault=vault)
        if not res.ok:
            return _fail(res)
        rows = res.rows
        live = []
        for r in rows[:MAX_ITEMS]:
            item = {"url": r.get("url"), "status": r.get("status_code") or r.get("status-code"),
                    "title": r.get("title", ""), "server": r.get("webserver", ""),
                    "tech": r.get("tech") or r.get("technologies") or [], "ip": r.get("host", ""),
                    "cdn": r.get("cdn_name") or ("cdn" if r.get("cdn") else "")}
            live.append(item)
            host = host_of(item["url"] or "")
            if host:
                observe(Surface(host=host, domain="web", scheme=urlsplit(item["url"]).scheme,
                                server=item["server"] or "", title=item["title"] or "",
                                tech=list(item["tech"])[:10]))
        store("http_probe", rows)
        return ToolResult(content=f"{len(live)} live web service(s) of {len(targets)} target(s)",
                          data={"live": live})

    registry.add("http_probe",
                 "Probe hosts/URLs with httpx: which are live, status, title, server, technologies, "
                 "CDN. Fast and non-intrusive (GET, rate-limited).",
                 http_probe, phase="recon",
                 parameters={"type": "object", "properties": {
                     "targets": {"type": "array", "items": {"type": "string"},
                                 "description": "hosts or URLs (all must be in scope)"}},
                     "required": ["targets"]})

    def subdomain_discovery(args: dict, _ctx) -> ToolResult:
        domain = (args.get("domain") or "").strip()
        if not domain:
            return ToolResult.fail("'domain' is required")
        res = _scan("subfinder", [domain], governor=governor, vault=vault)
        if not res.ok:
            return _fail(res)
        hosts = sorted({r.get("host", "").lower() for r in res.rows if r.get("host")})
        g = guard()
        inside, outside = g.filter_hosts(hosts) if g is not None else (hosts, [])
        store("subdomain_discovery", {"domain": domain, "in_scope": inside, "out_of_scope": outside})
        note = (f" {len(outside)} found outside scope are listed but must not be tested unless the "
                f"supervisor adds them to the lab's scope (/scope shows it)." if outside else "")
        return ToolResult(content=f"{len(hosts)} subdomain(s) of {domain}, {len(inside)} in scope.{note}",
                          data={"in_scope": inside[:MAX_ITEMS], "out_of_scope": outside[:MAX_ITEMS]})

    registry.add("subdomain_discovery",
                 "Passive subdomain discovery with subfinder (public sources only — sends nothing to "
                 "the target). Results are split into in-scope and out-of-scope.",
                 subdomain_discovery, phase="recon",
                 parameters={"type": "object", "properties": {"domain": {"type": "string"}},
                             "required": ["domain"]})

    def dns_records(args: dict, _ctx) -> ToolResult:
        hosts = _targets(args, "hosts", "host")
        if not hosts:
            return ToolResult.fail("'hosts' is required")
        res = _scan("dnsx", hosts, governor=governor, vault=vault)
        if not res.ok:
            return _fail(res)
        rows = res.rows
        records = {r.get("host"): {k: r.get(k) for k in ("a", "aaaa", "cname", "mx", "ns", "txt") if r.get(k)}
                   for r in rows}
        return ToolResult(content=f"DNS records for {len(records)} host(s)", data={"records": records})

    registry.add("dns_records",
                 "Full DNS records (A, AAAA, CNAME, MX, NS, TXT) with dnsx — SPF/DMARC, takeover-prone "
                 "CNAMEs, mail and name servers.",
                 dns_records, phase="recon",
                 parameters={"type": "object", "properties": {
                     "hosts": {"type": "array", "items": {"type": "string"}}}, "required": ["hosts"]})

    def known_urls(args: dict, _ctx) -> ToolResult:
        domain = host_of(args.get("domain") or "")
        if not domain:
            return ToolResult.fail("'domain' is required")
        res = _scan("gau", [domain], governor=governor, vault=vault)
        if not res.ok:
            return _fail(res)
        urls = [r["url"] for r in res.rows]
        params = sorted({p.split("=")[0] for u in urls for p in urlsplit(u).query.split("&") if "=" in p})
        store("known_urls", urls)
        observe(Surface(host=domain, domain="web", endpoints=[urlsplit(u).path for u in urls[:MAX_ITEMS]]))
        return ToolResult(content=f"{len(urls)} archived URL(s) for {domain}, {len(params)} distinct parameter(s)",
                          data={"sample": urls[:60], "parameters": params[:MAX_ITEMS]})

    registry.add("known_urls",
                 "Historical URLs for a domain from public archives (Wayback, Common Crawl, OTX) with gau "
                 "— passive; reveals old endpoints and parameters.",
                 known_urls, phase="recon",
                 parameters={"type": "object", "properties": {"domain": {"type": "string"}},
                             "required": ["domain"]})

    def crawl(args: dict, _ctx) -> ToolResult:
        url = (args.get("url") or "").strip()
        if not url:
            return ToolResult.fail("'url' is required")
        depth = str(max(1, min(int(args.get("depth") or 2), 3)))
        res = _scan("katana", [url], governor=governor, vault=vault, depth=depth)
        if not res.ok:
            return _fail(res)
        rows = res.rows
        endpoints = list(dict.fromkeys((r.get("request") or {}).get("endpoint") or r.get("endpoint") or ""
                                       for r in rows))
        endpoints = [e for e in endpoints if e][:MAX_ITEMS]
        forms = sum(1 for r in rows if (r.get("response") or {}).get("forms"))
        host = host_of(url)
        observe(Surface(host=host, domain="web", endpoints=[urlsplit(e).path or "/" for e in endpoints]))
        store("crawl", endpoints)
        return ToolResult(content=f"crawled {url} (depth {depth}): {len(endpoints)} endpoint(s), {forms} with forms",
                          data={"endpoints": endpoints})

    registry.add("crawl",
                 "Crawl a web app with katana (same host only, depth ≤ 3, rate-limited) to map endpoints, "
                 "parameters and forms.",
                 crawl, phase="recon",
                 parameters={"type": "object", "properties": {
                     "url": {"type": "string"}, "depth": {"type": "integer", "minimum": 1, "maximum": 3}},
                     "required": ["url"]})

    def content_discovery(args: dict, _ctx) -> ToolResult:
        url = (args.get("url") or "").strip().rstrip("/")
        if not url:
            return ToolResult.fail("'url' is required")
        res = _scan("ffuf", [url], governor=governor, vault=vault)
        if not res.ok:
            return _fail(res)
        rows = res.rows
        hits = [{"path": "/" + _ffuf_input(r), "status": r.get("status"),
                 "length": r.get("length"), "redirect": r.get("redirectlocation", "")} for r in rows][:MAX_ITEMS]
        observe(Surface(host=host_of(url), domain="web", endpoints=[h["path"] for h in hits]))
        store("content_discovery", hits)
        return ToolResult(content=f"{len(hits)} path(s) found under {url}", data={"found": hits})

    registry.add("content_discovery",
                 "Discover common sensitive paths (admin panels, backups, .git, .env, API docs) with ffuf "
                 "using a common-paths word list at a low request rate.",
                 content_discovery, phase="recon",
                 parameters={"type": "object", "properties": {"url": {"type": "string"}},
                             "required": ["url"]})

    def template_scan(args: dict, _ctx) -> ToolResult:
        targets = _targets(args, "targets", "url", "host")
        if not targets:
            return ToolResult.fail("'targets' is required")
        # web targets and other host:port services in separate runs (no HTTP template meets an SSH port)
        runs = [get("nuclei").run(job, governor=governor, vault=vault)
                for _, job in nuclei_jobs(targets, tags=args.get("tags"), severity=args.get("severity"),
                                          full=bool(args.get("full")))]
        done = [r for r in runs if r.ok]
        if not done:
            return _fail(runs[0])
        rows = [row for r in done for row in r.rows]
        findings: list[dict] = []
        added = 0
        for raw in (f for r in done for f in r.findings):
            sev, d = raw.severity, raw.data
            findings.append({"template": raw.rule_id, "name": raw.title, "severity": sev,
                             "matched_at": d["matched_at"], "matchers": d["matchers"], "extracted": d["extracted"],
                             "cve": raw.cve})
            if pipeline is None or sev in ("info", "unknown"):
                continue                     # informational matches stay in the output, not the report
            req = redactor.scrub(d["request"]) if redactor else ""
            resp = redactor.scrub(d["response"]) if redactor else ""
            detail = f" ({', '.join(d['matchers'])})" if d["matchers"] else ""
            matched = d["matched_at"]
            pipeline.add(Candidate(
                "template_finding", host=raw.address, url=raw.url, confidence=raw.confidence, method="direct",
                key=raw.rule_id, title=raw.title, cvss=float(raw.cvss or 0.0), cwe=raw.cwe,
                source="nuclei", cve=list(raw.cve),
                description=raw.description, remediation=raw.remediation, references=raw.references,
                note=f"nuclei template {raw.rule_id} matched{detail}",
                evidence_request=req, evidence_response=resp,
                steps=[f"nuclei -id {raw.rule_id} -u {matched}"]))
            added += 1
        store("template_scan", rows)
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        summary = ", ".join(f"{n} {s}" for s, n in sorted(by_sev.items(), key=lambda x: -NUCLEI_CVSS.get(x[0], 0)))
        tail = (f"; {added} added to findings as detected — run verify_findings next" if added
                else "; nothing above informational")
        tail += "".join(f" (stopped early: {r.partial})" for r in done if r.partial)
        tail += "".join(f" ({r.error})" for r in runs if not r.ok)
        return ToolResult(next=["verify_findings"] if added else [],
                          content=f"nuclei: {len(findings)} result(s)" + (f" — {summary}" if summary else "") + tail,
                          data={"matches": findings})

    registry.add("template_scan",
                 "Scan with nuclei's community templates for known CVEs, exposures and misconfigurations. "
                 "URLs get the web templates (by default the exposure, misconfiguration, admin-panel and "
                 "technology checks), "
                 "host:port services that are not web get the network ones (TCP/TLS/protocol checks); "
                 "pass tags to focus (e.g. ['cve'] for a CVE sweep) or full=true for everything (slow). Safe mode: DoS, fuzzing, brute-force, RCE, LFI, "
                 "upload and takeover templates are excluded; rate-limited. Matches become detected findings.",
                 template_scan, phase="detection",
                 parameters={"type": "object", "properties": {
                     "targets": {"type": "array", "items": {"type": "string"}},
                     "severity": {"type": "array", "items": {"type": "string",
                                  "enum": ["info", "low", "medium", "high", "critical"]}},
                     "tags": {"type": "array", "items": {"type": "string"},
                              "description": "limit to template tags, e.g. ['cve','exposure','misconfig']"},
                     "full": {"type": "boolean",
                              "description": "run every safe HTTP template (slow) instead of the "
                                             "default exposure/misconfig/panel/tech set"}},
                     "required": ["targets"]})

    registry.mark_scoped(active=("http_probe", "crawl", "content_discovery", "template_scan"),
                         passive=("subdomain_discovery", "dns_records", "known_urls"))


def port_discovery_naabu(host: str, *, ports: str = "100", vault=None, governor=None) -> list[Service] | None:
    """Fast connect-scan port discovery (no root) when nmap is missing."""
    res = _scan("naabu", [host], governor=governor, vault=vault, top=ports)
    if not res.ok:
        return None
    return [Service(port=svc.port) for svc in res.services]
