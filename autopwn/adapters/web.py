"""Adapters for the web scanners: httpx, katana, ffuf, nuclei."""
from __future__ import annotations

import json
import os
from importlib import resources
from pathlib import Path
from urllib.parse import urlsplit

from ..govern.scope import host_of
from ..models import RawFinding
from ..recon.runner import CommandResult
from .base import AdapterJob, AdapterResult, ScannerAdapter, jsonl, register

NUCLEI_EXCLUDED_TAGS = "dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,rce,lfi,file-upload,takeover,headless"
NUCLEI_DEFAULT_TAGS = "exposure,misconfig,panel,tech"
# nuclei v3 `-pt` values; v2's "network" is now "tcp" (an unknown value makes nuclei exit 2 at once)
NUCLEI_PROTOCOL_TYPES = frozenset({"dns", "file", "http", "headless", "tcp", "workflow", "ssl", "websocket", "whois",
                                   "code", "javascript"})
# Services are scanned in two runs, so no template is sent to a port that cannot speak its protocol:
#   web       the HTTP(S) URLs: HTTP templates, a focused tag set, nothing informational
#   network   every other host:port: TCP, TLS and JavaScript (protocol library) templates
NUCLEI_WEB_PROTOCOLS = "http"
NUCLEI_WEB_TAGS = "exposure,misconfig,kev"         # kev: known-exploited CVEs (the CVE matcher, OpenVAS: the rest)
NUCLEI_WEB_SEVERITY = "low,medium,high,critical"
NUCLEI_NETWORK_PROTOCOLS = "tcp,ssl,javascript"
NUCLEI_NETWORK_TAGS = "network,cve"
NUCLEI_SERVICE_PROTOCOLS = "http,tcp,ssl,javascript"   # re-running known template ids (validation)
NUCLEI_REQUEST_TIMEOUT = "5"                         # seconds per request (the run's own timeout is sized)
NUCLEI_MAX_HOST_ERRORS = "5"
NUCLEI_STATS_INTERVAL = "60"
# Requests one host costs (about 1.7 per template; nuclei-templates v10.5 on the cyber range) — sizes the timeout.
NUCLEI_REQUESTS_PER_HOST = {"web": 3500, "network": 700, "default": 8000, "tags": 4000, "full": 20000}
WEB_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000})
NUCLEI_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0, "unknown": 0.0}
MAX_ITEMS = 200


def nuclei_port(row: dict, matched: str) -> int | None:
    """The port a nuclei result is about: its `port` field, else the matched
    location (`host:port`, or a URL with its scheme's default port)."""
    raw = str(row.get("port") or "")
    if raw.isdigit():
        return int(raw)
    if "://" in matched:
        u = urlsplit(matched)
        try:
            return u.port or {"http": 80, "https": 443}.get(u.scheme)
        except ValueError:
            return None
    head, _, tail = matched.rpartition(":")
    return int(tail) if head and tail.isdigit() else None
WORDLIST_ENV = "AUTOPWN_WORDLIST"


def wordlist_path() -> str:
    """ffuf's word list: AUTOPWN_WORDLIST when it names a file (the team server
    image ships a SecLists Web-Content list there), else the short bundled one."""
    if (custom := os.environ.get(WORDLIST_ENV, "").strip()) and Path(custom).is_file():
        return custom
    return str(resources.files("autopwn.recon").joinpath("wordlists/common.txt"))


def _csv(value) -> str:
    return ",".join(value) if isinstance(value, list) else str(value)


def _lines(path: str) -> int:
    try:
        with open(path, "rb") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def last_stats(stderr: str | None) -> dict:
    """nuclei's last `-stats -sj` record (percent, requests, total, errors, matched)."""
    for line in reversed((stderr or "").splitlines()):
        line = line.strip()
        if line.startswith("{") and '"percent"' in line:
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {}


def requests_per_host(job: AdapterJob) -> int:
    """About how many requests one nuclei run sends to each host (sizes its timeout)."""
    o = job.options
    if o.get("ids"):
        return 20 * len(o["ids"] if isinstance(o["ids"], list) else str(o["ids"]).split(","))
    if o.get("full"):
        return NUCLEI_REQUESTS_PER_HOST["full"]
    tags = _csv(o["tags"]) if o.get("tags") else NUCLEI_DEFAULT_TAGS
    if tags == NUCLEI_WEB_TAGS:
        return NUCLEI_REQUESTS_PER_HOST["web"]
    if tags == NUCLEI_NETWORK_TAGS and o.get("protocols") == NUCLEI_NETWORK_PROTOCOLS:
        return NUCLEI_REQUESTS_PER_HOST["network"]
    if tags == NUCLEI_DEFAULT_TAGS:
        return NUCLEI_REQUESTS_PER_HOST["default"]
    return NUCLEI_REQUESTS_PER_HOST["tags"]


def host_port(target: str) -> tuple[str, int | None]:
    """("host", port) of a `host:port` / `[v6]:port` / bare host target (port None)."""
    t = target.strip()
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    host, sep, port = t.rpartition(":")
    if sep and port.isdigit() and ":" not in host:
        return host, int(port)
    return t, None


def nuclei_jobs(targets: list[str], *, tags=None, severity=None, full: bool = False,
                web_tags=NUCLEI_DEFAULT_TAGS, web_severity=None) -> list[tuple[str, AdapterJob]]:
    """One nuclei run per kind of target, so no template meets a port that cannot
    speak its protocol: URLs, bare hosts and host:port on a web port get the HTTP
    templates; every other host:port gets the network ones (TCP, TLS, JavaScript).
    Explicit `tags` / `severity` apply to both; `full` drops the tag filter."""
    web, net = [], []
    for t in dict.fromkeys(x.strip() for x in targets if x and x.strip()):
        port = None if "://" in t else host_port(t)[1]
        (web if port is None or port in WEB_PORTS else net).append(t)
    jobs = []
    if web:
        jobs.append(("web", AdapterJob(web, {"protocols": NUCLEI_WEB_PROTOCOLS, "full": full,
                                             "tags": None if full else (tags or web_tags),
                                             "severity": severity or (None if full else web_severity)})))
    if net:
        jobs.append(("network", AdapterJob(net, {"protocols": NUCLEI_NETWORK_PROTOCOLS, "full": full,
                                                 "tags": None if full else (tags or NUCLEI_NETWORK_TAGS),
                                                 "severity": severity})))
    return jobs


@register
class HttpxAdapter(ScannerAdapter):
    name, binary, timeout_key = "httpx", "httpx", "httpx"
    capabilities = frozenset({"web_recon"})

    def build_argv(self, job, governor):
        return ["-silent", "-json", "-title", "-tech-detect", "-status-code", "-web-server", "-ip", "-cdn",
                "-follow-redirects", *governor.scanner_flags("httpx"), "-timeout", "10", "-no-color",
                "-disable-update-check"]

    def stdin(self, job):
        return "\n".join(job.targets) + "\n"

    def parse(self, res: CommandResult, job: AdapterJob) -> AdapterResult:
        return AdapterResult(self.name, rows=jsonl(res.stdout))


@register
class KatanaAdapter(ScannerAdapter):
    name, binary, timeout_key = "katana", "katana", "katana"
    capabilities = frozenset({"web_recon"})

    def build_argv(self, job, governor):
        depth = str(max(1, min(int(job.options.get("depth") or 2), 3)))
        return ["-u", job.targets[0], "-d", depth, "-jsonl", "-silent", "-nc", *governor.scanner_flags("katana"),
                "-timeout", "10", "-ct", "120", "-fs", "fqdn", "-disable-update-check"]

    def parse(self, res, job):
        return AdapterResult(self.name, rows=jsonl(res.stdout))


@register
class FfufAdapter(ScannerAdapter):
    name, binary, timeout_key = "ffuf", "ffuf", "ffuf"
    capabilities = frozenset({"web_recon"})

    def build_argv(self, job, governor):
        url = job.targets[0].rstrip("/")
        maxtime = max(60, int(self.timeout(job, governor)) - 30)      # ffuf stops itself, keeping its output
        return ["-u", f"{url}/FUZZ", "-w", self._wordlist(job),
                "-mc", "200,204,301,302,307,401,403", *governor.scanner_flags("ffuf"),
                "-maxtime", str(maxtime), "-timeout", "10", "-s", "-json", "-noninteractive"]

    def timeout(self, job, governor):
        """Long enough for the whole word list at the profile's rate (a 4,700-word
        list at 5 requests/second takes ~16 minutes)."""
        return governor.sized_timeout("ffuf", hosts=1, requests_per_host=_lines(self._wordlist(job)))

    @staticmethod
    def _wordlist(job) -> str:
        return job.options.get("wordlist") or wordlist_path()

    def parse(self, res, job):
        return AdapterResult(self.name, rows=jsonl(res.stdout))


@register
class NucleiAdapter(ScannerAdapter):
    """Signature-based detection. Intrusive template tags are always excluded;
    one RawFinding per template + matched location (matchers merged).

    Works host by host (`-ss host-spray`) at the profile's per-host rate, gives
    up on a host after a few connection errors, and prints JSON statistics
    to stderr so a run stopped by its (job-sized) timeout says how far it got."""
    name, binary, timeout_key = "nuclei", "nuclei", "nuclei"
    capabilities = frozenset({"vuln_scan"})

    def preflight(self, job):
        from ..recon.installer import missing_hint, template_count
        return "" if template_count() else f"nuclei has no templates yet — {missing_hint('nuclei', 'update')}"

    def build_argv(self, job, governor):
        o = job.options
        argv = ["-jsonl", "-silent", "-nc", "-duc", *governor.scanner_flags("nuclei", hosts=len(job.targets)),
                "-ss", "host-spray", "-mhe", NUCLEI_MAX_HOST_ERRORS, "-retries", "1",
                "-timeout", NUCLEI_REQUEST_TIMEOUT, "-stats", "-sj", "-si", NUCLEI_STATS_INTERVAL,
                "-pt", o.get("protocols") or NUCLEI_WEB_PROTOCOLS, "-etags", NUCLEI_EXCLUDED_TAGS]
        if o.get("ids"):                                  # re-run exactly these templates (validation)
            return argv + ["-id", _csv(o["ids"])]
        if o.get("severity"):
            argv += ["-severity", _csv(o["severity"])]
        if o.get("tags"):
            argv += ["-tags", _csv(o["tags"])]
        elif not o.get("full"):
            argv += ["-tags", NUCLEI_DEFAULT_TAGS]
        return argv

    def timeout(self, job, governor):
        return governor.sized_timeout("nuclei", hosts=len(job.targets), requests_per_host=requests_per_host(job))

    def progress(self, res, kept):
        stats = last_stats(res.stderr)
        if not stats:
            return ""
        return (f"{kept} match{'' if kept == 1 else 'es'}, {stats.get('percent', '?')}% done "
                f"({stats.get('requests', '?')} of {stats.get('total', '?')} requests, "
                f"{stats.get('errors', '?')} errors)")

    def stdin(self, job):
        return "\n".join(job.targets) + "\n"

    def parse(self, res, job):
        rows = jsonl(res.stdout)
        grouped: dict[tuple[str, str], dict] = {}
        for r in rows[:MAX_ITEMS]:
            key = (str(r.get("template-id") or ""), str(r.get("matched-at") or r.get("host") or ""))
            g = grouped.get(key)
            if g is None:
                grouped[key] = {"row": r, "matchers": [m for m in [r.get("matcher-name")] if m]}
            elif r.get("matcher-name") and r["matcher-name"] not in g["matchers"]:
                g["matchers"].append(r["matcher-name"])
        out = AdapterResult(self.name, rows=rows)
        for (template, matched), g in grouped.items():
            r, info = g["row"], g["row"].get("info") or {}
            sev = str(info.get("severity", "unknown")).lower()
            cls = info.get("classification") or {}
            cwe = cls.get("cwe-id") or [""]
            score = cls.get("cvss-score")
            out.findings.append(RawFinding(
                scanner=self.name, rule_id=template, title=str(info.get("name") or template),
                address=host_of(matched), port=nuclei_port(r, matched), url=matched if "://" in matched else "",
                severity=sev,
                cvss=float(score) if score not in (None, "") else NUCLEI_CVSS.get(sev, 0.0),
                cvss_vector=str(cls.get("cvss-metrics") or ""),
                cve=[str(c).upper() for c in (cls.get("cve-id") or [])],
                cwe=(cwe[0] if isinstance(cwe, list) and cwe else str(cwe or "")).upper(),
                description=str(info.get("description") or "")[:1000],
                remediation=str(info.get("remediation") or "")[:1000],
                references=list(info.get("reference") or [])[:5], confidence=0.85,
                data={"matchers": g["matchers"], "extracted": (r.get("extracted-results") or [])[:5],
                      "request": str(r.get("request") or "")[:2000],
                      "response": str(r.get("response") or "")[:2000], "matched_at": matched}))
        return out
