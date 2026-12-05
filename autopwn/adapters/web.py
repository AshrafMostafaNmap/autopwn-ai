"""Adapters for the web scanners: httpx, katana, ffuf, nuclei."""
from __future__ import annotations

from importlib import resources

from ..govern.scope import host_of
from ..models import RawFinding
from ..recon.runner import CommandResult
from .base import AdapterJob, AdapterResult, ScannerAdapter, jsonl, register

NUCLEI_EXCLUDED_TAGS = "dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,rce,lfi,file-upload,takeover,headless"
NUCLEI_DEFAULT_TAGS = "exposure,misconfig,panel,tech"
# nuclei v3 `-pt` values; v2's "network" is now "tcp" (an unknown value makes nuclei exit 2 at once)
NUCLEI_PROTOCOL_TYPES = frozenset({"dns", "file", "http", "headless", "tcp", "workflow", "ssl", "websocket", "whois",
                                   "code", "javascript"})
NUCLEI_SERVICE_PROTOCOLS = "http,tcp"                # web templates + plain-TCP network templates
NUCLEI_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0, "unknown": 0.0}
MAX_ITEMS = 200


def wordlist_path() -> str:
    return str(resources.files("autopwn.recon").joinpath("wordlists/common.txt"))


def _csv(value) -> str:
    return ",".join(value) if isinstance(value, list) else str(value)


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
        return ["-u", f"{url}/FUZZ", "-w", job.options.get("wordlist") or wordlist_path(),
                "-mc", "200,204,301,302,307,401,403", *governor.scanner_flags("ffuf"),
                "-maxtime", "120", "-timeout", "10", "-s", "-json", "-noninteractive"]

    def parse(self, res, job):
        return AdapterResult(self.name, rows=jsonl(res.stdout))


@register
class NucleiAdapter(ScannerAdapter):
    """Signature-based detection. Intrusive template tags are always excluded;
    one RawFinding per template + matched location (matchers merged)."""
    name, binary, timeout_key = "nuclei", "nuclei", "nuclei"
    capabilities = frozenset({"vuln_scan"})

    def preflight(self, job):
        from ..recon.installer import template_count
        return "" if template_count() else "nuclei has no templates yet — run: autopwnai tools update nuclei"

    def build_argv(self, job, governor):
        o = job.options
        argv = ["-jsonl", "-silent", "-nc", "-duc", *governor.scanner_flags("nuclei"), "-timeout", "10",
                "-pt", o.get("protocols", "http"), "-etags", NUCLEI_EXCLUDED_TAGS]
        if o.get("ids"):                                  # re-run exactly these templates (validation)
            return argv + ["-id", _csv(o["ids"])]
        if o.get("severity"):
            argv += ["-severity", _csv(o["severity"])]
        if o.get("tags"):
            argv += ["-tags", _csv(o["tags"])]
        elif not o.get("full"):
            argv += ["-tags", NUCLEI_DEFAULT_TAGS]
        return argv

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
                address=host_of(matched), url=matched if "://" in matched else "", severity=sev,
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
