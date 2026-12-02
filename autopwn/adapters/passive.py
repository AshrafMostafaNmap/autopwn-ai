"""Adapters for passive / DNS sources: subfinder, dnsx, gau."""
from __future__ import annotations

from ..govern.scope import host_of
from .base import AdapterResult, ScannerAdapter, jsonl, register

GAU_SKIP = "png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,ico,mp4"


@register
class SubfinderAdapter(ScannerAdapter):
    """Public sources only: sends nothing to the target."""
    name, binary, timeout_key = "subfinder", "subfinder", "subfinder"
    capabilities = frozenset({"osint"})

    def build_argv(self, job, governor):
        return ["-d", job.targets[0], "-silent", "-oJ", "-timeout", "30", "-max-time", "3", "-disable-update-check"]

    def parse(self, res, job):
        return AdapterResult(self.name, rows=jsonl(res.stdout))


@register
class DnsxAdapter(ScannerAdapter):
    name, binary, timeout_key = "dnsx", "dnsx", "dnsx"
    capabilities = frozenset({"dns"})

    def build_argv(self, job, governor):
        return ["-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-retry", "2",
                "-disable-update-check"]

    def stdin(self, job):
        return "\n".join(host_of(h) or h for h in job.targets) + "\n"

    def parse(self, res, job):
        return AdapterResult(self.name, rows=jsonl(res.stdout))


@register
class GauAdapter(ScannerAdapter):
    """Archived URLs from public sources (Wayback, Common Crawl, OTX)."""
    name, binary, timeout_key = "gau", "gau", "gau"
    capabilities = frozenset({"osint"})

    def build_argv(self, job, governor):
        return ["--threads", "2", "--timeout", "30", "--blacklist", GAU_SKIP, job.targets[0]]

    def parse(self, res, job):
        urls = dict.fromkeys(u.strip() for u in (res.stdout or "").splitlines() if u.strip().startswith("http"))
        return AdapterResult(self.name, rows=[{"url": u} for u in urls])
