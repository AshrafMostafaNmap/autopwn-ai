"""Adapters for port and service enumeration: nmap, naabu."""
from __future__ import annotations

import re

from ..models import Service
from .base import AdapterResult, ScannerAdapter, jsonl, register

# spaces/tabs only between columns: \s would cross the newline, and a line
# without a version would swallow the next service line
_NMAP_LINE = re.compile(r"^(\d+)/(tcp|udp)[ \t]+(\w+)[ \t]+(\S+)(?:[ \t]+(.*))?$", re.M)


@register
class NmapAdapter(ScannerAdapter):
    """Version detection (-sV) with safe flags; timing and --max-rate from the
    rate profile. options: ports (list[int]) or top (int, default 50)."""
    name, binary, timeout_key = "nmap", "nmap", "nmap"
    capabilities = frozenset({"enumeration"})

    def build_argv(self, job, governor):
        ports = job.options.get("ports")
        spec = ["-p", ",".join(str(p) for p in ports)] if ports else ["--top-ports", str(job.options.get("top", 50))]
        return ["-sV", "-Pn", *governor.scanner_flags("nmap"), *spec, *job.targets]

    def parse(self, res, job):
        out = AdapterResult(self.name)
        address = job.targets[0] if job.targets else ""
        for m in _NMAP_LINE.finditer(res.stdout or ""):
            port, proto, state, name, ver = m.groups()
            if state != "open":
                continue
            out.services.append(Service(address, int(port), protocol=proto, name=name,
                                        version=(ver or "").strip(), source=self.name))
        return out


@register
class NaabuAdapter(ScannerAdapter):
    """Fast connect-scan port discovery (no root). options: top (str, default "100")."""
    name, binary, timeout_key = "naabu", "naabu", "naabu"
    capabilities = frozenset({"enumeration"})

    def build_argv(self, job, governor):
        return ["-host", job.targets[0], "-top-ports", str(job.options.get("top", "100")), "-scan-type", "c",
                *governor.scanner_flags("naabu"), "-json", "-silent", "-disable-update-check"]

    def parse(self, res, job):
        out = AdapterResult(self.name, rows=jsonl(res.stdout))
        for r in out.rows:
            port = r.get("port")
            if isinstance(port, dict):
                port = port.get("Port")
            if port:
                out.services.append(Service(r.get("ip") or r.get("host") or job.targets[0], int(port),
                                            source=self.name))
        return out
