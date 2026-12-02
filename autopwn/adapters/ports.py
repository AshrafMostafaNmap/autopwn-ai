"""Adapters for port and service enumeration: nmap, naabu."""
from __future__ import annotations

import re

from ..models import Asset, Service
from . import nmap_xml
from .base import AdapterResult, ScannerAdapter, jsonl, register

# TCP probe ports for host discovery (unprivileged nmap uses connect probes)
DISCOVERY_PORTS = "21,22,23,25,53,80,135,139,443,445,3306,3389,5432,8080,8443"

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


@register
class NmapDiscoveryAdapter(ScannerAdapter):
    """Host discovery without a port scan (-sn): ICMP echo/timestamp and ARP on
    the local segment when privileged, TCP probes always. Reverse DNS is off
    (-n); names given as targets are kept."""
    name, binary, timeout_key = "nmap-discovery", "nmap", "nmap"
    capabilities = frozenset({"discovery"})

    def build_argv(self, job, governor):
        return ["-sn", "-n", "-PE", "-PP", f"-PS{DISCOVERY_PORTS}", "-PA80,443", *governor.scanner_flags("nmap"),
                "-oX", "-", *job.targets]

    def parse(self, res, job):
        out = AdapterResult(self.name)
        try:
            hosts = nmap_xml.parse(res.stdout)
        except ValueError as e:
            return AdapterResult.failed(self.name, str(e), command=res)
        for h in hosts:
            if h.up and h.address:
                out.assets.append(Asset(h.address, hostnames=h.hostnames, mac=h.mac, sources=[h.source]))
        return out
