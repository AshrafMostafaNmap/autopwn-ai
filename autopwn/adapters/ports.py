"""Adapters for port and service enumeration: nmap, naabu."""
from __future__ import annotations

import os

from ..models import Asset, Service
from . import nmap_xml
from .base import AdapterResult, ScannerAdapter, jsonl, register

# TCP probe ports for host discovery (unprivileged nmap uses connect probes)
DISCOVERY_PORTS = "21,22,23,25,53,80,135,139,443,445,3306,3389,5432,8080,8443"



def nmap_privileged() -> tuple[bool, bool]:
    """(raw sockets available, needs --privileged). Root has them; the worker
    image gives nmap CAP_NET_RAW and sets AUTOPWN_NMAP_PRIVILEGED=1, in which
    case nmap must be told with --privileged."""
    if os.name == "posix" and os.geteuid() == 0:
        return True, False
    return (True, True) if os.environ.get("AUTOPWN_NMAP_PRIVILEGED") == "1" else (False, False)


def service_from(address: str, port: nmap_xml.NmapPort, source: str) -> Service:
    name = port.name
    if port.tunnel == "ssl" and name == "http":
        name = "https"
    return Service(address, port.port, protocol=port.protocol, state=port.state, name=name,
                   product=port.product, version=port.version, extra=port.extra, cpe=list(port.cpe),
                   source=source)


@register
class NmapAdapter(ScannerAdapter):
    """Port scan + service/version fingerprinting (-sV) with CPEs, from XML.

    options: ports (list[int]) or top (int, default 1000); scan_type
    "auto" | "syn" | "connect" (auto = SYN when raw sockets are available);
    udp (int): scan the top N UDP ports instead of TCP (needs raw sockets)."""
    name, binary, timeout_key = "nmap", "nmap", "nmap"
    capabilities = frozenset({"enumeration"})

    def build_argv(self, job, governor):
        o = job.options
        raw, flag = nmap_privileged()
        if o.get("udp"):
            kind, spec = ["-sU"], ["--top-ports", str(int(o["udp"]))]
        else:
            want = o.get("scan_type", "auto")
            syn = want == "syn" or (want == "auto" and raw)
            kind = ["-sS"] if syn else ["-sT"]
            ports = o.get("ports")
            spec = ["-p", ",".join(str(p) for p in ports)] if ports else ["--top-ports", str(o.get("top", 1000))]
        privileged = ["--privileged"] if flag and (kind != ["-sT"]) else []
        return [*kind, "-sV", "-Pn", *privileged, *governor.scanner_flags("nmap"), *spec, "-oX", "-",
                *job.targets]

    def parse(self, res, job):
        out = AdapterResult(self.name)
        try:
            hosts = nmap_xml.parse(res.stdout)
        except ValueError as e:
            return AdapterResult.failed(self.name, str(e), command=res)
        for h in hosts:
            out.services += [service_from(h.address, p, self.name) for p in h.ports if p.state == "open"]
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
