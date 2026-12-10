"""Stage 3 — Port and service enumeration (the doctor's §3).

Input: the live hosts from Stage 2 (Assets) or plain addresses.
Processing: nmap port scan + service fingerprinting from XML — SYN scan when
raw sockets are available, TCP connect otherwise; the ports asked for, or the
profile's top-N; optionally the top UDP ports. Hosts go to nmap in batches.
Without nmap: naabu for ports, then AutoPwn's own connect scan (which also
reads volunteered banners).
Output: one Service per open port, with product, version and CPE.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ...adapters import AdapterJob, get
from ...adapters import ports as aports
from ...models import Asset, Service
from ...recon.network import TOP_PORTS, tcp_connect_scan
from ..base import Stage, StageContext, StageOutput, register_stage

BATCH = 16                                       # hosts per nmap run
TOP_BY_PROFILE = {"quiet": 100, "balanced": 1000, "aggressive": 1000}
# Services often left open without authentication whose ports are NOT in nmap's top 1000
# (Redis, MongoDB, memcached, CouchDB, Docker and etcd APIs, the kubelet, Cassandra;
# Elasticsearch is, but not in the quiet profile's top 100). With a top-N scan they
# are checked in a second, short nmap run, so Stage 4 (redis-info, mongodb-info,
# memcached-info, nuclei network templates) gets to see them.
EXTRA_SERVICE_PORTS = (2375, 2376, 2379, 5984, 6379, 9042, 9200, 10250, 11211, 27017)


@dataclass
class EnumerationOptions:
    ports: list[int] = field(default_factory=list)   # explicit ports; empty = the profile's top-N
    top: int | None = None
    scan_type: str = "auto"                          # auto | syn | connect
    udp_top: int = 0                                 # also scan the top N UDP ports (needs raw sockets)


@register_stage
class EnumerationStage(Stage):
    name = "enumeration"
    technique = "port_scan"

    def __init__(self, options: EnumerationOptions | None = None):
        self.options = options or EnumerationOptions()

    def _addresses(self, inputs: list, ctx: StageContext) -> list[str]:
        raw = [i.address if isinstance(i, Asset) else str(i) for i in inputs]
        allowed, refused = ctx.in_scope(dict.fromkeys(raw))
        for t in refused:
            ctx.emit("scope.refused", stage=self.name, target=t)
        return allowed

    def execute(self, inputs: list, ctx: StageContext) -> StageOutput:
        addresses = self._addresses(inputs, ctx)
        if not addresses:
            return StageOutput(error="no in-scope hosts to enumerate")
        o = self.options
        tcp = {"scan_type": o.scan_type}
        if o.ports:
            tcp["ports"] = list(o.ports)
        else:
            tcp["top"] = o.top or TOP_BY_PROFILE.get(ctx.governor.profile.name, 1000)
        jobs = [AdapterJob(addresses[i:i + BATCH], tcp) for i in range(0, len(addresses), BATCH)]
        if o.udp_top and aports.nmap_privileged()[0]:
            jobs += [AdapterJob(addresses[i:i + BATCH], {"udp": o.udp_top}) for i in range(0, len(addresses), BATCH)]
        extra = []
        if not o.ports:
            extra = [AdapterJob(addresses[i:i + BATCH], {"scan_type": o.scan_type, "ports": list(EXTRA_SERVICE_PORTS)})
                     for i in range(0, len(addresses), BATCH)]

        services: dict[tuple, Service] = {}
        statuses: dict[str, str] = {}
        nmap = get("nmap")
        runs = [("nmap" if len(jobs) == 1 else f"nmap[{n + 1}/{len(jobs)}]", job) for n, job in enumerate(jobs)]
        runs += [("nmap[extra ports]" if len(extra) == 1 else f"nmap[extra ports {n + 1}/{len(extra)}]", job)
                 for n, job in enumerate(extra)]
        for label, job in runs:
            results, st = self.run_adapters([nmap], job, ctx)
            statuses[label] = st["nmap"]
            for res in results:
                for svc in res.services:
                    services.setdefault(svc.key, svc)
        nmap_ok = any(s == "completed" for s in statuses.values())
        if not nmap_ok:
            statuses.update(self._fallback(addresses, ctx, services))
        found = sorted(services.values(), key=lambda s: (s.address, s.protocol, s.port))
        if o.udp_top and not aports.nmap_privileged()[0]:
            ctx.emit("stage.note", stage=self.name, note="UDP scan skipped: needs raw sockets")
        return StageOutput(found, statuses, note=f"{len(found)} open port(s) on {len(addresses)} host(s)")

    def _fallback(self, addresses: list[str], ctx: StageContext, services: dict) -> dict[str, str]:
        """naabu for the ports, else AutoPwn's own connect scan with banners."""
        statuses: dict[str, str] = {}
        ports = self.options.ports or TOP_PORTS
        naabu = get("naabu")
        found_by_naabu = False
        if naabu.available():
            for address in addresses:
                results, st = self.run_adapters([naabu], AdapterJob([address], {"top": "1000"}), ctx)
                statuses.setdefault("naabu", st["naabu"])
                for res in results:
                    found_by_naabu = True
                    for svc in res.services:
                        services.setdefault(svc.key, svc)
        if found_by_naabu:
            return statuses
        try:
            for address in addresses:
                if ctx.cancelled():
                    break
                for svc in tcp_connect_scan(address, list(ports), governor=ctx.governor):
                    s = Service(address, svc.port, name=svc.name, banner=svc.banner, source="tcp-connect")
                    services.setdefault(s.key, s)
            statuses["tcp-connect"] = "completed"
        except Exception as e:
            statuses["tcp-connect"] = f"failed: {type(e).__name__}: {e}"[:300]
        return statuses
