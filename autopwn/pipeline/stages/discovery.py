"""Stage 2 — Asset discovery (the doctor's §3).

Input: the approved targets from Stage 1 (IPs, CIDR ranges, host names).
Processing: find the live hosts — nmap -sn (ICMP echo/timestamp, ARP on the
local segment, TCP probes); if nmap is missing or fails, a Python sweep walks
each range with TCP connect probes (an answer *or a refusal* means the host
is up). Every address is scope-checked before it is probed.
Output: one Asset per live host, weighted with the lab's criticality and
exposure.
"""
from __future__ import annotations

import errno
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

from ...adapters import AdapterJob, with_capability
from ...govern.scope import as_network
from ...models import ApprovedTargets, Asset
from ..base import Stage, StageContext, StageOutput, register_stage

SWEEP_PORTS = (80, 443, 22, 445, 3389, 8080)
ALIVE_ERRNOS = {0, errno.ECONNREFUSED}          # connected, or the host answered with a reset


def flatten(inputs: list) -> list[str]:
    """Stage 1 output (ApprovedTargets) or plain target strings."""
    out: list[str] = []
    for i in inputs:
        out += i.approved if isinstance(i, ApprovedTargets) else [str(i)]
    return list(dict.fromkeys(out))


class TcpSweep:
    """Pure-Python discovery: connect probes to a few common ports."""
    name = "tcp-sweep"

    def __init__(self, ports=SWEEP_PORTS):
        self.ports = ports

    def addresses(self, target: str) -> list[tuple[str, str]]:
        """(address, name) pairs for a target: range members, an IP, or a
        resolved host name."""
        net = as_network(target)
        if net is not None:
            hosts = list(net.hosts()) or [net.network_address]
            return [(str(ip), "") for ip in hosts]
        try:
            ipaddress.ip_address(target)
            return [(target, "")]
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return []
        return [(infos[0][4][0], target)]

    def probe(self, address: str, ctx: StageContext) -> bool:
        timeout = ctx.governor.timeout("port_connect")
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        for port in self.ports:
            if ctx.cancelled():
                return False
            ctx.governor.wait(address, kind="port")
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                try:
                    code = s.connect_ex((address, port))
                except OSError:
                    continue
            if code in ALIVE_ERRNOS:
                return True
        return False

    def run(self, targets: list[str], ctx: StageContext) -> list[Asset]:
        pairs = [p for t in targets for p in self.addresses(t)]
        allowed, _ = ctx.in_scope([a for a, _ in pairs])          # never probe outside scope
        allowed_set = set(allowed)
        pairs = [(a, n) for a, n in pairs if a in allowed_set]
        workers = max(4, ctx.governor.profile.concurrency * 16)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            up = list(pool.map(lambda p: self.probe(p[0], ctx), pairs))
        return [Asset(a, hostnames=[n] if n else [], sources=["tcp"]) for (a, n), alive in zip(pairs, up, strict=True)
                if alive]


@register_stage
class DiscoveryStage(Stage):
    name = "discovery"
    technique = "discovery"

    def __init__(self, sweep: TcpSweep | None = None):
        self.sweep = sweep or TcpSweep()

    def execute(self, inputs: list, ctx: StageContext) -> StageOutput:
        targets, refused = ctx.in_scope(flatten(inputs))
        for t in refused:
            ctx.emit("scope.refused", stage=self.name, target=t)
        if not targets:
            return StageOutput(error="no approved targets to discover")
        results, statuses = self.run_adapters(with_capability("discovery"), AdapterJob(targets), ctx)
        assets: dict[str, Asset] = {}
        for res in results:
            for a in res.assets:
                assets.setdefault(a.address, a)
        if not results:                                            # nmap missing or failed: sweep ourselves
            try:
                for a in self.sweep.run(targets, ctx):
                    assets.setdefault(a.address, a)
                statuses[self.sweep.name] = "completed"
            except Exception as e:
                statuses[self.sweep.name] = f"failed: {type(e).__name__}: {e}"[:300]
        for a in assets.values():
            a.criticality = ctx.scope.criticality_of(a.address)
            a.exposure = ctx.scope.exposure
        found = sorted(assets.values(), key=lambda a: _sort_key(a.address))
        return StageOutput(found, statuses, note=f"{len(found)} live host(s)")


def _sort_key(address: str):
    try:
        ip = ipaddress.ip_address(address)
        return (ip.version, int(ip))
    except ValueError:
        return (9, 0)
