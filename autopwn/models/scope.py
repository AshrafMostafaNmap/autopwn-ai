"""Scope, rules of engagement and asset weighting: the doctor's Stage 1 input.

Stage 1 turns a lab's ScopeSpec + RulesOfEngagement and a requested target
list into ApprovedTargets (the approved list plus every rejection with its
reason). Matching itself is the hard scope gate's (govern/scope.py), so the
pipeline, the agent and the server all enforce the same rules.
"""
from __future__ import annotations

import enum
import ipaddress
import time
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from ..govern.scope import ScopeGuard, _entry_network, as_network, host_of, invalid_entries, matches


class Criticality(str, enum.Enum):
    """How much the asset matters to its owner (set by the supervisor)."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def weight(self) -> float:
        return {"low": 0.4, "medium": 0.7, "high": 1.0}[self.value]


class Exposure(str, enum.Enum):
    """How reachable the asset is for an attacker."""
    ISOLATED = "isolated"
    INTERNAL = "internal"
    INTERNET = "internet"

    @property
    def weight(self) -> float:
        return {"isolated": 0.4, "internal": 0.7, "internet": 1.0}[self.value]


TECHNIQUES = ("discovery", "port_scan", "vuln_scan", "validation", "web", "browser", "traffic_analysis")


@dataclass
class TimeWindow:
    """Testing allowed on `days` (0 = Monday) between `start` and `end` (HH:MM,
    end exclusive) in time zone `tz`."""
    days: list[int] = field(default_factory=lambda: [0, 1, 2, 3, 4])
    start: str = "09:00"
    end: str = "17:00"
    tz: str = "UTC"

    def contains(self, when: float | None = None) -> bool:
        now = datetime.fromtimestamp(time.time() if when is None else when, ZoneInfo(self.tz))
        hhmm = now.strftime("%H:%M")
        return now.weekday() in self.days and self.start <= hhmm < self.end


@dataclass
class RulesOfEngagement:
    windows: list[TimeWindow] = field(default_factory=list)      # empty = any time
    allowed: list[str] = field(default_factory=lambda: list(TECHNIQUES))
    rate: str = "balanced"
    validation_needs_approval: bool = True
    notes: str = ""

    def is_open(self, when: float | None = None) -> bool:
        return not self.windows or any(w.contains(when) for w in self.windows)

    def allows(self, technique: str) -> bool:
        return technique in self.allowed


@dataclass
class Rejection:
    target: str
    reason: str


@dataclass
class ApprovedTargets:
    """Stage 1 output."""
    approved: list[str] = field(default_factory=list)
    rejected: list[Rejection] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)         # e.g. a range split around exclusions


@dataclass
class ScopeSpec:
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    criticality: dict[str, Criticality] = field(default_factory=dict)   # host / IP / CIDR / *.domain → level
    default_criticality: Criticality = Criticality.MEDIUM
    exposure: Exposure = Exposure.INTERNAL
    authorization_sha256: str = ""                                      # signed authorization document

    def problems(self) -> list[str]:
        out = invalid_entries(self.in_scope + self.out_of_scope)
        out += [f"criticality: {p}" for p in invalid_entries(list(self.criticality))]
        return out

    def guard(self, *, authorized: bool = True) -> ScopeGuard:
        return ScopeGuard(lambda: list(self.in_scope), lambda: list(self.out_of_scope), lambda: authorized)

    def approve(self, targets: list[str]) -> ApprovedTargets:
        """Check each requested target against the scope (Stage 1). A range
        that is in scope except for excluded hosts/ranges inside it is split
        into the sub-ranges around them, so "the lab minus the router" works;
        the exclusions never reach a scanner."""
        guard, out, seen = self.guard(), ApprovedTargets(), set()
        for t in (x.strip() for x in targets):
            if not t or t in seen:
                continue
            seen.add(t)
            decision = guard.check_host(t)
            if decision.allowed:
                out.approved.append(t)
                continue
            pieces, removed = self._split_around_exclusions(t)
            if pieces and all(guard.check_host(str(p)).allowed for p in pieces):
                out.approved += [str(p) for p in pieces if str(p) not in seen]
                seen.update(str(p) for p in pieces)
                out.notes.append(f"{t} split around excluded {', '.join(removed)} into {len(pieces)} range(s)")
            else:
                out.rejected.append(Rejection(t, decision.reason))
        return out

    def _split_around_exclusions(self, target: str) -> tuple[list, list[str]]:
        net = as_network(target)
        if net is None:
            return [], []
        hits = [(e, n) for e in self.out_of_scope
                if (n := _entry_network(e)) is not None and n.version == net.version and n.overlaps(net)]
        if not hits:
            return [], []
        pieces = [net]
        for _, ex in hits:
            nxt = []
            for p in pieces:
                if not p.overlaps(ex):
                    nxt.append(p)
                elif ex.subnet_of(p) and ex != p:
                    nxt.extend(p.address_exclude(ex))
                # else: p lies inside the exclusion and is dropped
            pieces = nxt
        return sorted(ipaddress.collapse_addresses(pieces)), [e for e, _ in hits]

    def criticality_of(self, target: str) -> Criticality:
        """The most specific matching entry wins: exact host/IP, then the
        smallest CIDR, then the longest wildcard."""
        host = host_of(target) if as_network(target) is None else target
        best: tuple[int, Criticality] | None = None
        for entry, level in self.criticality.items():
            if not matches(host, entry):
                continue
            net = _entry_network(entry)
            if net is not None:
                rank = 1000 + net.prefixlen if net.num_addresses > 1 else 10_000
            elif entry.startswith("*."):
                rank = len(entry)
            else:
                rank = 10_000
            if best is None or rank > best[0]:
                best = (rank, level)
        return best[1] if best else self.default_criticality


def is_private(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_private
    except ValueError:
        return False
