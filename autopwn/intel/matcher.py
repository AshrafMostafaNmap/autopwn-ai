"""Fast indicator matching (TI.3), entirely in memory.

    domains   exact name, then each parent (a listed bad.example matches
              x.bad.example)
    IPs       exact set, plus CIDR ranges as sorted intervals (bisect)
    URLs      canonical URL, and the URL's host as a domain / IP
    hashes    SHA-256, JA3, certificate SHA-1 sets

Expired indicators never match; the allowlist is applied last (a listed
domain under an allowlisted parent such as a CDN is suppressed).
"""
from __future__ import annotations

import bisect
import ipaddress
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from .indicators import Indicator, Kind, normalize
from .store import IntelStore


@dataclass
class Match:
    query: str
    indicator: Indicator
    via: str                    # exact | parent-domain | cidr | url-host


class Matcher:
    def __init__(self, store: IntelStore | None = None, *, lab: str = "", indicators: list[Indicator] | None = None,
                 allowlist: set[str] | None = None):
        self.store, self.lab = store, lab
        self._version = -1
        self._load(indicators, allowlist)

    def _load(self, indicators=None, allowlist=None) -> None:
        if indicators is None and self.store is not None:
            indicators, allowlist, self._version = self.store.indicators(lab=self.lab), self.store.allowlist(), \
                self.store.version
        self.exact: dict[tuple[str, str], list[Indicator]] = {}
        nets: list[tuple[int, int, int, Indicator]] = []
        for ind in indicators or []:
            if ind.kind is Kind.CIDR:
                n = ipaddress.ip_network(ind.value)
                nets.append((n.version, int(n.network_address), int(n.broadcast_address), ind))
            else:
                self.exact.setdefault((ind.kind.value, ind.value), []).append(ind)
                if ind.kind is Kind.URL:                 # a whole-site URL (no path) lists its host too
                    u = urlsplit(ind.value)
                    host = normalize(u.hostname or "")
                    if host and u.path in ("", "/") and not u.query:
                        self.exact.setdefault((host[0].value, host[1]), []).append(ind)
        nets.sort(key=lambda t: (t[0], t[1]))
        self._nets, self._starts = nets, [(t[0], t[1]) for t in nets]
        # running maximum of range ends (per IP version): a backwards walk can
        # stop as soon as no earlier range reaches the address
        self._maxhi, best, ver = [], -1, None
        for v, _, hi, _ in nets:
            best = hi if v != ver else max(best, hi)
            ver = v
            self._maxhi.append(best)
        self.allow = set(allowlist or ())

    def refresh(self) -> None:
        if self.store is not None and self.store.version != self._version:
            self._load()

    def __len__(self) -> int:
        return sum(len(v) for v in self.exact.values()) + len(self._nets)

    def _allowed(self, kind: Kind, value: str) -> bool:
        if value in self.allow:
            return True
        if kind is Kind.DOMAIN:
            parts = value.split(".")
            return any(".".join(parts[i:]) in self.allow for i in range(1, len(parts) - 1))
        return False

    def _ip(self, value: str) -> list[tuple[Indicator, str]]:
        out = [(i, "exact") for i in self.exact.get((Kind.IP.value, value), [])]
        ip = ipaddress.ip_address(value)
        key, num = ip.version, int(ip)
        idx = bisect.bisect_right(self._starts, (key, num)) - 1
        while idx >= 0:
            v, lo, hi, ind = self._nets[idx]
            if v != key or self._maxhi[idx] < num:
                break
            if lo <= num <= hi:
                out.append((ind, "cidr"))
            idx -= 1
        return out

    def _domain(self, value: str) -> list[tuple[Indicator, str]]:
        out = [(i, "exact") for i in self.exact.get((Kind.DOMAIN.value, value), [])]
        parts = value.split(".")
        for i in range(1, len(parts) - 1):
            out += [(ind, "parent-domain") for ind in self.exact.get((Kind.DOMAIN.value, ".".join(parts[i:])), [])]
        return out

    def match(self, value: str, *, now: float | None = None) -> list[Match]:
        """Every live, non-allowlisted indicator that `value` hits."""
        self.refresh()
        norm = normalize(value)
        if norm is None:
            return []
        kind, canon = norm
        if self._allowed(kind, canon):
            return []
        hits: list[tuple[Indicator, str]] = []
        if kind is Kind.IP:
            hits = self._ip(canon)
        elif kind is Kind.DOMAIN:
            hits = self._domain(canon)
        elif kind is Kind.URL:
            hits = [(i, "exact") for i in self.exact.get((Kind.URL.value, canon), [])]
            host = urlsplit(canon).hostname or ""
            sub = normalize(host)
            if sub and not self._allowed(*sub):
                exact = {id(i) for i, _ in hits}
                hits += [(i, "url-host") for i, _ in (self._ip(sub[1]) if sub[0] is Kind.IP else self._domain(sub[1]))
                         if id(i) not in exact]
        else:
            hits = [(i, "exact") for i in self.exact.get((kind.value, canon), [])]
        t = time.time() if now is None else now
        return [Match(value, ind, via) for ind, via in hits if not ind.expired(t)]

    def match_hash(self, value: str, kind: Kind) -> list[Match]:
        norm = normalize(value, kind)
        if norm is None:
            return []
        return [Match(value, i, "exact") for i in self.exact.get((norm[0].value, norm[1]), []) if not i.expired()]


def open_matcher(path=None, *, lab: str = "") -> Matcher | None:
    """The server's threat-intel matcher, or None when no feeds were imported
    yet (`autopwnai intel update`)."""
    from pathlib import Path

    from ..core.settings import data_dir
    p = Path(path) if path else data_dir() / "intel.sqlite"
    if not p.is_file():
        return None
    return Matcher(IntelStore(p), lab=lab)
