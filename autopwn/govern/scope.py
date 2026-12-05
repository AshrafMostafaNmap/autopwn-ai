"""Hard scope gate: every native tool that touches a target is checked here
before it runs, whatever the model asked for.

A target is in scope when it matches an in-scope entry and no out-of-scope
entry. Entries may be a host (`app.lab`), a wildcard (`*.lab.local`, which
also matches `lab.local`), an IP, a CIDR (`10.0.5.0/24`) or a URL (its host).
Active tools also need the operator's authorization acknowledgement.

A target may itself be a range (`10.0.5.0/25`): it is allowed only when every
address in it is covered by the in-scope IPs/CIDRs, none of it overlaps an
out-of-scope IP/CIDR, and it is no larger than MAX_RANGE_ADDRESSES.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

TARGET_KEYS = ("url", "target", "host", "domain", "hosts", "urls", "targets")

MAX_RANGE_ADDRESSES = 65_536     # one target range may cover at most a /16 (IPv4)
NO_SCOPE = ("no targets are in scope yet — the supervisor sets the lab's scope "
            "(/scope shows it; students cannot change it)")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def as_network(value: str) -> Network | None:
    """The network a CIDR string denotes (`10.0.0.0/24`, `10.0.0.5/24` → its
    /24), or None when the value is not a CIDR (a host, URL or host/path)."""
    v = (value or "").strip()
    if "/" not in v or "://" in v:
        return None
    try:
        return ipaddress.ip_network(v, strict=False)
    except ValueError:
        return None


_OCTET = r"(?:\d{1,3}(?:-\d{1,3})?|\*)"
_IP_RANGE = re.compile(rf"^{_OCTET}(?:\.{_OCTET}){{3}}$")
_HOST_CHARS = re.compile(r"^[a-z0-9_.:\-\[\]]+$")
_CIDR_LIKE = re.compile(r"^[^/:]+(?::\d+)?/\d+$|^[0-9a-fA-F:.]+/\d+$")


def _looks_like_ip_range(value: str) -> bool:
    """nmap-style ranges (`10.0.0.1-50`, `10.0.0.*`) — refused: ranges must be
    written as CIDR so they can be checked against the scope."""
    v = (value or "").strip()
    return bool(_IP_RANGE.match(v)) and ("-" in v or "*" in v)


def _cidr_like(value: str) -> bool:
    """Shaped like `<addr>/<digits>`: must parse as a CIDR or be refused, never
    fall back to host matching (which would drop the prefix)."""
    v = (value or "").strip()
    return "://" not in v and bool(_CIDR_LIKE.match(v))


def validate_entry(entry: str) -> str:
    """Why a scope entry is invalid, or "" when it is fine."""
    e = (entry or "").strip()
    if not e:
        return "empty entry"
    if _looks_like_ip_range(e):
        return f"'{e}': write IP ranges as CIDR (e.g. 10.0.0.0/24)"
    if _cidr_like(e):
        return "" if as_network(e) is not None else f"'{e}' is not a valid CIDR"
    host = host_of(e[2:] if e.startswith("*.") else e)
    if not host or not _HOST_CHARS.match(host):
        return f"'{e}' is not a valid host, IP, CIDR or URL"
    return ""


def invalid_entries(entries: Iterable[str]) -> list[str]:
    """The reasons for every invalid entry (empty list when all are fine)."""
    return [r for r in map(validate_entry, entries) if r]


def _entry_network(entry: str) -> Network | None:
    """An IP/CIDR entry as a network (a single IP is a /32 or /128)."""
    net = as_network(entry)
    if net is not None:
        return net
    ip = _ip(host_of(entry))
    return ipaddress.ip_network(ip) if ip is not None else None


def _covered(net: Network, entries: Iterable[str]) -> bool:
    """True when every address of `net` lies inside the union of `entries`."""
    nets = [n for n in map(_entry_network, entries) if n is not None and n.version == net.version]
    return any(net.subnet_of(n) for n in ipaddress.collapse_addresses(nets))


def host_of(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "//" + v
    try:
        host = urlsplit(v).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def matches(host: str, entry: str) -> bool:
    entry = entry.strip().lower()
    if not host or not entry:
        return False
    if "/" in entry and "://" not in entry:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            pass
        else:
            ip = _ip(host)
            return ip is not None and ip in net
    if entry.startswith("*."):
        base = entry[2:].rstrip(".")
        return host == base or host.endswith("." + base)
    return host == host_of(entry)


def targets_in(args: dict, keys: Iterable[str] = TARGET_KEYS) -> list[str]:
    out: list[str] = []
    for k in keys:
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            out.extend(x for x in v.replace(",", " ").split() if x)
        elif isinstance(v, list):
            out.extend(str(x) for x in v if str(x).strip())
    return out


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str = ""


class ScopeGuard:
    def __init__(self, in_scope: Callable[[], list[str]], out_of_scope: Callable[[], list[str]],
                 authorized: Callable[[], bool]):
        self._in, self._out, self._auth = in_scope, out_of_scope, authorized

    def check_host(self, value: str) -> ScopeDecision:
        net = as_network(value)
        if net is not None:
            return self._check_network(value, net)
        if _looks_like_ip_range(value):
            return ScopeDecision(False, f"'{value}': give IP ranges as CIDR (e.g. 10.0.0.0/24)")
        if _cidr_like(value):
            return ScopeDecision(False, f"'{value}' is not a valid CIDR")
        host = host_of(value)
        if not host:
            return ScopeDecision(False, f"'{value}' is not a valid host or URL")
        if any(matches(host, e) for e in self._out()):
            return ScopeDecision(False, f"{host} is explicitly OUT of scope")
        scope = self._in()
        if not scope:
            return ScopeDecision(False, NO_SCOPE)
        if not any(matches(host, e) for e in scope):
            return ScopeDecision(False, f"{host} is not in scope (in scope: {', '.join(scope)})")
        return ScopeDecision(True)

    def _check_network(self, value: str, net: Network) -> ScopeDecision:
        if net.num_addresses > MAX_RANGE_ADDRESSES:
            return ScopeDecision(False, f"{net} has {net.num_addresses:,} addresses — the limit for one "
                                        f"target is {MAX_RANGE_ADDRESSES:,}; split it into smaller ranges")
        excluded = [e for e in self._out()
                    if (n := _entry_network(e)) is not None and n.version == net.version and net.overlaps(n)]
        if excluded:
            return ScopeDecision(False, f"{net} overlaps out-of-scope {', '.join(excluded)} — "
                                        "target only the in-scope sub-ranges")
        scope = self._in()
        if not scope:
            return ScopeDecision(False, NO_SCOPE)
        if not _covered(net, scope):
            return ScopeDecision(False, f"{net} is not fully in scope (in scope: {', '.join(scope)})")
        return ScopeDecision(True)

    def check(self, args: dict, *, active: bool, keys: Iterable[str] = TARGET_KEYS) -> ScopeDecision:
        targets = targets_in(args, keys)
        if not targets:
            return ScopeDecision(True)
        if active and not self._auth():
            return ScopeDecision(False, "testing is not authorized yet — the supervisor authorizes the lab's "
                                        "targets (/scope shows the scope; students cannot change it)")
        for t in targets:
            d = self.check_host(t)
            if not d.allowed:
                return d
        return ScopeDecision(True)

    def filter_hosts(self, hosts: Iterable[str]) -> tuple[list[str], list[str]]:
        """Split discovered hosts into (in scope, out of scope)."""
        inside, outside = [], []
        for h in hosts:
            (inside if self.check_host(h).allowed else outside).append(h)
        return inside, outside
