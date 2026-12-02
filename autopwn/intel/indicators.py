"""Indicators of compromise and how they are normalized (TI.1).

Feeds write the same thing many ways: defanged (hxxp://bad[.]example),
upper case, international names, URLs with ports and paths, single IPs and
CIDR ranges. Everything is reduced to one canonical (type, value) pair before
it is stored or matched.
"""
from __future__ import annotations

import enum
import ipaddress
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit


class Kind(str, enum.Enum):
    IP = "ip"
    CIDR = "cidr"
    DOMAIN = "domain"
    URL = "url"
    SHA256 = "sha256"
    JA3 = "ja3"
    CERT_SHA1 = "cert_sha1"


class Category(str, enum.Enum):
    C2 = "c2"
    MALWARE = "malware_distribution"
    PHISHING = "phishing"
    BOTNET = "botnet"
    SCANNER = "scanner"
    SPAM = "spam"
    TOR_EXIT = "tor_exit"
    SINKHOLE = "sinkhole"
    OTHER = "other"


DEFAULT_TTL_DAYS = {Category.PHISHING: 30, Category.TOR_EXIT: 7, Category.SCANNER: 30}


@dataclass
class Indicator:
    value: str
    kind: Kind
    category: Category = Category.OTHER
    source: str = ""
    confidence: int = 50                      # 0–100
    family: str = ""                          # malware family, if any
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    expires: float = 0.0                      # 0 = per-source default applied on import
    tlp: str = "clear"
    reference: str = ""
    lab: str = ""                             # "" = global; a lab id = custom feed for that lab only

    def expired(self, now: float | None = None) -> bool:
        return bool(self.expires) and (time.time() if now is None else now) > self.expires


_DEFANG = [(re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.I), "."), (re.compile(r"\[:\]"), ":"),
           (re.compile(r"^hxxp", re.I), "http"), (re.compile(r"^fxp", re.I), "ftp")]
_HEX = re.compile(r"^[0-9a-f]+$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def refang(value: str) -> str:
    v = (value or "").strip().strip("'\"<>")
    for pat, rep in _DEFANG:
        v = pat.sub(rep, v)
    return v


def _domain(host: str) -> str:
    h = host.strip().rstrip(".").lower()
    try:
        h = h.encode("idna").decode("ascii") if any(ord(c) > 127 for c in h) else h
    except UnicodeError:
        return ""
    return h if _DOMAIN.match(h) else ""


def normalize(value: str, hint: Kind | None = None) -> tuple[Kind, str] | None:
    """Canonical (kind, value), or None when the value is not a usable indicator."""
    v = refang(value)
    if not v:
        return None
    low = v.lower()
    if hint in (Kind.SHA256, Kind.JA3, Kind.CERT_SHA1):
        h = low.replace(":", "")
        want = {Kind.SHA256: 64, Kind.JA3: 32, Kind.CERT_SHA1: 40}[hint]
        return (hint, h) if len(h) == want and _HEX.match(h) else None
    if "://" in v:
        try:
            u = urlsplit(v)
        except ValueError:
            return None
        host = u.hostname or ""
        try:
            ipaddress.ip_address(host)
            canon_host = host
        except ValueError:
            canon_host = _domain(host)
        if not canon_host:
            return None
        netloc = canon_host + (f":{u.port}" if u.port else "")
        return Kind.URL, urlunsplit((u.scheme.lower(), netloc, u.path or "/", u.query, ""))
    try:
        if "/" in v:
            net = ipaddress.ip_network(v, strict=False)
            return (Kind.IP, str(net.network_address)) if net.num_addresses == 1 else (Kind.CIDR, str(net))
        return Kind.IP, str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if _HEX.match(low):
        kind = {64: Kind.SHA256, 40: Kind.CERT_SHA1, 32: Kind.JA3}.get(len(low))
        return (kind, low) if kind else None
    d = _domain(v.split(":")[0])
    return (Kind.DOMAIN, d) if d else None


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        return net.is_global and not net.is_multicast
    return ip.is_global and not ip.is_multicast
