"""External reputation lookups and the policy that guards them (TI.7).

VirusTotal, AbuseIPDB and AlienVault OTX know far more than the free feeds,
but asking them sends the value outside the server. So:

- they are OFF by default; the supervisor enables them (per lab, from the
  dashboard in Phase 8; `[intel] external_lookups` in config.toml for now);
- only public indicators are ever sent: never a private/reserved address,
  a range, a reserved name (.lab, .local, .internal, .invalid, .test…), or
  anything in the lab's own scope;
- a URL is reduced to its host (paths and queries can carry lab data);
- every lookup is recorded (who, what, which provider).
"""
from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .indicators import Kind, normalize

PROVIDERS = ("virustotal", "abuseipdb", "otx")
KEY_ENV = {"virustotal": "VT_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY", "otx": "OTX_API_KEY"}
RESERVED_SUFFIXES = (".lab", ".local", ".localhost", ".internal", ".invalid", ".test", ".example", ".home.arpa",
                     ".corp", ".lan", ".intranet", ".private")


@dataclass
class ExternalPolicy:
    enabled: bool = False
    providers: list[str] = field(default_factory=lambda: list(PROVIDERS))
    lab: str = ""


def refusal(value: str, policy: ExternalPolicy, in_scope: Callable[[str], bool] = lambda _: False) -> tuple[str, str]:
    """(reason it may not be sent, "") or ("", the value that may be sent)."""
    if not policy.enabled:
        return ("external lookups are off (they would send lab data outside the server); the supervisor can "
                "enable them for this lab", "")
    norm = normalize(value)
    if norm is None:
        return "not an indicator", ""
    kind, v = norm
    if kind is Kind.URL:                          # paths/queries can carry lab data: send the host only
        host = urlsplit(v).hostname or ""
        norm = normalize(host)
        if norm is None:
            return "not an indicator", ""
        kind, v = norm
    if kind is Kind.CIDR:
        return "ranges are never sent", ""
    if kind is Kind.IP and not ipaddress.ip_address(v).is_global:
        return "private or reserved address: never sent", ""
    if kind is Kind.DOMAIN and (v.endswith(RESERVED_SUFFIXES) or "." not in v):
        return "internal / reserved name: never sent", ""
    if in_scope(v):
        return "part of the lab's own scope: never sent", ""
    if kind not in (Kind.IP, Kind.DOMAIN, Kind.SHA256):
        return f"{kind.value} lookups are not supported externally", ""
    return "", v


# ── providers ──────────────────────────────────────────────────────────────

def _vt(value: str, kind: Kind, key: str, get) -> dict:
    path = {Kind.IP: "ip_addresses", Kind.DOMAIN: "domains", Kind.SHA256: "files"}[kind]
    d = get(f"https://www.virustotal.com/api/v3/{path}/{value}", {"x-apikey": key})
    stats = ((d.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
    return {"verdict": "malicious" if stats.get("malicious") else "suspicious" if bad else "clean",
            "detail": f"{stats.get('malicious', 0)} engines malicious, {stats.get('suspicious', 0)} suspicious"}


def _abuseipdb(value: str, kind: Kind, key: str, get) -> dict:
    if kind is not Kind.IP:
        return {"verdict": "n/a", "detail": "AbuseIPDB checks IP addresses only"}
    d = get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={value}&maxAgeInDays=90",
            {"Key": key, "Accept": "application/json"}).get("data") or {}
    score = int(d.get("abuseConfidenceScore") or 0)
    return {"verdict": "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean",
            "detail": f"abuse confidence {score}%, {d.get('totalReports', 0)} report(s)"}


def _otx(value: str, kind: Kind, key: str, get) -> dict:
    section = {Kind.IP: "IPv6" if ":" in value else "IPv4", Kind.DOMAIN: "domain", Kind.SHA256: "file"}[kind]
    d = get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general", {"X-OTX-API-KEY": key})
    pulses = int((d.get("pulse_info") or {}).get("count") or 0)
    return {"verdict": "suspicious" if pulses else "clean", "detail": f"in {pulses} OTX pulse(s)"}


_CALL = {"virustotal": _vt, "abuseipdb": _abuseipdb, "otx": _otx}


def _http_get(url: str, headers: dict) -> dict:
    import httpx
    r = httpx.get(url, headers={**headers, "User-Agent": "autopwn-intel"}, timeout=20)
    if r.status_code == 404:
        return {}
    r.raise_for_status()
    return r.json()


def lookup(value: str, policy: ExternalPolicy, *, in_scope: Callable[[str], bool] = lambda _: False,
           get: Callable[[str, dict], dict] | None = None, record: Callable[..., None] = lambda **_: None,
           keys: dict[str, str] | None = None) -> dict:
    """Ask each enabled provider about one public indicator."""
    reason, v = refusal(value, policy, in_scope)
    if reason:
        return {"value": value, "sent": False, "reason": reason}
    kind = normalize(v)[0]
    keys = keys if keys is not None else {p: os.environ.get(env, "") for p, env in KEY_ENV.items()}
    get = get or _http_get
    results = {}
    for provider in policy.providers:
        if provider not in _CALL:
            continue
        if not keys.get(provider):
            results[provider] = {"verdict": "n/a", "detail": f"no API key ({KEY_ENV[provider]})"}
            continue
        record(provider=provider, value=v, lab=policy.lab)
        try:
            results[provider] = _CALL[provider](v, kind, keys[provider], get)
        except Exception as e:
            results[provider] = {"verdict": "error", "detail": f"{type(e).__name__}: {e}"[:200]}
    return {"value": v, "sent": True, "results": results}
