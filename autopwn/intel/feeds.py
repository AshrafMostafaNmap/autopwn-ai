"""Feed connectors (TI.2): public threat feeds → the indicator store.

Plain HTTPS downloads of public lists; nothing about the lab is sent. Each
feed records its license/terms, because several are free for non-commercial
or research use only. URLhaus and ThreatFox exports need a free abuse.ch
Auth-Key since 21 October 2026 (AUTOPWN_ABUSECH_KEY); without one they are
skipped with that reason. A server without internet imports the same files
from a folder instead (--from DIR, files named after the feed).
"""
from __future__ import annotations

import csv
import io
import json
import os
import time
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .indicators import Category, Indicator, Kind
from .store import IntelStore

ABUSE_TERMS = "abuse.ch terms of use (free; see the feed's site)"


def _ts(text: str) -> float:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d"):
        try:
            return datetime.strptime(text.strip(), fmt).replace(tzinfo=UTC).timestamp()
        except ValueError:
            continue
    return time.time()


def _lines(raw: bytes) -> list[str]:
    return [ln.strip() for ln in raw.decode("utf-8", "replace").splitlines() if ln.strip() and not ln.startswith("#")]


def _csv(raw: bytes) -> list[list[str]]:
    return [row for row in csv.reader(_lines(raw)) if row]


# ── parsers: raw bytes → indicators ────────────────────────────────────────

def parse_ip_list(category: Category, confidence: int) -> Callable[[bytes], list[Indicator]]:
    def parse(raw: bytes) -> list[Indicator]:
        out = []
        for ln in _lines(raw):
            value = ln.split()[0].split(";")[0]
            kind = Kind.CIDR if "/" in value else Kind.IP
            out.append(Indicator(value, kind, category, confidence=confidence))
        return out
    return parse


def parse_sslbl(raw: bytes) -> list[Indicator]:
    return [Indicator(r[1], Kind.CERT_SHA1, Category.C2, confidence=90, family=r[2].replace(" C&C", ""),
                      first_seen=_ts(r[0]), last_seen=time.time()) for r in _csv(raw) if len(r) >= 3]


def parse_ja3(raw: bytes) -> list[Indicator]:
    return [Indicator(r[0], Kind.JA3, Category.MALWARE, confidence=70, family=r[3], first_seen=_ts(r[1]),
                      last_seen=_ts(r[2])) for r in _csv(raw) if len(r) >= 4]


def parse_url_list(category: Category, confidence: int) -> Callable[[bytes], list[Indicator]]:
    return lambda raw: [Indicator(u, Kind.URL, category, confidence=confidence) for u in _lines(raw)]


def parse_spamhaus_drop(raw: bytes) -> list[Indicator]:
    out = []
    for ln in raw.decode("utf-8", "replace").splitlines():
        try:
            d = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if "cidr" in d:
            out.append(Indicator(d["cidr"], Kind.CIDR, Category.SPAM, confidence=95, reference=d.get("sblid", "")))
    return out


def parse_urlhaus_api(raw: bytes) -> list[Indicator]:
    doc = json.loads(raw)
    return [Indicator(u["url"], Kind.URL, Category.MALWARE, confidence=80 if u.get("url_status") == "online" else 60,
                      family=",".join(u.get("tags") or [])[:100], first_seen=_ts(u.get("date_added", "")[:19]))
            for u in doc.get("urls", []) if u.get("url")]


_TF_TYPES = {"ip:port": Kind.IP, "domain": Kind.DOMAIN, "url": Kind.URL, "sha256_hash": Kind.SHA256}
_TF_THREAT = {"botnet_cc": Category.C2, "payload_delivery": Category.MALWARE, "cc_skimming": Category.MALWARE}


def parse_threatfox_api(raw: bytes) -> list[Indicator]:
    doc = json.loads(raw)
    out = []
    for d in doc.get("data") or []:
        kind = _TF_TYPES.get(d.get("ioc_type", ""))
        if kind is None:
            continue
        value = d["ioc"].rsplit(":", 1)[0] if d.get("ioc_type") == "ip:port" else d["ioc"]
        out.append(Indicator(value, kind, _TF_THREAT.get(d.get("threat_type", ""), Category.OTHER),
                             confidence=int(d.get("confidence_level") or 50), family=d.get("malware_printable", ""),
                             first_seen=_ts((d.get("first_seen") or "")[:19]),
                             last_seen=_ts((d.get("last_seen") or d.get("first_seen") or "")[:19]),
                             reference=d.get("reference") or ""))
    return out


def parse_tranco(raw: bytes, top: int = 10_000) -> list[str]:
    data = raw
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            data = z.read(z.namelist()[0])
    out = []
    for row in csv.reader(io.StringIO(data.decode("utf-8", "replace"))):
        if len(row) >= 2:
            out.append(row[1])
        if len(out) >= top:
            break
    return out


# ── the feeds ──────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    parse: Callable[[bytes], list]
    license: str
    needs_key: bool = False
    method: str = "GET"
    body: str = ""
    allowlist: bool = False                 # Tranco: fills the allowlist instead


FEEDS: dict[str, Feed] = {f.name: f for f in (
    Feed("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
         parse_ip_list(Category.C2, 95), ABUSE_TERMS),
    Feed("sslbl", "https://sslbl.abuse.ch/blacklist/sslblacklist.csv", parse_sslbl, ABUSE_TERMS),
    Feed("sslbl-ja3", "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv", parse_ja3, ABUSE_TERMS),
    Feed("openphish", "https://openphish.com/feed.txt", parse_url_list(Category.PHISHING, 80),
         "OpenPhish community feed: free for non-commercial use"),
    Feed("spamhaus-drop", "https://www.spamhaus.org/drop/drop_v4.json", parse_spamhaus_drop,
         "Spamhaus DROP: free for non-commercial / limited use"),
    Feed("firehol-level1", "https://iplists.firehol.org/files/firehol_level1.netset",
         parse_ip_list(Category.OTHER, 60), "FireHOL: aggregated lists, each under its own terms"),
    Feed("et-compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
         parse_ip_list(Category.SCANNER, 60), "Proofpoint Emerging Threats open lists"),
    Feed("tor-exits", "https://check.torproject.org/torbulkexitlist", parse_ip_list(Category.TOR_EXIT, 100),
         "Tor Project (public)"),
    Feed("urlhaus", "https://urlhaus-api.abuse.ch/v1/urls/recent/", parse_urlhaus_api, ABUSE_TERMS, needs_key=True),
    Feed("threatfox", "https://threatfox-api.abuse.ch/api/v1/", parse_threatfox_api, ABUSE_TERMS, needs_key=True,
         method="POST", body='{"query": "get_iocs", "days": 7}'),
    Feed("tranco", "https://tranco-list.eu/top-1m.csv.zip", parse_tranco, "Tranco list (research use)",
         allowlist=True),
)}
DEFAULT = ("feodo", "sslbl", "sslbl-ja3", "openphish", "spamhaus-drop", "firehol-level1", "et-compromised",
           "tor-exits", "urlhaus", "threatfox")


def fetch(feed: Feed, key: str = "", timeout: float = 120.0) -> bytes:
    import httpx
    headers = {"User-Agent": "autopwn-intel"}
    if key:
        headers["Auth-Key"] = key
    with httpx.Client(follow_redirects=True, timeout=timeout, headers=headers) as c:
        r = c.post(feed.url, content=feed.body) if feed.method == "POST" else c.get(feed.url)
        r.raise_for_status()
        return r.content


def update(store: IntelStore, names: list[str] | None = None, *, source_dir: str | Path | None = None,
           key: str | None = None, fetcher: Callable[[Feed, str], bytes] | None = None,
           progress: Callable[[str], None] = lambda _: None) -> dict[str, int | str]:
    """Refresh feeds; each result is the number imported or the reason it was not."""
    key = key if key is not None else os.environ.get("AUTOPWN_ABUSECH_KEY", "")
    fetcher = fetcher or (lambda feed, k: fetch(feed, k))
    done: dict[str, int | str] = {}
    for name in names or list(DEFAULT):
        feed = FEEDS.get(name)
        if feed is None:
            done[name] = "unknown feed"
            continue
        progress(name)
        if source_dir is None and feed.needs_key and not key:
            done[name] = "skipped: needs a free abuse.ch Auth-Key (AUTOPWN_ABUSECH_KEY)"
            continue
        try:
            raw = (Path(source_dir) / name).read_bytes() if source_dir is not None else fetcher(feed, key)
            if feed.allowlist:
                done[name] = store.set_allowlist(feed.parse(raw), source=name)
            else:
                done[name] = store.add(feed.parse(raw), source=name, raw=raw, license=feed.license)
        except FileNotFoundError:
            done[name] = "missing"
        except Exception as e:
            done[name] = f"failed: {type(e).__name__}: {e}"[:200]
            store.record_error(name, str(done[name]))
    return done
