"""Threat intel in the pipeline (TI.4).

Stage 4e: ThreatIntelMatcher checks every scanned host against the feeds.
A host that is itself listed is reported (it may be compromised, or it is
known-bad infrastructure inside the scope). The match and the feed
snapshot's SHA-256 are kept as evidence. Passive only: indicators are never
contacted.
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
from collections.abc import Callable
from urllib.parse import urljoin, urlsplit

from ..models import RawFinding, Service
from ..pipeline.stages.vulnscan import http_url
from .indicators import Category, Kind, normalize
from .matcher import Match

SEVERITY = {Category.C2: 8.0, Category.BOTNET: 8.0, Category.MALWARE: 7.5, Category.PHISHING: 6.5,
            Category.SCANNER: 5.0, Category.SPAM: 5.0, Category.OTHER: 5.0, Category.SINKHOLE: 4.0,
            Category.TOR_EXIT: 3.1}
LABEL = {Category.C2: "command-and-control server", Category.BOTNET: "botnet host",
         Category.MALWARE: "malware distribution", Category.PHISHING: "phishing", Category.SCANNER: "attacking host",
         Category.SPAM: "hijacked / spam network", Category.OTHER: "known-bad address",
         Category.SINKHOLE: "sinkhole", Category.TOR_EXIT: "Tor exit node"}


def _word(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def describe(matches: list[Match]) -> dict:
    """What the feeds say about one value: categories, sources, confidence."""
    best = max(matches, key=lambda m: (SEVERITY.get(m.indicator.category, 0), m.indicator.confidence))
    return {"value": best.indicator.value, "category": best.indicator.category.value,
            "sources": sorted({m.indicator.source for m in matches}),
            "families": sorted({m.indicator.family for m in matches if m.indicator.family}),
            "confidence": max(m.indicator.confidence for m in matches),
            "last_seen": max(m.indicator.last_seen for m in matches), "via": best.via}


def raw_finding(address: str, matches: list[Match], *, port: int | None = None, evidence_id: str = "",
                title: str = "", extra: dict | None = None) -> RawFinding:
    info = describe(matches)
    cat = Category(info["category"])
    score = SEVERITY.get(cat, 5.0) + (1.5 if (extra or {}).get("c2_communication") else 0.0)
    return RawFinding(
        scanner="threat-intel", rule_id=f"ioc:{cat.value}:{info['value']}",
        title=title or f"{address} is listed as a {LABEL[cat]} ({', '.join(info['sources'])})",
        address=address, port=port, severity=_word(min(score, 10.0)), cvss=min(score, 10.0),
        confidence=min(1.0, info["confidence"] / 100), evidence_ids=[evidence_id] if evidence_id else [],
        description=f"Threat intelligence lists {info['value']} as {LABEL[cat]}"
                    + (f" ({', '.join(info['families'])})" if info["families"] else "")
                    + f"; sources: {', '.join(info['sources'])}. Matched passively; it was never contacted.",
        remediation="Investigate the host for compromise; block the indicator at the firewall and DNS.",
        data={"intel": info, **(extra or {})})


WHERE = {"host": "", "ptr": "reverse DNS name", "cert": "TLS certificate", "dns": "DNS record",
         "page": "page links to", "browser": "browser loaded"}
_LINK = re.compile(r"""(?:href|src|action|data-src)\s*=\s*["']([^"'#\s]+)""", re.I)
DETECTION = ("Alert on DNS lookups and connections to the indicator (DNS/proxy logs, IDS); "
             "watch the host for beaconing at regular intervals.")


def page_links(html: str, base: str, limit: int = 500) -> list[str]:
    """Absolute http(s) URLs a page links to or loads (links, scripts, iframes, forms)."""
    out = []
    for ref in _LINK.findall(html or "")[:limit * 4]:
        url = urljoin(base, ref.strip())
        if url.startswith(("http://", "https://")) and url not in out:
            out.append(url)
        if len(out) >= limit:
            break
    return out


class ThreatIntelMatcher:
    """Stage 4e. Checks, all passively (indicators are never contacted):

        host      each scanned address
        ptr       its reverse DNS name
        cert      the TLS certificate it serves (SHA-1)
        dns       CNAME/MX/NS/TXT (SPF include) of domain targets (dnsx)
        page      links, scripts, iframes and forms on its web pages
        browser   requests the session's browser made from its pages
                  (skimmers, cryptojackers, malicious redirects)

    Only the in-scope targets themselves are contacted (page and certificate
    fetches), through the rate governor."""
    name = "threat-intel"

    def __init__(self, *, pages: bool = True, certs: bool = True, dns: bool = True, ptr: bool = True,
                 observed: Callable[[], list[dict]] | None = None, classifier=None):
        self.pages, self.certs, self.dns, self.ptr, self.observed = pages, certs, dns, ptr, observed
        self.classifier = classifier            # TI.10: hints for unlisted outside domains (always Inconclusive)

    # network helpers (overridden in tests)
    def fetch_page(self, url: str, ctx) -> str:
        from ..govern.rate import governed_client
        with governed_client(getattr(ctx, "governor", None), verify=False, timeout=10, follow_redirects=True) as c:
            r = c.get(url, headers={"User-Agent": "autopwn"})
            return r.text[:2_000_000] if "html" in r.headers.get("content-type", "") else ""

    def cert_sha1(self, address: str, port: int) -> str:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((address, port), timeout=5) as raw, ctx.wrap_socket(raw) as tls:
            der = tls.getpeercert(binary_form=True)
        return hashlib.sha1(der).hexdigest() if der else ""

    def reverse_name(self, address: str) -> str:
        try:
            return socket.gethostbyaddr(address)[0]
        except (OSError, UnicodeError):
            return ""

    def dns_records(self, domains: list[str], ctx) -> list[tuple[str, str, str]]:
        """(domain, record type, value) from dnsx, when it is installed."""
        from ..adapters.base import AdapterJob, get
        res = get("dnsx").run(AdapterJob(targets=domains), governor=getattr(ctx, "governor", None))
        out = []
        for row in res.rows:
            for rtype in ("cname", "mx", "ns"):
                out += [(row.get("host", ""), rtype.upper(), v) for v in row.get(rtype) or []]
            for txt in row.get("txt") or []:
                out += [(row.get("host", ""), "SPF", inc) for inc in re.findall(r"include:(\S+)", txt)]
        return out

    def skip_reason(self, ctx) -> str:
        """No feeds to match against makes the check "skipped", never "completed"."""
        intel = getattr(ctx, "intel", None)
        if intel is None:
            return "no intel database"
        return "" if len(intel) else "the intel database has no indicators"

    def match(self, services: list[Service], ctx) -> list[RawFinding]:
        intel = getattr(ctx, "intel", None)
        if intel is None or not len(intel):
            return []
        seen: list[tuple[str, int | None, str, str, list[Match]]] = []   # address, port, where, value, hits
        hints: dict[tuple[str, str], tuple[str, str]] = {}               # (address, domain) → (where, value)

        def check(address, port, where, value, hits=None):
            hits = hits if hits is not None else intel.match(value)
            if hits:
                seen.append((address, port, where, value, hits))
            elif self.classifier is not None and where in ("page", "browser", "dns"):
                from .classifier import host_of
                if (d := host_of(value.split(" ")[-1])) and not intel._allowed(Kind.DOMAIN, d):
                    hints.setdefault((address, d), (where, value))

        def safely(fn, *a):
            try:
                return fn(*a)
            except Exception as e:                  # one unreachable service never stops the stage
                ctx.emit("intel.check_failed", check=getattr(fn, "__name__", "?"), error=str(e)[:200])
                return None

        addresses = sorted({s.address for s in services})
        for address in addresses:
            check(address, None, "host", address)
            if self.ptr and (name := safely(self.reverse_name, address)):
                check(address, None, "ptr", name)
        for svc in services:
            url = http_url(svc)
            if self.certs and ((url or "").startswith("https") or svc.name.startswith("ssl")):
                if sha1 := safely(self.cert_sha1, svc.address, svc.port):
                    check(svc.address, svc.port, "cert", sha1, intel.match_hash(sha1, Kind.CERT_SHA1))
            if self.pages and url:
                html = safely(self.fetch_page, url + "/", ctx) or ""
                for link in page_links(html, url + "/"):
                    if urlsplit(link).hostname != svc.address:
                        check(svc.address, svc.port, "page", link)
        domains = sorted({n[1] for t in getattr(ctx.scope, "in_scope", []) if (n := normalize(t)) and n[0] is Kind.DOMAIN})
        if self.dns and domains:
            for domain, rtype, value in safely(self.dns_records, domains, ctx) or []:
                check(domain, None, "dns", f"{rtype} {value}", intel.match(value.rstrip(".")))
        if self.observed is not None:
            for req in safely(self.observed) or []:
                page_host = urlsplit(req.get("page", "")).hostname or ""
                if page_host and urlsplit(req.get("url", "")).hostname != page_host:
                    check(page_host, None, "browser", req["url"])
        return [self._report(ctx, intel, *row) for row in seen] + self._hints(hints)

    def _hints(self, hints: dict) -> list[RawFinding]:
        limit = self.classifier.meta.get("threshold", 0.9) if self.classifier is not None else 1.0
        out = []
        for (address, domain), (where, value) in sorted(hints.items()):
            ex = self.classifier.explain(domain)
            if ex["score"] < limit:
                continue
            why = ", ".join(r["feature"] for r in ex["reasons"] if r["pushes"] == "malicious")
            out.append(RawFinding(
                scanner="domain-classifier", rule_id=f"ml:suspicious-domain:{domain}",
                title=f"{address}: {WHERE[where]} {value} — unlisted domain that looks suspicious",
                address=address, severity="low", cvss=3.1, confidence=round(ex["score"] * 0.5, 2),
                description=f"No feed lists {domain}, but the domain model scores it {ex['score']} "
                            f"(alert at {limit}) because of: {why}. A hint only: check it by other means.",
                remediation="Check why the site uses this domain; look it up once a feed or a human confirms it.",
                data={"where": where, "seen": value, "ml": ex}))
        return out

    def _report(self, ctx, intel, address, port, where, value, hits) -> RawFinding:
        evidence_id = ""
        if getattr(ctx, "evidence", None) is not None:
            snaps = intel.store.snapshots() if intel.store is not None else {}
            record = {"asset": address, "port": port, "where": where, "seen": value, "matches": [
                {"value": h.indicator.value, "category": h.indicator.category.value, "source": h.indicator.source,
                 "confidence": h.indicator.confidence, "via": h.via,
                 "feed_sha256": snaps.get(h.indicator.source, {}).get("sha256", "")} for h in hits]}
            rec = ctx.evidence.put(json.dumps(record, indent=2), kind="intel_match", source=self.name,
                                   stage=getattr(ctx, "stage", ""), address=address, ext="json")
            ctx.collected.append(rec)
            evidence_id = rec.id
        info = describe(hits)
        label = LABEL[Category(info["category"])]
        title = "" if where == "host" else f"{address}: {WHERE[where]} {value} — listed as {label}"
        return raw_finding(address, hits, evidence_id=evidence_id, title=title,
                           extra={"where": where, "seen": value, "port": port, "detection": DETECTION})
