"""Threat-intel agent tools (TI.6): intel_lookup, intel_matches, intel_feed_status.

Feed text (families, references) is third-party data: like every tool
result it reaches the model inside the untrusted-output envelope (T1.4).
Lookups are local only; nothing is sent to an outside service.
"""
from __future__ import annotations

import time
from typing import Any

from ..agent.tools import ToolRegistry, ToolResult
from .defend import actions
from .pipeline import LABEL, describe


def _intel(session):
    return getattr(session, "intel", None)


def _policy(session):
    from .external import ExternalPolicy
    cfg = getattr(getattr(session, "config", None), "intel", None)
    if cfg is None:
        return ExternalPolicy()
    return ExternalPolicy(enabled=bool(cfg.external_lookups), providers=list(cfg.providers))


def _in_scope(session):
    from .comms import scope_filter
    targets = [t.lower().rstrip(".") for t in getattr(session, "targets", None) or []]
    ip_ok = scope_filter(targets)
    return lambda v: ip_ok(v) or any(v == t or v.endswith("." + t) for t in targets)


def register_intel_tools(registry: ToolRegistry, *, session) -> None:
    def external(value: str) -> dict:
        from .external import lookup

        def record(**f):
            if (audit := getattr(session, "audit", None)) is not None:
                audit.record("intel.external_lookup", **f)
        return lookup(value, _policy(session), in_scope=_in_scope(session), record=record)

    def intel_lookup(args: dict[str, Any], _ctx) -> ToolResult:
        value = str(args.get("value") or "").strip()
        if not value:
            return ToolResult.fail("'value' is required (IP, CIDR, domain, URL, JA3 or certificate SHA-1)")
        if args.get("external"):
            ext = external(value)
            if not ext["sent"]:
                return ToolResult(content=f"{value}: not looked up externally — {ext['reason']}", data=ext)
            verdicts = ", ".join(f"{p} {r['verdict']}" for p, r in ext["results"].items())
            return ToolResult(content=f"{ext['value']}: {verdicts}", data=ext)
        intel = _intel(session)
        if intel is None:
            return ToolResult.fail("no threat-intel data on this server yet — run: autopwnai intel update")
        hits = intel.match(value)
        if not hits and len(value.replace(":", "")) in (32, 40):
            from .indicators import Kind
            hits = intel.match_hash(value, Kind.JA3 if len(value) == 32 else Kind.CERT_SHA1)
        if not hits:
            data = {"value": value, "listed": False, "note": "not listed ≠ safe: feeds only know what has been reported"}
            from .classifier import default_model, host_of
            if (model := default_model()) is not None and (domain := host_of(value)):
                data["model_hint"] = {**model.explain(domain), "alert_at": model.meta.get("threshold", 0.9),
                                      "note": "a guess from the domain's shape, never a confirmation"}
            return ToolResult(content=f"{value}: not listed in any loaded feed", data=data)
        info = describe(hits)
        cat = info["category"]
        listings = [{"indicator": h.indicator.value, "category": h.indicator.category.value, "via": h.via,
                     "source": h.indicator.source, "confidence": h.indicator.confidence,
                     "family": h.indicator.family, "reference": h.indicator.reference,
                     "last_seen": time.strftime("%Y-%m-%d", time.gmtime(h.indicator.last_seen))} for h in hits]
        from .indicators import Category
        return ToolResult(
            content=f"{value}: listed as {LABEL[Category(cat)]} by {', '.join(info['sources'])}",
            data={"value": value, "listed": True, **info, "listings": listings,
                  "defender_actions": actions(info["value"], category=cat, source=info["sources"][0])},
            next=["check which lab hosts contacted it (intel_matches, or ingest the lab's traffic logs)",
                  "give the defenders the firewall, DNS sinkhole and Suricata entries"])

    registry.add(
        "intel_lookup",
        "Check an IP, CIDR, domain, URL, JA3 or TLS certificate SHA-1 against the server's threat-intelligence "
        "feeds (local data; nothing is sent anywhere, the indicator is never contacted). Listed values come with "
        "defender actions: firewall rules, a DNS sinkhole entry and a Suricata rule.",
        intel_lookup,
        parameters={"type": "object", "properties": {
            "value": {"type": "string"},
            "external": {"type": "boolean", "description": "ask VirusTotal / AbuseIPDB / OTX instead (only if the "
                         "supervisor enabled external lookups; public indicators only)"}},
            "required": ["value"]})

    def intel_matches(args: dict[str, Any], _ctx) -> ToolResult:
        asset = str(args.get("asset") or "").strip()
        found = [f for f in session.findings() if f.risk.get("class") == "ioc_match"
                 and (not asset or f.target.host == asset)]
        rows = [{"id": f.id, "host": f.target.host, "title": f.title, "status": f.status.value,
                 "band": f.risk.get("band"), "indicator": (f.risk.get("intel") or {}).get("value"),
                 "category": (f.risk.get("intel") or {}).get("category"),
                 "sources": (f.risk.get("intel") or {}).get("sources"),
                 "seen_in_traffic": bool(f.risk.get("seen_in_traffic"))} for f in found]
        if not rows:
            return ToolResult(content="no threat-intel matches" + (f" for {asset}" if asset else "")
                              + " in this session's findings", data={"matches": []})
        return ToolResult(content=f"{len(rows)} threat-intel match(es)" + (f" on {asset}" if asset else ""),
                          data={"matches": rows}, evidence=sorted({e for f in found for e in f.evidence_ids})[:20],
                          next=["explain each match: what was seen where, and how sure the feeds are",
                                "intel_lookup an indicator for its defender actions"])

    registry.add(
        "intel_matches",
        "Threat-intel findings (ioc_match) from pipeline scans and traffic analysis: hosts listed as bad, pages "
        "loading known-bad scripts, lab hosts that contacted C2. Optionally for one asset.",
        intel_matches,
        parameters={"type": "object", "properties": {"asset": {"type": "string", "description": "host/IP"}}})

    def intel_feed_status(args: dict[str, Any], _ctx) -> ToolResult:
        intel = _intel(session)
        if intel is None or intel.store is None:
            return ToolResult(content="no threat-intel data yet (autopwnai intel update)", data={"loaded": False})
        st = intel.store.status()
        now = time.time()
        feeds = {n: {"records": f["records"], "age_hours": round((now - (f["fetched_at"] or now)) / 3600, 1),
                     **({"error": f["error"]} if f.get("error") else {})} for n, f in st["feeds"].items()}
        stale = [n for n, f in feeds.items() if f["age_hours"] > 48]
        return ToolResult(content=f"{sum(st['indicators'].values()):,} indicators from {len(feeds)} feed(s)",
                          data={"loaded": True, "indicators": st["indicators"], "allowlisted": st["allowlisted"],
                                "feeds": feeds},
                          next=[f"mention that {', '.join(stale)} is older than 48 h"] if stale else [])

    registry.add("intel_feed_status", "Which threat-intel feeds are loaded, how many indicators and how fresh.",
                 intel_feed_status)
