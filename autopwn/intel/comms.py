"""Communications ingest (TI.5): lab traffic matched against the indicators.

Inputs (detected from the file): Zeek conn.log / dns.log / ssl.log (TSV with
#fields, or JSON lines), Suricata eve.json, firewall logs (iptables/ufw
`SRC= DST=` lines, or CSV with src/dst columns), and pcap (read with tshark
when installed). Destination IPs, DNS queries, TLS SNI and JA3 are matched.

Only traffic from the lab's own hosts (the scope) is analysed; everything
else in the file is ignored. Output, per host and indicator:

    "host X contacted indicator Y (category, source) N times between t1 and t2"
"""
from __future__ import annotations

import csv
import io
import json
import re
import subprocess
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from .indicators import Kind
from .matcher import Match, Matcher


@dataclass
class Event:
    """One observation: `src` talked to `value` (an IP, a domain, or a JA3)."""
    ts: float
    src: str
    value: str
    kind: str                     # dst_ip | dns | sni | ja3
    port: int | None = None
    line: str = ""                # the log line, kept as evidence


@dataclass
class Contact:
    src: str
    indicator: str
    category: str
    sources: list[str]
    families: list[str]
    count: int = 0
    first: float = 0.0
    last: float = 0.0
    kinds: set[str] = field(default_factory=set)
    sample: list[str] = field(default_factory=list)
    matches: list[Match] = field(default_factory=list)

    def sentence(self) -> str:
        def t(x):
            return datetime.fromtimestamp(x, UTC).strftime("%Y-%m-%d %H:%M:%S")
        return (f"host {self.src} contacted indicator {self.indicator} ({self.category}, {', '.join(self.sources)}) "
                f"{self.count} time{'s' if self.count != 1 else ''} between {t(self.first)} and {t(self.last)} UTC")

    def to_dict(self) -> dict:
        return {"src": self.src, "indicator": self.indicator, "category": self.category, "sources": self.sources,
                "families": self.families, "count": self.count, "first": self.first, "last": self.last,
                "seen_as": sorted(self.kinds), "summary": self.sentence(), "sample": self.sample}


# ── readers ────────────────────────────────────────────────────────────────

def _ts(v) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v or "").strip()
    try:
        return float(s)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _zeek_rows(lines: list[str]) -> tuple[str, Iterator[dict]]:
    """Zeek TSV (with #fields / #path headers) → (path, rows)."""
    fields, path = [], ""
    rows = []
    for ln in lines:
        if ln.startswith("#fields"):
            fields = ln.rstrip("\n").split("\t")[1:]
        elif ln.startswith("#path"):
            path = ln.split("\t")[1].strip()
        elif ln.startswith("#") or not ln.strip():
            continue
        elif fields:
            rows.append(dict(zip(fields, ln.rstrip("\n").split("\t"), strict=False)))
    return path, iter(rows)


def _zeek_events(path: str, row: dict, line: str) -> list[Event]:
    ts, src = _ts(row.get("ts")), row.get("id.orig_h", "")
    out = []
    if path == "dns" or "query" in row:
        if (q := row.get("query")) and q != "-":
            out.append(Event(ts, src, q, "dns", line=line))
    elif path == "ssl" or "server_name" in row or "ja3" in row:
        if (sni := row.get("server_name")) and sni != "-":
            out.append(Event(ts, src, sni, "sni", _int(row.get("id.resp_p")), line))
        if (ja3 := row.get("ja3")) and ja3 != "-":
            out.append(Event(ts, src, ja3, "ja3", line=line))
        out.append(Event(ts, src, row.get("id.resp_h", ""), "dst_ip", _int(row.get("id.resp_p")), line))
    elif row.get("id.resp_h"):
        out.append(Event(ts, src, row["id.resp_h"], "dst_ip", _int(row.get("id.resp_p")), line))
    return out


def _suricata_events(d: dict, line: str) -> list[Event]:
    ts, src = _ts(d.get("timestamp")), d.get("src_ip", "")
    out = [Event(ts, src, d.get("dest_ip", ""), "dst_ip", _int(d.get("dest_port")), line)] if d.get("dest_ip") else []
    if q := (d.get("dns") or {}).get("rrname"):
        out.append(Event(ts, src, q, "dns", line=line))
    tls = d.get("tls") or {}
    if tls.get("sni"):
        out.append(Event(ts, src, tls["sni"], "sni", _int(d.get("dest_port")), line))
    if (tls.get("ja3") or {}).get("hash"):
        out.append(Event(ts, src, tls["ja3"]["hash"], "ja3", line=line))
    if (h := (d.get("http") or {}).get("hostname")):
        out.append(Event(ts, src, h, "dns", line=line))
    return out


_KV = re.compile(r"\b(SRC|DST|DPT)=(\S+)")
_SYSLOG_TS = re.compile(r"^(\w{3}\s+\d+\s[\d:]{8})")


def _firewall_events(line: str, year: int) -> list[Event]:
    kv = dict(_KV.findall(line))
    if "SRC" not in kv or "DST" not in kv:
        return []
    ts = 0.0
    if m := _SYSLOG_TS.match(line):
        try:
            ts = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC).timestamp()
        except ValueError:
            pass
    return [Event(ts, kv["SRC"], kv["DST"], "dst_ip", _int(kv.get("DPT")), line)]


_CSV_SRC = ("src", "src_ip", "source", "source_ip", "id.orig_h")
_CSV_DST = ("dst", "dst_ip", "dest", "dest_ip", "destination", "destination_ip", "id.resp_h")


def _csv_events(text: str) -> list[Event]:
    reader = csv.DictReader(io.StringIO(text))
    cols = {c.lower().strip(): c for c in reader.fieldnames or []}
    src = next((cols[c] for c in _CSV_SRC if c in cols), None)
    dst = next((cols[c] for c in _CSV_DST if c in cols), None)
    if not src or not dst:
        return []
    ts = next((cols[c] for c in ("ts", "time", "timestamp", "date") if c in cols), None)
    port = next((cols[c] for c in ("dst_port", "dport", "dest_port", "port") if c in cols), None)
    name = next((cols[c] for c in ("host", "query", "domain", "server_name", "sni") if c in cols), None)
    out = []
    for r in reader:
        t, line = (_ts(r.get(ts)) if ts else 0.0), ",".join(str(v) for v in r.values())
        out.append(Event(t, r[src], r[dst], "dst_ip", _int(r.get(port)) if port else None, line))
        if name and r.get(name) and r[name] not in ("-", r[dst]):
            out.append(Event(t, r[src], r[name], "dns", line=line))
    return out


def read_pcap(path: Path) -> list[Event]:
    """pcap → events via tshark (IP flows, DNS queries, TLS SNI/JA3)."""
    from ..recon.runner import which
    tshark = which("tshark")
    if not tshark:
        raise RuntimeError("reading pcap needs tshark (wireshark-cli); or convert it with Zeek first")
    fields = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "dns.qry.name", "tls.handshake.extensions_server_name",
              "tls.handshake.ja3"]
    cmd = [tshark, "-r", str(path), "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    out = []
    for ln in res.stdout.splitlines():
        ts, src, dst, dport, q, sni, ja3 = (ln.split("\t") + [""] * 7)[:7]
        if not src:
            continue
        t = _ts(ts)
        if dst:
            out.append(Event(t, src, dst, "dst_ip", _int(dport), ln))
        for value, kind in ((q, "dns"), (sni, "sni"), (ja3, "ja3")):
            if value:
                out.append(Event(t, src, value, kind, line=ln))
    return out


def read_events(path: str | Path, *, year: int | None = None) -> tuple[str, list[Event]]:
    """(format, events) for one log file; the format is detected from content."""
    path = Path(path)
    head = path.read_bytes()[:4]
    if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a", b"\x4d\x3c\xb2\xa1"):
        return "pcap", read_pcap(path)
    text = path.read_text("utf-8", "replace")
    lines = text.splitlines()
    first = next((ln for ln in lines if ln.strip()), "")
    if first.startswith("#separator") or first.startswith("#fields"):
        zpath, rows = _zeek_rows(lines)
        return f"zeek-{zpath or 'log'}", [e for r in rows for e in _zeek_events(zpath, r, "\t".join(r.values()))]
    if first.lstrip().startswith("{"):
        events, fmt = [], "jsonl"
        for ln in lines:
            try:
                d = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if "event_type" in d:                            # Suricata eve.json
                fmt = "suricata-eve"
                events += _suricata_events(d, ln)
            elif "id.orig_h" in d:                           # Zeek JSON logs
                fmt = "zeek-json"
                events += _zeek_events("", d, ln)
        return fmt, events
    if "SRC=" in text and "DST=" in text:
        y = year or datetime.now(UTC).year
        return "firewall", [e for ln in lines for e in _firewall_events(ln, y)]
    return "csv", _csv_events(text)


# ── matching ───────────────────────────────────────────────────────────────

def analyse(events: Iterable[Event], intel: Matcher, in_scope: Callable[[str], bool]) -> list[Contact]:
    """Group matching events into contacts: one per (lab host, indicator)."""
    cache: dict[tuple[str, str], list[Match]] = {}
    contacts: dict[tuple[str, str], Contact] = {}
    for e in events:
        if not e.src or not e.value or not in_scope(e.src):
            continue
        key = (e.kind, e.value.lower())
        if key not in cache:
            cache[key] = intel.match_hash(e.value, Kind.JA3) if e.kind == "ja3" else intel.match(e.value)
        hits = cache[key]
        if not hits:
            continue
        best = max(hits, key=lambda m: m.indicator.confidence)
        ind = best.indicator
        c = contacts.get((e.src, ind.value))
        if c is None:
            c = contacts[(e.src, ind.value)] = Contact(e.src, ind.value, ind.category.value, [], [], first=e.ts,
                                                       last=e.ts, matches=hits)
        c.count += 1
        c.first, c.last = min(c.first, e.ts), max(c.last, e.ts)
        c.kinds.add(e.kind)
        c.sources = sorted(set(c.sources) | {m.indicator.source for m in hits})
        c.families = sorted(set(c.families) | {m.indicator.family for m in hits if m.indicator.family})
        if len(c.sample) < 3 and e.line[:500] not in c.sample:
            c.sample.append(e.line[:500])
    return sorted(contacts.values(), key=lambda c: (-c.count, c.src, c.indicator))


def scope_filter(targets: list[str], out_of_scope: list[str] = ()) -> Callable[[str], bool]:
    """True for an address inside the lab's scope (CIDRs and single IPs)."""
    import ipaddress
    nets, ex = [], []
    for bucket, values in ((nets, targets), (ex, out_of_scope)):
        for t in values:
            try:
                bucket.append(ipaddress.ip_network(t, strict=False))
            except ValueError:
                continue

    def ok(addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in n for n in nets) and not any(ip in n for n in ex)
    return ok


def ingest(paths: Iterable[str | Path], intel: Matcher, targets: list[str], out_of_scope: list[str] = ()) -> dict:
    """Read every file, keep the lab's own traffic, and report contacts."""
    in_scope = scope_filter(targets, out_of_scope)
    files, events = {}, []
    for p in paths:
        try:
            fmt, evs = read_events(p)
        except Exception as e:
            files[str(p)] = {"error": f"{type(e).__name__}: {e}"[:200]}
            continue
        files[str(p)] = {"format": fmt, "events": len(evs)}
        events += evs
    contacts = analyse(events, intel, in_scope)
    return {"files": files, "events": len(events), "contacts": contacts}


def raw_findings(contacts: list[Contact], *, evidence=None, scanner_stage: str = "comms") -> list:
    """Contacts → RawFindings for the pipeline (Stage 5 onwards): each is
    "seen in traffic", which Stage 6 confirms and Stage 7 rates."""
    from .pipeline import DETECTION, raw_finding
    out = []
    for c in contacts:
        evidence_id = ""
        if evidence is not None:
            rec = evidence.put(json.dumps(c.to_dict(), indent=2), kind="intel_traffic", source="threat-intel",
                               stage=scanner_stage, address=c.src, ext="json")
            evidence_id = rec.id
        c2 = c.category in ("c2", "botnet")
        out.append(raw_finding(c.src, c.matches, evidence_id=evidence_id,
                               title=f"{c.src} contacted known {c.category.replace('_', ' ')} {c.indicator}",
                               extra={"where": "traffic", "seen": c.indicator, "port": None, "count": c.count,
                                      "first": c.first, "last": c.last, "c2_communication": c2,
                                      "summary": c.sentence(), "detection": DETECTION}))
    return out
