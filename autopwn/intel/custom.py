"""Custom feeds (TI.8): the supervisor's own indicators for an exercise.

CSV (value[,category[,confidence[,family]]], header optional), STIX 2.1
bundles (indicator objects with STIX patterns) and MISP events (Attribute
lists). A custom feed belongs to one lab and may list private lab addresses,
e.g. the cyber range's simulated C2 server.
"""
from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

from .indicators import Category, Indicator, Kind, normalize
from .store import IntelStore

_STIX = re.compile(r"(ipv4-addr|ipv6-addr|domain-name|url|file:hashes\.'?SHA-256'?|"
                   r"x509-certificate:hashes\.'?SHA-1'?)(?::value)?\s*=\s*'([^']+)'", re.I)
_STIX_KIND = {"ipv4-addr": None, "ipv6-addr": None, "domain-name": None, "url": None,
              "file:hashes.sha-256": Kind.SHA256, "x509-certificate:hashes.sha-1": Kind.CERT_SHA1}
_MISP = {"ip-dst": None, "ip-src": None, "domain": None, "hostname": None, "url": None, "link": None,
         "sha256": Kind.SHA256, "ja3-fingerprint-md5": Kind.JA3, "x509-fingerprint-sha1": Kind.CERT_SHA1}
_WORDS = {"c2": Category.C2, "command-and-control": Category.C2, "botnet_cc": Category.C2, "c&c": Category.C2,
          "malicious-activity": Category.MALWARE, "malware": Category.MALWARE, "phishing": Category.PHISHING,
          "botnet": Category.BOTNET, "scanner": Category.SCANNER, "anomalous-activity": Category.OTHER}


def _category(*words: str, default: Category = Category.OTHER) -> Category:
    for w in words:
        w = (w or "").strip().lower()
        if w in _WORDS:
            return _WORDS[w]
        try:
            return Category(w)
        except ValueError:
            continue
    return default


def _ind(value: str, kind: Kind | None, category: Category, confidence: int, family: str, lab: str) -> Indicator | None:
    norm = normalize(value, kind)
    return None if norm is None else Indicator(norm[1], norm[0], category, confidence=confidence, family=family, lab=lab)


def parse_csv(raw: bytes, *, lab: str, category: Category) -> list[Indicator]:
    out = []
    for row in csv.reader(io.StringIO(raw.decode("utf-8", "replace"))):
        if not row or row[0].startswith("#") or row[0].strip().lower() in ("value", "indicator", "ioc"):
            continue
        cat = _category(row[1], default=category) if len(row) > 1 else category
        conf = int(row[2]) if len(row) > 2 and row[2].strip().isdigit() else 80
        if (ind := _ind(row[0], None, cat, conf, row[3].strip() if len(row) > 3 else "", lab)) is not None:
            out.append(ind)
    return out


def parse_stix(doc: dict, *, lab: str, category: Category) -> list[Indicator]:
    out = []
    for obj in doc.get("objects", []):
        if obj.get("type") != "indicator":
            continue
        cat = _category(*(obj.get("indicator_types") or []), *(obj.get("labels") or []), default=category)
        conf = int(obj.get("confidence", 80))
        for kind_text, value in _STIX.findall(obj.get("pattern", "")):
            kind = _STIX_KIND.get(kind_text.lower().replace("'", ""))
            if (ind := _ind(value, kind, cat, conf, obj.get("name", ""), lab)) is not None:
                out.append(ind)
    return out


def parse_misp(doc: dict, *, lab: str, category: Category) -> list[Indicator]:
    event = doc.get("Event", doc)
    attrs = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        attrs += obj.get("Attribute") or []
    out = []
    for a in attrs:
        t = a.get("type", "")
        if t not in _MISP:
            continue
        cat = _category(*(tag.get("name", "").split(":")[-1].strip('"') for tag in a.get("Tag") or []),
                        default=category)
        if (ind := _ind(a.get("value", ""), _MISP[t], cat, 80, event.get("info", ""), lab)) is not None:
            out.append(ind)
    return out


def import_file(store: IntelStore, path: str | Path, *, lab: str = "local", category: str = "other") -> int:
    path = Path(path)
    raw = path.read_bytes()
    cat = _category(category, default=Category.OTHER)
    text = raw.lstrip()[:1]
    if text in (b"{", b"["):
        doc = json.loads(raw)
        if isinstance(doc, list):
            doc = {"Event": {"Attribute": doc}}
        indicators = parse_stix(doc, lab=lab, category=cat) if doc.get("type") == "bundle" or "objects" in doc \
            else parse_misp(doc, lab=lab, category=cat)
    else:
        indicators = parse_csv(raw, lab=lab, category=cat)
    return store.add(indicators, source=f"custom:{path.name}", allow_private=True, raw=raw,
                     license="supervisor's own feed")
