"""Custom feeds (TI.8): CSV, STIX 2.1, MISP; lab-scoped, private allowed."""
from __future__ import annotations

import json
from pathlib import Path

from autopwn.intel import IntelStore, Matcher
from autopwn.intel.custom import import_file

ROOT = Path(__file__).resolve().parent.parent


def test_csv_lab_feed_with_private_addresses(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    assert import_file(st, ROOT / "deploy" / "lab" / "intel" / "lab-feed.csv", lab="LAB-1") == 2
    hit = Matcher(st, lab="LAB-1").match("172.30.66.66")[0].indicator
    assert hit.category.value == "c2" and hit.family == "LabRAT" and hit.source == "custom:lab-feed.csv"
    assert Matcher(st, lab="LAB-2").match("172.30.66.66") == []                # another lab never sees it
    assert Matcher(st, lab="LAB-1").match("beacon.c2.lab.invalid")


def test_stix_bundle(tmp_path):
    bundle = {"type": "bundle", "objects": [
        {"type": "indicator", "name": "APT C2", "indicator_types": ["malicious-activity"], "confidence": 90,
         "pattern": "[ipv4-addr:value = '203.0.113.9'] OR [domain-name:value = 'evil.example']"},
        {"type": "indicator", "labels": ["phishing"], "pattern": "[url:value = 'http://login.evil.example/x']"},
        {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = '" + "a" * 64 + "']"},
        {"type": "malware", "name": "ignored"}]}
    f = tmp_path / "b.json"
    f.write_text(json.dumps(bundle))
    st = IntelStore(tmp_path / "i.sqlite")
    assert import_file(st, f) == 4
    kinds = {i.kind.value: i.category.value for i in st.indicators(lab="local")}
    assert kinds == {"ip": "malware_distribution", "domain": "malware_distribution", "url": "phishing",
                     "sha256": "other"}


def test_misp_event(tmp_path):
    event = {"Event": {"info": "Lab exercise", "Attribute": [
        {"type": "ip-dst", "value": "198.51.100.7", "Tag": [{"name": 'kill-chain:"command-and-control"'}]},
        {"type": "domain", "value": "bad.lab.invalid"},
        {"type": "comment", "value": "not an indicator"}],
        "Object": [{"Attribute": [{"type": "ja3-fingerprint-md5", "value": "e7d705a3286e19ea42f587b344ee6865"}]}]}}
    f = tmp_path / "m.json"
    f.write_text(json.dumps(event))
    st = IntelStore(tmp_path / "i.sqlite")
    assert import_file(st, f, category="c2") == 3
    got = {i.value: i.category.value for i in st.indicators(lab="local")}
    assert got["198.51.100.7"] == "c2" and got["bad.lab.invalid"] == "c2"
