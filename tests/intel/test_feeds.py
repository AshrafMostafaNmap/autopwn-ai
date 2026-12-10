"""Threat-intel feed connectors (TI.2), from samples of the real feeds."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from autopwn.cli import main
from autopwn.intel import IntelStore, Matcher
from autopwn.intel.feeds import FEEDS, parse_threatfox_api, parse_tranco, update

DATA = Path(__file__).parent / "data" / "intel"


def test_offline_import_of_every_free_feed(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    done = update(st, ["feodo", "sslbl", "sslbl-ja3", "openphish", "spamhaus-drop", "firehol-level1",
                       "et-compromised", "tor-exits"], source_dir=DATA)
    assert done == {"feodo": 1, "sslbl": 1, "sslbl-ja3": 1, "openphish": 2, "spamhaus-drop": 1,
                    "firehol-level1": 1, "et-compromised": 1, "tor-exits": "missing"}   # bogons dropped
    m = Matcher(st)
    assert m.match("50.16.16.211")[0].indicator.category.value == "c2"
    assert m.match("1.10.17.5")[0].via == "cidr" and m.match("cerosop.sbs")
    assert m.match("10.0.0.1") == []                                          # private: never from public feeds
    assert st.snapshots()["sslbl"]["license"].startswith("abuse.ch")


def test_keyed_feeds_are_skipped_without_a_key(tmp_path, monkeypatch):
    monkeypatch.delenv("AUTOPWN_ABUSECH_KEY", raising=False)
    done = update(IntelStore(tmp_path / "i.sqlite"), ["urlhaus", "threatfox"], fetcher=lambda f, k: b"")
    assert all("Auth-Key" in v for v in done.values())


def test_keyed_feeds_send_the_key(tmp_path):
    seen = []
    body = json.dumps({"query_status": "ok", "data": [
        {"ioc": "45.9.148.10:8443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "AsyncRAT",
         "confidence_level": 100, "first_seen": "2026-12-01 10:00:00 UTC", "last_seen": None},
        {"ioc": "evil-update.example", "ioc_type": "domain", "threat_type": "payload_delivery",
         "confidence_level": 75, "first_seen": "2026-12-01 10:00:00 UTC"},
        {"ioc": "x", "ioc_type": "md5_hash", "threat_type": "payload"}]}).encode()
    st = IntelStore(tmp_path / "i.sqlite")
    done = update(st, ["threatfox"], key="k-123", fetcher=lambda f, k: seen.append((f.method, k)) or body)
    assert done == {"threatfox": 2} and seen == [("POST", "k-123")]
    hit = Matcher(st).match("45.9.148.10")[0].indicator
    assert hit.family == "AsyncRAT" and hit.confidence == 100


def test_failures_are_recorded_not_raised(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    done = update(st, ["feodo", "nope"], fetcher=lambda f, k: (_ for _ in ()).throw(TimeoutError("slow")))
    assert done["feodo"].startswith("failed: TimeoutError") and done["nope"] == "unknown feed"
    assert "slow" in st.snapshots()["feodo"]["error"]


def test_tranco_fills_the_allowlist(tmp_path):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "1,google.com\n2,cdn.example\n3,bad.example\n")
    assert parse_tranco(buf.getvalue(), top=2) == ["google.com", "cdn.example"]
    st = IntelStore(tmp_path / "i.sqlite")
    (tmp_path / "f").mkdir()
    (tmp_path / "f" / "tranco").write_bytes(buf.getvalue())
    assert update(st, ["tranco"], source_dir=tmp_path / "f") == {"tranco": 3}
    assert "google.com" in st.allowlist()


def test_every_feed_records_its_terms():
    assert all(f.license for f in FEEDS.values())
    assert parse_threatfox_api(b'{"data": null}') == []


def test_cli_update_status_and_lookup(tmp_path, capsys):
    db = str(tmp_path / "c.sqlite")
    with pytest.raises(SystemExit):
        main(["intel", "update", "--feeds", "feodo", "--from", str(DATA), "--db", db])
    with pytest.raises(SystemExit) as e:
        main(["intel", "lookup", "50.16.16.211", "--db", db])
    assert e.value.code == 1 and "c2" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        main(["intel", "lookup", "8.8.8.8", "--db", db])
    assert e.value.code in (0, None) and "not listed" in capsys.readouterr().out
