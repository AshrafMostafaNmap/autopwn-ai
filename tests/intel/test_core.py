"""Threat intelligence core (TI.1 store/normalization, TI.3 matcher)."""
from __future__ import annotations

import time

import pytest

from autopwn.intel import Category, Indicator, IntelStore, Kind, Matcher, normalize, refang


@pytest.mark.parametrize("raw,expected", [
    ("hxxp://bad[.]example/x", (Kind.URL, "http://bad.example/x")),
    ("HTTPS://Evil.Example:8443", (Kind.URL, "https://evil.example:8443/")),
    ("Bad.Example.", (Kind.DOMAIN, "bad.example")),
    ("bücher.example", (Kind.DOMAIN, "xn--bcher-kva.example")),
    ("185.220.101.1", (Kind.IP, "185.220.101.1")),
    ("185.220.101.0/24", (Kind.CIDR, "185.220.101.0/24")),
    ("185.220.101.7/32", (Kind.IP, "185.220.101.7")),
    ("A" * 64, (Kind.SHA256, "a" * 64)),
    ("e7d705a3286e19ea42f587b344ee6865", (Kind.JA3, "e7d705a3286e19ea42f587b344ee6865")),
    ("not a thing", None), ("", None), ("-bad-.example", None),
])
def test_normalize(raw, expected):
    assert normalize(raw) == expected


def test_refang():
    assert refang("hxxps://x[.]y(.)z[:]80") == "https://x.y.z:80"


def mk(value, cat=Category.C2, source="feed", **kw):
    norm = normalize(value)
    return Indicator(value=value, kind=norm[0] if norm else Kind.DOMAIN, category=cat, source=source, **kw)


def test_store_drops_private_addresses_unless_allowed(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    n = st.add([mk("185.220.101.1"), mk("10.0.0.0/8"), mk("192.168.1.5"), mk("bad.example")], source="pub", raw=b"x")
    assert n == 2                                                   # bogons dropped from a public feed
    assert st.add([mk("172.30.66.66", lab="LAB-1")], source="lab-feed", allow_private=True) == 1
    assert {i.value for i in st.indicators()} == {"185.220.101.1", "bad.example"}
    assert {i.value for i in st.indicators(lab="LAB-1")} >= {"172.30.66.66"}
    assert st.snapshots()["pub"]["records"] == 2 and len(st.snapshots()["pub"]["sha256"]) == 64


def test_reimport_replaces_a_sources_rows(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    st.add([mk("a.example"), mk("b.example")], source="f")
    st.add([mk("b.example")], source="f")
    assert [i.value for i in st.indicators()] == ["b.example"]


def test_matcher_domains_ips_urls_hashes_and_allowlist(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    st.add([mk("bad.example"), mk("185.220.101.0/24", Category.TOR_EXIT, "tor"), mk("185.220.101.9"),
            mk("http://phish.example/login", Category.PHISHING), mk("e7d705a3286e19ea42f587b344ee6865"),
            mk("evil.cdn.example")], source="feed")
    st.set_allowlist(["cdn.example"], source="tranco")
    m = Matcher(st)
    assert [x.via for x in m.match("www.bad.example")] == ["parent-domain"]
    assert {(x.indicator.value, x.via) for x in m.match("185.220.101.9")} == {("185.220.101.9", "exact"),
                                                                              ("185.220.101.0/24", "cidr")}
    assert m.match("185.220.102.1") == [] and m.match("8.8.8.8") == []
    assert [x.via for x in m.match("hxxp://phish[.]example/login")] == ["exact"]
    st.add([mk("http://site.example/", Category.PHISHING)], source="op")
    assert [x.via for x in m.match("http://site.example/")] == ["exact"]          # not again via its host
    assert [x.via for x in m.match("https://www.bad.example/any")] == ["url-host"]
    assert len(m.match_hash("E7D705A3286E19EA42F587B344EE6865", Kind.JA3)) == 1
    assert m.match("evil.cdn.example") == []                                   # allowlisted parent
    st.add([mk("new.example")], source="later")
    assert m.match("new.example")                                              # reloads after a change


def test_expired_indicators_never_match(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    st.add([mk("old.example", last_seen=time.time() - 200 * 86400, first_seen=0)], source="f")
    assert Matcher(st).match("old.example") == []
    st.add([mk("phish.example", Category.PHISHING, last_seen=time.time() - 40 * 86400)], source="p")
    assert Matcher(st).match("phish.example") == []                            # 30-day ttl for phishing


def test_matcher_is_fast():
    inds = [Indicator(f"{i % 250}.{i // 250 % 250}.{i // 62500}.0/24", Kind.CIDR, source="f") for i in range(5000)]
    inds = [Indicator(str(normalize(x.value)[1]), Kind.CIDR, source="f") for x in inds if normalize(x.value)]
    inds += [Indicator(f"host{i}.bad.example", Kind.DOMAIN, source="f") for i in range(20000)]
    m = Matcher(indicators=inds)
    t = time.perf_counter()
    for i in range(20000):
        m.match(f"{i % 250}.7.9.{i % 200}")
        m.match(f"x.host{i}.bad.example")
    rate = 40000 / (time.perf_counter() - t)
    assert rate > 20000, f"{rate:.0f} lookups/s"
