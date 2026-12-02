"""CVE matching (T3.5): versions, CPEs, the NVD/KEV/EPSS import and the
matcher. Set AUTOPWN_FEEDS_DIR to a folder with real feed files to also
import those."""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path

import pytest

from autopwn.cli import main
from autopwn.models import RunStatus, Scan, ScopeSpec, Service
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.vulnscan import VulnScanStage
from autopwn.vulndb import CveMatcher, VulnDB
from autopwn.vulndb.cpe import parse
from autopwn.vulndb.feeds import update
from autopwn.vulndb.version import compare, in_range


@pytest.mark.parametrize("a,b,expected", [
    ("5.5.62", "5.5.100", -1), ("8.9", "8.9p1", -1), ("2.0rc1", "2.0", -1), ("1.0", "1.0.0", 0),
    ("2.4.41", "2.4.41", 0), ("1.10", "1.9", 1), ("8.9p1 Ubuntu 3", "8.9p1", 0), ("2.0beta2", "2.0rc1", -1),
    ("1.0.1", "1.0", 1), ("7.4p1", "7.4p2", -1),
])
def test_version_order(a, b, expected):
    assert compare(a, b) == expected and compare(b, a) == -expected


def test_ranges():
    assert in_range("5.5.62", start_incl="5.5.0", end_excl="5.5.63")
    assert not in_range("5.5.63", start_incl="5.5.0", end_excl="5.5.63")
    assert in_range("5.5.63", end_incl="5.5.63") and not in_range("5.5.0", start_excl="5.5.0")


def test_cpe_parsing():
    c = parse("cpe:/a:openbsd:openssh:8.9p1")
    assert (c.part, c.vendor, c.product, c.full_version) == ("a", "openbsd", "openssh", "8.9p1")
    d = parse("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")
    assert d.full_version == "8.9p1"
    e = parse(r"cpe:2.3:a:vendor:prod\:x:1.0:*:*:*:*:*:*:*")
    assert e.product == "prod:x" and e.full_version == "1.0"
    assert parse("cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*").full_version == ""
    assert parse("not a cpe") is None and parse("cpe:/a:mysql:mysql:5.5.62").candidates() == ("mysql:mysql",
                                                                                              "oracle:mysql")


def _cve(cid, matches, score=7.5, status="Analyzed", cwe="CWE-787"):
    return {"cve": {"id": cid, "vulnStatus": status, "published": "2020-01-01T00:00:00", "lastModified": "x",
                    "descriptions": [{"lang": "en", "value": f"{cid} summary"}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                        "baseScore": score, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "HIGH"}}]},
                    "weaknesses": [{"description": [{"value": cwe}]}],
                    "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]}}


NVD = {"vulnerabilities": [
    _cve("CVE-2020-0001", [{"vulnerable": True, "criteria": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "5.5.0", "versionEndExcluding": "5.5.63"}], 9.8),
    _cve("CVE-2020-0002", [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"}], 5.3),
    _cve("CVE-2020-0003", [{"vulnerable": True, "criteria": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*"}]),
    _cve("CVE-2020-0004", [{"vulnerable": False, "criteria": "cpe:2.3:a:oracle:mysql:5.5.62:*:*:*:*:*:*:*"}]),
    _cve("CVE-2020-0005", [{"vulnerable": True, "criteria": "cpe:2.3:a:oracle:mysql:5.5.62:*:*:*:*:*:*:*"}],
         status="Rejected"),
    _cve("CVE-2020-0006", [{"vulnerable": True, "criteria": "cpe:2.3:a:mysql:mysql:*:*:*:*:*:*:*:*",
                            "versionEndIncluding": "5.5.62"}], 6.5),
]}
KEV = {"vulnerabilities": [{"cveID": "CVE-2020-0006", "dateAdded": "2024-01-02",
                            "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "MySQL bug"}]}
EPSS = "#model_version:v1,score_date:2026-12-02\ncve,epss,percentile\nCVE-2020-0001,0.97,0.999\nCVE-2020-0002,0.01,0.2\n"


@pytest.fixture
def db(tmp_path):
    d = VulnDB(tmp_path / "vulndb.sqlite")
    assert d.import_nvd(gzip.compress(json.dumps(NVD).encode()), origin="nvd-2020") == 5      # rejected skipped
    assert d.import_kev(json.dumps(KEV).encode()) == 1
    assert d.import_epss(gzip.compress(EPSS.encode())) == 2
    yield d
    d.close()


def test_import_keeps_only_vulnerable_matches_and_records_snapshots(db):
    st = db.status()
    assert st["cve"] == 5 and st["cpe_match"] == 4 and st["kev"] == 1 and st["epss"] == 2
    assert set(st["snapshots"]) == {"nvd-2020", "kev", "epss"} and len(st["snapshots"]["kev"]["sha256"]) == 64
    info = db.info("CVE-2020-0006")
    assert info.kev and info.ransomware == "Known" and info.cvss == 6.5 and info.cwe == "CWE-787"
    assert db.info("CVE-2020-0001").epss == 0.97


def test_reimport_replaces_a_cves_ranges(db):
    newer = {"vulnerabilities": [_cve("CVE-2020-0001", [{"vulnerable": True,
             "criteria": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*", "versionEndExcluding": "5.5.10"}], 9.8)]}
    db.import_nvd(json.dumps(newer).encode(), origin="nvd-modified")
    assert [r.end_excl for r in db.candidates(["oracle:mysql"]) if r.cve == "CVE-2020-0001"] == ["5.5.10"]


def test_matcher_finds_ranges_exact_versions_and_aliases(db):
    svcs = [Service("10.0.0.5", 3306, name="mysql", product="MySQL", version="5.5.62",
                    cpe=["cpe:/a:mysql:mysql:5.5.62"]),
            Service("10.0.0.5", 22, name="ssh", product="OpenSSH", version="8.9p1 Ubuntu 3",
                    cpe=["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:linux:linux_kernel"]),
            Service("10.0.0.6", 3306, product="MySQL", version="5.5.70", cpe=["cpe:/a:mysql:mysql"])]
    found = CveMatcher(db).match(svcs)
    by: dict[tuple, list[str]] = {}
    for f in found:
        by.setdefault((f.address, f.port), []).append(f.rule_id)
    # KEV first, then EPSS, then CVSS; "every version" entries (0003) never match on version alone
    assert by[("10.0.0.5", 3306)] == ["CVE-2020-0006", "CVE-2020-0001"]
    assert by[("10.0.0.5", 22)] == ["CVE-2020-0002"]
    assert ("10.0.0.6", 3306) not in by                                         # 5.5.70: patched
    mysql = next(f for f in found if f.rule_id == "CVE-2020-0006")
    assert mysql.scanner == "cve-matcher" and mysql.confidence == 0.4 and mysql.data["kev"]
    assert "backport" in mysql.description and mysql.cpe == "cpe:/a:mysql:mysql:5.5.62"
    assert mysql.data["matches_for_service"] == 2


def test_matcher_caps_noisy_services(db):
    capped = CveMatcher(db, max_per_service=1).match([Service("10.0.0.5", 3306, cpe=["cpe:/a:mysql:mysql:5.5.62"])])
    assert [f.rule_id for f in capped] == ["CVE-2020-0006"]


def test_empty_database_fails_the_matcher_so_stage4_is_partial(tmp_path):
    matcher = CveMatcher(VulnDB(tmp_path / "empty.sqlite"))
    with pytest.raises(RuntimeError, match="autopwnai data update"):
        matcher.match([Service("10.0.0.5", 22, cpe=["cpe:/a:openbsd:openssh:8.9p1"])])
    run, _ = run_stage(VulnScanStage(adapters=(), matchers=[matcher]), [Service("10.0.0.5", 22)],
                       StageContext(scan=Scan(["10.0.0.5"]), scope=ScopeSpec(["10.0.0.5"])))
    assert run.status is RunStatus.FAILED and "data update" in run.adapters["cve-matcher"]


def test_update_from_a_folder_and_with_a_fetcher(tmp_path):
    folder = tmp_path / "feeds"
    folder.mkdir()
    (folder / "nvdcve-2.0-2020.json.gz").write_bytes(gzip.compress(json.dumps(NVD).encode()))
    (folder / "known_exploited_vulnerabilities.json").write_text(json.dumps(KEV))
    d = VulnDB(tmp_path / "v.sqlite")
    done = update(d, nvd_years=[2020], epss=False, source_dir=folder)
    assert done == {"nvd-2020": 5, "nvd-modified": "missing", "kev": 1}
    fetched = []
    done = update(d, nvd=False, kev=False, fetcher=lambda url: fetched.append(url) or gzip.compress(EPSS.encode()))
    assert done == {"epss": 2} and fetched[0].endswith(".csv.gz")


def test_cli_data_update_and_status(tmp_path, capsys):
    folder = tmp_path / "feeds"
    folder.mkdir()
    (folder / "nvdcve-2.0-2020.json.gz").write_bytes(gzip.compress(json.dumps(NVD).encode()))
    db = tmp_path / "cli.sqlite"
    with pytest.raises(SystemExit) as e:
        main(["data", "update", "--years", "2020", "--no-kev", "--no-epss", "--from", str(folder), "--db", str(db)])
    assert e.value.code in (0, None)
    out = capsys.readouterr().out
    assert "CVEs 5" in out and "nvd-modified (missing)" in out


FEEDS = os.environ.get("AUTOPWN_FEEDS_DIR")


@pytest.mark.skipif(not FEEDS, reason="set AUTOPWN_FEEDS_DIR to import real feed files")
def test_real_feeds_import(tmp_path):
    d = VulnDB(tmp_path / "real.sqlite")
    folder = Path(FEEDS)
    if (nvd := folder / "nvd2002.json.gz").is_file():
        assert d.import_nvd(nvd.read_bytes()) > 5000
        hit = CveMatcher(d).match([Service("10.0.0.9", 25, cpe=["cpe:/a:eric_allman:sendmail:5.58"])])
        assert "CVE-1999-0095" in {f.rule_id for f in hit}
    if (kev := folder / "kev.json").is_file():
        assert d.import_kev(kev.read_bytes()) > 1000
    if (epss := folder / "epss.csv.gz").is_file():
        assert d.import_epss(epss.read_bytes()) > 100_000
