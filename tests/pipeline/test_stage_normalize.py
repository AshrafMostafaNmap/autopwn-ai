"""Stage 5 (T4.1): normalization, rule-based correlation, hash dedup."""
from __future__ import annotations

from autopwn.core.findings import Status
from autopwn.models import RawFinding, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.normalize import NormalizeStage, fingerprint, issue_of, normalize


def R(scanner, rule, title="t", **kw):
    return RawFinding(scanner, rule, title, **kw)


def test_same_cve_from_three_scanners_is_one_finding():
    found = normalize([
        R("cve-matcher", "CVE-2021-23017", "nginx 1.18.0: CVE-2021-23017", address="10.0.0.5", port=80,
          cve=["CVE-2021-23017"], cvss=7.7, cvss_vector="CVSS:3.1/X", confidence=0.4, data={"kev": False, "epss": 0.3}),
        R("openvas", "1.3.6.1.4.1.25623.1.0.117527", "nginx 1-byte Memory Overwrite", address="10.0.0.5", port=80,
          cve=["CVE-2021-23017"], cvss=7.5, confidence=0.8, remediation="Update to 1.20.1"),
        R("nuclei", "CVE-2021-23017", "nginx resolver", address="10.0.0.5", url="http://10.0.0.5",
          cve=["cve-2021-23017"], severity="high", confidence=0.85),
    ])
    (f,) = found
    assert f.sources == ["cve-matcher", "openvas", "nuclei"] and f.cve == ["CVE-2021-23017"]
    assert f.title == "nginx 1-byte Memory Overwrite"                   # OpenVAS names it best
    assert f.severity.cvss_score == 7.7 and f.severity.cvss_vector == "CVSS:3.1/X" and f.port == 80
    assert f.confidence == 0.85 and f.status is Status.DETECTED and f.remediation == "Update to 1.20.1"
    assert f.fingerprint.startswith("sha256:") and f.id == "F-" + f.fingerprint[7:19].upper()
    assert f.risk["epss"] == 0.3


def test_rule_correlation_merges_equivalent_checks():
    (f,) = normalize([R("nse", "nse:ftp-anon:anonymous-ftp-login-allowed", "Anonymous FTP login allowed",
                        address="10.0.0.6", port=21, cvss=5.3),
                      R("openvas", "1.3.6.1.4.1.25623.1.0.900600", "Anonymous FTP Login Reporting",
                        address="10.0.0.6", port=21, cvss=6.4)])
    assert f.sources == ["nse", "openvas"] and f.severity.cvss_score == 6.4
    assert f.validation["rules"] == ["nse:ftp-anon", "openvas:1.3.6.1.4.1.25623.1.0.900600"]


def test_different_assets_ports_or_paths_stay_separate():
    raws = [R("nse", "nse:ftp-anon:x", address="10.0.0.6", port=21),
            R("nse", "nse:ftp-anon:x", address="10.0.0.7", port=21),
            R("nse", "nse:ftp-anon:x", address="10.0.0.6", port=2121),
            R("nuclei", "git-config", address="10.0.0.5", url="http://10.0.0.5/a/.git/config", severity="medium"),
            R("nuclei", "git-config", address="10.0.0.5", url="http://10.0.0.5/b/.git/config", severity="medium")]
    assert len(normalize(raws)) == 5


def test_identical_reports_collapse_and_info_is_dropped():
    raws = [R("nse", "nse:redis-info:redis", address="10.0.0.13", port=6379, cvss=9.8)] * 3
    raws.append(R("nuclei", "tech-detect", address="10.0.0.5", url="http://10.0.0.5", severity="info"))
    (f,) = normalize(raws)
    assert f.sources == ["nse"]


def test_fingerprint_is_stable_and_empty_when_ambiguous():
    a = fingerprint("10.0.0.5", 80, "CVE-2021-23017")
    assert a == fingerprint("10.0.0.5 ", 80, "cve-2021-23017") and a != fingerprint("10.0.0.6", 80, "CVE-2021-23017")
    assert fingerprint("", 80, "x") == "" and fingerprint("10.0.0.5", 80, "") == ""
    assert issue_of(R("nse", "nse:smb2-security-mode:smb-signing")) == "smb-signing-not-required"
    assert issue_of(R("x", "", cve=[])) == ""


def test_unidentifiable_reports_are_never_merged():
    raws = [R("custom", "", "odd", address="10.0.0.5", severity="high", observed_at=1.0),
            R("custom", "", "odd", address="10.0.0.5", severity="high", observed_at=2.0)]
    out = normalize(raws)
    assert len(out) == 2 and all(f.fingerprint == "" for f in out) and out[0].id != out[1].id


def test_stage5_output_is_saved_and_rescans_update_the_same_finding():
    import pathlib
    import tempfile

    from autopwn.db import Database, DbSink, Store
    store = Store(Database.open(pathlib.Path(tempfile.mkdtemp()) / "n.db"))
    raws = [R("nse", "nse:ftp-anon:x", "Anonymous FTP", address="10.0.0.6", port=21, cvss=5.3)]
    for _ in range(2):                                       # two scans of the same lab
        ctx = StageContext(scan=Scan(["10.0.0.0/24"]), scope=ScopeSpec(["10.0.0.0/24"]), sink=DbSink(store))
        run, out = run_stage(NormalizeStage(), raws, ctx)
        assert run.status is RunStatus.COMPLETED and len(out.items) == 1
    assert len(store.findings()) == 1


def test_the_cyber_range_issues_merge_across_scanners():
    # the rule ids a full scan of the cyber range produced on the team server (2026-12-06)
    raws = [
        R("nse", "nse:redis-info:redis-without-authentication", address="172.30.66.13", port=6379, severity="critical"),
        R("nuclei", "exposed-redis", address="172.30.66.13", port=6379, severity="high"),
        R("openvas", "1.3.6.1.4.1.25623.1.0.105291", address="172.30.66.13", port=6379, severity="high"),
        R("nse", "nse:ssh2-enum-algos:weak-ssh-algorithms-offered", address="172.30.66.12", port=22, severity="low"),
        R("openvas", "1.3.6.1.4.1.25623.1.0.150713", address="172.30.66.12", port=22, severity="medium"),
        R("nuclei", "ssh-weak-mac-algo", address="172.30.66.12", port=22, severity="low"),
        R("nuclei", "git-config", address="172.30.66.10", url="http://172.30.66.10/.git/config", severity="medium"),
        R("openvas", "1.3.6.1.4.1.25623.1.0.111084", address="172.30.66.10", port=80, severity="medium"),
    ]
    found = {f.target.host: f for f in normalize(raws)}
    assert len(found) == 3
    assert set(found["172.30.66.13"].sources) == {"nse", "nuclei", "openvas"}
    assert set(found["172.30.66.12"].sources) == {"nse", "nuclei", "openvas"}
    git = found["172.30.66.10"]
    assert set(git.sources) == {"nuclei", "openvas"} and git.target.url == "http://172.30.66.10/.git/config"
    # the same id whichever scanner's title leads: drop OpenVAS and the finding keeps its id
    (alone,) = normalize([raws[6]])
    assert alone.id == git.id


def test_a_report_without_a_path_joins_one_located_report_not_all():
    raws = [R("nuclei", "git-config", address="10.0.0.5", url="http://10.0.0.5/a/.git/config", severity="medium"),
            R("nuclei", "git-config", address="10.0.0.5", url="http://10.0.0.5/b/.git/config", severity="medium"),
            R("openvas", "1.3.6.1.4.1.25623.1.0.111084", address="10.0.0.5", port=80, severity="medium")]
    assert sorted(len(f.sources) for f in normalize(raws)) == [1, 2]                   # /a + OpenVAS, /b alone
