"""Stage 4 (T3.4 nuclei on services, T3.6 safe NSE configuration checks)."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

import autopwn.adapters.base as ab
from autopwn.adapters import nmap_xml
from autopwn.adapters.nse import SCRIPTS, findings_from
from autopwn.adapters.web import NUCLEI_PROTOCOL_TYPES, NUCLEI_WEB_TAGS
from autopwn.models import RawFinding, RunStatus, Scan, ScopeSpec, Service
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.vulnscan import VulnScanStage, http_url
from autopwn.recon.runner import CommandResult

NSE_XML = """<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
 <script id="ssl-heartbleed" output="VULNERABLE: The Heartbleed Bug ...">
  <table key="CVE-2014-0160"><elem key="title">The Heartbleed Bug</elem><elem key="state">VULNERABLE</elem></table></script>
 <script id="ssl-cert" output="Subject: commonName=lab">
  <table key="subject"><elem key="commonName">lab</elem></table><table key="issuer"><elem key="commonName">lab</elem></table>
  <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table>
  <elem key="sig_algo">sha1WithRSAEncryption</elem>
  <table key="validity"><elem key="notBefore">2019-01-01T00:00:00</elem><elem key="notAfter">2020-01-01T00:00:00</elem></table></script>
</port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/>
 <script id="ssh2-enum-algos" output="...">
  <table key="kex_algorithms"><elem>curve25519-sha256</elem><elem>diffie-hellman-group1-sha1</elem></table>
  <table key="encryption_algorithms"><elem>aes128-ctr</elem><elem>aes128-cbc</elem></table>
  <table key="mac_algorithms"><elem>hmac-sha2-256</elem></table></script></port>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/>
 <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/>
 <script id="redis-info" output="&#xa;  Version: 7.2.4&#xa;  Operating System: Linux"/></port>
<port protocol="tcp" portid="6380"><state state="open"/><service name="redis"/>
 <script id="redis-info" output="ERROR: Authentication required"/></port>
<port protocol="tcp" portid="5900"><state state="open"/><service name="vnc"/>
 <script id="vnc-info" output="&#xa;  Protocol version: 3.8&#xa;  Security types: &#xa;    None (1)"/></port>
<port protocol="tcp" portid="443"><state state="open"/></port>
</ports>
<hostscript><script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;    Message signing enabled but not required"/></hostscript>
</host></nmaprun>"""


def test_nse_rules_turn_script_output_into_findings():
    found = {(f.title, f.port) for f in findings_from(nmap_xml.parse(NSE_XML), now=1.9e9)}
    assert found == {("OpenSSL Heartbleed", 443), ("Expired TLS certificate", 443),
                     ("Self-signed TLS certificate", 443), ("Weak TLS certificate key", 443),
                     ("Weak TLS certificate signature", 443), ("Weak SSH algorithms offered", 22),
                     ("Anonymous FTP login allowed", 21), ("Redis without authentication", 6379),
                     ("VNC without authentication", 5900), ("SMB signing not required", None)}
    hb = next(f for f in findings_from(nmap_xml.parse(NSE_XML), now=1.9e9) if f.title == "OpenSSL Heartbleed")
    assert hb.cve == ["CVE-2014-0160"] and hb.scanner == "nse" and hb.severity == "high"
    assert hb.rule_id == "nse:ssl-heartbleed:openssl-heartbleed" and "Heartbleed" in hb.data["output"]
    ssh = next(f for f in findings_from(nmap_xml.parse(NSE_XML), now=1.9e9) if f.port == 22)
    assert "diffie-hellman-group1-sha1" in ssh.description and "aes128-cbc" in ssh.description
    assert "curve25519" not in ssh.description


def test_quiet_scripts_report_nothing():
    clean = """<nmaprun><host><status state="up"/><address addr="10.0.0.6" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="22"><state state="open"/><script id="ssh2-enum-algos" output="">
    <table key="kex_algorithms"><elem>curve25519-sha256</elem></table></script></port></ports></host></nmaprun>"""
    assert findings_from(nmap_xml.parse(clean)) == []


def _script_db() -> Path | None:
    nmap = shutil.which("nmap")
    if not nmap:
        return None
    db = Path(nmap).resolve().parent.parent / "share" / "nmap" / "scripts" / "script.db"
    return db if db.is_file() else None


@pytest.mark.skipif(_script_db() is None, reason="nmap script.db not found")
def test_every_curated_script_is_in_nmaps_safe_category():
    db = _script_db().read_text()
    for script in SCRIPTS:
        m = re.search(rf'filename = "{re.escape(script)}\.nse", categories = \{{([^}}]*)\}}', db)
        assert m, f"{script} is not in this nmap"
        cats = set(re.findall(r'"(\w+)"', m.group(1)))
        assert "safe" in cats and "intrusive" not in cats and "dos" not in cats, (script, cats)


@pytest.mark.parametrize("svc,url", [
    (Service("10.0.0.5", 80, name="http"), "http://10.0.0.5"),
    (Service("10.0.0.5", 443, name="https"), "https://10.0.0.5"),
    (Service("10.0.0.5", 8443, name=""), "https://10.0.0.5:8443"),
    (Service("10.0.0.5", 8080, name="http-proxy"), "http://10.0.0.5:8080"),
    (Service("fd00::5", 80, name="http"), "http://[fd00::5]"),
    (Service("10.0.0.5", 22, name="ssh"), None),
    (Service("10.0.0.5", 80, protocol="udp", name="http"), None),
])
def test_http_url(svc, url):
    assert http_url(svc) == url


@pytest.fixture
def sim(monkeypatch):
    calls = []

    def run(binary, args, **kw):
        calls.append((binary, list(args), kw.get("input_text")))
        out = NSE_XML if "--script" in args else ""
        return CommandResult(ok=True, binary=binary, argv_redacted=[binary], returncode=0, stdout=out)
    monkeypatch.setattr(ab, "run", run)
    monkeypatch.setattr(ab, "available", lambda b: True)
    from autopwn.recon import installer
    monkeypatch.setattr(installer, "template_count", lambda: 10)
    return calls


def _ctx():
    return StageContext(scan=Scan(["10.0.0.0/24"]), scope=ScopeSpec(["10.0.0.0/24"]))


SERVICES = [Service("10.0.0.5", 80, name="http"), Service("10.0.0.5", 22, name="ssh"),
            Service("10.0.0.6", 443, name="https"), Service("10.0.0.6", 161, protocol="udp", name="snmp"),
            Service("8.8.8.8", 53, name="domain")]


def test_stage4_runs_nuclei_and_nse_on_the_services(sim):
    class Matcher:
        name = "cve-matcher"

        def match(self, services, ctx):
            return [RawFinding("cve-matcher", "CVE-2020-1", "x", address=services[0].address)]
    run, out = run_stage(VulnScanStage(adapters=("nuclei", "nse"), matchers=[Matcher()]), SERVICES, _ctx())
    assert run.status is RunStatus.COMPLETED and run.adapters == {
        "nuclei[web]": "completed", "nuclei[network]": "completed", "nse": "completed", "cve-matcher": "completed"}
    web, network = [c for c in sim if c[0] == "nuclei"]
    # two runs: no HTTP template is sent to the SSH port, no TCP template to the web servers
    assert web[2] == "http://10.0.0.5\nhttps://10.0.0.6\n" and network[2] == "10.0.0.5:22\n"   # 8.8.8.8 out of scope

    def opt(call, flag):
        return call[1][call[1].index(flag) + 1]
    assert opt(web, "-pt") == "http" and opt(web, "-tags") == NUCLEI_WEB_TAGS
    assert opt(web, "-severity") == "low,medium,high,critical"                # nothing informational
    assert opt(network, "-pt") == "tcp,ssl,javascript" and opt(network, "-tags") == "network,cve"
    assert "-severity" not in network[1]
    for call in (web, network):
        pt = opt(call, "-pt")
        assert set(pt.split(",")) <= NUCLEI_PROTOCOL_TYPES       # nuclei v3 exits 2 on an unknown type ("network")
        assert "dos" in opt(call, "-etags") and opt(call, "-ss") == "host-spray" and "-stats" in call[1]
    assert opt(web, "-rl") == "10" and opt(web, "-bs") == "2"                # balanced: 5 rps per host, 2 hosts
    assert opt(network, "-rl") == "5"
    nse = next(c for c in sim if "--script" in c[1])
    assert nse[1][nse[1].index("-p") + 1] == "22,80,443" and nse[1][-2:] == ["10.0.0.5", "10.0.0.6"]
    assert {f.scanner for f in out.items} == {"nse", "cve-matcher"}


def test_a_failing_matcher_makes_the_stage_partial(sim):
    class Broken:
        name = "cve-matcher"

        def match(self, services, ctx):
            raise RuntimeError("no database")
    run, out = run_stage(VulnScanStage(adapters=("nse",), matchers=[Broken()]), SERVICES[:2], _ctx())
    assert run.status is RunStatus.PARTIAL and "no database" in run.adapters["cve-matcher"] and out.items


def test_full_mode_drops_the_tag_and_severity_filters_but_keeps_the_exclusions(sim):
    run_stage(VulnScanStage(adapters=("nuclei",), matchers=[], full=True), SERVICES, _ctx())
    for call in (c for c in sim if c[0] == "nuclei"):
        assert "-tags" not in call[1] and "-severity" not in call[1] and "-etags" in call[1]


def test_threat_intel_without_a_database_is_skipped_not_completed(sim):
    from autopwn.intel.pipeline import ThreatIntelMatcher

    class Empty:
        def __len__(self):
            return 0
    run, _ = run_stage(VulnScanStage(adapters=(), matchers=[ThreatIntelMatcher()]), SERVICES[:1], _ctx())
    assert run.adapters == {"threat-intel": "skipped: no intel database"} and run.status is RunStatus.COMPLETED
    ctx = _ctx()
    ctx.intel = Empty()
    run, _ = run_stage(VulnScanStage(adapters=(), matchers=[ThreatIntelMatcher()]), SERVICES[:1], ctx)
    assert run.adapters["threat-intel"] == "skipped: the intel database has no indicators"


def test_nothing_to_scan_is_not_an_error(sim):
    run, out = run_stage(VulnScanStage(), [Service("8.8.8.8", 53)], _ctx())
    assert run.status is RunStatus.COMPLETED and out.items == [] and sim == []
