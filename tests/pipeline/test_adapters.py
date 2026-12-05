"""Scanner adapters (T2.4, rule B2): each scanner is one class; running,
timeouts, rate flags and failures are common code. Binaries are simulated."""
from __future__ import annotations

import json

import pytest

import autopwn.adapters.base as ab
from autopwn.adapters import ADAPTERS, AdapterJob, ScannerAdapter, get, register, with_capability
from autopwn.govern.rate import PROFILES, RateGovernor
from autopwn.recon.runner import CommandResult


@pytest.fixture
def sim(monkeypatch):
    """Simulated binaries: set `out[binary]` (stdout) and `code[binary]`."""
    calls, out, code = [], {}, {}

    def fake_run(binary, args, **kw):
        calls.append({"binary": binary, "args": list(args), **kw})
        rc = code.get(binary, 0)
        return CommandResult(ok=rc == 0, binary=binary, argv_redacted=[binary, *args], returncode=rc,
                             stdout=out.get(binary, ""), stderr="boom: bad flag" if rc else "")
    monkeypatch.setattr(ab, "run", fake_run)
    monkeypatch.setattr(ab, "available", lambda b: True)
    from autopwn.recon import installer
    monkeypatch.setattr(installer, "template_count", lambda: 10)
    return calls, out, code


def test_registry_holds_every_scanner_once():
    assert set(ADAPTERS) == {"httpx", "katana", "ffuf", "nuclei", "subfinder", "dnsx", "gau", "nmap", "naabu",
                             "nmap-discovery", "nse", "openvas"}
    assert {a.name for a in with_capability("discovery")} == {"nmap-discovery"}
    assert {a.name for a in with_capability("enumeration")} == {"nmap", "naabu"}
    assert get("nuclei").capabilities == frozenset({"vuln_scan"})


def test_an_adapter_without_a_known_timeout_is_refused():
    class NoTimeout(ScannerAdapter):
        name, binary, timeout_key, capabilities = "x", "nmap", "forever", frozenset()

        def build_argv(self, job, governor):
            return []

        def parse(self, res, job):
            return None
    with pytest.raises(ValueError, match="rule B1"):
        register(NoTimeout)


def test_run_passes_timeout_stdin_and_rate_flags(sim):
    calls, out, _ = sim
    out["httpx"] = json.dumps({"url": "https://app.lab", "status_code": 200}) + "\n"
    gov = RateGovernor(PROFILES["quiet"])
    res = get("httpx").run(AdapterJob(["app.lab", "api.app.lab"]), governor=gov)
    assert res.ok and res.rows[0]["url"] == "https://app.lab" and res.command.binary == "httpx"
    c = calls[-1]
    assert c["timeout"] == gov.timeout("httpx") and c["input_text"] == "app.lab\napi.app.lab\n"
    assert c["args"][c["args"].index("-rate-limit") + 1] == "2"


def test_missing_binary_and_failure_are_reported_not_raised(sim, monkeypatch):
    calls, out, code = sim
    code["katana"] = 2
    res = get("katana").run(AdapterJob(["http://app.lab"]))
    assert not res.ok and res.error == "katana failed: boom: bad flag" and not res.missing
    out["katana"] = json.dumps({"request": {"endpoint": "http://app.lab/a"}}) + "\n"
    assert get("katana").run(AdapterJob(["http://app.lab"])).ok          # output despite exit code: kept
    monkeypatch.setattr(ab, "available", lambda b: False)
    res = get("nmap").run(AdapterJob(["10.0.0.5"]))
    assert res.missing and "autopwnai tools install nmap" in res.error


def test_nuclei_groups_matches_into_raw_findings(sim):
    calls, out, _ = sim
    row = {"template-id": "git-config", "matched-at": "http://app.lab/.git/config", "host": "app.lab",
           "info": {"name": "Git Config", "severity": "medium",
                    "classification": {"cwe-id": ["cwe-200"], "cve-id": ["cve-2020-0001"], "cvss-score": 5.3}},
           "request": "GET /.git/config", "response": "200 OK"}
    out["nuclei"] = "\n".join(json.dumps({**row, "matcher-name": m}) for m in ("word", "status", "word")) + "\n"
    res = get("nuclei").run(AdapterJob(["http://app.lab"], {"tags": ["cve"]}))
    (f,) = res.findings
    assert (f.scanner, f.rule_id, f.address, f.cwe, f.cve, f.cvss) == \
        ("nuclei", "git-config", "app.lab", "CWE-200", ["CVE-2020-0001"], 5.3)
    assert f.data["matchers"] == ["word", "status"] and f.url == "http://app.lab/.git/config"
    args = calls[-1]["args"]
    assert args[args.index("-tags") + 1] == "cve" and "dos" in args[args.index("-etags") + 1]


def test_nuclei_without_templates_does_not_run(sim, monkeypatch):
    from autopwn.recon import installer
    monkeypatch.setattr(installer, "template_count", lambda: 0)
    calls, _, _ = sim
    res = get("nuclei").run(AdapterJob(["http://app.lab"]))
    assert not res.ok and "no templates" in res.error and calls == []


def test_nmap_reads_open_services_from_xml(sim):
    calls, out, _ = sim
    out["nmap"] = """<nmaprun><host><status state="up" reason="user-set"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
 <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
  <service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10">
   <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
 <port protocol="tcp" portid="25"><state state="closed" reason="conn-refused"/><service name="smtp"/></port>
 <port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/>
  <service name="mysql" product="MySQL" version="5.5.62"><cpe>cpe:/a:mysql:mysql:5.5.62</cpe></service></port>
</ports></host></nmaprun>"""
    res = get("nmap").run(AdapterJob(["10.0.0.5"], {"ports": [22, 25, 3306]}))
    assert [(s.port, s.name, s.product, s.version) for s in res.services] == [
        (22, "ssh", "OpenSSH", "8.9p1"), (3306, "mysql", "MySQL", "5.5.62")]
    assert res.services[0].cpe == ["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:linux:linux_kernel"]
    assert res.services[0].address == "10.0.0.5" and res.services[0].source == "nmap"
    args = calls[-1]["args"]
    assert args[-3:] == ["-oX", "-", "10.0.0.5"] and args[args.index("-p") + 1] == "22,25,3306"


def test_naabu_reads_both_port_shapes(sim):
    _, out, _ = sim
    out["naabu"] = json.dumps({"ip": "10.0.0.5", "port": 80}) + "\n" + \
        json.dumps({"host": "10.0.0.5", "port": {"Port": 443}}) + "\n"
    assert [s.port for s in get("naabu").run(AdapterJob(["10.0.0.5"])).services] == [80, 443]


def test_gau_keeps_unique_http_urls(sim):
    _, out, _ = sim
    out["gau"] = "https://a.lab/x?id=1\nnot a url\nhttps://a.lab/x?id=1\nhttp://a.lab/y\n"
    assert [r["url"] for r in get("gau").run(AdapterJob(["a.lab"])).rows] == ["https://a.lab/x?id=1",
                                                                             "http://a.lab/y"]


def test_passive_and_web_argv(sim):
    calls, _, _ = sim
    get("subfinder").run(AdapterJob(["app.lab"]))
    get("dnsx").run(AdapterJob(["http://app.lab/login", "api.app.lab"]))
    get("ffuf").run(AdapterJob(["http://app.lab/"]))
    get("katana").run(AdapterJob(["http://app.lab"], {"depth": 9}))
    by = {c["binary"]: c for c in calls}
    assert by["subfinder"]["args"][:2] == ["-d", "app.lab"]
    assert by["dnsx"]["input_text"] == "app.lab\napi.app.lab\n"
    assert by["ffuf"]["args"][1] == "http://app.lab/FUZZ"
    assert by["katana"]["args"][by["katana"]["args"].index("-d") + 1] == "3"          # depth capped


def test_a_timed_out_scanner_keeps_what_it_found(monkeypatch):
    """Rule B6: nuclei stopped by its time limit still hands over the matches it printed."""
    row = {"template-id": "git-config", "matched-at": "http://app.lab/.git/config", "host": "app.lab",
           "info": {"name": "Git Config", "severity": "medium"}}
    monkeypatch.setattr(ab, "available", lambda b: True)
    from autopwn.recon import installer
    monkeypatch.setattr(installer, "template_count", lambda: 10)
    monkeypatch.setattr(ab, "run", lambda binary, args, **kw: CommandResult(
        ok=False, binary=binary, argv_redacted=[binary], stdout=json.dumps(row) + "\n", timed_out=True,
        error="timed out after 900.0s"))
    res = get("nuclei").run(AdapterJob(["http://app.lab"]))
    assert res.ok and len(res.findings) == 1 and res.partial == "timed out after 900.0s — kept 1 result(s)"
    monkeypatch.setattr(ab, "run", lambda binary, args, **kw: CommandResult(
        ok=False, binary=binary, argv_redacted=[binary], timed_out=True, error="timed out after 900.0s"))
    res = get("nuclei").run(AdapterJob(["http://app.lab"]))
    assert not res.ok and res.error == "nuclei failed: timed out after 900.0s"


def test_the_runner_keeps_output_printed_before_a_timeout(monkeypatch):
    import autopwn.recon.runner as runner
    monkeypatch.setattr(runner, "ALLOWED_BINARIES", runner.ALLOWED_BINARIES | {"sh"})
    monkeypatch.setattr(runner, "which", lambda b: "/bin/sh")
    res = runner.run("sh", ["-c", "echo first-match; sleep 5"], timeout=1.0)
    assert res.timed_out and not res.ok and "first-match" in res.stdout and res.error == "timed out after 1.0s"
