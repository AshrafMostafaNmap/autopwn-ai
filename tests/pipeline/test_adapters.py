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
    assert f.data["matchers"] == ["word", "status"] and f.url == "http://app.lab/.git/config" and f.port == 80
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


# ── nuclei on a team server: how it is called, how long it may take, what a stop reports ──

STATS = ('{"duration":"0:15:00","errors":"211","hosts":"2","matched":"0","percent":"14","requests":"3500",'
         '"rps":"5","templates":"7637","total":"25308"}')


def test_nuclei_works_host_by_host_with_short_requests_and_statistics(sim):
    calls, _, _ = sim
    get("nuclei").run(AdapterJob(["http://a.lab", "http://b.lab", "http://c.lab"]))
    argv = calls[-1]["args"]

    def opt(flag):
        return argv[argv.index(flag) + 1]
    assert opt("-ss") == "host-spray" and opt("-mhe") == "5" and opt("-retries") == "1" and opt("-timeout") == "5"
    assert opt("-rl") == "15" and opt("-bs") == "3"                          # balanced 5 rps × 3 hosts
    assert "-stats" in argv and "-sj" in argv and opt("-si") == "60"
    assert calls[-1]["timeout"] >= 900


def test_a_timed_out_nuclei_says_how_far_it_got(monkeypatch):
    monkeypatch.setattr(ab, "available", lambda b: True)
    from autopwn.recon import installer
    monkeypatch.setattr(installer, "template_count", lambda: 10)
    monkeypatch.setattr(ab, "run", lambda binary, args, **kw: CommandResult(
        ok=False, binary=binary, argv_redacted=[binary], timed_out=True, error="timed out after 900.0s",
        stderr="[INF] loading\n" + STATS + "\n"))
    res = get("nuclei").run(AdapterJob(["http://app.lab"]))
    assert res.ok and res.findings == []
    assert res.partial == "timed out after 900.0s — 0 matches, 14% done (3500 of 25308 requests, 211 errors)"


def test_failure_text_skips_statistics_lines():
    res = CommandResult(ok=False, binary="nuclei", argv_redacted=["nuclei"], returncode=2,
                        stderr="[FTL] could not read templates\n" + STATS + "\n")
    assert ab.failure_text(res) == "nuclei failed: [FTL] could not read templates"


@pytest.mark.parametrize("target,expected", [
    ("10.0.0.5:22", ("10.0.0.5", 22)), ("[fd00::5]:6379", ("fd00::5", 6379)), ("app.lab", ("app.lab", None)),
    ("fd00::5", ("fd00::5", None)), ("[fd00::5]", ("fd00::5", None)),
])
def test_host_port(target, expected):
    from autopwn.adapters.web import host_port
    assert host_port(target) == expected


def test_nuclei_jobs_split_web_targets_from_other_services():
    from autopwn.adapters.web import NUCLEI_DEFAULT_TAGS, nuclei_jobs
    jobs = dict(nuclei_jobs(["http://a.lab", "a.lab", "a.lab:8080", "a.lab:22", "[fd00::5]:3306", "a.lab:22"]))
    assert jobs["web"].targets == ["http://a.lab", "a.lab", "a.lab:8080"]
    assert jobs["network"].targets == ["a.lab:22", "[fd00::5]:3306"]
    assert jobs["web"].options["tags"] == NUCLEI_DEFAULT_TAGS and jobs["web"].options["protocols"] == "http"
    assert jobs["network"].options == {"protocols": "tcp,ssl,javascript", "full": False, "tags": "network,cve",
                                       "severity": None}
    cve = dict(nuclei_jobs(["a.lab:22"], tags=["cve"], severity=["high"]))["network"].options
    assert cve["tags"] == ["cve"] and cve["severity"] == ["high"]
    assert [k for k, _ in nuclei_jobs(["http://a.lab"])] == ["web"]


def test_nuclei_timeout_follows_the_job_size():
    from autopwn.adapters.web import NUCLEI_WEB_TAGS
    g = RateGovernor(PROFILES["balanced"])
    nuclei = get("nuclei")
    small = nuclei.timeout(AdapterJob(["a.lab:22"], {"protocols": "tcp,ssl,javascript", "tags": "network,cve"}), g)
    web = nuclei.timeout(AdapterJob(["http://a.lab"], {"protocols": "http", "tags": NUCLEI_WEB_TAGS}), g)
    full = nuclei.timeout(AdapterJob([f"http://h{i}.lab" for i in range(40)], {"full": True}), g)
    assert small == 900 and 900 < web < full == 7200
    assert nuclei.timeout(AdapterJob(["http://a.lab"], {"ids": ["git-config"]}), g) == 900


def test_ffuf_uses_the_server_word_list_and_time_for_all_of_it(sim, monkeypatch, tmp_path):
    calls, _, _ = sim
    words = tmp_path / "web-content.txt"
    words.write_text("\n".join(f"w{i}" for i in range(4000)) + "\n")
    monkeypatch.setenv("AUTOPWN_WORDLIST", str(words))
    get("ffuf").run(AdapterJob(["http://app.lab"]))
    argv = calls[-1]["args"]
    assert argv[argv.index("-w") + 1] == str(words)
    assert int(argv[argv.index("-maxtime") + 1]) == calls[-1]["timeout"] - 30 >= 4000 / 5
    monkeypatch.setenv("AUTOPWN_WORDLIST", str(tmp_path / "missing.txt"))      # falls back to the bundled list
    get("ffuf").run(AdapterJob(["http://app.lab"]))
    argv = calls[-1]["args"]
    assert argv[argv.index("-w") + 1].endswith("wordlists/common.txt") and calls[-1]["timeout"] == 180


def test_nuclei_results_carry_their_port():
    from autopwn.adapters.web import nuclei_port
    assert nuclei_port({"port": "6379"}, "172.30.66.13:6379") == 6379                    # the port field
    assert nuclei_port({}, "172.30.66.13:6379") == 6379                                  # host:port (network)
    assert nuclei_port({}, "https://app.lab/x") == 443 and nuclei_port({}, "http://app.lab:8080/") == 8080
    assert nuclei_port({}, "app.lab") is None
