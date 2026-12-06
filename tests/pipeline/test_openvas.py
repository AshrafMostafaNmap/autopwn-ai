"""OpenVAS over GMP (T3.7), against a fake gvmd on a Unix socket that answers
like the real one. CI needs no Greenbone."""
from __future__ import annotations

import re
import socket
import threading
import xml.etree.ElementTree as ET

import pytest

from autopwn.adapters import AdapterJob, get
from autopwn.adapters.openvas import FULL_AND_FAST, OpenVasAdapter
from autopwn.govern.rate import PROFILES, RateGovernor
from autopwn.models import RunStatus, Scan, ScopeSpec, Service
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.vulnscan import VulnScanStage

REPORT = """<get_reports_response status="200"><report id="r-1"><report><results>
<result id="a"><host>10.0.0.5</host><port>80/tcp</port><threat>High</threat><severity>7.5</severity>
 <qod><value>80</value></qod><description>nginx 1.18 is affected</description>
 <nvt oid="1.3.6.1.4.1.25623.1.0.117527"><name>nginx 0.6.18 - 1.20.0 1-byte Memory Overwrite</name>
  <solution>Update to 1.20.1</solution><refs><ref type="cve" id="CVE-2021-23017"/><ref type="url" id="x"/></refs></nvt></result>
<result id="b"><host>10.0.0.5</host><port>general/tcp</port><threat>Log</threat><severity>0.0</severity>
 <nvt oid="1.3.6.1.4.1.25623.1.0.108021"><name>OS Detection</name></nvt></result>
<result id="c"><host>10.0.0.6</host><port>21/tcp</port><threat>Medium</threat><severity>6.4</severity>
 <qod><value>99</value></qod><nvt oid="1.3.6.1.4.1.25623.1.0.900600"><name>Anonymous FTP Login Reporting</name></nvt></result>
</results></report></report></get_reports_response>"""


class FakeGvmd:
    """Answers one GMP command per recv with canned responses."""

    def __init__(self, path, *, safe="yes", syncing=False, password="secret", statuses=("Running", "Done"),
                 empty=False, scanner_safe="1"):
        self.path, self.safe, self.syncing, self.password = str(path), safe, syncing, password
        self.scanner_safe = scanner_safe          # the scanner's own safe_checks (None: not reported)
        self.empty = empty                       # a scanner with no VTs loaded: not even log results
        self.statuses = list(statuses)
        self.commands: list[str] = []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(4)
        threading.Thread(target=self._serve, daemon=True).start()

    def _reply(self, cmd: str) -> str:
        tag = re.match(r"<(\w+)", cmd).group(1)
        if tag == "authenticate":
            ok = f"<password>{self.password}</password>" in cmd
            return f'<authenticate_response status="{"200" if ok else "400"}" status_text="Authentication failed"/>'
        if tag == "get_feeds":
            busy = "<currently_syncing><timestamp>x</timestamp></currently_syncing>" if self.syncing else ""
            return f'<get_feeds_response status="200"><feed><type>NVT</type>{busy}</feed></get_feeds_response>'
        if tag == "get_configs":                 # safe=None: a feed config without scanner preferences
            pref = "" if self.safe is None else \
                f'<preference><name>safe_checks</name><value>{self.safe}</value></preference>'
            return (f'<get_configs_response status="200"><config id="{FULL_AND_FAST}"><preferences>{pref}'
                    f'</preferences></config></get_configs_response>')
        if tag == "get_scanners":
            param = "" if self.scanner_safe is None else \
                f"<param><id>safe_checks</id><name>safe_checks</name><default>{self.scanner_safe}</default></param>"
            return (f'<get_scanners_response status="200"><scanner id="s"><name>OpenVAS Default</name>'
                    f'<info><params>{param}</params></info></scanner></get_scanners_response>')
        if tag == "create_target":
            return '<create_target_response status="201" id="t-1"/>'
        if tag == "create_task":
            return '<create_task_response status="201" id="k-1"/>'
        if tag == "start_task":
            return '<start_task_response status="202"><report_id>r-1</report_id></start_task_response>'
        if tag == "get_tasks":
            st = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
            return f'<get_tasks_response status="200"><task id="k-1"><status>{st}</status><progress>50</progress></task></get_tasks_response>'
        if tag == "stop_task":
            self.statuses = ["Stopped"]
            return '<stop_task_response status="202"/>'
        if tag == "get_reports":
            if self.empty:
                return '<get_reports_response status="200"><report id="r-1"><report><results/></report></report></get_reports_response>'
            return REPORT
        return f'<{tag}_response status="200"/>'

    def _serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            with conn:
                buf = b""
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    buf += data
                    try:
                        ET.fromstring(buf)                     # one complete command
                    except ET.ParseError:
                        continue
                    cmd, buf = buf.decode(), b""
                    self.commands.append(cmd)
                    conn.sendall(self._reply(cmd).encode())

    def close(self):
        self.srv.close()


@pytest.fixture
def gvmd(tmp_path, monkeypatch):
    servers = []

    def make(**kw):
        g = FakeGvmd(tmp_path / f"gvmd{len(servers)}.sock", **kw)
        servers.append(g)
        monkeypatch.setenv("AUTOPWN_GMP_SOCKET", g.path)
        monkeypatch.setenv("AUTOPWN_GMP_PASSWORD", "secret")
        monkeypatch.setattr(OpenVasAdapter, "poll_seconds", 0.01)
        return g
    yield make
    for g in servers:
        g.close()


def test_full_scan_conversation_and_results(gvmd):
    g = gvmd()
    res = get("openvas").run(AdapterJob(["10.0.0.5", "10.0.0.6"], {"ports": [80, 21, 80]}),
                             governor=RateGovernor(PROFILES["quiet"]))
    assert res.ok, res.error
    tags = [re.match(r"<(\w+)", c).group(1) for c in g.commands]
    assert tags == ["authenticate", "get_feeds", "get_configs", "create_target", "create_task", "start_task",
                    "get_tasks", "get_tasks", "get_reports", "delete_task", "delete_target"]
    target = next(c for c in g.commands if c.startswith("<create_target"))
    assert "<hosts>10.0.0.5,10.0.0.6</hosts>" in target and "<port_range>T:21,80</port_range>" in target
    task = next(c for c in g.commands if c.startswith("<create_task"))
    assert "<scanner_name>max_hosts</scanner_name><value>1</value>" in task              # quiet profile
    assert FULL_AND_FAST in task
    (nginx, ftp) = res.findings                                                           # Log result dropped
    assert (nginx.scanner, nginx.rule_id, nginx.port, nginx.cve, nginx.cvss, nginx.severity) == (
        "openvas", "1.3.6.1.4.1.25623.1.0.117527", 80, ["CVE-2021-23017"], 7.5, "high")
    assert nginx.remediation == "Update to 1.20.1" and nginx.confidence == 0.8 and ftp.address == "10.0.0.6"


@pytest.mark.parametrize("kw,needle", [
    ({"safe": "no"}, "safe_checks on (it is 'no' in the scan configuration)"),
    ({"safe": "0"}, "safe_checks on (it is '0' in the scan configuration)"),     # gvmd 26 spelling of off
    ({"safe": None, "scanner_safe": "0"}, "safe_checks on (it is '0' in the scanner's settings)"),
    ({"safe": None, "scanner_safe": None}, "safe_checks on (it is 'unset' in the scanner's settings)"),
    ({"syncing": True}, "still syncing"),
    ({"password": "other"}, "Authentication failed"),
])
def test_refuses_unsafe_or_unready_scanners(gvmd, kw, needle):
    g = gvmd(**kw)
    res = get("openvas").run(AdapterJob(["10.0.0.5"], {"ports": [80]}))
    assert not res.ok and needle in res.error
    assert not any(c.startswith("<create_task") for c in g.commands)                     # nothing was started


def test_without_a_config_value_the_scanners_own_safe_checks_counts(gvmd):
    # Greenbone's feed from Dec 2026: "Full and fast" carries no scanner preferences any more
    g = gvmd(safe=None, scanner_safe="1")
    res = get("openvas").run(AdapterJob(["10.0.0.5"], {"ports": [80]}))
    assert res.ok, res.error
    tags = [re.match(r"<(\w+)", c).group(1) for c in g.commands]
    assert tags.index("get_scanners") < tags.index("create_task")


def test_gvmd_26_spelling_of_safe_checks_is_accepted(gvmd):
    g = gvmd(safe="1")                                                   # what gvmd 26.x returns
    res = get("openvas").run(AdapterJob(["10.0.0.5"], {"ports": [80]}))
    assert res.ok and any(c.startswith("<create_task") for c in g.commands)


def test_time_budget_stops_the_scan_and_keeps_results(gvmd):
    g = gvmd(statuses=("Running",))
    gov = RateGovernor(timeouts={"openvas": 0.05})
    res = get("openvas").run(AdapterJob(["10.0.0.5"], {"ports": [80]}), governor=gov)
    assert res.ok and any(c.startswith("<stop_task") for c in g.commands) and len(res.findings) == 2
    assert "results so far are kept" in res.rows[0]["note"]


def test_missing_gvmd_is_skipped_not_failed(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_GMP_SOCKET", str(tmp_path / "nope.sock"))
    monkeypatch.delenv("AUTOPWN_GMP_HOST", raising=False)
    run, _ = run_stage(VulnScanStage(adapters=("openvas",), matchers=[]), [Service("10.0.0.5", 80, name="http")],
                       StageContext(scan=Scan(["10.0.0.5"]), scope=ScopeSpec(["10.0.0.5"])))
    assert run.adapters == {"openvas": "skipped: not installed"} and run.status is RunStatus.COMPLETED


def test_stage4_sends_openvas_the_hosts_and_ports(gvmd):
    g = gvmd()
    services = [Service("10.0.0.5", 80, name="http"), Service("10.0.0.6", 21, name="ftp")]
    run, out = run_stage(VulnScanStage(adapters=("openvas",), matchers=[]), services,
                         StageContext(scan=Scan(["10.0.0.0/24"]), scope=ScopeSpec(["10.0.0.0/24"])))
    assert run.adapters == {"openvas": "completed"} and {f.scanner for f in out.items} == {"openvas"}
    assert "<port_range>T:21,80</port_range>" in next(c for c in g.commands if c.startswith("<create_target"))


def test_a_scan_that_ran_no_tests_is_a_failure_not_a_clean_result(gvmd):
    """After a reboot the scanner can come up without its VTs: the scan 'finishes' at once with
    no results of any level. Reporting that as 'completed, nothing found' would be a silent
    false negative."""
    g = gvmd(empty=True)
    res = get("openvas").run(AdapterJob(["10.0.0.5"], {"ports": [80]}))
    assert not res.ok and "ran no tests" in res.error and "restart ospd-openvas" in res.error
    reports = [c for c in g.commands if c.startswith("<get_reports")]
    assert len(reports) == 2 and "levels=hmlg" in reports[1] and "min_qod=0" in reports[1]
