"""Stage 4d — Greenbone OpenVAS, driven over GMP (Greenbone Management Protocol).

GMP is XML over gvmd's Unix socket (or TLS on 9390). This small client speaks
only what a scan needs, so no GPL library is imported (decision D11):

  authenticate → feed status → scan-config check → create_target (the Stage 3
  hosts and open ports) → create_task (Full and fast, the profile's
  max_hosts/max_checks) → start_task → poll → get_reports → delete.

Safety: the scan is refused unless `safe_checks` is on — with it, OpenVAS does
not launch destructive or denial-of-service NVTs. The scan configuration's value
counts when it has one; Greenbone's newer feeds (Dec 2026) no longer put
scanner preferences in "Full and fast", and gvmd 26 ignores them there, so
otherwise the scanner's own setting (its `safe_checks` parameter, as gvmd
reports it) must be on. Results below QoD 70 and "Log" (informational) results are dropped.
A scan still running when its time budget ends is stopped, and what it found
so far is kept.

Connection settings (environment, or the AdapterJob options):
  AUTOPWN_GMP_SOCKET (default /run/gvmd/gvmd.sock) or AUTOPWN_GMP_HOST[:PORT]
  AUTOPWN_GMP_USER, AUTOPWN_GMP_PASSWORD
"""
from __future__ import annotations

import os
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

from ..models import RawFinding
from .base import AdapterJob, AdapterResult, ScannerAdapter, register

FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
DEFAULT_SOCKET = "/run/gvmd/gvmd.sock"
MIN_QOD = 70
SAFE_ON = ("yes", "1")                 # gvmd ≤ 22 says "yes", gvmd 26 says "1"
PACE = {"quiet": (1, 2), "balanced": (2, 4), "aggressive": (4, 8)}     # max_hosts, max_checks
FINISHED = {"Done", "Stopped", "Interrupted"}


class GmpError(Exception):
    pass


class GmpClient:
    def __init__(self, *, socket_path: str | None = None, host: str | None = None, port: int = 9390,
                 timeout: float = 60.0):
        self.socket_path, self.host, self.port, self.timeout = socket_path, host, port, timeout
        self._sock: socket.socket | None = None

    # ── transport ──────────────────────────────────────────────────────────
    def connect(self) -> GmpClient:
        if self.host:
            raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # gvmd ships a self-signed cert
            self._sock = ctx.wrap_socket(raw, server_hostname=self.host)
        else:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect(self.socket_path or DEFAULT_SOCKET)
            self._sock = s
        return self

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self) -> GmpClient:
        return self.connect()

    def __exit__(self, *exc) -> None:
        self.close()

    def send(self, command: str) -> ET.Element:
        """Send one command; return its response element (status checked)."""
        if self._sock is None:
            raise GmpError("not connected")
        self._sock.sendall(command.encode("utf-8"))
        parser = ET.XMLPullParser(events=("start", "end"))
        depth = 0
        root = None
        while True:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise GmpError("gvmd closed the connection")
            parser.feed(chunk)
            for event, elem in parser.read_events():
                if event == "start":
                    depth += 1
                    root = elem if root is None else root
                else:
                    depth -= 1
                    if depth == 0:
                        status = root.get("status", "")
                        if not status.startswith("2"):
                            raise GmpError(f"{root.tag}: {status} {root.get('status_text', '')}".strip())
                        return root

    # ── commands ───────────────────────────────────────────────────────────
    def authenticate(self, user: str, password: str) -> None:
        self.send(f"<authenticate><credentials><username>{escape(user)}</username>"
                  f"<password>{escape(password)}</password></credentials></authenticate>")

    def feeds_syncing(self) -> list[str]:
        r = self.send("<get_feeds/>")
        return [f.findtext("type", "") for f in r.iter("feed") if f.find("currently_syncing") is not None]

    def safe_checks(self, config_id: str = FULL_AND_FAST) -> str:
        r = self.send(f"<get_configs config_id={quoteattr(config_id)} preferences=\"1\"/>")
        for p in r.iter("preference"):
            if p.findtext("name") == "safe_checks" or p.findtext("scanner_name") == "safe_checks":
                return (p.findtext("value") or "").strip()
        return ""

    def scanner_param(self, name: str, scanner_id: str = OPENVAS_SCANNER) -> str:
        """A scanner parameter's value as gvmd reports it (OSP scanner details)."""
        r = self.send(f"<get_scanners scanner_id={quoteattr(scanner_id)} details=\"1\"/>")
        for p in r.iter("param"):
            if (p.findtext("id") or p.findtext("name")) == name:
                return (p.findtext("default") or "").strip()
        return ""

    def effective_safe_checks(self, config_id: str = FULL_AND_FAST,
                              scanner_id: str = OPENVAS_SCANNER) -> tuple[str, str]:
        """(value, where): the scan configuration's safe_checks when it sets one,
        otherwise the scanner's own setting."""
        if value := self.safe_checks(config_id):
            return value, "scan configuration"
        return self.scanner_param("safe_checks", scanner_id), "scanner's settings"

    def create_target(self, name: str, hosts: list[str], ports: list[int]) -> str:
        port_range = "T:" + ",".join(str(p) for p in sorted(set(ports))) if ports else "T:1-1000"
        r = self.send(f"<create_target><name>{escape(name)}</name><hosts>{escape(','.join(hosts))}</hosts>"
                      f"<port_range>{port_range}</port_range><alive_tests>Consider Alive</alive_tests>"
                      f"</create_target>")
        return r.get("id", "")

    def create_task(self, name: str, target_id: str, *, max_hosts: int, max_checks: int,
                    config_id: str = FULL_AND_FAST, scanner_id: str = OPENVAS_SCANNER) -> str:
        prefs = "".join(f"<preference><scanner_name>{k}</scanner_name><value>{v}</value></preference>"
                        for k, v in (("max_hosts", max_hosts), ("max_checks", max_checks)))
        r = self.send(f"<create_task><name>{escape(name)}</name><config id={quoteattr(config_id)}/>"
                      f"<target id={quoteattr(target_id)}/><scanner id={quoteattr(scanner_id)}/>"
                      f"<preferences>{prefs}</preferences></create_task>")
        return r.get("id", "")

    def start_task(self, task_id: str) -> str:
        return self.send(f"<start_task task_id={quoteattr(task_id)}/>").findtext("report_id", "")

    def stop_task(self, task_id: str) -> None:
        self.send(f"<stop_task task_id={quoteattr(task_id)}/>")

    def task_status(self, task_id: str) -> tuple[str, int]:
        r = self.send(f"<get_tasks task_id={quoteattr(task_id)}/>")
        task = r.find("task")
        if task is None:
            raise GmpError(f"task {task_id} not found")
        progress = task.findtext("progress", "0") or "0"
        return task.findtext("status", ""), int(float(progress)) if progress.lstrip("-").isdigit() else 0

    def report_results(self, report_id: str, *, levels: str = "hml", min_qod: int = MIN_QOD) -> list[ET.Element]:
        f = f"apply_overrides=0 min_qod={min_qod} rows=-1 levels={levels}"
        r = self.send(f"<get_reports report_id={quoteattr(report_id)} filter={quoteattr(f)} details=\"1\" "
                      f"ignore_pagination=\"1\"/>")
        return list(r.iter("result"))

    def delete(self, task_id: str = "", target_id: str = "") -> None:
        for tag, ident in (("delete_task task_id", task_id), ("delete_target target_id", target_id)):
            if ident:
                try:
                    self.send(f"<{tag}={quoteattr(ident)} ultimate=\"1\"/>")
                except GmpError:
                    pass


def _word(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def findings_from(results: list[ET.Element]) -> list[RawFinding]:
    out = []
    for r in results:
        threat = (r.findtext("threat") or "").lower()
        if threat in ("log", "debug", "false positive", ""):
            continue
        nvt = r.find("nvt")
        oid = nvt.get("oid", "") if nvt is not None else ""
        port_txt = r.findtext("port", "")
        port, proto = None, "tcp"
        if "/" in port_txt:
            num, proto = port_txt.split("/", 1)
            port = int(num) if num.isdigit() else None
        score = float(r.findtext("severity") or (nvt.findtext("cvss_base") if nvt is not None else 0) or 0)
        refs = nvt.find("refs") if nvt is not None else None
        cves = [x.get("id", "") for x in (refs.findall("ref") if refs is not None else []) if x.get("type") == "cve"]
        qod = r.find("qod")
        out.append(RawFinding(
            scanner="openvas", rule_id=oid, title=(nvt.findtext("name") if nvt is not None else "") or oid,
            address=(r.findtext("host") or "").strip(), port=port, protocol=proto, severity=_word(score),
            cvss=score, cve=cves, description=(r.findtext("description") or "")[:1500],
            remediation=(nvt.findtext("solution") if nvt is not None else "") or "",
            confidence=min(1.0, int(qod.findtext("value", "70")) / 100) if qod is not None else 0.7,
            data={"qod": qod.findtext("value") if qod is not None else "", "threat": threat}))
    return out


@register
class OpenVasAdapter(ScannerAdapter):
    """Greenbone OpenVAS via GMP. options: ports (list[int]); socket / host /
    user / password override the environment."""
    name, binary, timeout_key = "openvas", "", "openvas"
    capabilities = frozenset({"vuln_scan"})
    poll_seconds = 15.0

    def _settings(self, job: AdapterJob) -> dict:
        o, env = job.options, os.environ
        host = o.get("host") or env.get("AUTOPWN_GMP_HOST", "")
        port = 9390
        if host and ":" in host:
            host, p = host.rsplit(":", 1)
            port = int(p)
        return {"socket": o.get("socket") or env.get("AUTOPWN_GMP_SOCKET", DEFAULT_SOCKET), "host": host,
                "port": port, "user": o.get("user") or env.get("AUTOPWN_GMP_USER", "admin"),
                "password": o.get("password") or env.get("AUTOPWN_GMP_PASSWORD", "")}

    def available(self) -> bool:
        s = self._settings(AdapterJob())
        return bool(s["host"]) or os.path.exists(s["socket"])

    def build_argv(self, job, governor):                     # not a subprocess
        return []

    def parse(self, res, job):
        return AdapterResult(self.name)

    def run(self, job: AdapterJob, *, governor=None, vault=None) -> AdapterResult:
        from ..govern.rate import RateGovernor
        gov = governor if governor is not None else RateGovernor()
        s = self._settings(job)
        if not (s["host"] or os.path.exists(s["socket"])):
            return AdapterResult.failed(self.name, "OpenVAS (gvmd) is not reachable — start the Greenbone "
                                                   "containers (deploy/openvas) or set AUTOPWN_GMP_SOCKET",
                                        missing=True)
        client = GmpClient(socket_path=None if s["host"] else s["socket"], host=s["host"] or None, port=s["port"])
        task_id = target_id = ""
        try:
            with client:
                client.authenticate(s["user"], s["password"])
                if syncing := client.feeds_syncing():
                    return AdapterResult.failed(self.name, f"Greenbone feeds still syncing ({', '.join(syncing)}) "
                                                           "— scans would miss checks; try again later")
                safe, where = client.effective_safe_checks()
                if safe.lower() not in SAFE_ON:
                    return AdapterResult.failed(self.name, f"refused: OpenVAS does not have safe_checks on "
                                                           f"(it is {safe or 'unset'!r} in the {where})")
                max_hosts, max_checks = PACE.get(gov.profile.name, PACE["balanced"])
                stamp = time.strftime("%Y%m%d-%H%M%S")
                target_id = client.create_target(f"autopwn-{stamp}", job.targets, job.options.get("ports") or [])
                task_id = client.create_task(f"autopwn-{stamp}", target_id, max_hosts=max_hosts,
                                             max_checks=max_checks)
                report_id = client.start_task(task_id)
                deadline = time.monotonic() + gov.timeout(self.timeout_key)
                status = ""
                while True:
                    status, _ = client.task_status(task_id)
                    if status in FINISHED:
                        break
                    if time.monotonic() >= deadline:
                        client.stop_task(task_id)
                        status = "Stopped (time budget)"
                        break
                    time.sleep(self.poll_seconds)
                results = client.report_results(report_id)
                found = findings_from(results)
                # A host OpenVAS really scanned always gets log-level results (host details, OS,
                # traceroute). None at all means no test ran: e.g. a scanner that failed to load
                # its VTs after a reboot. That must not pass for "nothing found".
                ran = bool(results) or bool(client.report_results(report_id, levels="hmlg", min_qod=0))
                client.delete(task_id, target_id)
        except (OSError, GmpError) as e:
            return AdapterResult.failed(self.name, f"OpenVAS: {e}"[:400])
        if status == "Done" and not ran:
            return AdapterResult.failed(self.name, "OpenVAS reported nothing at all, not even host details: its "
                                                   "scanner ran no tests (VTs not loaded?). Restart it (team server: "
                                                   "autopwn-server restart ospd-openvas) and scan again")
        res = AdapterResult(self.name, findings=found)
        if status not in ("Done",):
            res.rows.append({"note": f"scan ended as {status}; results so far are kept"})
        return res
