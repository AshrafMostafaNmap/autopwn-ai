"""Configuration checks with nmap's scripting engine (Stage 4c).

Only scripts in nmap's `safe` category run, and only the curated list below:
`ssl-enum-ciphers` and `ssh-auth-methods` look useful but nmap classes them
"intrusive", so they are left out (a test re-checks every script against the
local script.db). Each rule turns one script's output into a RawFinding with
a severity, CVE/CWE where one applies, and remediation advice.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from ..models import RawFinding
from . import nmap_xml
from .base import AdapterResult, ScannerAdapter, register

SCRIPTS = ("ssl-cert", "ssl-dh-params", "sslv2", "ssl-heartbleed", "ssl-poodle", "tls-ticketbleed",
           "ssh2-enum-algos", "smb2-security-mode", "smb-security-mode", "smb-protocols", "ftp-anon",
           "rdp-enum-encryption", "vnc-info", "redis-info", "mongodb-info", "memcached-info", "telnet-encryption",
           "mysql-info")

WEAK_SSH = {
    "kex_algorithms": ("diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-"),
    "encryption_algorithms": ("arcfour", "-cbc", "3des", "blowfish", "cast128", "des"),
    "mac_algorithms": ("hmac-md5", "hmac-sha1-96", "umac-64", "hmac-ripemd160"),
    "server_host_key_algorithms": ("ssh-dss",),
}


@dataclass
class Rule:
    title: str
    cvss: float
    cwe: str = ""
    cve: tuple[str, ...] = ()
    remediation: str = ""


VULN_STATES = ("VULNERABLE", "LIKELY VULNERABLE", "VULNERABLE (Exploitable)", "VULNERABLE (DoS)")


def _vulnerable(s: nmap_xml.NmapScript) -> bool:
    """nmap's vulns library reports a structured state; scripts print nothing
    when the target is not vulnerable."""
    state = s.elements.get("state", "")
    if state:
        return state in VULN_STATES
    return any(f"State: {v}" in s.output for v in VULN_STATES)


def _table(s: nmap_xml.NmapScript, key: str) -> dict:
    for t in s.tables:
        if t.get("_key") == key:
            return {k: v for k, v in t.items() if k != "_key"}
    return {}


def _items(s: nmap_xml.NmapScript, key: str) -> list[str]:
    for t in s.tables:
        if t.get("_key") == key:
            return [x for x in t.get("_items", []) if isinstance(x, str)]
    return []


def _ssl_cert(s, now) -> list[tuple[Rule, str]]:
    out = []
    after = s.elements.get("notAfter", "")
    try:
        if after and datetime.fromisoformat(after.replace("Z", "+00:00")).timestamp() < now:
            out.append((Rule("Expired TLS certificate", 5.3, "CWE-298",
                             remediation="Renew the certificate and automate renewal."), f"expired {after}"))
    except ValueError:
        pass
    subject, issuer = _table(s, "subject"), _table(s, "issuer")
    if subject and subject == issuer:
        out.append((Rule("Self-signed TLS certificate", 3.1, "CWE-295",
                         remediation="Use a certificate from a trusted (internal or public) CA."), "issuer = subject"))
    bits = s.elements.get("bits", "")
    if s.elements.get("type") == "rsa" and bits.isdigit() and int(bits) < 2048:
        out.append((Rule("Weak TLS certificate key", 5.3, "CWE-326",
                         remediation="Reissue the certificate with an RSA key of at least 2048 bits (or ECDSA)."),
                    f"RSA {bits} bits"))
    sig = s.elements.get("sig_algo", "").lower()
    if "md5" in sig or "sha1" in sig:
        out.append((Rule("Weak TLS certificate signature", 3.7, "CWE-327",
                         remediation="Reissue the certificate with a SHA-256 (or stronger) signature."), sig))
    return out


def _ssh_algos(s, now) -> list[tuple[Rule, str]]:
    weak = [f"{kind}: {alg}" for kind, needles in WEAK_SSH.items() for alg in _items(s, kind)
            if any(n in alg for n in needles)]
    if not weak:
        return []
    return [(Rule("Weak SSH algorithms offered", 3.7, "CWE-327",
                  remediation="Disable legacy key-exchange, cipher, MAC and host-key algorithms in sshd_config "
                              "(KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms)."), "; ".join(weak))]


def _simple(rule: Rule, test: Callable[[nmap_xml.NmapScript], bool]):
    return lambda s, now: [(rule, s.output.strip()[:400])] if test(s) else []


RULES: dict[str, Callable] = {
    "ssl-heartbleed": _simple(Rule("OpenSSL Heartbleed", 7.5, "CWE-125", ("CVE-2014-0160",),
                                   "Upgrade OpenSSL and replace keys and certificates."), _vulnerable),
    "ssl-poodle": _simple(Rule("SSLv3 enabled (POODLE)", 3.4, "CWE-327", ("CVE-2014-3566",),
                               "Disable SSLv3."), _vulnerable),
    "tls-ticketbleed": _simple(Rule("TLS Ticketbleed", 7.5, "CWE-200", ("CVE-2016-9244",),
                                    "Update the F5 BIG-IP firmware."), _vulnerable),
    "ssl-dh-params": _simple(Rule("Weak Diffie-Hellman parameters (Logjam)", 3.7, "CWE-326", ("CVE-2015-4000",),
                                  "Use 2048-bit or larger DH groups, or ECDHE only."), _vulnerable),
    "sslv2": _simple(Rule("SSLv2 enabled", 5.9, "CWE-327", ("CVE-2016-0800",),
                          "Disable SSLv2 everywhere the key is used."), lambda s: "SSLv2 supported" in s.output),
    "ssl-cert": _ssl_cert,
    "ssh2-enum-algos": _ssh_algos,
    "smb2-security-mode": _simple(Rule("SMB signing not required", 5.3, "CWE-294",
                                       remediation="Require SMB signing (group policy 'Digitally sign "
                                                   "communications (always)')."),
                                  lambda s: "not required" in s.output),
    "smb-security-mode": _simple(Rule("SMB signing not required", 5.3, "CWE-294",
                                      remediation="Require SMB signing."),
                                 lambda s: s.elements.get("message_signing", "") in ("disabled", "supported")),
    "smb-protocols": _simple(Rule("SMBv1 enabled", 7.5, "CWE-327",
                                  remediation="Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false)."),
                             lambda s: "SMBv1" in s.output or "NT LM 0.12" in s.output),
    "ftp-anon": _simple(Rule("Anonymous FTP login allowed", 5.3, "CWE-284",
                             remediation="Disable anonymous FTP unless it is meant to serve public files, "
                                         "and never allow anonymous writes."),
                        lambda s: "Anonymous FTP login allowed" in s.output),
    "rdp-enum-encryption": _simple(Rule("RDP without Network Level Authentication", 5.3, "CWE-287",
                                        remediation="Require Network Level Authentication (NLA)."),
                                   lambda s: "Native RDP: SUCCESS" in s.output and "CredSSP (NLA): SUCCESS"
                                   not in s.output),
    "vnc-info": _simple(Rule("VNC without authentication", 9.8, "CWE-306",
                             remediation="Require VNC authentication and restrict access to the service."),
                        lambda s: "None" in s.output.split("Security types:")[-1][:200]
                        if "Security types:" in s.output else False),
    "redis-info": _simple(Rule("Redis without authentication", 9.8, "CWE-306",
                               remediation="Set requirepass / ACLs, bind to localhost or a private interface."),
                          lambda s: "Version" in s.output and "Authentication required" not in s.output),
    "mongodb-info": _simple(Rule("MongoDB without authentication", 9.8, "CWE-306",
                                 remediation="Enable authorization (security.authorization: enabled)."),
                            lambda s: "version" in s.output.lower() and "unauthorized" not in s.output.lower()
                            and "requires authentication" not in s.output.lower()),
    "memcached-info": _simple(Rule("Memcached exposed without authentication", 7.5, "CWE-306",
                                   remediation="Bind memcached to localhost, disable UDP, use SASL."),
                              lambda s: "Process ID" in s.output or "Uptime" in s.output),
    "telnet-encryption": _simple(Rule("Telnet without encryption", 6.5, "CWE-319",
                                      remediation="Replace Telnet with SSH."),
                                 lambda s: "does not support encryption" in s.output),
    "mysql-info": lambda s, now: [],                    # versions only: the CVE matcher uses them
}


def findings_from(hosts: list[nmap_xml.NmapHost], *, now: float | None = None) -> list[RawFinding]:
    now = time.time() if now is None else now
    out: list[RawFinding] = []
    for h in hosts:
        scripts = [(p.port, p.protocol, s) for p in h.ports for s in p.scripts]
        scripts += [(None, "tcp", s) for s in h.scripts]
        for port, proto, script in scripts:
            rule_fn = RULES.get(script.id)
            if rule_fn is None:
                continue
            for rule, proof in rule_fn(script, now):
                out.append(RawFinding(
                    scanner="nse", rule_id=f"nse:{script.id}:{rule.title.lower().replace(' ', '-')}",
                    title=rule.title, address=h.address, port=port, protocol=proto,
                    severity=_word(rule.cvss), cvss=rule.cvss, cve=list(rule.cve), cwe=rule.cwe,
                    remediation=rule.remediation, confidence=0.9,
                    description=f"nmap script {script.id}: {proof}"[:1000],
                    data={"script": script.id, "output": script.output[:3000]}))
    return out


def _word(cvss: float) -> str:
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


@register
class NseAdapter(ScannerAdapter):
    """Curated safe NSE scripts against known open ports.
    options: ports (list[int]) — the open TCP ports from Stage 3."""
    name, binary, timeout_key = "nse", "nmap", "nmap"
    capabilities = frozenset({"vuln_scan"})

    def build_argv(self, job, governor):
        ports = job.options.get("ports") or []
        spec = ["-p", ",".join(str(p) for p in sorted(set(ports)))] if ports else ["--top-ports", "100"]
        scripts = [x for x in (job.options.get("scripts") or SCRIPTS) if x in SCRIPTS]   # only curated ones
        return ["-Pn", "-sT", "-sV", "--version-light", *spec, "--script", ",".join(scripts),
                "--script-timeout", "60s", *governor.scanner_flags("nmap"), "-oX", "-", *job.targets]

    def parse(self, res, job):
        try:
            hosts = nmap_xml.parse(res.stdout)
        except ValueError as e:
            return AdapterResult.failed(self.name, str(e), command=res)
        return AdapterResult(self.name, findings=findings_from(hosts))
