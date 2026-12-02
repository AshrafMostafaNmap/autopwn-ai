"""Defender actions for a listed indicator (TI.6): what the blue team deploys.

Firewall block rules (iptables and nftables), a DNS sinkhole entry (Unbound
and a BIND RPZ record) and a Suricata detection rule. These are suggestions
for the lab's defenders to review; nothing is applied automatically.
"""
from __future__ import annotations

import hashlib
import ipaddress
from urllib.parse import urlsplit

from .indicators import Kind, normalize

SID_BASE = 9_100_000            # local SID range for generated rules


def sid_for(value: str) -> int:
    return SID_BASE + int(hashlib.sha1(value.encode()).hexdigest(), 16) % 899_999


def _q(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;")


def actions(value: str, *, category: str = "known-bad", source: str = "threat intel",
            kind: Kind | None = None) -> dict:
    norm = normalize(value, kind)
    if norm is None:
        return {}
    kind, v = norm
    msg = _q(f"AutoPwn TI {category} {v} ({source})")
    sid = sid_for(f"{kind.value}:{v}")
    out: dict[str, list[str]] = {"firewall": [], "dns_sinkhole": [], "suricata": []}
    if kind in (Kind.IP, Kind.CIDR):
        net = ipaddress.ip_network(v, strict=False)
        fam, cmd = ("ip6", "ip6tables") if net.version == 6 else ("ip", "iptables")
        out["firewall"] += [f"{cmd} -I FORWARD -d {v} -j DROP", f"{cmd} -I OUTPUT -d {v} -j DROP",
                            f"nft add rule inet filter forward {fam} daddr {v} drop"]
        out["suricata"].append(f'alert ip $HOME_NET any -> {v} any (msg:"{msg}"; classtype:trojan-activity; '
                               f"sid:{sid}; rev:1;)")
    host = v if kind is Kind.DOMAIN else (urlsplit(v).hostname or "" if kind is Kind.URL else "")
    if host and normalize(host) and normalize(host)[0] is Kind.DOMAIN:
        out["dns_sinkhole"] += [f'local-zone: "{host}." always_nxdomain    # Unbound',
                                f"{host} CNAME .    ; BIND RPZ", f"*.{host} CNAME .    ; BIND RPZ"]
        out["suricata"].append(f'alert dns $HOME_NET any -> any any (msg:"{msg}"; dns.query; dotprefix; '
                               f'content:".{host}"; nocase; endswith; classtype:trojan-activity; sid:{sid}; rev:1;)')
        out["suricata"].append(f'alert tls $HOME_NET any -> any any (msg:"{msg} (SNI)"; tls.sni; dotprefix; '
                               f'content:".{host}"; nocase; endswith; classtype:trojan-activity; sid:{sid + 1}; rev:1;)')
    if kind is Kind.URL:
        u = urlsplit(v)
        out["suricata"].append(f'alert http $HOME_NET any -> any any (msg:"{msg} (URL)"; http.host; '
                               f'content:"{_q(u.hostname or "")}"; nocase; http.uri; content:"{_q(u.path or "/")}"; '
                               f"classtype:trojan-activity; sid:{sid + 2}; rev:1;)")
    if kind is Kind.JA3:
        out["suricata"].append(f'alert tls $HOME_NET any -> any any (msg:"{msg} (JA3)"; ja3.hash; content:"{v}"; '
                               f"classtype:trojan-activity; sid:{sid}; rev:1;)")
    if kind is Kind.CERT_SHA1:
        colon = ":".join(v[i:i + 2] for i in range(0, 40, 2))
        out["suricata"].append(f'alert tls any any -> $HOME_NET any (msg:"{msg} (certificate)"; '
                               f'tls.cert_fingerprint; content:"{colon}"; classtype:trojan-activity; sid:{sid}; rev:1;)')
    if kind is Kind.SHA256:
        out["suricata"].append(f"# file SHA-256 {v}: add it to a filesha256 list and use "
                               f'"filesha256:<list>;" in a fileinfo rule (sid {sid})')
    return {k: lst for k, lst in out.items() if lst}
