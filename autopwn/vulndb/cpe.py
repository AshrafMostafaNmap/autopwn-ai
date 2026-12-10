"""Parsing CPE names: nmap reports CPE 2.2 URIs (cpe:/a:mysql:mysql:5.5.62),
NVD uses CPE 2.3 formatted strings (cpe:2.3:a:oracle:mysql:5.5.62:*:…)."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote

ANY = {"*", "-", ""}

# nmap's vendor:product → the names NVD has used for the same product
ALIASES: dict[str, tuple[str, ...]] = {
    "mysql:mysql": ("mysql:mysql", "oracle:mysql"),
    "oracle:mysql": ("oracle:mysql", "mysql:mysql"),
    "igor_sysoev:nginx": ("igor_sysoev:nginx", "nginx:nginx", "f5:nginx"),
    "nginx:nginx": ("nginx:nginx", "f5:nginx", "igor_sysoev:nginx"),
    "f5:nginx": ("f5:nginx", "nginx:nginx", "igor_sysoev:nginx"),
    "microsoft:iis": ("microsoft:iis", "microsoft:internet_information_services"),
    "proftpd:proftpd": ("proftpd:proftpd", "proftpd_project:proftpd"),
    "beasts:vsftpd": ("beasts:vsftpd", "vsftpd_project:vsftpd"),
    "redis:redis": ("redis:redis", "redislabs:redis"),
    "apache:httpd": ("apache:http_server",),
}


@dataclass(frozen=True)
class Cpe:
    part: str                 # a (application) | o (OS) | h (hardware)
    vendor: str
    product: str
    version: str = ""
    update: str = ""

    @property
    def key(self) -> str:
        return f"{self.vendor}:{self.product}"

    @property
    def full_version(self) -> str:
        """Version with its update when that is part of it: 8.9 + p1 → 8.9p1."""
        v = "" if self.version in ANY else self.version
        u = "" if self.update in ANY else self.update
        return v + u if v and u else v

    def candidates(self) -> tuple[str, ...]:
        return ALIASES.get(self.key, (self.key,))


def parse(name: str) -> Cpe | None:
    n = (name or "").strip()
    if n.startswith("cpe:2.3:"):
        f = _split23(n[8:])
    elif n.startswith("cpe:/"):
        f = [unquote(x) for x in n[5:].split(":")]
    else:
        return None
    f += [""] * (5 - len(f))
    if not f[0] or not f[1] or not f[2]:
        return None
    return Cpe(f[0], f[1].lower(), f[2].lower(), f[3].replace("\\", ""), f[4].replace("\\", ""))


def _split23(rest: str) -> list[str]:
    """Split on ':' that is not escaped with a backslash."""
    out, cur, esc = [], "", False
    for ch in rest:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return out
