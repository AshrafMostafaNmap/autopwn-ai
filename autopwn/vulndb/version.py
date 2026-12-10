"""Comparing software versions the way vendors write them.

"5.5.62" < "5.5.100", "8.9" < "8.9p1" (a patch level is later), "2.0rc1" <
"2.0" (a release candidate is earlier), "1.0" == "1.0.0". Versions are split
into numbers and letter runs; known pre-release words sort before the release,
other letters (p1, a, b as patch suffixes after a number run) after it.
"""
from __future__ import annotations

import functools
import re

_TOKEN = re.compile(r"\d+|[a-z]+")
PRE_RELEASE = {"dev": -4, "alpha": -3, "beta": -2, "pre": -1, "preview": -1, "rc": -1}


def tokens(version: str) -> list[int | str]:
    v = (version or "").strip().lower().split()[0] if (version or "").strip() else ""
    return [int(t) if t.isdigit() else t for t in _TOKEN.findall(v)]


def _cmp_token(a: int | str | None, b: int | str | None) -> int:
    if a == b:
        return 0
    if a is None:                         # b is extra: later, unless it is a pre-release marker
        return 1 if isinstance(b, str) and b in PRE_RELEASE else (0 if b == 0 else -1)
    if b is None:
        return -_cmp_token(b, a)
    if isinstance(a, int) and isinstance(b, int):
        return (a > b) - (a < b)
    if isinstance(a, str) and isinstance(b, str):
        ra, rb = PRE_RELEASE.get(a), PRE_RELEASE.get(b)
        if ra is not None or rb is not None:
            return ((ra if ra is not None else 0) > (rb if rb is not None else 0)) - \
                   ((ra if ra is not None else 0) < (rb if rb is not None else 0))
        return (a > b) - (a < b)
    # number vs letters: a pre-release word is earlier than any number, a suffix later
    if isinstance(a, str):
        return -1 if a in PRE_RELEASE else 1
    return 1 if b in PRE_RELEASE else -1


def compare(a: str, b: str) -> int:
    """-1, 0 or 1."""
    ta, tb = tokens(a), tokens(b)
    for i in range(max(len(ta), len(tb))):
        c = _cmp_token(ta[i] if i < len(ta) else None, tb[i] if i < len(tb) else None)
        if c:
            return c
    return 0


key = functools.cmp_to_key(compare)


def in_range(v: str, *, start_incl: str = "", start_excl: str = "", end_incl: str = "", end_excl: str = "") -> bool:
    if start_incl and compare(v, start_incl) < 0:
        return False
    if start_excl and compare(v, start_excl) <= 0:
        return False
    if end_incl and compare(v, end_incl) > 0:
        return False
    return not (end_excl and compare(v, end_excl) >= 0)
