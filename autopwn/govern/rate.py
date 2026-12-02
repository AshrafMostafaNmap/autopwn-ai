"""Rate governor: how hard AutoPwn may push a target.

The doctor's rule B1 asks for configurable rate limits on every scanning
activity. One governor per session enforces the active noise profile:

* HTTP requests: a token bucket per host (requests/second + burst), with
  random jitter on every wait.
* Port probes made by AutoPwn itself (the connect scan): a separate, faster
  bucket per host.
* Back-off: a 429 or 503 from a host pauses that host. The pause is taken
  from `Retry-After` (seconds or an HTTP date, capped), or else doubles on
  each strike (2 s, 4 s, … 60 s). A normal response clears the strikes.
* External scanners (nuclei, katana, ffuf, httpx, naabu, nmap) cannot share
  the bucket, so they get the profile's rate and concurrency as their own
  command-line flags.

Waiting happens in an httpx *request hook*, before the request is timed, so
the governor never inflates `response.elapsed` (time-based verification
relies on it).
"""
from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from email.utils import parsedate_to_datetime

BACKOFF_STATUSES = frozenset({429, 503})
MAX_RETRY_AFTER = 300.0          # never honour a Retry-After longer than 5 minutes
MAX_BACKOFF = 60.0               # cap for the doubling back-off without a header


@dataclass(frozen=True)
class RateProfile:
    name: str
    rps: float                   # HTTP requests per second, per host
    burst: int                   # requests allowed back-to-back before waiting
    concurrency: int             # parallel requests a scanner may keep in flight
    port_rate: int               # port probes per second (connect scan, naabu, nmap --max-rate)
    nmap_timing: str             # nmap timing template
    jitter: float = 0.2          # each wait is stretched by up to this fraction

    @property
    def scanner_rps(self) -> int:
        return max(1, int(self.rps))


PROFILES: dict[str, RateProfile] = {
    "quiet": RateProfile("quiet", rps=2, burst=4, concurrency=1, port_rate=50, nmap_timing="-T2"),
    "balanced": RateProfile("balanced", rps=5, burst=10, concurrency=2, port_rate=200, nmap_timing="-T3"),
    "aggressive": RateProfile("aggressive", rps=20, burst=40, concurrency=4, port_rate=1000, nmap_timing="-T4"),
}
DEFAULT_PROFILE = "balanced"


def profile_named(name: str | None, *, rps_override: float = 0.0) -> RateProfile:
    """The named profile (ValueError for an unknown name), with an optional
    requests-per-second override from the run profile's `rate_limit_rps`."""
    key = (name or DEFAULT_PROFILE).strip().lower()
    if key not in PROFILES:
        raise ValueError(f"unknown rate profile '{name}' (choose: {', '.join(PROFILES)})")
    prof = PROFILES[key]
    if rps_override and rps_override > 0:
        prof = replace(prof, rps=float(rps_override), burst=max(1, int(rps_override * 2)))
    return prof


def retry_after_seconds(value: str | None, *, now: float | None = None) -> float | None:
    """Parse a Retry-After header: delta-seconds or an HTTP date. None if absent
    or unparseable."""
    if not value:
        return None
    v = value.strip()
    if v.isdigit():
        return float(v)
    try:
        when = parsedate_to_datetime(v)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


@dataclass
class _Bucket:
    tokens: float
    stamp: float
    blocked_until: float = 0.0
    strikes: int = 0


class RateGovernor:
    """Thread-safe per-host pacing for one session (or one lab, later)."""

    def __init__(self, profile: RateProfile | None = None, *,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep,
                 rng: Callable[[], float] = random.random,
                 on_event: Callable[..., None] | None = None):
        self.profile = profile or PROFILES[DEFAULT_PROFILE]
        self._clock, self._sleep, self._rng = clock, sleep, rng
        self._on_event = on_event
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], _Bucket] = {}

    # ── profile ────────────────────────────────────────────────────────────
    def set_profile(self, profile: RateProfile) -> None:
        with self._lock:
            self.profile = profile
            self._buckets.clear()          # start the new pace from a full burst

    def _limits(self, kind: str) -> tuple[float, int]:
        if kind == "port":
            return float(self.profile.port_rate), max(1, self.profile.port_rate)
        return float(self.profile.rps), max(1, self.profile.burst)

    # ── pacing ─────────────────────────────────────────────────────────────
    def wait(self, host: str, *, kind: str = "http") -> float:
        """Block until one more request to `host` is allowed. Returns the
        seconds actually slept (0 when the burst still had room)."""
        host = (host or "").lower()
        if not host:
            return 0.0
        rate, burst = self._limits(kind)
        with self._lock:
            now = self._clock()
            key = (kind, host)
            b = self._buckets.get(key)
            if b is None:
                b = self._buckets[key] = _Bucket(tokens=float(burst), stamp=now)
            b.tokens = min(float(burst), b.tokens + (now - b.stamp) * rate)
            b.stamp = now
            b.tokens -= 1.0                                  # reserve this request's slot
            delay = (-b.tokens / rate) if b.tokens < 0 else 0.0
            # a back-off applies to every kind of request to that host
            blocked = self._buckets.get(("http", host))
            if blocked is not None:
                delay = max(delay, blocked.blocked_until - now)
        if delay <= 0:
            return 0.0
        delay *= 1.0 + self.profile.jitter * self._rng()
        self._sleep(delay)
        return delay

    def observe(self, host: str, status: int, headers=None) -> float:
        """Record a response. A 429/503 pauses the host; returns the pause set
        (0 when the response was fine)."""
        host = (host or "").lower()
        if not host:
            return 0.0
        with self._lock:
            now = self._clock()
            b = self._buckets.get(("http", host))
            if b is None:
                b = self._buckets[("http", host)] = _Bucket(tokens=float(self.profile.burst), stamp=now)
            if status not in BACKOFF_STATUSES:
                if status < 500:
                    b.strikes = 0
                return 0.0
            b.strikes += 1
            header = None
            if headers is not None:
                header = headers.get("retry-after") or headers.get("Retry-After")
            pause = retry_after_seconds(header)
            pause = min(MAX_RETRY_AFTER, pause) if pause is not None else min(MAX_BACKOFF, 2.0 ** b.strikes)
            b.blocked_until = max(b.blocked_until, now + pause)
        if self._on_event is not None:
            self._on_event("rate.backoff", host=host, status=status, seconds=round(pause, 1),
                           strikes=b.strikes, retry_after=bool(header))
        return pause

    # ── integrations ───────────────────────────────────────────────────────
    def httpx_hooks(self) -> dict[str, list]:
        """Event hooks for an httpx.Client: pace before, observe after."""
        def before(request) -> None:
            self.wait(request.url.host or "")

        def after(response) -> None:
            self.observe(response.request.url.host or "", response.status_code, response.headers)

        return {"request": [before], "response": [after]}

    def scanner_flags(self, tool: str) -> list[str]:
        """Rate/concurrency flags for an external scanner under this profile."""
        p = self.profile
        rps, conc = str(p.scanner_rps), str(p.concurrency)
        if tool == "nuclei":
            return ["-rl", rps, "-c", str(max(2, p.concurrency * 3))]
        if tool == "katana":
            return ["-rl", rps, "-c", conc]
        if tool == "httpx":
            return ["-rate-limit", rps, "-threads", conc]
        if tool == "ffuf":
            return ["-rate", rps, "-t", conc]
        if tool == "naabu":
            return ["-rate", str(p.port_rate)]
        if tool == "nmap":
            return [p.nmap_timing, "--max-rate", str(p.port_rate)]
        return []

    def describe(self) -> dict:
        p = self.profile
        return {"profile": p.name, "rps_per_host": p.rps, "burst": p.burst,
                "concurrency": p.concurrency, "port_rate": p.port_rate, "nmap": p.nmap_timing}


def governed_client(governor: RateGovernor | None, **kwargs):
    """An httpx.Client that the governor paces (a plain client when None)."""
    import httpx
    if governor is not None:
        hooks = governor.httpx_hooks()
        extra = kwargs.pop("event_hooks", {}) or {}
        for k, v in extra.items():
            hooks.setdefault(k, []).extend(v)
        kwargs["event_hooks"] = hooks
    return httpx.Client(**kwargs)
