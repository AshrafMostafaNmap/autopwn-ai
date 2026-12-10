"""Rate governor: how hard and how long AutoPwn may push a target.

The doctor's rule B1 asks for configurable timeouts and rate limits on every
scanning activity. One governor per session holds both.

Rate — the active noise profile:

* HTTP requests: a token bucket per host (requests/second + burst), with
  random jitter on every wait.
* Port probes made by AutoPwn itself (the connect scan): a separate, faster
  bucket per host.
* Back-off: a 429 or 503 from a host pauses that host. The pause is taken
  from `Retry-After` (seconds or an HTTP date, capped), or else doubles on
  each strike (2 s, 4 s, … 60 s). A normal response clears the strikes.
* External scanners (nuclei, katana, ffuf, httpx, naabu, nmap) cannot share
  the bucket, so they get the profile's rate and concurrency as their own
  command-line flags. Their rate flags are global to the process, so a scanner
  given several hosts at once (nuclei) gets the per-host rate times the hosts it
  works on in parallel (at most PARALLEL_HOSTS), and works host by host.

Waiting happens in an httpx *request hook*, before the request is timed, so
the governor never inflates `response.elapsed` (time-based verification
relies on it).

Time — every network operation and every external scanner run has a timeout
(DEFAULT_TIMEOUTS), overridable per run profile in config.toml
(`[profiles.<name>.timeouts]`), or on a team server by AUTOPWN_TIMEOUTS
(`nuclei=3600,openvas=10800`). The `quiet` profile paces scanners slowly, so
it stretches the default whole-scanner timeouts (not explicit overrides). A
scanner whose work grows with the job (nuclei) gets a timeout sized from it
(`sized_timeout`), between its default and SIZED_TIMEOUT_MAX.
"""
from __future__ import annotations

import math
import os
import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from email.utils import parsedate_to_datetime

BACKOFF_STATUSES = frozenset({429, 503})
MAX_RETRY_AFTER = 300.0          # never honour a Retry-After longer than 5 minutes
MAX_BACKOFF = 60.0               # cap for the doubling back-off without a header

# seconds; the first group bounds one network operation, the second one whole
# external-scanner run
DEFAULT_TIMEOUTS: dict[str, float] = {
    "http": 15.0, "socket": 8.0, "port_connect": 1.0, "browser_nav": 20.0,
    "httpx": 300.0, "subfinder": 240.0, "dnsx": 120.0, "gau": 240.0, "katana": 200.0,
    "ffuf": 180.0, "nuclei": 900.0, "naabu": 180.0, "nmap": 240.0, "openvas": 7200.0,
}
SCANNER_TIMEOUTS = frozenset({"httpx", "subfinder", "dnsx", "gau", "katana", "ffuf", "nuclei", "naabu", "nmap",
                              "openvas"})
MAX_TIMEOUT = 6 * 3600.0
SIZED_TIMEOUT_MAX = 2 * 3600.0   # ceiling of a job-sized scanner timeout (before the profile's factor)
PARALLEL_HOSTS = 10              # hosts a multi-host scanner works on at the same time
TIMEOUT_ENV = "AUTOPWN_TIMEOUTS"


def clean_timeouts(raw: dict | None) -> tuple[dict[str, float], list[str]]:
    """Keep the valid overrides from a config table: known names with a positive
    number of seconds (≤ 6 h). Returns (overrides, problems)."""
    out: dict[str, float] = {}
    problems: list[str] = []
    for name, value in (raw or {}).items():
        if name not in DEFAULT_TIMEOUTS:
            problems.append(f"unknown timeout '{name}'")
            continue
        try:
            seconds = float(value)
        except (TypeError, ValueError):
            problems.append(f"timeout '{name}' is not a number")
            continue
        if not 0 < seconds <= MAX_TIMEOUT:
            problems.append(f"timeout '{name}' must be between 0 and {int(MAX_TIMEOUT)} seconds")
            continue
        out[name] = seconds
    return out, problems


def env_timeouts(roe=None) -> dict[str, float]:
    """Timeout overrides for server scans: AUTOPWN_TIMEOUTS (`nuclei=3600,
    openvas=10800`), then the lab's rules of engagement when they carry a
    `timeouts` table. Invalid entries are dropped (see clean_timeouts)."""
    raw: dict = {}
    for part in os.environ.get(TIMEOUT_ENV, "").replace(";", ",").split(","):
        name, _, value = part.partition("=")
        if name.strip() and value.strip():
            raw[name.strip()] = value.strip()
    raw.update(getattr(roe, "timeouts", None) or {})
    return clean_timeouts(raw)[0]


@dataclass(frozen=True)
class RateProfile:
    name: str
    rps: float                   # HTTP requests per second, per host
    burst: int                   # requests allowed back-to-back before waiting
    concurrency: int             # parallel requests a scanner may keep in flight
    port_rate: int               # port probes per second (connect scan, naabu, nmap --max-rate)
    nmap_timing: str             # nmap timing template
    jitter: float = 0.2          # each wait is stretched by up to this fraction
    timeout_factor: float = 1.0  # stretches default whole-scanner timeouts

    @property
    def scanner_rps(self) -> int:
        return max(1, int(self.rps))


PROFILES: dict[str, RateProfile] = {
    "quiet": RateProfile("quiet", rps=2, burst=4, concurrency=1, port_rate=50, nmap_timing="-T2",
                         timeout_factor=2.0),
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
                 on_event: Callable[..., None] | None = None,
                 timeouts: dict[str, float] | None = None):
        self.profile = profile or PROFILES[DEFAULT_PROFILE]
        self._timeout_overrides, _ = clean_timeouts(timeouts)
        self._clock, self._sleep, self._rng = clock, sleep, rng
        self._on_event = on_event
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], _Bucket] = {}

    # ── profile ────────────────────────────────────────────────────────────
    def set_timeouts(self, overrides: dict[str, float]) -> None:
        """Add timeout overrides (e.g. the server's AUTOPWN_TIMEOUTS); invalid entries are dropped."""
        clean, _ = clean_timeouts(overrides)
        with self._lock:
            self._timeout_overrides.update(clean)

    def set_profile(self, profile: RateProfile) -> None:
        with self._lock:
            self.profile = profile
            self._buckets.clear()          # start the new pace from a full burst

    def timeout(self, name: str) -> float:
        """Seconds allowed for one `name` operation (see DEFAULT_TIMEOUTS)."""
        if name in self._timeout_overrides:
            return self._timeout_overrides[name]
        base = DEFAULT_TIMEOUTS[name]
        return base * self.profile.timeout_factor if name in SCANNER_TIMEOUTS else base

    def sized_timeout(self, name: str, *, hosts: int, requests_per_host: float) -> float:
        """Seconds for a scanner run whose length grows with the job: the
        requests it will send at this profile's per-host rate, hosts worked on
        PARALLEL_HOSTS at a time, with 50% headroom. Never below the default
        timeout nor above SIZED_TIMEOUT_MAX (both stretched by the profile);
        an explicit override always wins."""
        if name in self._timeout_overrides:
            return self._timeout_overrides[name]
        floor = self.timeout(name)
        ceiling = max(floor, SIZED_TIMEOUT_MAX * self.profile.timeout_factor)
        n = max(1, int(hosts))
        waves = math.ceil(n / min(n, PARALLEL_HOSTS))
        needed = waves * max(0.0, requests_per_host) / max(0.1, self.profile.rps) * 1.5 + 120
        return float(round(min(ceiling, max(floor, needed))))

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

    def scanner_flags(self, tool: str, *, hosts: int = 1) -> list[str]:
        """Rate/concurrency flags for an external scanner under this profile.
        `hosts`: how many hosts the run covers (nuclei works on up to
        PARALLEL_HOSTS of them at once, each at the per-host rate)."""
        p = self.profile
        rps, conc = str(p.scanner_rps), str(p.concurrency)
        if tool == "nuclei":
            parallel = max(1, min(int(hosts or 1), PARALLEL_HOSTS))
            return ["-rl", str(p.scanner_rps * parallel), "-bs", str(parallel),
                    "-c", str(max(2, p.concurrency * 3))]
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
                "concurrency": p.concurrency, "port_rate": p.port_rate, "nmap": p.nmap_timing,
                "timeouts": {k: self.timeout(k) for k in DEFAULT_TIMEOUTS}}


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
