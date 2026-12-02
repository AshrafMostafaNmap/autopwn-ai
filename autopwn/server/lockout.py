"""Login lockout and rate limiting (T6.5).

- 5 wrong attempts (within the lock window) for one username in one lab →
  that username is locked out of that lab for 15 minutes and the supervisor
  gets an alert. Counted per username *string*, so a lock reveals nothing
  about whether the account exists. Supervisor sign-in uses lab "".
- A success clears the counter.
- Login endpoints are rate-limited per client IP (sliding minute), in
  Redis when the server has one, else in process.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from ..db import Database
from ..db.tables import LockoutRow
from .alerts import Alerts


class LockedOut(PermissionError):
    def __init__(self, until: float, now: float | None = None):
        self.until = until
        mins = max(1, round((until - (time.time() if now is None else now)) / 60))
        super().__init__(f"too many wrong attempts: locked for about {mins} more minute(s)")


class RateLimited(PermissionError):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after
        super().__init__(f"too many login attempts from this address; retry in {retry_after} s")


class LoginGuard:
    def __init__(self, db: Database, alerts: Alerts, *, attempts: int = 5, minutes: int = 15,
                 clock=time.time):
        self.db, self.alerts, self.attempts, self.window, self.clock = db, alerts, attempts, minutes * 60, clock

    def _key(self, username: str, lab_id: str) -> tuple[str, str]:
        return (username or "").strip().lower()[:64], (lab_id or "").strip().upper()[:32]

    def check(self, username: str, lab_id: str) -> None:
        with self.db.session() as s:
            row = s.get(LockoutRow, self._key(username, lab_id))
            if row is not None and row.locked_until > self.clock():
                raise LockedOut(row.locked_until, self.clock())

    def failure(self, username: str, lab_id: str, *, ip: str = "") -> int:
        """Record a wrong attempt; returns attempts left before the lock."""
        now = self.clock()
        key = self._key(username, lab_id)
        with self.db.session() as s:
            row = s.get(LockoutRow, key)
            if row is None:
                row = LockoutRow(username=key[0], lab_id=key[1], failures=0, first_failure=now, locked_until=0.0)
                s.add(row)
            if now - (row.first_failure or now) > self.window or row.locked_until and row.locked_until <= now:
                row.failures, row.first_failure, row.locked_until = 0, now, 0.0
            row.failures += 1
            locked = row.failures >= self.attempts
            if locked:
                row.locked_until = now + self.window
            left = max(0, self.attempts - row.failures)
        if locked:
            where = f"lab {key[1]}" if key[1] else "supervisor sign-in"
            self.alerts.raise_("login.locked", f"{key[0]} locked out of {where} after {self.attempts} wrong "
                               f"attempts (last from {ip or 'unknown address'})", lab_id=key[1] or None,
                               username=key[0], ip=ip, until=now + self.window)
        return left

    def success(self, username: str, lab_id: str) -> None:
        with self.db.session() as s:
            if (row := s.get(LockoutRow, self._key(username, lab_id))) is not None:
                s.delete(row)

    def unlock(self, username: str, lab_id: str) -> bool:
        with self.db.session() as s:
            row = s.get(LockoutRow, self._key(username, lab_id))
            if row is None:
                return False
            s.delete(row)
            return True


class RateLimiter:
    """At most `per_minute` hits per key in any 60 s."""

    def __init__(self, per_minute: int, *, redis=None, clock=time.time):
        self.per_minute, self.redis, self.clock = per_minute, redis, clock
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> None:
        now = self.clock()
        if self.redis is not None:
            bucket = f"autopwn:rl:{key}:{int(now // 60)}"
            n = self.redis.incr(bucket)
            if n == 1:
                self.redis.expire(bucket, 120)
            prev = int(self.redis.get(f"autopwn:rl:{key}:{int(now // 60) - 1}") or 0)
            weight = 1 - (now % 60) / 60                 # sliding-window approximation
            if n + prev * weight > self.per_minute:
                raise RateLimited(int(60 - now % 60) + 1)
            return
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] >= 60:
                q.popleft()
            if len(q) >= self.per_minute:
                raise RateLimited(int(60 - (now - q[0])) + 1)
            q.append(now)
