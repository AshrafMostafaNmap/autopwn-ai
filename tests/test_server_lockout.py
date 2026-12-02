"""Lockout and login rate limit (T6.5)."""
from __future__ import annotations

import fakeredis
import pytest

from autopwn.db import Database
from autopwn.server.alerts import Alerts
from autopwn.server.lockout import LockedOut, LoginGuard, RateLimited, RateLimiter


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def guard(tmp_path):
    clock = Clock()
    db = Database.open(tmp_path / "s.db")
    return LoginGuard(db, Alerts(db), clock=clock), clock


def test_five_failures_lock_for_fifteen_minutes_and_alert(guard):
    g, clock = guard
    assert [g.failure("Ali", "lab-x1", ip="10.0.0.9") for _ in range(4)] == [4, 3, 2, 1]
    g.check("ali", "LAB-X1")                                   # 4 failures: still allowed
    g.failure("ali", "LAB-X1", ip="10.0.0.9")
    with pytest.raises(LockedOut, match="15 more minute"):
        g.check("ali", "LAB-X1")
    g.check("ali", "LAB-OTHER")                                # per lab
    (alert,) = g.alerts.list()
    assert alert["kind"] == "login.locked" and alert["lab_id"] == "LAB-X1" and "10.0.0.9" in alert["message"]
    clock.t += 15 * 60 + 1
    g.check("ali", "LAB-X1")                                   # expired
    assert g.failure("ali", "LAB-X1") == 4                     # counting starts again


def test_success_resets_and_old_failures_expire(guard):
    g, clock = guard
    for _ in range(4):
        g.failure("ali", "L")
    g.success("ali", "L")
    assert g.failure("ali", "L") == 4
    clock.t += 16 * 60                                         # outside the window: not cumulative
    assert g.failure("ali", "L") == 4


def test_unknown_usernames_lock_the_same_way(guard):
    g, _ = guard
    for _ in range(5):
        g.failure("ghost", "L")
    with pytest.raises(LockedOut):
        g.check("ghost", "L")
    assert g.unlock("ghost", "L")
    g.check("ghost", "L")


@pytest.mark.parametrize("use_redis", [False, True])
def test_rate_limit_per_ip(use_redis):
    clock = Clock()
    rl = RateLimiter(3, redis=fakeredis.FakeRedis() if use_redis else None, clock=clock)
    for _ in range(3):
        rl.hit("10.0.0.9")
    with pytest.raises(RateLimited) as e:
        rl.hit("10.0.0.9")
    assert 1 <= e.value.retry_after <= 61
    rl.hit("10.0.0.10")                                        # other clients unaffected
    clock.t += 121
    rl.hit("10.0.0.9")
