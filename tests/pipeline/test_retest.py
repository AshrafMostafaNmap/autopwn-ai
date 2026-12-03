"""Retest (T4.5): replay the stored check after a fix."""
from __future__ import annotations

from autopwn.core.findings import RemediationStatus, Status
from autopwn.models import RulesOfEngagement
from autopwn.pipeline import run_stage
from autopwn.pipeline.retest import FIXED, STILL, UNKNOWN, retest
from autopwn.pipeline.stages.validate import ValidateStage
from tests.pipeline.test_stage_validate import F, _ctx, ftp


def _validated(port):
    f = F("Anonymous FTP login allowed", ["nse:ftp-anon"], port)
    run_stage(ValidateStage(), [f], _ctx())
    assert f.status is Status.CONFIRMED
    return f


def test_fixed_then_reopened():
    f = _validated(ftp(True))
    f.validation["recipe"]["params"]["port"] = ftp(False)            # the defender disabled anonymous login
    (r,) = retest([f], _ctx())
    assert r.verdict == FIXED and f.status is Status.UNCONFIRMED and f.remediation_status is RemediationStatus.FIXED
    f.validation["recipe"]["params"]["port"] = ftp(True)             # …and it came back
    (r,) = retest([f], _ctx())
    assert r.verdict == STILL and f.status is Status.CONFIRMED and f.remediation_status is RemediationStatus.REOPENED
    assert [h["verdict"] for h in f.validation["retests"]] == [FIXED, STILL]


def test_cannot_confirm_and_guards():
    f = _validated(ftp(True))
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    f.validation["recipe"]["params"]["port"] = s.getsockname()[1]
    s.close()
    (r,) = retest([f], _ctx())
    assert r.verdict == UNKNOWN and f.status is Status.INCONCLUSIVE
    assert f.remediation_status is RemediationStatus.OPEN
    fresh = F("Anonymous FTP login allowed", ["nse:ftp-anon"], 21)
    assert retest([fresh], _ctx())[0].note == "no stored check: validate it first"
    g = _validated(ftp(True))
    strict = _ctx(roe=RulesOfEngagement(validation_needs_approval=True))
    assert retest([g], strict)[0].note == "awaiting approval"
    assert retest([g], strict, approve=lambda fi, r: "doctor")[0].verdict == STILL
    assert retest([g], _ctx(roe=RulesOfEngagement(allowed=["discovery"])))[0].verdict == UNKNOWN
