"""Labs (T6.4): IDs, scope + rules, membership, opening with username + PIN."""
from __future__ import annotations

import pytest

from autopwn.db import Database
from autopwn.server.accounts import Accounts
from autopwn.server.labs import ID_ALPHABET, LabAuthError, LabError, Labs, lab_summary

SCOPE = {"in_scope": ["172.30.66.0/24"], "out_of_scope": ["172.30.66.1"], "criticality": {"172.30.66.14": "high"},
         "exposure": "internal"}


@pytest.fixture
def labs(tmp_path):
    db = Database.open(tmp_path / "s.db")
    acc = Accounts(db)
    acc.create("ali", "student", pin="483920")
    acc.create("mona", "student", pin="520741")
    acc.create("doctor", "supervisor", password="a long admin password")
    return Labs(db, acc)


def test_create_with_scope_and_rules(labs):
    lab = labs.create("Network week 3", scope=SCOPE, created_by="doctor",
                      roe={"rate": "quiet", "windows": [{"days": [0, 1, 2], "start": "09:00", "end": "13:00",
                                                         "tz": "Africa/Cairo"}]})
    assert lab.id.startswith("LAB-") and len(lab.id) == 10 and set(lab.id[4:]) <= set(ID_ALPHABET)
    got = labs.get(lab.id.lower())
    assert got.scope.criticality["172.30.66.14"].value == "high" and got.roe.rate == "quiet"
    assert got.roe.windows[0].tz == "Africa/Cairo" and got.created_by == "doctor"
    assert lab_summary(got) == {"id": lab.id, "name": "Network week 3", "open": True}     # nothing sensitive


@pytest.mark.parametrize("scope,roe,why", [
    ({"in_scope": []}, {}, "at least one"),
    ({"in_scope": ["10.0.0.0/33"]}, {}, "invalid scope"),
    (SCOPE, {"rate": "ludicrous"}, "rate profile"),
    (SCOPE, {"windows": [{"start": "17:00", "end": "09:00"}]}, "time window"),
    (SCOPE, {"windows": [{"tz": "Mars/Base"}]}, "time zone"),
])
def test_invalid_labs_are_refused(labs, scope, roe, why):
    with pytest.raises(LabError, match=why):
        labs.create("x", scope=scope, roe=roe)


def test_members_and_opening(labs):
    lab = labs.create("L", scope=SCOPE)
    labs.add_member(lab.id, "ali", added_by="doctor")
    with pytest.raises(LabError, match="no student"):
        labs.add_member(lab.id, "doctor")                                     # supervisors are not members
    assert [m.user.username for m in labs.members(lab.id)] == ["ali"]
    assert [x.id for x in labs.labs_of(labs.accounts.by_username("ali").id)] == [lab.id]

    got_lab, user = labs.authenticate(lab.id, "ALI", "483920")
    assert got_lab.id == lab.id and user.username == "ali"
    for who, pin in (("ali", "000001"), ("mona", "520741"), ("ghost", "483920"), ("doctor", "483920")):
        with pytest.raises(LabAuthError, match="wrong username or PIN"):        # one message for all
            labs.authenticate(lab.id, who, pin)
    with pytest.raises(LabAuthError, match="no such lab"):
        labs.authenticate("LAB-NOPE22", "ali", "483920")
    labs.update(lab.id, open=False)
    with pytest.raises(LabAuthError, match="closed"):
        labs.authenticate(lab.id, "ali", "483920")
    assert labs.remove_member(lab.id, "ali") and labs.members(lab.id) == []


def test_update_merges_and_revalidates(labs):
    lab = labs.create("L", scope=SCOPE)
    lab = labs.update(lab.id, scope={"out_of_scope": ["172.30.66.1", "172.30.66.2"]}, roe={"rate": "aggressive"})
    assert lab.scope.in_scope == ["172.30.66.0/24"] and len(lab.scope.out_of_scope) == 2
    with pytest.raises(LabError):
        labs.update(lab.id, scope={"in_scope": ["not a host!"]})
    assert labs.get(lab.id).roe.rate == "aggressive"
