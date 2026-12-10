"""Accounts (T6.3): argon2id, PIN rules, roster, one-time PINs."""
from __future__ import annotations

import pytest

from autopwn.cli import main
from autopwn.db import Database
from autopwn.server.accounts import AccountError, Accounts
from autopwn.server.security import hash_secret, one_time_pin, pin_problem, verify_secret


@pytest.fixture
def acc(tmp_path):
    return Accounts(Database.open(tmp_path / "s.db"))


@pytest.mark.parametrize("pin,ok", [
    ("123456", False), ("111111", False), ("000000", False), ("654321", False), ("234567", False),
    ("987654", False), ("121212", False), ("123123", False), ("112112", False), ("12345", False),
    ("12a456", False), ("１２３４５６", False), ("1212121", False), ("112211", False),
    ("483920", True), ("90817265", True), ("520741", True),
])
def test_pin_rules(pin, ok):
    assert (pin_problem(pin) == "") is ok, pin_problem(pin)


def test_hashes_are_argon2id_and_one_time_pins_are_valid():
    h = hash_secret("483920")
    assert h.startswith("$argon2id$") and verify_secret(h, "483920") and not verify_secret(h, "483921")
    assert not verify_secret("", "x") and not verify_secret("garbage", "x")
    assert all(not pin_problem(one_time_pin()) for _ in range(50))


def test_supervisor_and_student_credentials(acc):
    sup = acc.create("Dr.Sara", "supervisor", password="correct horse battery")
    assert sup.username == "dr.sara"
    with pytest.raises(AccountError, match="12 characters"):
        acc.create("weak", "supervisor", password="short")
    with pytest.raises(AccountError, match="common"):
        acc.create("ali", "student", pin="123456")
    with pytest.raises(AccountError, match="already exists"):
        acc.create("DR.SARA", "supervisor", password="another long password")
    with pytest.raises(AccountError, match="invalid username"):
        acc.create("a b", "student", pin="483920")
    stu = acc.create("ali", "student", pin="483920")
    assert acc.check("ali", "483920", kind="pin").id == stu.id
    assert acc.check("ali", "483921", kind="pin") is None
    assert acc.check("ali", "483920", kind="password") is None              # a PIN is not a password
    assert acc.check("dr.sara", "correct horse battery", kind="password").role == "supervisor"
    assert acc.check("nobody", "483920", kind="pin") is None
    acc.set_active(stu.id, False)
    assert acc.check("ali", "483920", kind="pin") is None


def test_roster_one_time_pins_and_changes(acc):
    rows = acc.import_roster("username,name\nali,Ali Hassan\nmona,Mona Adel\n\nbad name,X\nali,dup\n")
    good = [r for r in rows if "one_time_pin" in r]
    assert [r["username"] for r in good] == ["ali", "mona"] and len(rows) == 4
    ali = acc.by_username("ali")
    assert ali.must_change and ali.display_name == "Ali Hassan"
    pin = good[0]["one_time_pin"]
    with pytest.raises(AccountError, match="different"):
        acc.set_pin(ali.id, pin, old_pin=pin)
    with pytest.raises(AccountError, match="current PIN is wrong"):
        acc.set_pin(ali.id, "520741", old_pin="000001")
    acc.set_pin(ali.id, "520741", old_pin=pin)
    assert not acc.by_username("ali").must_change and acc.check("ali", "520741", kind="pin")
    new = acc.reset_pin(ali.id)
    assert acc.by_username("ali").must_change and acc.check("ali", new, kind="pin")


def test_cli_init_roster_reset(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AUTOPWN_SERVER_ADMIN_PASSWORD", "a long admin password")
    d = str(tmp_path / "srv")
    with pytest.raises(SystemExit) as e:
        main(["server", "init", "--username", "doctor", "--dir", d])
    assert e.value.code in (0, None) and "admin doctor created" in capsys.readouterr().out
    roster = tmp_path / "r.csv"
    roster.write_text("username,name\nali,Ali\n")
    with pytest.raises(SystemExit):
        main(["server", "roster", "--file", str(roster), "--dir", d])
    assert "one-time PIN" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["server", "reset-pin", "--username", "ali", "--dir", d])
    with pytest.raises(SystemExit):
        main(["server", "users", "--dir", d])
    out = capsys.readouterr().out
    assert "doctor" in out and "one-time-PIN" in out
    # the admin forgot the password: a one-time one from the server itself
    with pytest.raises(SystemExit) as e:
        main(["server", "reset-password", "--username", "doctor", "--dir", d])
    out = capsys.readouterr().out
    assert e.value.code in (0, None) and "doctor (admin): new one-time password" in out
    with pytest.raises(SystemExit) as e:
        main(["server", "reset-password", "--username", "ali", "--dir", d])      # students have PINs
    assert e.value.code == 2 and "use reset-pin" in capsys.readouterr().out
