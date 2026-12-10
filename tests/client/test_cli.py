"""The student CLI (T7.5): `autopwnai login` and `autopwnai run --lab`; the
PIN is always asked for, never an argument."""
from __future__ import annotations

import pytest

from autopwn import cli
from autopwn.client import cli as team
from tests.conftest import ScriptedLLM, say
from tests.server.test_llm import _gateway
from tests.server.test_workspace import MODEL, Live


@pytest.fixture
def live(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_HOME", str(tmp_path / "home"))          # pins and downloads stay in tmp
    lv = Live(tmp_path)
    yield lv
    lv.stop()


def _script(monkeypatch, *, secrets, answers=()):
    secrets, answers, asked = list(secrets), list(answers), []
    monkeypatch.setattr(team.getpass, "getpass", lambda prompt="": asked.append(prompt) or secrets.pop(0))
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or answers.pop(0))
    return asked


def _main(argv):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    return e.value.code


def test_run_in_a_lab_from_the_terminal(live, monkeypatch, capsys):
    _gateway(live.srv, models=(MODEL,), student=1_000_000)
    live.srv.ctx.llm._provider_factory = lambda m: ScriptedLLM([say("the FTP box allows anonymous logins")])
    asked = _script(monkeypatch, secrets=["520741"], answers=["yes"])        # first use: confirm the fingerprint
    code = _main(["run", "--lab", live.lab["id"], "--server", f"127.0.0.1:{live.port}", "--username", "ali",
                  "check the ftp box"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert live.fp.replace(":", "")[:16] in out.replace(":", "") and "the FTP box allows anonymous logins" in out
    assert "Week 3" in out and "172.30.66.0/24" in out
    assert asked == ["Does it match? Type yes to connect: ", "PIN: "]
    assert len(live.srv.ctx.sessions.active(lab_id=live.lab["id"])) == 1        # only the setup's: signed out
    # second time: the certificate is pinned, so only the PIN is asked
    asked = _script(monkeypatch, secrets=["520741"])
    assert _main(["run", "--lab", live.lab["id"], "--server", f"127.0.0.1:{live.port}", "--username", "ali",
                  "again"]) == 0
    assert asked == ["PIN: "]


def test_secrets_are_never_arguments_and_lab_rules_are_not_overridden(capsys):
    for flag in ("--pin", "--password"):
        with pytest.raises(SystemExit) as e:
            cli.build_parser().parse_args(["run", "--lab", "LAB-1", flag, "123456", "goal"])
        assert e.value.code == 2
    # the lab sets the scope, rate and rules, and the server records who you are
    for solo in (["--target", "10.0.0.1"], ["--authorize"], ["--rate", "quiet"], ["--profile", "safe"],
                 ["--fallback", "x/y"], ["--operator", "bob"], ["--no-llm"], ["--domain", "web"]):
        with pytest.raises(SystemExit) as e:
            cli.build_parser().parse_args(["run", "--lab", "LAB-1", *solo, "goal"])
        assert e.value.code == 2
    with pytest.raises(SystemExit) as e:                                       # there is no run outside a lab
        cli.build_parser().parse_args(["run", "goal"])
    assert e.value.code == 2


def test_wrong_pin_three_times_and_a_one_time_pin(live, monkeypatch, capsys):
    _script(monkeypatch, secrets=["000001", "000002", "000003"], answers=["yes"])
    assert _main(["run", "--lab", live.lab["id"], "--server", f"127.0.0.1:{live.port}", "--username", "ali",
                  "x"]) == 1
    assert capsys.readouterr().out.count("attempt(s) left") >= 2
    # a new student with a one-time PIN must choose their own first
    otp = live.srv.call("POST", "/api/users", live.sup, json={"username": "sara"}).json()["one_time_pin"]
    live.srv.call("POST", f"/api/labs/{live.lab['id']}/members", live.sup, json={"username": "sara"})
    api = team.pinned_api(f"127.0.0.1:{live.port}", cli.console, ask=lambda p: "yes")
    asked = _script(monkeypatch, secrets=[otp, "731946", "731949", "731946", "731946"])
    team.open_lab(api, cli.console, lab_id=None, username="sara")             # one lab: chosen for her
    assert api.lab["id"] == live.lab["id"] and not api.must_change_pin
    assert asked == ["PIN: ", "New PIN: ", "Again: ", "New PIN: ", "Again: "]
    assert live.srv.ctx.accounts.check("sara", "731946", kind="pin") is not None


def test_choosing_a_server(monkeypatch):
    from autopwn.client.connect import ServerChoice
    two = [ServerChoice("Lab A", "10.0.0.5:8443"), ServerChoice("Lab B", "10.0.0.6:8443")]
    assert team.choose_server(None, cli.console, ask=lambda p: "2", discover=lambda t: two) == ("10.0.0.6:8443",
                                                                                               "Lab B")
    assert team.choose_server(None, cli.console, discover=lambda t: two[:1]) == ("10.0.0.5:8443", "Lab A")
    assert team.choose_server(None, cli.console, ask=lambda p: "lab.local", discover=lambda t: []) == \
        ("lab.local", "")
    with pytest.raises(team.SignInError):
        team.choose_server(None, cli.console, ask=lambda p: "9", discover=lambda t: two)
