"""Team-only: the student client is thin. It never imports the engine's
dependencies, has no solo commands, and with no arguments opens the login."""
from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from autopwn import cli

ROOT = Path(__file__).resolve().parents[2]
HEAVY = ("litellm", "sqlalchemy", "jsonschema", "mcp", "playwright", "jinja2", "alembic", "cryptography",
         "tenacity", "fastapi", "celery", "psycopg")

# A fresh interpreter in which the server's packages can't be imported at all,
# as on a `pip install autopwn-ai` (client-only) machine.
BLOCK = textwrap.dedent(f"""
    import importlib.abc, sys
    HEAVY = {HEAVY!r}

    class Block(importlib.abc.MetaPathFinder):
        def find_spec(self, name, path, target=None):
            if name.split(".")[0] in HEAVY:
                raise ModuleNotFoundError(f"No module named {{name!r}}", name=name)
            return None

    sys.meta_path.insert(0, Block())
""")


def _run(code: str, home: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", BLOCK + textwrap.dedent(code)], cwd=ROOT, capture_output=True,
                          text=True, timeout=120, env={"PYTHONPATH": str(ROOT), "AUTOPWN_HOME": str(home),
                                                       "PATH": "/usr/bin:/bin"})


def test_the_client_entry_points_import_nothing_heavy(tmp_path):
    out = _run("""
        from autopwn import cli
        cli.build_parser().parse_args(["login"])
        cli.build_parser().parse_args(["run", "--lab", "LAB-1", "goal"])
        from autopwn.tui.app import AutoPwnApp, run_app
        from autopwn.tui.team import LockScreen, TeamLoginScreen
        from autopwn.client.remote import RemoteTransport
        from autopwn.client import cli as team
        from autopwn.service import EngineClient, ServiceError
        from autopwn.service.types import AgentResult, Finding, Message, ReadyState
        import websockets.sync.client
        AutoPwnApp(team={})
        loaded = sorted(m for m in sys.modules if m.split(".")[0] in HEAVY)
        engine = sorted(m for m in sys.modules if m.startswith(("autopwn.session.engine", "autopwn.agent",
                                                               "autopwn.llm", "autopwn.db", "autopwn.mcp")))
        print("LOADED", loaded, engine)
    """, tmp_path)
    assert out.returncode == 0, out.stderr
    assert "LOADED [] []" in out.stdout


@pytest.mark.parametrize("argv", [["eval"], ["server", "init", "--username", "x"]])
def test_server_commands_say_where_they_run_on_a_client_install(tmp_path, argv):
    out = _run(f"""
        from autopwn import cli
        try:
            cli.main({argv!r})
        except SystemExit as e:
            print("EXIT", e.code)
    """, tmp_path)
    assert "EXIT 2" in out.stdout, out.stdout + out.stderr
    assert "runs on the team server" in out.stdout and "[server]" in out.stdout


@pytest.mark.parametrize("argv", [["app"], ["tui"], ["setup"], ["doctor"], ["providers"], ["connect", "openai"],
                                  ["models"], ["mcp-serve"], ["export"], ["-c", "x.toml", "login"],
                                  ["run", "goal"]])
def test_solo_commands_are_gone(argv):
    with pytest.raises(SystemExit) as e:
        cli.build_parser().parse_args(argv)
    assert e.value.code == 2


def test_no_arguments_on_a_terminal_opens_the_team_login(monkeypatch):
    opened = []
    monkeypatch.setattr("autopwn.tui.app.run_app", lambda team=None: opened.append(team))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    with pytest.raises(SystemExit) as e:
        cli.main([])
    assert e.value.code == 0 and opened == [{}]


async def test_the_app_starts_at_the_login_screen(monkeypatch):
    from autopwn.client import connect
    from autopwn.tui.app import AutoPwnApp
    from autopwn.tui.team import TeamLoginScreen
    monkeypatch.setattr(connect, "discover", lambda timeout=2.0: [])
    app = AutoPwnApp(team={})
    async with app.run_test(size=(110, 40)) as pilot:
        await pilot.pause(0.2)
        assert isinstance(app.screen, TeamLoginScreen) and app.client is None and app.session is None


def test_the_client_dependencies_are_only_what_it_imports():
    import tomllib
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    base = {d.split(">")[0].split("[")[0].strip() for d in meta["dependencies"]}
    assert base == {"rich", "textual", "httpx", "websockets"}
    server = {d.split(">")[0].split("[")[0].strip() for d in meta["optional-dependencies"]["server"]}
    assert {"litellm", "sqlalchemy", "jsonschema", "mcp", "playwright", "jinja2", "cryptography"} <= server
