"""Where scanners run: recon.runner.WORKDIR is each binary's cwd and its tmp/
the TMPDIR, per workspace, never the server process's own directory; it
follows the agent's turn into the parallel tool pool."""
from __future__ import annotations

import os

import pytest

from autopwn.agent.loop import Agent
from autopwn.agent.tools import ToolRegistry, ToolResult
from autopwn.core.config import Config
from autopwn.llm.provider import LLMResponse, ToolCall, Usage
from autopwn.recon import runner
from tests.conftest import ScriptedLLM, call


@pytest.fixture
def where_am_i(tmp_path, monkeypatch):
    """An allowlisted name ("curl") backed by a script that prints its cwd and TMPDIR."""
    script = tmp_path / "bin" / "fake-curl"
    script.parent.mkdir()
    script.write_text('#!/bin/sh\necho "$(pwd -P)"\necho "${TMPDIR:-unset}"\n')
    script.chmod(0o755)
    monkeypatch.setattr(runner, "which", lambda b: str(script) if b == "curl" else None)

    def ask() -> tuple[str, str]:
        res = runner.run("curl", [])
        assert res.ok, res.error or res.stderr
        cwd, tmp = res.stdout.splitlines()
        return cwd, tmp
    return ask


def test_each_workspace_runs_its_scanners_in_its_own_folder(where_am_i, tmp_path, monkeypatch):
    server_dir = tmp_path / "data"
    server_dir.mkdir()
    monkeypatch.chdir(server_dir)                       # the server process's cwd (/data in the image)
    a, b = tmp_path / "workspaces" / "LAB" / "U-1" / "work", tmp_path / "workspaces" / "LAB" / "U-2" / "work"
    with runner.working_dir(a):
        in_a = where_am_i()
    with runner.working_dir(b):
        in_b = where_am_i()
    assert in_a == (str(a.resolve()), str(a.resolve() / "tmp"))
    assert in_b == (str(b.resolve()), str(b.resolve() / "tmp"))
    for cwd, tmp in (in_a, in_b):
        assert cwd not in (str(server_dir.resolve()), os.getcwd(), "/data")
        assert not tmp.startswith(str(server_dir.resolve()))
    assert runner.WORKDIR.get() is None                 # reset on the way out
    outside = where_am_i()                              # no workspace: the old behaviour
    assert outside[0] == str(server_dir.resolve())


def test_an_explicit_cwd_still_wins(where_am_i, tmp_path):
    own = tmp_path / "own"
    own.mkdir()
    with runner.working_dir(tmp_path / "ws"):
        res = runner.run("curl", [], cwd=str(own))
    assert res.stdout.splitlines() == [str(own.resolve()), str((tmp_path / "ws").resolve() / "tmp")]


def test_a_job_folder_is_removed_when_asked(tmp_path):
    job = tmp_path / "work" / "scans" / "S-1"
    with runner.working_dir(job, cleanup=True) as where:
        assert where == job.resolve() and (job / "tmp").is_dir()
    assert not job.exists()


def test_the_workdir_follows_parallel_tool_calls(where_am_i, tmp_path):
    seen = []

    def look(args, _ctx):
        seen.append(where_am_i())
        return ToolResult(content="ok")
    reg = ToolRegistry()
    reg.add("look", "runs a scanner", look)
    reg.get("look").parallel = True
    cfg = Config()
    cfg.logging.console = False
    resp = LLMResponse(content=None, usage=Usage(total_tokens=1),
                       tool_calls=[ToolCall(f"c{i}", "look", {"n": i}) for i in range(3)])
    agent = Agent(ScriptedLLM([resp]), reg, config=cfg)
    ws = tmp_path / "ws" / "work"
    with runner.working_dir(ws):
        agent.run("go")
    assert len(seen) == 3 and set(seen) == {(str(ws.resolve()), str(ws.resolve() / "tmp"))}


def test_a_session_turn_runs_scanners_in_the_session_workdir(where_am_i, tmp_path):
    from cryptography.fernet import Fernet

    from autopwn.core.settings import CredentialStore, Settings
    from autopwn.session.engine import EngineSession
    seen = []
    cfg = Config()
    cfg.run.root = str(tmp_path / "runs")
    s = EngineSession.create(config=cfg, settings=Settings.load(tmp_path / "settings.json"),
                             credentials=CredentialStore(tmp_path / "keys", key=Fernet.generate_key()),
                             memory_path=tmp_path / "memory.db",
                             provider_factory=ScriptedLLM([call("probe_here")]), workdir=tmp_path / "ws" / "work")
    try:
        s.registry.add("probe_here", "runs a scanner", lambda a, c: (seen.append(where_am_i()), ToolResult("ok"))[1])
        s.chat("go")
        assert seen == [(str((tmp_path / "ws" / "work").resolve()), str((tmp_path / "ws" / "work").resolve() / "tmp"))]
        assert runner.WORKDIR.get() is None
    finally:
        s.close()

