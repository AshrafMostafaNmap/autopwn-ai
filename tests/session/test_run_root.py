"""Where a session's files live: a pinned run root beats the environment,
and resume opens only a run folder directly under the run root."""
from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from autopwn.core.config import Config
from autopwn.core.context import RunContext, contained_run
from autopwn.core.settings import CredentialStore, Settings
from autopwn.session.engine import EngineSession
from tests.conftest import ScriptedLLM


def _create(tmp_path, home, **kw):
    return EngineSession.create(config=Config(), settings=Settings.load(home / "settings.json"),
                                credentials=CredentialStore(home / "keys", key=Fernet.generate_key()),
                                memory_path=home / "memory.db", targets=["10.0.0.1"],
                                provider_factory=ScriptedLLM(), run_root=home / "runs",
                                database=home / "autopwn.db", evidence_root=home / "evidence",
                                scope_key="LAB-1/U-1", **kw)


def test_pinned_run_root_database_and_evidence_beat_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_RUN_ROOT", str(tmp_path / "shared"))
    monkeypatch.setenv("AUTOPWN_DATABASE_URL", f"sqlite:///{tmp_path / 'shared.db'}")
    home = tmp_path / "ws"
    s = _create(tmp_path, home)
    try:
        assert s.ctx.run_dir.parent == home / "runs" and s.evidence.root == home / "evidence"
        assert str(home / "autopwn.db") in s.database.url and s.repo.scope == "LAB-1/U-1"
        assert not (tmp_path / "shared").exists() and not (tmp_path / "shared.db").exists()
    finally:
        s.close()


def test_resume_refuses_anything_outside_the_run_root(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    s = _create(tmp_path, b)
    theirs = s.ctx.run_dir
    s.close()
    with pytest.raises(ValueError):
        _create(tmp_path, a, resume=theirs)
    with pytest.raises(ValueError):
        RunContext.resume(Config(), theirs, root=a / "runs")
    assert contained_run(b / "runs", theirs.name) == theirs.resolve()
    for bad in ("..", "../b/runs/" + theirs.name, str(b)):
        with pytest.raises(ValueError):
            contained_run(b / "runs", bad)
