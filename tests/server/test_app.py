"""Team server skeleton (T6.1)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from autopwn.server import ServerSettings, create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(ServerSettings(data_dir=tmp_path / "srv", announce=False))
    with TestClient(app) as c:
        yield c


def test_health_and_version(client):
    h = client.get("/api/health").json()
    assert h["status"] == "ok" and h["database"] == "ok" and h["schema"] >= "0002" and h["events"] == "memory"
    assert client.get("/api/version").json()["api"] == 1


def test_openapi_is_served(client):
    doc = client.get("/api/openapi.json").json()
    assert doc["info"]["title"] == "AutoPwn team server" and "/api/health" in doc["paths"]


def test_settings_from_env_and_secret_file(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_SERVER_DIR", str(tmp_path / "x"))
    monkeypatch.setenv("AUTOPWN_SERVER_PORT", "9443")
    monkeypatch.setenv("AUTOPWN_SERVER_ANNOUNCE", "0")
    s = ServerSettings.from_env().resolved()
    assert s.port == 9443 and not s.announce and s.database_url.startswith("sqlite:///")
    key = tmp_path / "x" / "secret.key"
    assert key.is_file() and oct(key.stat().st_mode & 0o777) == "0o600"
    assert ServerSettings.from_env().resolved().secret == s.secret              # stable across restarts
    with pytest.raises(ValueError):
        ServerSettings(data_dir=tmp_path / "y", secret="short").resolved()


@pytest.mark.skipif(not __import__("os").environ.get("AUTOPWN_TEST_PG"), reason="set AUTOPWN_TEST_PG to a PostgreSQL URL")
def test_on_postgresql(tmp_path):
    import os

    from sqlalchemy import text

    from autopwn.db import Database
    from autopwn.db.tables import Base
    db = Database.open(os.environ["AUTOPWN_TEST_PG"])
    try:
        app = create_app(ServerSettings(data_dir=tmp_path / "pg", database_url=os.environ["AUTOPWN_TEST_PG"],
                                        announce=False))
        with TestClient(app) as c:
            h = c.get("/api/health").json()
        assert h["database"] == "ok" and h["schema"] == db.revision()
    finally:
        with db.engine.begin() as conn:
            Base.metadata.drop_all(conn)
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))


def test_status_never_prints_connection_passwords(tmp_path, monkeypatch):
    import argparse

    from rich.console import Console

    from autopwn.server import commands
    from autopwn.server.settings import redacted

    assert redacted("redis://:s3cret@127.0.0.1:6380/0") == "redis://:***@127.0.0.1:6380/0"
    assert redacted("postgresql+psycopg://autopwn:pw@db/autopwn") == "postgresql+psycopg://autopwn:***@db/autopwn"
    assert redacted("redis://localhost:6379/0") == "redis://localhost:6379/0"
    monkeypatch.setenv("AUTOPWN_SERVER_REDIS", "redis://:s3cret-pass@127.0.0.1:6380/0")
    console = Console(record=True, width=200)
    args = argparse.Namespace(action="status", dir=str(tmp_path / "srv"), host=None, port=None)
    assert commands.main(args, console) == 0
    out = console.export_text()
    assert "s3cret-pass" not in out and "redis://:***@127.0.0.1:6380/0" in out
