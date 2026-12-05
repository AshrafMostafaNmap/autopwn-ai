"""Opening the v2 database: SQLite file locally, PostgreSQL on the team server.

    Database.open("sqlite:///…/autopwn.db")              solo mode
    Database.open("postgresql+psycopg://user@host/db")   team server
    Database.open(Path("…/autopwn.db"))                   a path means SQLite

`open` migrates the schema to the latest Alembic revision, so a database
written by an older AutoPwn is upgraded in place.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

MIGRATIONS = "autopwn.db:migrations"


def _url(target: str | Path) -> str:
    if isinstance(target, Path) or "://" not in str(target):
        path = Path(target).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{path}"
    return str(target)


def _sqlite_pragmas(dbapi_conn, _record) -> None:
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA busy_timeout=5000")
    cur.close()


class Database:
    def __init__(self, engine: Engine):
        self.engine = engine
        self._sessions = sessionmaker(engine, expire_on_commit=False)

    @classmethod
    def open(cls, target: str | Path, *, migrate: bool = True, echo: bool = False) -> Database:
        url = _url(target)
        engine = create_engine(url, echo=echo, future=True)
        if engine.dialect.name == "sqlite":
            event.listen(engine, "connect", _sqlite_pragmas)
        db = cls(engine)
        if migrate:
            db.migrate()
        return db

    @property
    def url(self) -> str:
        return self.engine.url.render_as_string(hide_password=True)

    def migrate(self, revision: str = "head") -> None:
        from alembic import command
        from alembic.config import Config
        cfg = Config()
        cfg.set_main_option("script_location", str(resources.files("autopwn.db").joinpath("migrations")))
        cfg.set_main_option("sqlalchemy.url", self.url)
        if self.engine.dialect.name != "sqlite":
            with self.engine.begin() as conn:
                cfg.attributes["connection"] = conn
                command.upgrade(cfg, revision)
            return
        # SQLite changes a table by copying it; with foreign keys on, dropping the
        # old copy would cascade-delete the rows that reference it. The pragma only
        # takes effect outside a transaction, so it is set around the migration.
        with self.engine.connect() as conn:
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.commit()
            try:
                with conn.begin():
                    cfg.attributes["connection"] = conn
                    command.upgrade(cfg, revision)
                    if bad := conn.exec_driver_sql("PRAGMA foreign_key_check").fetchall():
                        raise RuntimeError(f"migration left dangling references: {bad[:5]}")
            finally:
                conn.exec_driver_sql("PRAGMA foreign_keys=ON")
                conn.commit()

    def revision(self) -> str | None:
        from alembic.runtime.migration import MigrationContext
        with self.engine.connect() as conn:
            return MigrationContext.configure(conn).get_current_revision()

    @contextmanager
    def session(self) -> Iterator[Session]:
        """One unit of work: committed on success, rolled back on error."""
        s = self._sessions()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()

    def close(self) -> None:
        self.engine.dispose()
