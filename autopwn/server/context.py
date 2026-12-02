"""Everything a request handler needs, built once per server process."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..db import Database, Store
from .settings import ServerSettings


@dataclass
class ServerContext:
    settings: ServerSettings
    db: Database
    started: float = field(default_factory=time.time)
    extras: dict = field(default_factory=dict)          # services registered by later modules

    @property
    def store(self) -> Store:
        return Store(self.db)

    @classmethod
    def open(cls, settings: ServerSettings) -> ServerContext:
        settings = settings.resolved()
        return cls(settings, Database.open(settings.database_url))

    def close(self) -> None:
        self.db.engine.dispose()
