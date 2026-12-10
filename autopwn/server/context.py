"""Everything a request handler needs, built once per server process."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from functools import cached_property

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

    @cached_property
    def redis(self):
        """Shared Redis client, or None for a single in-process server."""
        if not self.settings.redis_url:
            return None
        import redis
        return redis.Redis.from_url(self.settings.redis_url)

    @cached_property
    def accounts(self):
        from .accounts import Accounts
        return Accounts(self.db)

    @cached_property
    def labs(self):
        from .labs import Labs
        return Labs(self.db, self.accounts)

    @cached_property
    def alerts(self):
        from .alerts import Alerts
        return Alerts(self.db)

    @cached_property
    def guard(self):
        from .lockout import LoginGuard
        return LoginGuard(self.db, self.alerts, attempts=self.settings.lockout_attempts,
                          minutes=self.settings.lockout_minutes)

    @cached_property
    def limiter(self):
        from .lockout import RateLimiter
        return RateLimiter(self.settings.login_per_minute, redis=self.redis)

    @cached_property
    def audit(self):
        from .audit import CentralAudit
        return CentralAudit(self.db)

    @cached_property
    def events(self):
        from .events import EventBus
        return EventBus(self.db, redis=self.redis, redis_url=self.settings.redis_url)

    @cached_property
    def approvals(self):
        from .approvals import Approvals
        return Approvals(self.db, events=self.events, audit=self.audit)

    @cached_property
    def findings(self):
        from .findings import LabFindings
        return LabFindings(self.db, audit=self.audit, events=self.events)

    @cached_property
    def llm(self):
        from .llm import LlmGateway
        return LlmGateway(self.db, self.settings.data_dir / "llm.json")

    @cached_property
    def policy(self):
        from .policy import Policy
        return Policy(self.labs, self.alerts)

    @cached_property
    def workspaces(self):
        from .workspace import Workspaces
        return Workspaces(self)

    @cached_property
    def sessions(self):
        from .sessions import Sessions
        return Sessions(self.db, self.settings, self.accounts)

    @classmethod
    def open(cls, settings: ServerSettings) -> ServerContext:
        settings = settings.resolved()
        return cls(settings, Database.open(settings.database_url))

    def close(self) -> None:
        if "workspaces" in self.__dict__:
            self.workspaces.close()                 # save each student's session before the database goes
        self.db.engine.dispose()
