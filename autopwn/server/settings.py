"""Team server settings, from the environment (AUTOPWN_SERVER_*)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def redacted(url: str) -> str:
    """A connection URL with its password replaced by ***, safe to print or log."""
    from urllib.parse import urlsplit, urlunsplit
    try:
        parts = urlsplit(url)
    except ValueError:
        return "***"
    if parts.password is None:
        return url
    user = f"{parts.username}:" if parts.username else ":"
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{user}***@{host}" + (f":{parts.port}" if parts.port else "")
    return urlunsplit(parts._replace(netloc=netloc))


def _default_dir() -> Path:
    from ..core.settings import data_dir
    return data_dir() / "server"


@dataclass
class ServerSettings:
    data_dir: Path = field(default_factory=_default_dir)
    database_url: str = ""              # "" = SQLite in data_dir (dev / tests); production: postgresql+psycopg://…
    redis_url: str = ""                 # "" = in-process events and eager jobs (single process)
    secret: str = ""                    # token signing key; generated and kept in data_dir/secret.key
    host: str = "0.0.0.0"
    port: int = 8443
    tls_cert: str = ""                  # "" = generated in data_dir/tls (T6.13)
    tls_key: str = ""
    access_ttl: int = 600               # access token: 10 minutes
    refresh_ttl: int = 12 * 3600        # refresh token / session: 12 hours
    idle_timeout: int = 900             # a session idle for 15 minutes is closed
    lockout_attempts: int = 5
    lockout_minutes: int = 15
    login_per_minute: int = 20          # per IP, all login endpoints together
    announce: bool = True               # mDNS _autopwn._tcp (T6.13)
    name: str = "AutoPwn server"

    @classmethod
    def from_env(cls, **overrides) -> ServerSettings:
        env = os.environ
        s = cls(**overrides)
        if v := env.get("AUTOPWN_SERVER_DIR"):
            s.data_dir = Path(v)
        for attr, key in (("database_url", "DB"), ("redis_url", "REDIS"), ("secret", "SECRET"), ("host", "HOST"),
                          ("tls_cert", "TLS_CERT"), ("tls_key", "TLS_KEY"), ("name", "NAME")):
            if v := env.get(f"AUTOPWN_SERVER_{key}"):
                setattr(s, attr, v)
        for attr, key in (("port", "PORT"), ("access_ttl", "ACCESS_TTL"), ("refresh_ttl", "REFRESH_TTL"),
                          ("idle_timeout", "IDLE_TIMEOUT")):
            if v := env.get(f"AUTOPWN_SERVER_{key}"):
                setattr(s, attr, int(v))
        if env.get("AUTOPWN_SERVER_ANNOUNCE", "").lower() in ("0", "false", "no"):
            s.announce = False
        return s

    def resolved(self) -> ServerSettings:
        """Fill the defaults that live on disk: database file and signing key."""
        self.data_dir = Path(self.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.database_url:
            self.database_url = f"sqlite:///{self.data_dir / 'server.db'}"
        if not self.secret:
            key = self.data_dir / "secret.key"
            if not key.is_file():
                key.write_text(secrets.token_urlsafe(48))
                key.chmod(0o600)
            self.secret = key.read_text().strip()
        if len(self.secret) < 32:
            raise ValueError("AUTOPWN_SERVER_SECRET must be at least 32 characters")
        return self
