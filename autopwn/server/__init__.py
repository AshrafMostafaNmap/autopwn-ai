"""The AutoPwn team server (v2, Phase 6): FastAPI + PostgreSQL + Celery/Redis.

Supervisors manage labs from the web dashboard; students open a lab from the
TUI/CLI with username + PIN. The server is the source of truth: every request
is authenticated, checked against the lab's policy and audited, and only the
workers run scanners.

    autopwnai server init        create the database and the first supervisor
    autopwnai server run         serve the API (TLS) and announce it on the LAN
"""
__all__ = ["ServerSettings", "create_app"]


def __getattr__(name: str):
    # lazy, so clients can use autopwn.server.mdns / .tls without FastAPI installed
    if name == "create_app":
        from .app import create_app
        return create_app
    if name == "ServerSettings":
        from .settings import ServerSettings
        return ServerSettings
    raise AttributeError(name)
