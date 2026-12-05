"""API routers; each task adds its own module here."""
from __future__ import annotations

from fastapi import FastAPI

ROUTERS: list[str] = ["auth", "admin", "policy", "audit", "events", "approvals", "scans", "llm", "workspace", "findings", "reports", "profile"]          # modules under autopwn.server.routes, in order


def register(app: FastAPI, ctx) -> None:
    from importlib import import_module
    for name in ROUTERS:
        import_module(f"{__name__}.{name}").setup(app, ctx)
