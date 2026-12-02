"""FastAPI application factory (T6.1)."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from .. import __version__
from .context import ServerContext
from .settings import ServerSettings

API = "/api"


def create_app(settings: ServerSettings | None = None, *, ctx: ServerContext | None = None) -> FastAPI:
    ctx = ctx or ServerContext.open(settings or ServerSettings.from_env())

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        ctx.close()

    app = FastAPI(title="AutoPwn team server", version=__version__, lifespan=lifespan,
                  docs_url=f"{API}/docs", openapi_url=f"{API}/openapi.json", redoc_url=None,
                  description="Labs, accounts, policy, audit and live events for AutoPwn v2. "
                              "Scanners run on the workers only.")
    app.state.ctx = ctx

    @app.exception_handler(PermissionError)
    async def _forbidden(_req: Request, exc: PermissionError):
        return JSONResponse({"detail": str(exc) or "forbidden"}, status_code=403)

    @app.get(f"{API}/health", tags=["meta"])
    def health() -> dict:
        db = "ok"
        try:
            with ctx.db.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception as e:                       # report, never raise: monitoring reads this
            db = f"error: {type(e).__name__}"
        return {"status": "ok" if db == "ok" else "degraded", "version": __version__, "database": db,
                "schema": ctx.db.revision(), "events": "redis" if ctx.settings.redis_url else "memory"}

    @app.get(f"{API}/version", tags=["meta"])
    def version() -> dict:
        return {"name": ctx.settings.name, "version": __version__, "api": 1}

    from .routes import register
    register(app, ctx)
    return app
