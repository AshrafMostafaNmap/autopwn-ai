"""FastAPI application factory (T6.1)."""
from __future__ import annotations

import asyncio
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
    ctx.audit.record("server.start", actor="server", actor_type="system", version=__version__,
                     schema=ctx.db.revision())
    ctx.alerts.listeners.append(lambda a: ctx.audit.record(
        f"alert.{a['kind']}", actor="server", actor_type="system", lab_id=a["lab_id"], message=a["message"]))
    # live monitoring: every audited action and alert becomes an event for its lab (T6.10)
    ctx.audit.listeners.append(lambda e: ctx.events.publish(
        e["lab_id"], "activity", action=e["action"], actor=e["actor"], actor_type=e["actor_type"],
        result=e["result"], session_id=e["session_id"], audit_seq=e["seq"]))
    ctx.alerts.listeners.append(lambda a: ctx.events.publish(a["lab_id"], "alert", **a))

    @app.middleware("http")
    async def audit_changes(request: Request, call_next):
        """Every state-changing request is audited with who, where and the
        result. Sign-in endpoints audit themselves (they know the username)."""
        response = await call_next(request)
        path = request.url.path
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not path.startswith(("/api/auth/", "/api/policy/")):
            p = getattr(request.state, "principal", None)
            route = getattr(request.scope.get("route"), "path", path)
            await asyncio.to_thread(
                ctx.audit.record, f"{request.method} {route}"[:64], actor=p.user.username if p else "anonymous",
                lab_id=request.path_params.get("lab_id") or (p.lab_id if p else None),
                session_id=p.session_id if p else None, ip=request.client.host if request.client else None,
                result=str(response.status_code), path=path)
        return response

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
    from . import web
    web.setup(app)                                  # the dashboard: last, it answers every other path
    return app
