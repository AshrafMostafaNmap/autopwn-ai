"""The web dashboard (Phase 8), served by the API server itself.

The React app is built from `dashboard/` into `autopwn/server/web/` (shipped
in the package, so the server needs no Node). Every non-API path returns the
app; the browser router takes it from there. Strict headers: scripts, styles
and connections only from this server, no framing, no referrer.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

WEB = Path(__file__).parent / "web"
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
                               "frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
}
NOT_BUILT = """<!doctype html><meta charset="utf-8"><title>AutoPwn</title>
<p>The dashboard is not built. From the source tree: <code>cd dashboard &amp;&amp; npm ci &amp;&amp; npm run build</code>.
The API is at <a href="/api/docs">/api/docs</a>.</p>"""


def setup(app: FastAPI, web: Path = WEB) -> None:
    index = web / "index.html"

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        if not request.url.path.startswith("/api/docs"):       # Swagger UI loads from a CDN
            for k, v in HEADERS.items():
                response.headers.setdefault(k, v)
        return response

    if (web / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=web / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/") or path == "api":
            raise HTTPException(404, "no such endpoint")
        file = (web / path).resolve()
        if path and file.is_file() and web.resolve() in file.parents:     # favicon, robots.txt
            return FileResponse(file)
        if not index.is_file():
            return HTMLResponse(NOT_BUILT)
        return FileResponse(index, headers={"Cache-Control": "no-store"})
