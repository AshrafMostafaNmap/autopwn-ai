"""`autopwnai server …` — run and administer the team server."""
from __future__ import annotations

from .settings import ServerSettings


def _settings(args) -> ServerSettings:
    over = {}
    if getattr(args, "dir", None):
        from pathlib import Path
        over["data_dir"] = Path(args.dir)
    s = ServerSettings.from_env(**over)
    if getattr(args, "host", None):
        s.host = args.host
    if getattr(args, "port", None):
        s.port = args.port
    return s.resolved()


def main(args, console) -> int:
    action = args.action
    handler = ACTIONS.get(action)
    if handler is None:
        console.print(f"[red]unknown action[/] {action!r}; one of: {', '.join(sorted(ACTIONS))}")
        return 2
    return handler(args, console, _settings(args))


def status(args, console, s: ServerSettings) -> int:
    from .context import ServerContext
    ctx = ServerContext.open(s)
    try:
        console.print(f"[bold]team server[/]  {s.data_dir}")
        console.print(f"  database  {ctx.db.url}  (schema {ctx.db.revision()})")
        console.print(f"  events    {'redis ' + s.redis_url if s.redis_url else 'in-process (single server)'}")
        console.print(f"  listen    {s.host}:{s.port}")
    finally:
        ctx.close()
    return 0


def run(args, console, s: ServerSettings) -> int:
    import uvicorn

    from .app import create_app
    app = create_app(s)
    kw = {}
    if not args.insecure:
        from .tls import ensure_certificate
        cert, key, fingerprint = ensure_certificate(s)
        kw = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}
        console.print(f"[bold]TLS certificate[/] SHA-256 {fingerprint}")
        console.print("  students compare this with what their client shows on first connect")
    else:
        console.print("[yellow]plain HTTP: development only — tokens and PINs cross the network unencrypted[/]")
    console.print(f"serving on {'http' if args.insecure else 'https'}://{s.host}:{s.port}  (API docs: /api/docs)")
    uvicorn.run(app, host=s.host, port=s.port, log_level="info", **kw)
    return 0


ACTIONS = {"status": status, "run": run}
