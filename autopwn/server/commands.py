"""`autopwnai server …` — run and administer the team server."""
from __future__ import annotations

from .settings import ServerSettings, redacted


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
        console.print(f"  events    {'redis ' + redacted(s.redis_url) if s.redis_url else 'in-process (single server)'}")
        console.print(f"  listen    {s.host}:{s.port}")
    finally:
        ctx.close()
    return 0


def run(args, console, s: ServerSettings) -> int:
    import uvicorn

    from .app import create_app
    app = create_app(s)
    kw, fingerprint = {}, ""
    if not args.insecure:
        from .tls import ensure_certificate
        cert, key, fingerprint = ensure_certificate(s)
        kw = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}
        console.print(f"[bold]TLS certificate[/] SHA-256 {fingerprint}", soft_wrap=True)
        console.print("  students compare this with what their client shows on first connect")
    else:
        console.print("[yellow]plain HTTP: development only — tokens and PINs cross the network unencrypted[/]")
    console.print(f"serving on {'http' if args.insecure else 'https'}://{s.host}:{s.port}  (API docs: /api/docs)")
    announcer = None
    if s.announce:
        from .mdns import Announcer
        from .tls import local_addresses
        addrs = [s.host] if s.host not in ("0.0.0.0", "::", "") else local_addresses()
        txt = {"name": s.name or "AutoPwn team server", "tls": "0" if args.insecure else "1"}
        if not args.insecure:
            txt["fp"] = fingerprint.replace(":", "")[:16].lower()
        try:
            announcer = Announcer(name=txt["name"], port=s.port, addresses=addrs, txt=txt).start()
            console.print(f"announcing _autopwn._tcp on the LAN ({', '.join(addrs) or 'no address found'})")
        except OSError as e:
            console.print(f"[yellow]mDNS announce off[/] ({e}): students enter the address by hand")
    try:
        uvicorn.run(app, host=s.host, port=s.port, log_level="info", **kw)
    finally:
        if announcer is not None:
            announcer.stop()
    return 0


def _accounts(s: ServerSettings):
    from .accounts import Accounts
    from .context import ServerContext
    ctx = ServerContext.open(s)
    return ctx, Accounts(ctx.db)


def _secret(console, prompt: str, env: str) -> str:
    import getpass
    import os
    if v := os.environ.get(env):
        return v
    first = getpass.getpass(f"{prompt}: ")
    if getpass.getpass(f"{prompt} (again): ") != first:
        raise SystemExit("the two entries differ")
    return first


def init(args, console, s: ServerSettings) -> int:
    """Create the database and the first admin (later runs with a username
    add a supervisor; admins create other accounts from the dashboard)."""
    from .accounts import AccountError
    ctx, acc = _accounts(s)
    try:
        admins = acc.list("admin")
        if admins and not args.username:
            console.print("[green]already initialized[/]: admin " + ", ".join(u.username for u in admins))
            return 0
        role = "supervisor" if admins else "admin"
        username = args.username or input(f"{role} username: ").strip()
        password = _secret(console, "password (12+ characters)", "AUTOPWN_SERVER_ADMIN_PASSWORD")
        try:
            u = acc.create(username, role, password=password, display_name=username)
        except AccountError as e:
            console.print(f"[red]{e}[/]")
            return 2
        console.print(f"[green]{role} {u.username} created[/] · database {ctx.db.url}")
        return 0
    finally:
        ctx.close()


def users(args, console, s: ServerSettings) -> int:
    ctx, acc = _accounts(s)
    try:
        for u in acc.list():
            flags = " ".join(f for f, on in (("one-time-PIN", u.must_change), ("disabled", not u.active)) if on)
            console.print(f"  {u.username:<24} {u.role:<10} {u.display_name:<30} [yellow]{flags}[/]")
        return 0
    finally:
        ctx.close()


def roster(args, console, s: ServerSettings) -> int:
    """`server roster --file students.csv`: enrol students; prints one-time PINs once."""
    from pathlib import Path
    if not args.file:
        console.print("[red]--file is required[/] (CSV: username, display name)")
        return 2
    ctx, acc = _accounts(s)
    try:
        rows = acc.import_roster(Path(args.file).read_text(encoding="utf-8-sig"))
        for r in rows:
            if "error" in r:
                console.print(f"  [yellow]{r['username']}[/]: {r['error']}")
            else:
                console.print(f"  {r['username']:<24} one-time PIN [bold]{r['one_time_pin']}[/]")
        console.print("[dim]hand each student their PIN; it must be changed at first login and is not shown again[/]")
        return 0 if all("error" not in r for r in rows) else 1
    finally:
        ctx.close()


def reset_pin(args, console, s: ServerSettings) -> int:
    from .accounts import AccountError
    ctx, acc = _accounts(s)
    try:
        u = acc.by_username(args.username or "")
        if u is None:
            console.print(f"[red]no user {args.username!r}[/]")
            return 2
        try:
            pin = acc.reset_pin(u.id)
        except AccountError as e:
            console.print(f"[red]{e}[/]")
            return 2
        console.print(f"{u.username}: new one-time PIN [bold]{pin}[/] (must be changed at next login)")
        return 0
    finally:
        ctx.close()


def reset_password(args, console, s: ServerSettings) -> int:
    """`server reset-password --username X`: a new one-time password for a staff account
    (admin, supervisor, viewer) — the way back in when the admin's password is forgotten.
    It runs on the server itself (root via `autopwn-server`), so it needs no sign-in."""
    from .accounts import AccountError
    ctx, acc = _accounts(s)
    try:
        u = acc.by_username(args.username or "")
        if u is None:
            console.print(f"[red]no user {args.username!r}[/]")
            return 2
        if u.role == "student":
            console.print(f"[red]{u.username} is a student: use reset-pin[/]")
            return 2
        try:
            password = acc.reset_password(u.id)
        except AccountError as e:
            console.print(f"[red]{e}[/]")
            return 2
        ctx.audit.record("account.password_reset", actor="server-cli", actor_type="system",
                         details={"username": u.username})
        console.print(f"{u.username} ({u.role}): new one-time password [bold]{password}[/] "
                      "(must be changed at the next sign-in)")
        return 0
    finally:
        ctx.close()


def worker(args, console, s: ServerSettings) -> int:
    """`server worker`: run queued scans — dashboard, API and the agent's start_scan (needs Redis).
    The agent's single-tool calls run in the API process, in the student's work/ folder."""
    if not s.redis_url:
        console.print("[red]workers need Redis[/]: set AUTOPWN_SERVER_REDIS (e.g. redis://redis:6379/0); without it "
                      "the API server runs scans itself on a small thread pool")
        return 2
    from .worker import run_worker
    run_worker(s)
    return 0


ACTIONS = {"worker": worker, "status": status, "run": run, "init": init, "users": users, "roster": roster, "reset-pin": reset_pin,
           "reset-password": reset_password}
