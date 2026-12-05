"""The student client in a plain terminal (T7.5).

    autopwnai login [--server ADDR]                     the app, signed in to a lab
    autopwnai run --lab LAB-ID [--server ADDR] "goal"   one goal in that lab, the result printed

The PIN (and a new PIN after a one-time one) is always asked for with
getpass: never an argument, an environment variable or a file. The username
is not secret and may be given with --username.
"""
from __future__ import annotations

import getpass
import queue
import threading
from collections.abc import Callable

from . import connect
from .api import ApiClient, ApiError

PIN_TRIES = 3


class SignInError(Exception):
    pass


def _ask(prompt: str) -> str:
    return input(prompt)


def _secret(prompt: str) -> str:
    return getpass.getpass(prompt)


def choose_server(address: str | None, console, *, ask: Callable[[str], str] | None = None,
                  discover: Callable[[float], list] = connect.discover) -> tuple[str, str]:
    """(address, name). One server on the LAN is used; several are listed."""
    ask = ask or _ask
    if address:
        return address, ""
    console.print("[dim]looking for the team server on this network…[/]")
    found = discover(2.0)
    if len(found) == 1:
        console.print(f"found [bold]{found[0].name}[/] at {found[0].address}")
        return found[0].address, found[0].name
    if not found:
        typed = ask("No server answered. Its address (host or host:port): ").strip()
        if not typed:
            raise SignInError("no server address")
        return typed, ""
    for i, c in enumerate(found, 1):
        console.print(f"  {i}. {c.name}  [dim]{c.address}[/]")
    pick = ask(f"Which server (1-{len(found)})? ").strip()
    if not pick.isdigit() or not 1 <= int(pick) <= len(found):
        raise SignInError("no server chosen")
    c = found[int(pick) - 1]
    return c.address, c.name


def pinned_api(address: str, console, *, name: str = "", ask: Callable[[str], str] | None = None,
               known: connect.KnownServers | None = None) -> ApiClient:
    """Check the certificate (asking the first time) before anything is sent."""
    ask = ask or _ask
    known = known or connect.KnownServers()
    pr = connect.probe(address, known)                    # PinMismatch: refused, nothing sent
    if not pr.pinned:
        console.print(f"\nFirst connection to [bold]{name + ' ' if name else ''}{pr.address}[/]. "
                      "Its certificate fingerprint (SHA-256):\n", emoji=False)
        console.print(f"  [bold green]{pr.fingerprint}[/]\n", emoji=False)     # ":CD:" is not an emoji
        console.print("Compare it with the fingerprint the server shows (ask your supervisor). From now on this "
                      "computer refuses any other certificate for this address.")
        if ask("Does it match? Type yes to connect: ").strip().lower() != "yes":
            raise SignInError("certificate not confirmed: nothing was sent")
    conn = connect.accept(pr, known, name=name)
    return ApiClient(conn.base_url, ssl_context=conn.ssl)


def open_lab(api: ApiClient, console, *, lab_id: str | None, username: str | None,
             ask: Callable[[str], str] | None = None, secret: Callable[[str], str] | None = None) -> None:
    ask, secret = ask or _ask, secret or _secret
    username = (username or ask("Username: ")).strip()
    if not username:
        raise SignInError("no username")
    labs = api.labs(username)
    mine = [lab for lab in labs if lab.get("member", True)]   # the server no longer says who is a member
    if lab_id:
        lab_id = lab_id.strip().upper()
        if not any(lab["id"] == lab_id for lab in labs):
            raise SignInError(f"{lab_id} is not an open lab on this server")
    elif len(mine) == 1:
        lab_id = mine[0]["id"]
        console.print(f"lab [bold]{mine[0]['name']}[/] ({lab_id})")
    elif not mine:
        raise SignInError("no lab is open on this server right now — ask your supervisor")
    else:
        for i, lab in enumerate(mine, 1):
            console.print(f"  {i}. {lab['name']}  [dim]{lab['id']}[/]")
        pick = ask(f"Which lab (1-{len(mine)})? ").strip()
        if not pick.isdigit() or not 1 <= int(pick) <= len(mine):
            raise SignInError("no lab chosen")
        lab_id = mine[int(pick) - 1]["id"]
    for attempt in range(PIN_TRIES):
        pin = secret("PIN: ")
        try:
            api.open_lab(lab_id, username, pin)
            break
        except ApiError as e:
            if e.status != 401 or attempt == PIN_TRIES - 1:
                raise SignInError(str(e)) from e
            console.print(f"[red]{e}[/]")
    if api.must_change_pin:
        console.print("This was a one-time PIN. Choose your own (6+ digits, not easy to guess).")
        for _ in range(PIN_TRIES):
            new = secret("New PIN: ")
            if new != secret("Again: "):
                console.print("[red]the two PINs differ[/]")
                continue
            try:
                api.change_pin(pin, new)
                break
            except ApiError as e:
                console.print(f"[red]{e}[/]")
        else:
            raise SignInError("the PIN was not changed")


def run_goal(api: ApiClient, goal: str, console, *, hitl: bool = False, model: str | None = None,
             ask: Callable[[str], str] | None = None) -> int:
    from ..core.settings import data_dir
    from ..service import EngineClient
    ask = ask or _ask
    from .remote import RemoteTransport
    transport = RemoteTransport(api, downloads=data_dir() / "labs" / api.lab["id"])
    transport.connect()
    client = EngineClient(transport)
    approvals: queue.Queue = queue.Queue()

    def on_event(ev: dict) -> None:
        kind = ev.get("kind", "")
        if kind == "approval.request":
            approvals.put(ev)                       # answered off the reader thread
        elif kind == "tool.call":
            console.print(f"[dim]→ {ev.get('tool', '')}[/]")
        elif kind == "tool.blocked":
            console.print(f"[yellow]✗ {ev.get('tool', '')}: {ev.get('reason', '')}[/]")
        elif kind == "notice":
            console.print(f"[cyan]{ev.get('text', '')}[/]")
        elif kind == "connection.lost":
            console.print("[yellow]offline — the server can't be reached; reconnecting…[/]")
        elif kind == "connection.signed_out":
            console.print("[red]signed out by the server[/]")

    def answer_loop() -> None:
        while (ev := approvals.get()) is not None:
            args = ", ".join(f"{k}={v}" for k, v in (ev.get("arguments") or {}).items())
            ok = ask(f"approve {ev.get('tool')}({args[:200]})? [y/N] ").strip().lower() in ("y", "yes")
            try:
                client.answer_approval(ev["id"], ok)
            except Exception:
                pass

    client.subscribe(on_event)
    threading.Thread(target=answer_loop, daemon=True).start()
    try:
        client.start()
        if model:
            client.set_model(model)
        if hitl:
            client.set_mode("hitl")
        ready = client.ready()
        if not ready.ok:
            console.print(f"[red]not ready:[/] {ready.message}")
            return 1
        st = client.state()
        console.print(f"[dim]lab[/] {api.lab.get('name')} ({api.lab.get('id')})  ·  [dim]model[/] {st['model']}  "
                      f"·  [dim]scope[/] {', '.join(st['targets'][:3]) or '—'}  ·  [dim]mode[/] {st['mode']}")
        result = client.chat(goal)
        console.print()
        if result.reason == "error":
            console.print(f"[red]error:[/] {result.error}")
        console.print(result.final or "[dim](no final answer)[/]")
        confirmed = [f for f in client.findings() if f.status.value == "confirmed"]
        if confirmed:
            console.print(f"\n[bold]confirmed findings:[/] {len(confirmed)}")
            for f in confirmed[:12]:
                console.print(f"  [{f.severity.rating.value}] {f.title} · {f.target.url or f.target.host}")
        return 0 if result.reason != "error" else 1
    finally:
        approvals.put(None)
        try:
            client.close()
        except Exception:
            pass
        transport.close()
        api.logout()
