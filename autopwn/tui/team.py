"""Opening a lab on the team server (T7.1–T7.3), in the app.

    server  → the servers found on the LAN (one found: chosen for you), or an address
    confirm → first time only: the certificate fingerprint, to compare with the server's screen
    lab     → your username, then every open lab; labs you are not in are greyed out
    PIN     → your PIN, at every launch (a one-time PIN must be changed first)

Dismisses with a signed-in ApiClient, or None if the student quits. Nothing
secret is written to disk: the PIN goes to the server and is forgotten.
"""
from __future__ import annotations

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Button, ContentSwitcher, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from ..ui.theme import FAINT, GRAY, GREEN, ORANGE, RED, WHITE

STEPS = ("server", "confirm", "lab", "pin", "newpin")


class TeamLoginScreen(Screen):
    BINDINGS = [Binding("escape", "back", "back", show=False)]

    def __init__(self, *, address: str | None = None, known=None, discover=None, api_factory=None) -> None:
        super().__init__()
        from ..client import connect
        self.connect = connect
        self.known = known or connect.KnownServers()
        self._discover = discover or connect.discover
        self._api_factory = api_factory              # tests: lambda connection -> ApiClient
        self.address = address
        self.found: list = []
        self.probe = None
        self.api = None
        self.labs: list[dict] = []
        self.lab_id = ""
        self.username = ""
        self._pin = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="team"):
            yield Label("AutoPwn — team server", id="team-title")
            yield Static("", id="team-where")
            with ContentSwitcher(initial="server", id="team-body"):
                with Vertical(id="server"):
                    yield Static(Text("Looking for the team server on this network…", style=GRAY), id="srv-status")
                    yield OptionList(id="srv-list")
                    yield Label("or type its address (host or host:port)", classes="field")
                    yield Input(placeholder="10.0.0.5:8443", id="srv-addr")
                with Vertical(id="confirm"):
                    yield Static("", id="fp-text")
                    with Horizontal(classes="dialog-buttons"):
                        yield Button("It matches — connect", id="fp-yes", variant="success")
                        yield Button("Cancel", id="fp-no")
                with Vertical(id="lab"):
                    yield Label("username", classes="field")
                    yield Input(placeholder="your username", id="lab-user")
                    yield OptionList(id="lab-list")
                with Vertical(id="pin"):
                    yield Static("", id="pin-lab")
                    yield Label("PIN", classes="field")
                    yield Input(password=True, placeholder="your PIN", id="pin-in")
                with Vertical(id="newpin"):
                    yield Static(Text("This was a one-time PIN. Choose your own (6+ digits, not easy to guess).",
                                      style=WHITE))
                    yield Label("new PIN", classes="field")
                    yield Input(password=True, id="np-1")
                    yield Label("again", classes="field")
                    yield Input(password=True, id="np-2")
            yield Static("", id="team-msg")

    # ── helpers ────────────────────────────────────────────────────────
    def _go(self, step: str) -> None:
        self.query_one("#team-body", ContentSwitcher).current = step
        focus = {"server": "#srv-addr", "lab": "#lab-user", "pin": "#pin-in", "newpin": "#np-1", "confirm": "#fp-yes"}
        self.query_one(focus[step]).focus()
        where = []
        if self.probe is not None:
            where.append(self.probe.address)
        if self.lab_id:
            where.append(self.lab_id)
        self.query_one("#team-where", Static).update(Text(" · ".join(where), style=FAINT))

    def _msg(self, text: str, color: str = ORANGE) -> None:
        self.query_one("#team-msg", Static).update(Text(text, style=color))

    @property
    def step(self) -> str:
        return self.query_one("#team-body", ContentSwitcher).current or "server"

    def action_back(self) -> None:
        back = {"confirm": "server", "lab": "server", "pin": "lab"}.get(self.step)
        if back is None:
            self.dismiss(None)
            return
        self._msg("")
        self._go(back)

    # ── 1. server ──────────────────────────────────────────────────────
    def on_mount(self) -> None:
        self._go("server")
        if self.address:
            self._probe(self.address)
        else:
            self._find()

    @work(thread=True, exclusive=True, group="team-find", exit_on_error=False)
    def _find(self) -> None:
        found = self._discover(2.0)
        self.app.call_from_thread(self._found, found)

    def _found(self, found: list) -> None:
        self.found = found
        ol = self.query_one("#srv-list", OptionList)
        ol.clear_options()
        status = self.query_one("#srv-status", Static)
        if not found:
            status.update(Text("No server answered on this network. Type its address below "
                               "(your supervisor has it).", style=ORANGE))
            return
        for c in found:
            pinned = self.known.get(c.address) is not None
            ol.add_option(Option(Text.assemble((c.name, WHITE), (f"   {c.address}", GRAY),
                                               ("   pinned" if pinned else "   new", GREEN if pinned else FAINT)),
                                 id=c.address))
        status.update(Text(f"{len(found)} server(s) found", style=GRAY))
        if len(found) == 1:                              # only one: use it
            self._probe(found[0].address, name=found[0].name)
        else:
            ol.focus()

    @on(OptionList.OptionSelected, "#srv-list")
    def _picked_server(self, event: OptionList.OptionSelected) -> None:
        c = next((c for c in self.found if c.address == event.option.id), None)
        self._probe(event.option.id, name=c.name if c else "")

    @on(Input.Submitted, "#srv-addr")
    def _typed_server(self, event: Input.Submitted) -> None:
        if event.value.strip():
            self._probe(event.value.strip())

    @work(thread=True, exclusive=True, group="team-probe", exit_on_error=False)
    def _probe(self, address: str, name: str = "") -> None:
        self.app.call_from_thread(self._msg, f"checking {address}…", GRAY)
        try:
            pr = self.connect.probe(address, self.known)
        except self.connect.PinMismatch as e:
            self.app.call_from_thread(self._msg, str(e), RED)
            return
        except (OSError, ValueError) as e:
            self.app.call_from_thread(self._msg, f"can't reach {address}: {e}", RED)
            return
        self.app.call_from_thread(self._probed, pr, name)

    def _probed(self, pr, name: str) -> None:
        self.probe, self._name = pr, name
        self._msg("")
        if pr.pinned:
            self._connect()
            return
        t = Text()
        t.append("First connection to ", style=WHITE)
        t.append(f"{name + ' ' if name else ''}{pr.address}\n\n", style=f"bold {WHITE}")
        t.append("Its certificate fingerprint (SHA-256):\n\n", style=GRAY)
        t.append(pr.fingerprint + "\n\n", style=f"bold {GREEN}")
        t.append("Compare it with the fingerprint the server shows (ask your supervisor). Connect only if they "
                 "are the same: from now on this computer refuses any other certificate for this address.",
                 style=GRAY)
        self.query_one("#fp-text", Static).update(t)
        self._go("confirm")

    @on(Button.Pressed, "#fp-yes")
    def _accepted(self) -> None:
        self._connect()

    @on(Button.Pressed, "#fp-no")
    def _declined(self) -> None:
        self.probe = None
        self._msg("not connected: nothing was sent to that server")
        self._go("server")

    def _connect(self) -> None:
        conn = self.connect.accept(self.probe, self.known, name=getattr(self, "_name", ""))
        if self._api_factory is not None:
            self.api = self._api_factory(conn)
        else:
            from ..client.api import ApiClient
            self.api = ApiClient(conn.base_url, ssl_context=conn.ssl)
        self._go("lab")

    # ── 2. username → labs ─────────────────────────────────────────────
    @on(Input.Submitted, "#lab-user")
    def _user(self, event: Input.Submitted) -> None:
        self.username = event.value.strip()
        if self.username:
            self._load_labs()

    @work(thread=True, exclusive=True, group="team-labs", exit_on_error=False)
    def _load_labs(self) -> None:
        from ..client.api import ApiError
        try:
            labs = self.api.labs(self.username)
        except ApiError as e:
            self.app.call_from_thread(self._msg, str(e), RED)
            return
        self.app.call_from_thread(self._show_labs, labs)

    def _show_labs(self, labs: list[dict]) -> None:
        self.labs = labs
        ol = self.query_one("#lab-list", OptionList)
        ol.clear_options()
        for lab in labs:
            member = lab.get("member", True)
            ol.add_option(Option(Text.assemble((lab["name"], WHITE if member else FAINT),
                                               (f"   {lab['id']}", GRAY if member else FAINT),
                                               ("" if member else "   not a member", FAINT)),
                                 id=lab["id"], disabled=not member))
        if not labs:
            self._msg("no lab is open right now", ORANGE)
        elif not any(lab.get("member", True) for lab in labs):
            self._msg(f"{self.username} is not in any open lab — check the username, or ask your supervisor", ORANGE)
        else:
            self._msg("")
            ol.focus()
            ol.highlighted = next(i for i, lab in enumerate(labs) if lab.get("member", True))

    @on(OptionList.OptionSelected, "#lab-list")
    def _picked_lab(self, event: OptionList.OptionSelected) -> None:
        self.lab_id = event.option.id
        name = next((lab["name"] for lab in self.labs if lab["id"] == self.lab_id), self.lab_id)
        self.query_one("#pin-lab", Static).update(Text.assemble(("Open ", GRAY), (name, f"bold {WHITE}"),
                                                                (f"  ({self.lab_id}) as ", GRAY),
                                                                (self.username, WHITE)))
        self.query_one("#pin-in", Input).value = ""
        self._go("pin")

    # ── 3. PIN ─────────────────────────────────────────────────────────
    @on(Input.Submitted, "#pin-in")
    def _pin_entered(self, event: Input.Submitted) -> None:
        pin, event.input.value = event.value, ""
        if pin:
            self._open(pin)

    @work(thread=True, exclusive=True, group="team-open", exit_on_error=False)
    def _open(self, pin: str) -> None:
        from ..client.api import ApiError
        self.app.call_from_thread(self._msg, "opening the lab…", GRAY)
        try:
            self.api.open_lab(self.lab_id, self.username, pin)
        except ApiError as e:
            self.app.call_from_thread(self._msg, str(e), RED)
            return
        self._pin = pin if self.api.must_change_pin else ""        # needed once, to change it
        self.app.call_from_thread(self._opened)

    def _opened(self) -> None:
        if self.api.must_change_pin:
            self._msg("")
            self._go("newpin")
            return
        self.dismiss(self.api)

    @on(Input.Submitted, "#np-1")
    def _np1(self) -> None:
        self.query_one("#np-2", Input).focus()

    @on(Input.Submitted, "#np-2")
    def _np2(self) -> None:
        a, b = self.query_one("#np-1", Input).value, self.query_one("#np-2", Input).value
        if a != b:
            self._msg("the two PINs differ")
            self.query_one("#np-1", Input).value = self.query_one("#np-2", Input).value = ""
            self.query_one("#np-1", Input).focus()
            return
        self._change(a)

    @work(thread=True, exclusive=True, group="team-pin", exit_on_error=False)
    def _change(self, new: str) -> None:
        from ..client.api import ApiError
        try:
            self.api.change_pin(self._pin, new)
        except ApiError as e:
            self.app.call_from_thread(self._msg, str(e), RED)
            return
        self._pin = ""
        self.app.call_from_thread(self.dismiss, self.api)


class LockScreen(Screen):
    """Idle or signed out: the workspace is hidden until the PIN is entered
    again. The agent's session keeps running on the server."""
    BINDINGS = [Binding("escape", "noop", show=False)]

    def __init__(self, api, reason: str) -> None:
        super().__init__()
        self.api, self.reason = api, reason

    def compose(self) -> ComposeResult:
        with Vertical(id="team"):
            yield Label("AutoPwn — locked", id="team-title")
            yield Static(Text(self.reason, style=GRAY), id="lock-reason")
            yield Static(Text.assemble((self.api.lab.get("name", ""), f"bold {WHITE}"),
                                       (f"  ({self.api.lab.get('id', '')}) · ", GRAY),
                                       (self.api.user.get("username", ""), WHITE)))
            yield Label("PIN", classes="field")
            yield Input(password=True, placeholder="your PIN", id="lock-pin")
            yield Static(Text("ctrl+c quits", style=FAINT))
            yield Static("", id="team-msg")

    def on_mount(self) -> None:
        self.query_one("#lock-pin", Input).focus()

    def action_noop(self) -> None:
        pass

    @on(Input.Submitted, "#lock-pin")
    def _entered(self, event: Input.Submitted) -> None:
        pin, event.input.value = event.value, ""
        if pin:
            self._unlock(pin)

    @work(thread=True, exclusive=True, group="team-unlock", exit_on_error=False)
    def _unlock(self, pin: str) -> None:
        from ..client.api import ApiError
        self.app.call_from_thread(self._msg, "checking…", GRAY)
        try:
            self.api.open_lab(self.api.lab["id"], self.api.user["username"], pin)
        except ApiError as e:
            self.app.call_from_thread(self._msg, str(e), RED)
            return
        self.app.call_from_thread(self.dismiss, True)

    def _msg(self, text: str, color: str = ORANGE) -> None:
        self.query_one("#team-msg", Static).update(Text(text, style=color))
