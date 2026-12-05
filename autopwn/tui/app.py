"""The `autopwnai` terminal app: the student's view of a lab on the team server.

It signs in (server → pinned certificate → lab → PIN, `tui.team`), then opens
the lab workspace over the pinned TLS WebSocket and talks to the engine on the
server only through `EngineClient` (JSON commands and events). The agent, its
tools, the models and every key stay on the server. Engine events arrive
through `post_message` (thread-safe); approvals are events answered by command.
Every control is reachable three ways: `/command`, Ctrl+P, and Ctrl+X <key>.
"""
from __future__ import annotations

import os
import threading
import time

from rich.text import Text
from rich.theme import Theme
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.message import Message
from textual.screen import ModalScreen, Screen
from textual.widgets import Input, Static

from ..ui.theme import BLUE, FAINT, GRAY, GREEN, WHITE
from . import commands
from .dialogs import (
    ApprovalDialog,
    ContextDialog,
    FindingsDialog,
    HelpDialog,
    MemoryDialog,
    PickerDialog,
    PickItem,
    ReportDialog,
    ScopeDialog,
    ToolsDialog,
    command_items,
    model_items,
    session_items,
)
from .main import MainScreen

IDLE_LOCK = 15 * 60                     # lock after 15 minutes without input
NO_MODEL = "ask your supervisor to enable a model for this lab"

MARKDOWN_THEME = Theme({
    "markdown.h1": f"bold {GREEN}", "markdown.h1.border": GREEN,
    "markdown.h2": f"bold {WHITE}", "markdown.h3": f"bold {WHITE}",
    "markdown.h4": f"bold {GRAY}", "markdown.h5": GRAY, "markdown.h6": GRAY,
    "markdown.code": BLUE, "markdown.code_block": WHITE, "markdown.link": f"underline {BLUE}",
    "markdown.link_url": BLUE, "markdown.item.bullet": GREEN, "markdown.item.number": GREEN,
    "markdown.block_quote": GRAY, "markdown.hr": FAINT, "markdown.strong": f"bold {WHITE}",
    "markdown.em": f"italic {WHITE}", "markdown.table.header": f"bold {GREEN}",
})


class EngineEvent(Message):
    def __init__(self, record: dict) -> None:
        super().__init__()
        self.record = record


class LeaderDialog(ModalScreen[str]):
    """Ctrl+X: shows the shortcut keys and returns the next key pressed."""

    def compose(self) -> ComposeResult:
        t = Text()
        keyed = [c for c in commands.COMMANDS if c.key]
        for i, c in enumerate(keyed):
            t.append(f"{c.key} ", style=f"bold {GREEN}")
            t.append(f"{c.name:<12}", style=WHITE)
            if i % 7 == 6 and i != len(keyed) - 1:
                t.append("\n")
        with Vertical(classes="leader"):
            yield Static(Text("ctrl+x", style=f"bold {GRAY}"))
            yield Static(t)

    def on_key(self, event) -> None:
        event.stop()
        self.dismiss(event.key)


class FatalScreen(Screen):
    BINDINGS = [Binding("q", "app.exit", "quit"), Binding("escape", "app.exit", "quit")]

    def __init__(self, message: str) -> None:
        super().__init__()
        self.message = message

    def compose(self) -> ComposeResult:
        yield Static(Text(f"AutoPwn AI could not start\n\n{self.message}\n\npress q to quit", style=WHITE),
                     id="fatal")


class AutoPwnApp(App):
    CSS_PATH = "app.tcss"
    TITLE = "AutoPwn AI"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("ctrl+c", "copy_or_quit", "copy / quit", priority=True),
        Binding("ctrl+p", "command_menu", "commands", priority=True),
        Binding("ctrl+x", "leader", "shortcuts", priority=True),
        Binding("f1", "help", show=False),
    ]

    def __init__(self, team: dict | None = None, *, transport=None, **kw) -> None:
        """`team`: {"api": a signed-in ApiClient} skips the login screen; {"address": …}
        starts it at that server. `transport`: an already open workspace transport
        (tests and tools), used as it is, without signing in."""
        super().__init__(**kw)
        from ..service import EngineClient
        self.team = dict(team or {})
        self.client: EngineClient | None = None
        self._client: EngineClient | None = EngineClient(transport) if transport is not None else None
        self.api = None
        self.transport = transport
        self.team_label = ""
        self.offline = self._locked = False
        self.idle_lock = self.team.get("idle_lock", IDLE_LOCK)
        self._last_input = time.monotonic()
        self.main: MainScreen | None = None
        self.provider_ok = False
        self._exiting = False
        self._quit_armed = 0.0

    def on_mount(self) -> None:
        self.console.push_theme(MARKDOWN_THEME)
        self.set_interval(10, self._check_idle)
        if self._client is not None:                             # a workspace that is already open
            self._begin()
            return
        from .team import TeamLoginScreen
        if self.team.get("api") is not None:                     # already signed in (`autopwnai login --lab`, tests)
            self._signed_in(self.team["api"])
        else:
            self.push_screen(TeamLoginScreen(address=self.team.get("address")), self._signed_in)

    def _begin(self) -> None:
        try:
            self._client.start()
        except Exception as e:
            self.push_screen(FatalScreen(f"{type(e).__name__}: {e}"))
            return
        self.client = self._client
        self.client.subscribe(lambda rec: self.post_message(EngineEvent(rec)))
        self.main = MainScreen()
        self.push_screen(self.main)
        self._startup()                                          # the server's model, scope and rules

    @property
    def session(self) -> None:
        """Always None: the engine session runs on the team server, never in the app."""
        return None

    # ── sign-in and the workspace connection (T7.4) ───────────────────
    def _signed_in(self, api) -> None:
        if api is None:
            self.exit()
            return
        self.api = api
        self.team_label = f"{api.lab.get('name', '')} · {api.user.get('username', '')}"
        self._connect_workspace()

    @work(thread=True, group="team-connect", exit_on_error=False)
    def _connect_workspace(self) -> None:
        from ..client.remote import RemoteTransport
        from ..core.settings import data_dir
        from ..service import EngineClient
        try:
            self.transport = RemoteTransport(self.api, downloads=data_dir() / "labs" / self.api.lab["id"])
            self.transport.connect()
        except Exception as e:
            self.call_from_thread(self.push_screen, FatalScreen(f"could not open the lab workspace: {e}"))
            return
        self._client = EngineClient(self.transport)
        self.call_from_thread(self._begin)

    async def on_event(self, event) -> None:
        from textual import events
        if isinstance(event, events.Key | events.MouseDown | events.Paste):
            self._last_input = time.monotonic()
        await super().on_event(event)

    def _check_idle(self) -> None:
        if self.api is not None and not self._locked and time.monotonic() - self._last_input > self.idle_lock:
            self.lock(f"locked after {int(self.idle_lock // 60) or 1} minute(s) without activity — your agent "
                      "keeps working on the server")

    def lock(self, reason: str) -> None:
        """Hide the workspace and drop the tokens; the PIN opens it again."""
        from .team import LockScreen
        if self._locked or self.api is None:
            return
        self._locked = True
        if self.transport is not None:
            self.transport.close()
        threading.Thread(target=self.api.logout, daemon=True).start()
        self.push_screen(LockScreen(self.api, reason), self._unlocked)

    def _unlocked(self, _ok) -> None:
        self._last_input = time.monotonic()
        self._reconnect_after_unlock()

    @work(thread=True, group="team-connect", exit_on_error=False)
    def _reconnect_after_unlock(self) -> None:
        try:
            self.transport.connect()
            self.client.start()                                   # reattaches to the running session
        except Exception as e:
            self._locked = False
            self.call_from_thread(self.lock, f"could not reopen the workspace: {e}")
            return
        self._locked = self.offline = False
        self.call_from_thread(self._resync, "unlocked")

    def _resync(self, why: str) -> None:
        if self.main is None or not self.main.is_mounted:
            return
        self.main.clear()
        self.main.replay(self.client.conversation())
        self.main.notice(f"{why} — {self.client.turns} turn(s) on the server", "success")

    @work(thread=True, group="startup", exit_on_error=False)
    def _startup(self) -> None:
        try:
            state = self.client.ready()
        except Exception as e:
            from ..service.types import ReadyState
            state = ReadyState(False, f"{type(e).__name__}: {e}")
        self.call_from_thread(self._startup_done, state)

    def _startup_done(self, state) -> None:
        self.provider_ok = state.ok
        m = self.main
        if m is None:
            return
        if self.client.auto_selected:
            m.notice(f"using {self.client.auto_selected}")
        if not state.ok:
            m.notice(state.message, "error")
            m.notice(f"the agent can't run yet — {NO_MODEL}", "warning")
        for w in state.warnings:
            m.notice(w, "warning")
        m.refresh_status()

    def on_engine_event(self, message: EngineEvent) -> None:
        kind = message.record.get("kind")
        if kind == "connection.lost":
            self.offline = True
            if self.main is not None and self.main.is_mounted:
                self.main.notice("offline — the server can't be reached; actions are paused while reconnecting",
                                 "warning")
                self.main.refresh_status()
            return
        if kind == "connection.restored":
            self.offline = False
            self._resync("back online")
            return
        if kind == "connection.signed_out":
            self.offline = False
            self.lock("signed out by the server (idle too long, ended by your supervisor, or expired) — enter "
                      "your PIN to continue")
            return
        if kind == "notice":
            if self.main is not None and self.main.is_mounted:
                self.main.notice(str(message.record.get("text", "")), message.record.get("level", "system"))
            return
        if kind == "approval.request":
            self._ask_approval(message.record)
            return
        if kind == "approval.withdrawn":
            if isinstance(self.screen, ApprovalDialog) and self.screen.approval_id == message.record.get("id"):
                self.screen.dismiss(False)
            return
        if self.main is not None and self.main.is_mounted:
            self.main.on_engine(message.record)

    def refresh_status(self) -> None:
        if self.main is not None and self.main.is_mounted:
            self.main.refresh_status()

    def _ask_approval(self, rec: dict) -> None:
        """The engine asks (approval.request); the answer goes back as a command."""
        aid = rec.get("id", "")
        if self._exiting:
            self.client.answer_approval(aid, False)
            return

        def done(result) -> None:
            if self.client is not None and not self._exiting:
                self.client.answer_approval(aid, bool(result))
        dialog = ApprovalDialog(rec.get("tool", "tool"), rec.get("source", ""), dict(rec.get("arguments") or {}))
        dialog.approval_id = aid
        self.push_screen(dialog, done)

    def run_command(self, cmd: commands.Command, arg: str = "") -> None:
        if cmd.name == "model" and arg:
            self.apply_model(arg)
        elif cmd.name == "mode" and arg:
            self.set_mode("hitl" if arg.lower().startswith(("h", "manual", "on")) else "autonomous")
        elif cmd.name == "export" and arg:
            words = arg.lower().split()
            fmt = next((w for w in words if w in ("txt", "md", "html")), "txt")
            self.export_chat(fmt, tools="clean" not in words)
        elif cmd.name == "copy" and arg:
            if arg.strip().isdigit():
                self.copy_answer(int(arg))
            else:
                self.action_copy(everything=arg.lower().startswith(("all", "chat")))
        else:
            getattr(self, f"action_{cmd.action}")()

    def action_command_menu(self) -> None:
        def chosen(name):
            if name and (parsed := commands.parse(f"/{name}")):
                self.run_command(*parsed)
        self.push_screen(PickerDialog("Commands", command_items(), placeholder="search commands"), chosen)

    def action_leader(self) -> None:
        def pressed(key):
            cmd = commands.BY_KEY.get(key or "")
            if cmd:
                self.run_command(cmd)
        self.push_screen(LeaderDialog(), pressed)

    def action_open_model(self) -> None:
        def chosen(model_id):
            if model_id:
                self.apply_model(model_id)
        self.push_screen(PickerDialog("Models", loader=lambda: model_items(self.client),
                                      placeholder="search the models this lab offers",
                                      empty=f"this lab offers no model yet — {NO_MODEL}"), chosen)

    def apply_model(self, model_id: str) -> None:
        self.main.notice(f"switching to {model_id}…")
        self._set_model(model_id)

    @work(thread=True, group="model", exit_on_error=False)
    def _set_model(self, model_id: str) -> None:
        try:
            state = self.client.set_model(model_id)
        except Exception as e:                       # e.g. a model the lab doesn't offer
            from ..service.types import ReadyState
            state = ReadyState(False, str(e))
        self.call_from_thread(self._model_set, model_id, state)

    def _model_set(self, model_id: str, state) -> None:
        self.provider_ok = state.ok
        if state.ok:
            self.main.notice(f"model {model_id}", "success")
            for w in state.warnings:
                self.main.notice(w, "warning")
        else:
            self.main.notice(state.message, "error")
        self.main.refresh_status()

    def action_open_tools(self) -> None:
        self.push_screen(ToolsDialog())

    def action_open_context(self) -> None:
        self.push_screen(ContextDialog(), lambda _r: self.refresh_status())

    def action_open_findings(self) -> None:
        self.push_screen(FindingsDialog())

    def action_open_report(self) -> None:
        self.push_screen(ReportDialog())

    def action_open_memory(self) -> None:
        self.push_screen(MemoryDialog())

    def action_help(self) -> None:
        self.push_screen(HelpDialog())

    def action_open_scope(self) -> None:
        self.push_screen(ScopeDialog())

    def action_open_sessions(self) -> None:
        def chosen(path):
            if path:
                self._switch_session(resume=path)
        self.push_screen(PickerDialog("Sessions", session_items(self.client),
                                      placeholder="search sessions",
                                      empty="no earlier sessions yet"), chosen)

    def action_toggle_mode(self) -> None:
        self.set_mode("autonomous" if self.client.mode == "hitl" else "hitl")

    def set_mode(self, mode: str) -> None:
        self.client.set_mode(mode)
        self.main.notice("human-in-the-loop — you approve every tool call" if mode == "hitl"
                         else "autonomous — the agent runs tools itself; gated tools still ask")
        self.main.refresh_status()

    def action_compact(self) -> None:
        if self.client.busy:
            self.notify("wait for the current turn", severity="warning")
            return
        did = self.client.compact()
        self.main.notice("older turns summarized into working memory" if did else "nothing to compact yet",
                         "success" if did else "system")
        self.main.refresh_status()

    def action_export(self) -> None:
        def chosen(choice):
            if choice:
                fmt, _, mode = choice.partition(":")
                self.export_chat(fmt, tools=mode != "clean")
        items = [
            PickItem("txt:clean", "Text", "your questions and the answers, plain and clean", ".txt"),
            PickItem("txt:full", "Text — with tool activity", "also the tools the agent ran", ".txt"),
            PickItem("md:full", "Markdown", "questions, answers and tool activity", ".md"),
            PickItem("md:clean", "Markdown — conversation only", "just your questions and the answers", ".md"),
            PickItem("html:full", "HTML", "styled page for the browser or print to PDF", ".html"),
            PickItem("html:clean", "HTML — conversation only", "styled, without tool activity", ".html"),
        ]
        self.push_screen(PickerDialog("Export chat", items, placeholder="format"), chosen)

    def export_chat(self, fmt: str = "txt", *, tools: bool = True) -> None:
        if not self.client.turns and not self.client.chat_entries():
            self.main.notice("nothing to export yet — send a message first")
            return
        try:
            path = self.client.export_chat(fmt, tools=tools)
        except Exception as e:
            self.main.notice(f"export failed: {e}", "error")
            return
        self.main.notice(f"chat exported → {path.resolve()}", "success")

    def action_new_session(self) -> None:
        self._switch_session()

    def _switch_session(self, resume: str | None = None) -> None:
        if self.client.busy:
            self.notify("wait for the current turn (esc interrupts)", severity="warning")
            return
        try:
            deltas = self.client.new_session(resume=resume)
        except Exception as e:
            self.push_screen(FatalScreen(f"{type(e).__name__}: {e}"))
            return
        self.main.clear()
        if resume:
            self.main.replay(self.client.conversation())
            self.main.notice(f"resumed — {self.client.turns} turns, working memory restored", "success")
        else:
            for host, summary in deltas.items():
                self.main.notice(f"previous session saved · {host}: {summary}")
        self._startup()

    def _close_session(self) -> None:
        if self._exiting:
            return
        if self.client is None:          # never got past the login screen
            if self.api is not None:
                self.api.logout()
            return
        self._exiting = True
        try:
            self.client.close()          # the service cancels a running turn and refuses pending approvals
        except Exception:
            pass
        if self.transport is not None:   # drop the socket and the tokens
            self.transport.close()
        if self.api is not None:
            self.api.logout()

    def copy_to_clipboard(self, text: str) -> None:
        """OSC 52 for terminals that support it, plus the desktop clipboard tool
        (wl-copy / xclip / xsel / pbcopy) for those that do not."""
        super().copy_to_clipboard(text)
        if not self.is_headless:
            threading.Thread(target=_system_copy, args=(text,), daemon=True).start()

    def selected_text(self) -> str:
        text = self.screen.get_selected_text() or ""
        focused = self.focused
        if not text and isinstance(focused, Input) and focused.selected_text:
            text = focused.selected_text
        return text

    def action_copy_or_quit(self) -> None:
        """ctrl+c: copy the selection; otherwise clear the prompt; otherwise
        quit on a second press."""
        if text := self.selected_text():
            self.copy_to_clipboard(text)
            self.screen.clear_selection()
            self.notify(f"copied {len(text):,} characters", timeout=2)
            return
        prompt = self.main.prompt if self.main is not None and self.screen is self.main else None
        if prompt is not None and prompt.value:
            prompt.value = ""
            return
        if time.monotonic() - self._quit_armed < 2.0:
            self.action_save_quit()
            return
        self._quit_armed = time.monotonic()
        self.notify("press ctrl+c again to quit  ·  select text with the mouse, then ctrl+c to copy", timeout=2)

    def action_copy(self, everything: bool = False) -> None:
        if everything:
            from ..session.transcript import chat_text
            text = chat_text(self.client.chat_entries(), self.client.chat_meta())
            what = "whole chat"
        else:
            text = self.client.last_answer
            what = "last answer"
        if not text:
            self.main.notice("nothing to copy yet")
            return
        self.copy_to_clipboard(text)
        self.main.notice(f"{what} copied to the clipboard ({len(text):,} characters)", "success")

    def copy_answer(self, number: int) -> None:
        from ..session.transcript import build_turns
        turns = build_turns(self.client.chat_entries())
        if not 1 <= number <= len(turns) or not turns[number - 1].answer:
            self.main.notice(f"no answer #{number} — answers are numbered 1 to {len(turns)}", "error")
            return
        text = turns[number - 1].answer
        self.copy_to_clipboard(text)
        self.main.notice(f"answer #{number} copied to the clipboard ({len(text):,} characters)", "success")

    def action_save_quit(self) -> None:
        self._close_session()
        self.exit()

    async def action_quit(self) -> None:
        self.action_save_quit()

    def on_unmount(self) -> None:
        self._close_session()


def _system_copy(text: str) -> None:
    import shutil
    import subprocess
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"],
                ["pbcopy"]):
        if cmd[0] == "wl-copy" and not os.environ.get("WAYLAND_DISPLAY"):
            continue
        if cmd[0] in ("xclip", "xsel") and not os.environ.get("DISPLAY"):
            continue
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode("utf-8"), stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=3, check=False)
                return
            except (OSError, subprocess.SubprocessError):
                continue


def run_app(team: dict | None = None) -> None:
    AutoPwnApp(team=team or {}).run()


__all__ = ["AutoPwnApp", "EngineEvent", "run_app"]
