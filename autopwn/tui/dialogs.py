"""Dialogs. Every list dialog shares one searchable picker; forms are compact."""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label, OptionList, RadioButton, RadioSet, Static
from textual.widgets.option_list import Option

from ..ui.theme import FAINT, GRAY, GREEN, ORANGE, RED, WHITE
from . import commands
from .messages import SEV_COLOR


@dataclass
class PickItem:
    id: str
    label: str
    detail: str = ""
    tag: str = ""
    group: str = ""
    disabled: bool = False


def fuzzy_score(query: str, text: str) -> int:
    """0 = no match. Prefers contiguous and early matches."""
    q, t = query.casefold(), text.casefold()
    if not q:
        return 1
    if q in t:
        return 1000 - t.index(q)
    pos, score = 0, 0
    for ch in q:
        found = t.find(ch, pos)
        if found < 0:
            return 0
        score += 10 - min(9, found - pos)
        pos = found + 1
    return score


class Dialog(ModalScreen):
    BINDINGS = [Binding("escape", "close", "close")]
    TITLE = ""
    WIDTH = "medium"

    def header(self) -> Horizontal:
        return Horizontal(Label(self.TITLE, classes="dialog-title"),
                          Label("esc", classes="dialog-esc"), classes="dialog-header")

    def action_close(self) -> None:
        self.dismiss(None)

    @property
    def client(self):
        return self.app.client


class PickerDialog(Dialog):
    BINDINGS = [Binding("escape", "close", "close"),
                Binding("down", "move(1)", show=False, priority=True),
                Binding("up", "move(-1)", show=False, priority=True),
                Binding("pagedown", "move(10)", show=False, priority=True),
                Binding("pageup", "move(-10)", show=False, priority=True)]

    def __init__(self, title: str, items: list[PickItem] | None = None, *,
                 placeholder: str = "search", loader: Callable[[], list[PickItem]] | None = None,
                 empty: str = "nothing here", footer: str = "", allow_custom: bool = False) -> None:
        super().__init__()
        self.TITLE = title
        self.items = items or []
        self.placeholder, self.loader, self.empty = placeholder, loader, empty
        self.footer, self.allow_custom = footer, allow_custom

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield self.header()
            yield Input(placeholder=self.placeholder, id="pick-search")
            yield OptionList(id="pick-list")
            yield Static(Text(self.footer or "↑↓ move · enter select · esc close", style=FAINT),
                         id="pick-footer")

    def on_mount(self) -> None:
        self.query_one("#pick-search", Input).focus()
        if self.loader:
            self._show_items([PickItem("", "loading…", disabled=True)])
            self._load()
        else:
            self._show_items(self.items)

    @work(thread=True, exclusive=True, group="picker")
    def _load(self) -> None:
        items = self.loader()
        self.app.call_from_thread(self._loaded, items)

    def _loaded(self, items: list[PickItem]) -> None:
        self.items = items
        self._filter(self.query_one("#pick-search", Input).value)

    @on(Input.Changed, "#pick-search")
    def _changed(self, event: Input.Changed) -> None:
        self._filter(event.value)

    def _filter(self, query: str) -> None:
        if not query.strip():
            self._show_items(self.items)
            return
        scored = [(fuzzy_score(query, f"{i.label} {i.detail} {i.group}"), i) for i in self.items
                  if not i.disabled]
        self._show_items([i for s, i in sorted(scored, key=lambda x: -x[0]) if s > 0], grouped=False)

    def _show_items(self, items: list[PickItem], grouped: bool = True) -> None:
        ol = self.query_one("#pick-list", OptionList)
        ol.clear_options()
        real = [i for i in items if not i.disabled or i.id]
        label_w = min(max((len(i.label) for i in real), default=0), 34)
        detail_w = min(max((len(i.detail) for i in real), default=0), 46)
        group = None
        for item in items:
            if grouped and item.group and item.group != group:
                group = item.group
                ol.add_option(Option(Text(group, style=f"bold {GREEN}"), disabled=True))
            ol.add_option(Option(self._line(item, label_w, detail_w), id=item.id or None,
                                 disabled=item.disabled))
        if ol.option_count == 0:
            ol.add_option(Option(Text(self.empty, style=GRAY), disabled=True))
        first = next((i for i in range(ol.option_count) if not ol.get_option_at_index(i).disabled), None)
        ol.highlighted = first

    def _line(self, item: PickItem, label_w: int = 0, detail_w: int = 0) -> Text:
        t = Text()
        t.append(f"{item.label:<{label_w}}", style=WHITE if not item.disabled else GRAY)
        if item.detail or detail_w:
            t.append(f"  {item.detail:<{detail_w}}", style=GRAY)
        if item.tag:
            t.append(f"  {item.tag}", style=GREEN)
        return t

    def action_move(self, delta: int) -> None:
        ol = self.query_one("#pick-list", OptionList)
        enabled = [i for i in range(ol.option_count) if not ol.get_option_at_index(i).disabled]
        if not enabled:
            return
        pos = enabled.index(ol.highlighted) if ol.highlighted in enabled else -1
        ol.highlighted = enabled[max(0, min(len(enabled) - 1, pos + delta))]

    @on(Input.Submitted, "#pick-search")
    def _submit(self, event: Input.Submitted) -> None:
        ol = self.query_one("#pick-list", OptionList)
        if ol.highlighted is not None:
            opt = ol.get_option_at_index(ol.highlighted)
            if opt.id and not opt.disabled:
                self.dismiss(opt.id)
                return
        if self.allow_custom and event.value.strip():
            self.dismiss(event.value.strip())

    @on(OptionList.OptionSelected, "#pick-list")
    def _selected(self, event: OptionList.OptionSelected) -> None:
        if event.option.id:
            self.dismiss(event.option.id)


def command_items() -> list[PickItem]:
    items = []
    for c in commands.COMMANDS:
        items.append(PickItem(c.name, f"/{c.name}", c.help, f"ctrl+x {c.key}" if c.key else ""))
        items += [PickItem(v.text, f"/{v.text}", v.help) for v in commands.VARIANTS
                  if v.text.split()[0] == c.name]
    return items


def model_items(client) -> list[PickItem]:
    """The models this lab offers, as the server lists them, grouped by provider."""
    active = client.model
    items = []
    for model_id in client.offered_models():
        provider, _, name = model_id.partition("/")
        items.append(PickItem(model_id, name or model_id, "", "● active" if model_id == active else "",
                              group=provider if name else ""))
    return items


def session_items(session) -> list[PickItem]:
    from datetime import datetime
    items = []
    for s in session.sessions():
        when = datetime.fromtimestamp(s["updated"]).strftime("%b %d %H:%M")
        scope = ", ".join(s["targets"][:2])
        detail = f"{when} · {s['turns']} turns" + (f" · {scope}" if scope else "")
        tag = f"{s['verified']} confirmed" if s["verified"] else ""
        items.append(PickItem(s["path"], s["title"], detail, tag))
    return items


class ScopeDialog(Dialog):
    """The lab's scope and rules, read-only: the supervisor sets them on the server."""
    TITLE = "Scope & rules"

    def compose(self) -> ComposeResult:
        s = self.client.state()                     # one snapshot for the whole view
        t = Table.grid(padding=(0, 2))
        t.add_column(style=GRAY)
        t.add_column(style=WHITE)
        for k, v in (("in scope", ", ".join(s["targets"]) or "none"),
                     ("out of scope", ", ".join(s["out_of_scope"]) or "none"),
                     ("domain", s["domain"] or "web"),
                     ("methodology", s.get("methodology", "")),
                     ("rate", s["rate_profile"]),
                     ("authorized", "yes" if s["authorized"] else "no")):
            t.add_row(k, str(v))
        with Vertical(classes="dialog"):
            yield self.header()
            yield Static(t, id="sc-body")
            yield Static(Text("Set by your supervisor for this lab. The server enforces it on every tool call; "
                              "ask your supervisor if a target is missing.", style=FAINT), id="sc-note")


class ReportDialog(Dialog):
    TITLE = "Report"

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield self.header()
            yield Static(Text("Built from confirmed findings only.", style=GRAY))
            with Horizontal(classes="checks"):
                yield Checkbox("PDF", value=True, id="r-pdf")
                yield Checkbox("HTML", value=True, id="r-html")
                yield Checkbox("JSON", value=True, id="r-json")
                yield Checkbox("Markdown", value=True, id="r-md")
                yield Checkbox("SARIF", value=False, id="r-sarif")
            with RadioSet(id="r-style"):
                yield RadioButton("technical — full evidence", value=True)
                yield RadioButton("executive — business summary")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Generate", id="r-go", variant="success")
            yield Static("", id="r-out")

    @on(Button.Pressed, "#r-go")
    def _go(self) -> None:
        formats = [f for f, wid in (("pdf", "#r-pdf"), ("html", "#r-html"), ("json", "#r-json"),
                                    ("md", "#r-md"), ("sarif", "#r-sarif")) if self.query_one(wid, Checkbox).value]
        if not formats:
            self._out(Text("pick at least one format", style=ORANGE))
            return
        style = "executive" if self.query_one("#r-style", RadioSet).pressed_index == 1 else "technical"
        self._out(Text("generating…", style=GRAY))
        self._build(formats, style)

    @work(thread=True, group="report")
    def _build(self, formats: list[str], style: str) -> None:
        self.app.call_from_thread(self._show, self.client.generate_report(formats, style))

    def _show(self, results: dict) -> None:
        if "_error" in results:
            self._out(Text(results["_error"], style=ORANGE))
            return
        t = Text()
        for fmt, r in results.items():
            if r.get("ok"):
                t.append(f"✓ {fmt:<5}", style=GREEN)
                t.append(f"{r['path']}\n", style=WHITE)
            else:
                t.append(f"✗ {fmt:<5}", style=RED)
                t.append(f"{r.get('error', '')[:110]}\n", style=GRAY)
        self._out(t)

    def _out(self, renderable) -> None:
        self.query_one("#r-out", Static).update(renderable)


class DetailListDialog(Dialog):
    """A list on top, the highlighted item's detail below."""
    WIDTH = "wide"

    def rows(self) -> list[tuple[str, Text]]:
        raise NotImplementedError

    def detail(self, key: str):
        raise NotImplementedError

    empty = "nothing here yet"

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide tall"):
            yield self.header()
            yield OptionList(id="dl-list")
            with VerticalScroll(id="dl-detail-box"):
                yield Static("", id="dl-detail")

    def on_mount(self) -> None:
        ol = self.query_one("#dl-list", OptionList)
        rows = self.rows()
        for key, line in rows:
            ol.add_option(Option(line, id=key))
        if not rows:
            self.query_one("#dl-detail", Static).update(Text(self.empty, style=GRAY))
        else:
            ol.highlighted = 0
        ol.focus()

    @on(OptionList.OptionHighlighted, "#dl-list")
    def _highlight(self, event: OptionList.OptionHighlighted) -> None:
        if event.option.id:
            self.query_one("#dl-detail", Static).update(self.detail(event.option.id))


class FindingsDialog(DetailListDialog):
    TITLE = "Findings"
    empty = "No findings yet. Only safely confirmed findings reach the report."
    # status → (mark, colour, sort order)
    MARKS = {"confirmed": ("✓ ", GREEN, 0), "detected": ("• ", ORANGE, 1),
             "inconclusive": ("? ", ORANGE, 2), "unconfirmed": ("✗ ", FAINT, 3)}

    def rows(self):
        self._by_id = {}
        out = []
        for f in sorted(self.client.findings(),
                        key=lambda f: (self.MARKS[f.status.value][2], -f.severity.cvss_score)):
            self._by_id[f.id] = f
            sev = f.severity.rating.value
            t = Text()
            mark, colour, _ = self.MARKS[f.status.value]
            t.append(mark, style=colour)
            t.append(f"{sev:<9}", style=f"bold {SEV_COLOR.get(sev, GRAY)}")
            t.append(f"{f.severity.cvss_score:<5}", style=GRAY)
            t.append(f.title, style=WHITE)
            t.append(f"  {(f.target.url or f.target.host)[:60]}", style=FAINT)
            out.append((f.id, t))
        return out

    def detail(self, key):
        f = self._by_id[key]
        d = Text()
        d.append(f"{f.title}\n", style=f"bold {WHITE}")
        d.append(f"{f.owasp}  {f.cwe}  ·  {f.severity.cvss_vector}\n\n", style=GRAY)
        for label, value in (("safe proof", f.safe_poc), ("request", f.evidence.request),
                             ("response", (f.evidence.response or "")[:400])):
            if value:
                d.append(f"{label:<12}", style=GREEN)
                d.append(f"{value}\n", style=WHITE if label == "safe proof" else GRAY)
        d.append("\ndetect      ", style="bold #6CB6FF")
        d.append(f"{f.detection_guidance}\n", style=WHITE)
        d.append("fix         ", style="bold #6CB6FF")
        d.append(f"{f.remediation}\n", style=WHITE)
        return d


class MemoryDialog(DetailListDialog):
    TITLE = "Long-term memory"
    empty = "Nothing remembered yet. Each session's findings and summary are saved per target when it ends."

    def rows(self):
        self._data = {d["target"]: d for d in self.client.memory_overview()}
        out = []
        for target, d in self._data.items():
            t = Text()
            t.append(target, style=f"bold {WHITE}")
            open_n = sum(1 for h in d["history"] if h["status"] == "open")
            t.append(f"  {len(d['facts'])} facts · {open_n} open · {len(d['episodes'])} sessions", style=GRAY)
            out.append((target, t))
        return out

    def detail(self, key):
        from datetime import datetime
        d = self._data[key]
        t = Text()
        if d["facts"]:
            t.append("facts\n", style=GREEN)
            for k, v in d["facts"].items():
                t.append(f"  {k}: ", style=GRAY)
                t.append(f"{json.dumps(v, default=str)[:160]}\n", style=WHITE)
        if d["history"]:
            t.append("findings\n", style=GREEN)
            for h in d["history"]:
                t.append(f"  {'open ' if h['status'] == 'open' else 'fixed'}  ",
                         style=ORANGE if h["status"] == "open" else GREEN)
                t.append(f"{h['severity']:<9}{h['title']}\n", style=WHITE)
        if d["episodes"]:
            t.append("sessions\n", style=GREEN)
            for ep in d["episodes"]:
                t.append(f"  {datetime.fromtimestamp(ep['at']):%b %d}  ", style=GRAY)
                t.append(f"{ep['summary'][:300]}\n", style=WHITE)
        return t


class ToolsDialog(DetailListDialog):
    TITLE = "Tools"

    def rows(self):
        self._info = {i["name"]: i for i in self.client.tools_info()}
        out = []
        for i in sorted(self._info.values(), key=lambda i: (i["source"] != "native", i["source"], i["name"])):
            t = Text()
            t.append(i["name"], style=WHITE)
            t.append(f"  {i['source']}", style=GRAY)
            t.append(f"  {i['phase']}", style=FAINT)
            if i["approval"]:
                t.append("  asks first", style=ORANGE)
            out.append((i["name"], t))
        return out

    def detail(self, key):
        return Text(self._info[key]["description"], style=WHITE)


class ContextDialog(Dialog):
    TITLE = "Context & memory"

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield self.header()
            yield Static("", id="ctx-body")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Compact now", id="ctx-compact")

    def on_mount(self) -> None:
        self._draw()

    def _draw(self) -> None:
        st = self.client.context_stats()
        width = 44
        used = min(width, round(st["percent"] / 100 * width))
        bar = Text()
        bar.append("█" * used, style=GREEN if st["percent"] < 70 else ORANGE)
        bar.append("░" * (width - used), style=FAINT)
        bar.append(f"  {st['percent']}% of {st['context_window']:,}", style=GRAY)
        t = Table.grid(padding=(0, 2))
        t.add_column(style=GRAY)
        t.add_column(style=WHITE)
        for k, v in (("model", st["model"]),
                     ("system prompt", f"{st['system_tokens']:,} tokens"),
                     ("conversation", f"{st['history_tokens']:,} tokens · {st['messages']} messages"),
                     ("compacts after", f"{st['compact_at']:,} tokens of conversation"),
                     ("working summary", f"{st['compactions']} compaction(s), {st['folded_messages']} messages folded"
                      if st["compactions"] else "not needed yet"),
                     ("session spend", f"{st['session_tokens']:,} tokens"
                      + (f" · ${st['session_cost']:.4f}" if st["session_cost"] else "")),
                     ("phase", " → ".join(st["phase_path"])),
                     ("long-term memory", "injected for in-scope targets" if st["targets"] else "no targets"),
                     ("secrets kept local", st["secrets_vaulted"]),
                     ("run folder", st["run_dir"])):
            t.add_row(k, str(v))
        self.query_one("#ctx-body", Static).update(Group(bar, Text(""), t))

    @on(Button.Pressed, "#ctx-compact")
    def _compact(self) -> None:
        self.app.action_compact()
        self._draw()


class HelpDialog(Dialog):
    TITLE = "Help"

    def compose(self) -> ComposeResult:
        t = Text()
        t.append("Type to talk to the agent. Commands start with /.\n\n", style=GRAY)
        for c in commands.COMMANDS:
            t.append(f"  /{c.name:<10}", style=f"bold {GREEN}")
            t.append(f"{('ctrl+x ' + c.key) if c.key else '':<10}", style=GRAY)
            t.append(f"{c.help}\n", style=WHITE)
            for v in commands.VARIANTS:
                if v.text.split()[0] == c.name:
                    t.append(f"    /{v.text:<18}", style=GREEN)
                    t.append(f"{v.help}\n", style=GRAY)
        t.append("    /copy N", style=GREEN)
        t.append(" " * 13 + "copy answer number N (shown under each answer)\n", style=GRAY)
        t.append("\n", style=GRAY)
        for k, what in (("tab", "switch autonomous / human-in-the-loop"), ("ctrl+p", "command menu"),
                        ("esc", "interrupt the agent"), ("pgup pgdn", "scroll"),
                        ("mouse drag", "select text in the chat"),
                        ("ctrl+c", "copy the selection · clear the prompt · twice to quit")):
            t.append(f"  {k:<20}", style=f"bold {WHITE}")
            t.append(f"{what}\n", style=GRAY)
        with Vertical(classes="dialog"):
            yield self.header()
            with VerticalScroll(id="help-scroll"):
                yield Static(t)


class ApprovalDialog(ModalScreen[bool]):
    BINDINGS = [Binding("a", "approve", "approve"), Binding("y", "approve", show=False),
                Binding("d", "deny", "decline"), Binding("n", "deny", show=False),
                Binding("escape", "deny", "decline")]

    def __init__(self, tool: str, source: str, args: dict) -> None:
        super().__init__()
        self.tool, self.source, self.args = tool, source, args
        self.approval_id = ""

    def compose(self) -> ComposeResult:
        body = Text()
        body.append(self.tool, style=f"bold {WHITE}")
        body.append(f"   {self.source}\n\n", style=GRAY)
        body.append(json.dumps(self.args, indent=2, default=str)[:1200], style=WHITE)
        with Vertical(classes="dialog approval"):
            yield Horizontal(Label("Run this tool?", classes="dialog-title"), classes="dialog-header")
            yield Static(body)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Approve  a", id="ap-yes", variant="success")
                yield Button("Decline  d", id="ap-no", variant="error")

    @on(Button.Pressed, "#ap-yes")
    def action_approve(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#ap-no")
    def action_deny(self) -> None:
        self.dismiss(False)
