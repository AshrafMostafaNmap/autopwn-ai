"""Command-line entrypoint for `autopwnai` / `autopwn`. With no arguments it
opens the app; subcommands manage providers, models and one-shot runs.
"""
from __future__ import annotations

import argparse
import json
import sys

from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__
from .ui.theme import THEME

console = Console(theme=THEME)


def cmd_app(args: argparse.Namespace) -> int:
    from .tui.app import run_app
    run_app(config_path=getattr(args, "config", None))
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    from .tui.app import run_app
    run_app(config_path=getattr(args, "config", None), setup=True)
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from .core.config import ConfigError
    from .session.engine import EngineSession
    try:
        session = EngineSession.create(config_path=args.config, goal="doctor", ephemeral=True)
    except ConfigError as e:
        console.print(f"[red]config error:[/] {e}")
        return 2
    try:
        cfg = session.config
        console.print(f"[bold]config[/]     {cfg.source or 'built-in defaults (+ app settings)'}")
        console.print(f"[bold]model[/]      {session.model}")
        active = next(p for p in session.provider_status() if p["active"]) \
            if any(p["active"] for p in session.provider_status()) else None
        if active:
            state = "[green]connected[/]" if active["connected"] else "[red]not connected[/]"
            console.print(f"[bold]provider[/]   {active['label']}  {state}  ({active['source']})")
        console.print(f"[bold]profile[/]    {cfg.run.profile} ({cfg.active_profile().max_steps} max steps)")
        console.print(f"[bold]tools[/]      {len(session.registry)} registered")
        _print_scanners()
        state = session.ready()
        for w in state.warnings:
            console.print(f"[yellow]! {w}[/]")
        if state.ok:
            console.print("[green]✓ ready[/] — credentials resolve and the model can call tools.")
            return 0
        console.print(f"[red]✗ not ready:[/] {state.message}")
        return 1
    finally:
        session.close()


def _print_scanners() -> None:
    from .setup.onboarding import scan
    from .setup.system import detect
    console.print(f"[bold]system[/]     {detect().summary()}")
    console.print("[bold]scanners[/]")
    for t in scan().tools:
        if t.path:
            console.print(f"  [green]✓[/] {t.name:<11} [muted]{t.purpose}[/]")
        else:
            console.print(f"  [muted]·[/] {t.name:<11} [muted]{t.purpose} — install:[/] {t.install}", soft_wrap=True)


def _bad_scope(entries: list[str]) -> str:
    from .govern.scope import invalid_entries
    return "; ".join(invalid_entries(entries))


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    import anyio

    from .core.config import ConfigError, load_config
    from .mcp.server import serve_stdio
    from .session.engine import EngineSession

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    targets = list(args.target or [])
    if not targets:
        print("mcp-serve needs at least one --target (the scope is fixed for the server's lifetime)",
              file=sys.stderr)
        return 2
    if bad := _bad_scope(targets + list(args.exclude or [])):
        print(f"invalid scope: {bad}", file=sys.stderr)
        return 2
    session = EngineSession.create(config=cfg, goal="mcp server", targets=targets, domain=args.domain)
    session.set_scope(out_of_scope=list(args.exclude or []), authorized=bool(args.authorize))
    if args.rate:
        session.set_rate_profile(args.rate)
    if not args.authorize:
        print("note: not authorized — only passive tools will run (add --authorize)", file=sys.stderr)
    try:
        anyio.run(serve_stdio, session, args.toolset)
    except KeyboardInterrupt:
        pass
    finally:
        session.close()
    return 0


def cmd_data(args: argparse.Namespace) -> int:
    """`autopwnai data`: the offline vulnerability data (NVD, CISA KEV, EPSS)."""
    from .core.settings import data_dir
    from .vulndb import VulnDB
    from .vulndb.feeds import update

    db = VulnDB(args.db or data_dir() / "vulndb.sqlite")
    try:
        if args.action == "update":
            years = [int(y) for y in args.years] if args.years else None
            console.print("[bold]updating vulnerability data[/] — "
                          + (f"from {args.source}" if args.source else "downloading public feeds (NVD, CISA KEV, EPSS)"))
            done = update(db, nvd_years=years, nvd=not args.no_nvd, kev=not args.no_kev, epss=not args.no_epss,
                          source_dir=args.source, progress=lambda name: console.print(f"  [dim]›[/] {name}"))
            bad = {k: v for k, v in done.items() if not isinstance(v, int)}
            console.print(f"[green]imported[/] {sum(v for v in done.values() if isinstance(v, int)):,} record(s)"
                          + (f"; [yellow]{len(bad)} source(s) not imported:[/] "
                             + ", ".join(f"{k} ({v})" for k, v in bad.items()) if bad else ""))
        st = db.status()
        console.print(f"[bold]vulnerability data[/]  {st['path']}")
        console.print(f"  CVEs {st['cve']:,} · vulnerable CPE ranges {st['cpe_match']:,} · "
                      f"KEV {st['kev']:,} · EPSS {st['epss']:,}")
        if not st["cve"]:
            console.print("  [yellow]empty[/] — run: autopwnai data update")
        return 0
    finally:
        db.close()


def cmd_server(args: argparse.Namespace) -> int:
    """`autopwnai server`: the team server (Phase 6)."""
    try:
        from .server import commands
    except ImportError as e:
        console.print(f"[red]the team server needs its extra[/]: pip install 'autopwn-ai[server]'  ({e.name})")
        return 2
    return commands.main(args, console)


def cmd_servers(args: argparse.Namespace) -> int:
    """`autopwnai servers`: team servers on the LAN and the certificates this computer has pinned."""
    from .client.connect import KnownServers, discover
    known = KnownServers()
    t = Table(title="team servers", show_lines=False)
    for col in ("name", "address", "certificate (SHA-256)", "status"):
        t.add_column(col)
    seen = set()
    for c in discover(args.timeout):
        pin = known.get(c.address)
        seen.add(c.address)
        status = "pinned" if pin else "not yet connected"
        if pin and c.fp_hint and not pin["fingerprint"].replace(":", "").lower().startswith(c.fp_hint):
            status = "[red]announces a different certificate[/]"
        t.add_row(Text(c.name), c.address, Text((pin or {}).get("fingerprint", c.fp_hint + "…" if c.fp_hint else "?")),
                  status)
    for addr in known.addresses():
        if addr not in seen:
            pin = known.get(addr)
            t.add_row(Text(pin.get("name", "")), addr, Text(pin["fingerprint"]), "[dim]pinned, not seen now[/]")
    console.print(t)
    return 0


def cmd_forget_server(args: argparse.Namespace) -> int:
    """Remove a pinned certificate, so the next connection asks to confirm the new one."""
    from .client.connect import KnownServers, address_of, split_address
    address = address_of(*split_address(args.address))
    if KnownServers().forget(address):
        console.print(f"forgot the certificate of {address}: the next connection shows its fingerprint "
                      "again — compare it with what the server prints before you accept")
        return 0
    console.print(f"[yellow]no pinned certificate for {address}[/]")
    return 1


def cmd_intel(args: argparse.Namespace) -> int:
    """`autopwnai intel`: threat-intelligence feeds and lookups."""
    from .core.settings import data_dir
    from .intel import IntelStore, Matcher
    from .intel.feeds import update

    store = IntelStore(args.db or data_dir() / "intel.sqlite")
    try:
        if args.action == "update":
            console.print("[bold]updating threat-intel feeds[/] — "
                          + (f"from {args.source}" if args.source else "downloading public lists"))
            done = update(store, args.feeds or None, source_dir=args.source,
                          progress=lambda n: console.print(f"  [dim]›[/] {n}"))
            for name, res in done.items():
                style = "green" if isinstance(res, int) else "yellow"
                console.print(f"  [{style}]{name}[/]: {res}")
        elif args.action == "ingest":
            from .intel.comms import ingest
            if not args.scope:
                console.print("[red]--scope is required[/]: only the lab's own hosts are analysed")
                return 2
            res = ingest([args.value, *(args.more or [])], Matcher(store, lab=args.lab), args.scope)
            for name, f in res["files"].items():
                console.print(f"  [dim]{name}[/]: " + (f"[yellow]{f['error']}[/]" if "error" in f
                                                      else f"{f['format']}, {f['events']:,} event(s)"))
            if args.json:
                print(json.dumps([c.to_dict() for c in res["contacts"]], indent=2))
            for c in res["contacts"]:
                console.print(f"[red]●[/] {c.sentence()}")
            if not res["contacts"]:
                console.print("[green]no contact with known-bad infrastructure[/]")
            return 1 if res["contacts"] else 0
        elif args.action == "train":
            return _intel_train(args)
        elif args.action == "classify":
            from .intel.classifier import default_model, host_of
            model = default_model()
            if model is None:
                console.print("[yellow]no domain model[/] — run: autopwnai intel train")
                return 2
            ex = model.explain(host_of(args.value or "") or (args.value or ""))
            limit = model.meta.get("threshold", 0.9)
            verdict = "[red]suspicious[/]" if ex["score"] >= limit else "[green]looks ordinary[/]"
            console.print(f"{ex['domain']}: score {ex['score']} (alert at {limit}) — {verdict}; a hint only, "
                          "never a confirmation")
            for r in ex["reasons"]:
                console.print(f"  [dim]{r['feature']}[/] → {r['pushes']} ({r['weight']:+})")
            return 0
        elif args.action == "import":
            from .intel.custom import import_file
            n = import_file(store, args.value, lab=args.lab, category=args.category)
            console.print(f"[green]imported[/] {n} indicator(s) from {args.value} for lab {args.lab}")
            return 0
        elif args.action == "lookup":
            hits = Matcher(store, lab=args.lab).match(args.value or "")
            if not hits:
                console.print(f"{args.value}: [green]not listed[/]")
            for h in hits:
                i = h.indicator
                console.print(f"{args.value}: [red]{i.category.value}[/] via {h.via} — {i.source}"
                              f"{(' · ' + i.family) if i.family else ''} · confidence {i.confidence}")
            return 1 if hits else 0
        st = store.status()
        console.print(f"[bold]threat intel[/]  {st['path']}")
        console.print("  " + (" · ".join(f"{k} {v:,}" for k, v in st["indicators"].items()) or "no indicators")
                      + f" · allowlisted {st['allowlisted']:,}")
        for name, f in sorted(st["feeds"].items()):
            console.print(f"  [dim]{name}[/] {f['records'] or 0:,} record(s)"
                          + (f" · [yellow]{f['error']}[/]" if f.get("error") else "")
                          + (f" · {f['license']}" if f.get("license") else ""))
        return 0
    finally:
        store.close()


def _intel_train(args: argparse.Namespace) -> int:
    """Train the domain classifier: --benign (Tranco zip/csv or a list) vs --malicious lists."""
    import random
    from pathlib import Path

    from .core.settings import data_dir
    from .intel.classifier import evaluate, host_of, pick_threshold, train
    from .intel.feeds import parse_tranco

    def read(path: str, top: int) -> list[str]:
        raw = Path(path).read_bytes()
        if raw[:2] == b"PK" or b"," in raw[:200]:
            return parse_tranco(raw, top=top)
        out = [host_of(x) for x in raw.decode("utf-8", "replace").splitlines() if x.strip() and not x.startswith("#")]
        return [h for h in out if h]

    if not args.benign or not args.malicious:
        console.print("[red]--benign and --malicious are required[/] (e.g. Tranco top-1m.csv.zip vs. phishing lists)")
        return 2
    benign_all = [d for f in args.benign for d in read(f, args.size + 10_000)]
    benign, unseen = benign_all[:args.size], benign_all[args.size:]
    malicious = [d for f in args.malicious for d in read(f, 10**7)]
    random.Random(1).shuffle(malicious)
    malicious = malicious[:args.size]
    console.print(f"training on {len(benign):,} benign / {len(malicious):,} malicious domains…")
    model, metrics = train(benign, malicious)
    model.meta["threshold"] = pick_threshold(model, unseen, max_fpr=0.01) if unseen else 0.9
    model.meta["unseen_benign"] = evaluate(model, [(d, 0) for d in unseen], model.meta["threshold"])
    if args.eval:
        rows = [ln.rsplit(",", 1) for ln in Path(args.eval).read_text().splitlines()[1:] if "," in ln]
        labelled = [(host_of(u), 0 if lab.strip().lower() in ("benign", "0", "good") else 1) for u, lab in rows]
        model.meta["evaluation"] = evaluate(model, [x for x in labelled if x[0]], model.meta["threshold"])
    out = Path(args.db).with_name("intel-model.json") if args.db else data_dir() / "intel-model.json"
    model.save(out)
    console.print(f"held out: {metrics}")
    console.print(f"alert threshold {model.meta['threshold']} (≤1% false positives on unseen top sites)")
    if "evaluation" in model.meta:
        console.print(f"evaluation set: {model.meta['evaluation']}")
    console.print(f"[green]saved[/] {out}")
    return 0


def cmd_evidence(args: argparse.Namespace) -> int:
    """`autopwnai evidence verify`: recompute every evidence file's SHA-256."""
    from pathlib import Path

    from .core.settings import data_dir
    from .pipeline.evidence import EvidenceStore

    root = Path(args.dir) if args.dir else data_dir() / "evidence"
    n, bad = EvidenceStore(root).verify_all()
    if bad:
        console.print(f"[red]{len(bad)} of {n} evidence file(s) were modified:[/]")
        for b in bad[:50]:
            console.print(f"  {b}")
        return 1
    console.print(f"[green]{n} evidence file(s) intact[/]  ({root})")
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    from .recon import installer
    from .recon.runner import which
    from .setup import system

    info = system.detect()
    if args.action in ("install", "update"):
        console.print(f"[bold]system[/]  {info.summary()}")
        wanted = args.names or [s.name for s in installer.SCANNERS.values()]
        unknown = [n for n in wanted if n not in installer.SCANNERS]
        if unknown:
            console.print(f"[red]unknown tool(s):[/] {', '.join(unknown)}")
            return 2
        downloads = [n for n in wanted if installer.SCANNERS[n].downloadable
                     and (args.action == "update" or args.names or not installer.resolve(n))]
        packages = [n for n in wanted if not installer.SCANNERS[n].downloadable and not installer.resolve(n)]
        failed = 0
        for name in downloads:
            try:
                path = installer.install(name, progress=lambda m: console.print(f"[muted]  {m}[/]"))
                console.print(f"[green]✓[/] {name} → {path}")
            except installer.InstallError as e:
                failed += 1
                console.print(f"[red]✗[/] {e}", soft_wrap=True)
        which.cache_clear()
        if "nuclei" in wanted and installer.resolve("nuclei") and (
                downloads and "nuclei" in downloads or installer.template_count() == 0):
            ok = installer.update_nuclei_templates(lambda m: console.print(f"[muted]  {m}[/]"))
            console.print("[green]✓[/] nuclei templates ready" if ok
                          else "[yellow]! nuclei templates could not be downloaded — run: autopwnai tools update nuclei[/]")
        failed += _install_system_packages(packages, info, args)
        which.cache_clear()
        if not downloads and not packages:
            console.print("[green]✓[/] everything is already installed")
        return 1 if failed else 0

    table = Table(title="scanners", title_style="muted", header_style="muted", box=None, pad_edge=False)
    for col in ("", "tool", "purpose", "version", "location / how to install"):
        table.add_column(col)
    for r in installer.status():
        if r["installed"]:
            table.add_row("[green]✓[/]", r["name"], r["purpose"], installer.version_of(r["name"]), r["path"])
        else:
            how = f"autopwnai tools install {r['name']}" if r["downloadable"] else r["system_hint"]
            table.add_row("[muted]·[/]", r["name"], r["purpose"], "", f"[muted]{how}[/]")
    console.print(table)
    return 0


def _install_system_packages(packages: list[str], info, args) -> int:
    """nmap / dig / openssl come from the OS. Installs them when allowed: --yes,
    or an interactive confirmation; sudo asks for the password itself."""
    from .setup import system
    if not packages:
        return 0
    cmd = system.install_command(packages, info)
    if cmd is None:
        for name in packages:
            console.print(f"[yellow]·[/] {name}: install it with your system's package manager")
        return 0
    line = " ".join(cmd)
    if getattr(args, "no_system", False):
        console.print(f"[yellow]·[/] system packages skipped — to add them: {line}", soft_wrap=True)
        return 0
    if not info.can_install_packages:
        console.print(f"[yellow]·[/] {', '.join(packages)} need root — run as an administrator: {line}", soft_wrap=True)
        return 0
    yes = getattr(args, "yes", False)
    if not yes:
        if not sys.stdin.isatty():
            console.print(f"[yellow]·[/] {', '.join(packages)} not installed — run: {line}", soft_wrap=True)
            return 0
        answer = console.input(f"Install {', '.join(packages)} with [bold]{line}[/]? [Y/n] ").strip().lower()
        if answer in ("n", "no"):
            console.print(f"[muted]skipped — later: {line}[/]", soft_wrap=True)
            return 0
    console.print(f"[muted]  running: {line}[/]", soft_wrap=True)
    code = system.install_packages(packages, info)
    if code == 0:
        console.print(f"[green]✓[/] {', '.join(packages)} installed")
        return 0
    console.print(f"[red]✗[/] the package manager exited with {code} — run it yourself: {line}", soft_wrap=True)
    return 1


def cmd_providers(args: argparse.Namespace) -> int:
    from .session.engine import EngineSession
    session = EngineSession.create(goal="providers", ephemeral=True)
    try:
        t = Table(title="providers", header_style="bold")
        for col in ("provider", "status", "source", "key", "endpoint"):
            t.add_column(col)
        for p in session.provider_status():
            name = f"[bold]{p['label']}[/]" + ("  ◀ active" if p["active"] else "")
            status = "[green]connected[/]" if p["connected"] else "[dim]—[/]"
            t.add_row(name, status, p["source"], p["key"], p["api_base"] or "")
        console.print(t)
        return 0
    finally:
        session.close()


def cmd_connect(args: argparse.Namespace) -> int:
    import getpass

    from .core.settings import CredentialStore, Settings
    from .llm.catalog import PROVIDERS
    info = PROVIDERS.get(args.provider)
    if info is None:
        console.print(f"[red]unknown provider[/] '{args.provider}'. Known: {', '.join(PROVIDERS)}")
        return 2
    if args.api_base:
        s = Settings.load()
        s.api_bases[info.id] = args.api_base
        s.save()
        console.print(f"[green]✓[/] endpoint saved for {info.label}: {args.api_base}")
    if not info.requires_key and not args.key_prompt:
        console.print(f"{info.label}: no key needed.")
        return 0
    key = getpass.getpass(f"{info.label} API key (input hidden): ")
    if not key.strip():
        console.print("[yellow]nothing stored.[/]")
        return 1
    CredentialStore().set(info.id, key)
    console.print(f"[green]✓[/] {info.label} key stored locally (encrypted).")
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    from .llm.catalog import PROVIDERS, list_models
    providers = [args.provider] if args.provider else list(PROVIDERS)
    for pid in providers:
        if pid not in PROVIDERS:
            console.print(f"[red]unknown provider[/] '{pid}'")
            return 2
        models = list_models(pid)
        if not models:
            continue
        console.print(f"\n[bold]{PROVIDERS[pid].label}[/]  ({len(models)} tool-capable)")
        for m in models[: (None if args.provider else 6)]:
            ctxw = f"{m.context // 1000}k" if m.context else "?"
            star = "★ " if m.featured else "  "
            free = "  [green]free[/]" if m.free else ""
            console.print(f"  {star}{m.id}  [dim]{ctxw}[/]{free}")
    return 0


def _team_sign_in(args: argparse.Namespace):
    """Server → pinned certificate → lab → PIN (prompted). Returns a signed-in ApiClient or None."""
    from .client import cli as team
    from .client.api import ApiError
    from .client.connect import PinMismatch
    try:
        address, name = team.choose_server(args.server, console)
        api = team.pinned_api(address, console, name=name)
        team.open_lab(api, console, lab_id=getattr(args, "lab", None), username=args.username)
        return api
    except PinMismatch as e:
        console.print(Text(str(e), style="red"))
    except (team.SignInError, ApiError) as e:
        console.print(f"[red]{e}[/]")
    except OSError as e:
        console.print(f"[red]can't reach the server:[/] {e}")
    except (KeyboardInterrupt, EOFError):
        console.print()
    return None


def cmd_login(args: argparse.Namespace) -> int:
    """`autopwnai login`: open a lab on the team server, then the app's workspace."""
    from .tui.app import run_app
    if args.server or args.username or args.lab:
        api = _team_sign_in(args)
        if api is None:
            return 1
        run_app(team={"api": api})
        return 0
    run_app(team={})                                     # the app asks: server, fingerprint, lab, PIN
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    if args.lab:
        return _cmd_run_lab(args)
    from .core.config import ConfigError, load_config
    from .session.engine import EngineSession

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        console.print(f"[red]config error:[/] {e}")
        return 2
    if args.profile:
        cfg.run.profile = args.profile
    if bad := _bad_scope(list(args.target or [])):
        console.print(f"[red]invalid scope:[/] {bad}")
        return 2

    session = EngineSession.create(config=cfg, goal=args.goal, targets=list(args.target or []),
                                   domain=args.domain, echo=True, console=console)
    if args.operator:
        session.settings.operator = args.operator
    if args.model:
        session.set_model(args.model)
    if args.fallback:
        try:
            for w in session.set_fallbacks(args.fallback, persist=False):
                console.print(f"[yellow]warning:[/] {w}")
        except ValueError as e:
            console.print(f"[red]{e}[/]")
            return 2
    session.set_scope(authorized=cfg.scope.authorized_ack or args.authorize)
    if args.rate:
        session.set_rate_profile(args.rate)
    console.print(f"[dim]run[/] [bold]{session.ctx.run_id}[/]  → {session.ctx.run_dir}")

    if args.no_llm:
        console.print("[yellow]--no-llm:[/] boot check only — the engine assembled successfully.")
        session.close()
        return 0

    if args.hitl:
        from .agent.modes import console_prompt
        prompt = console_prompt(console)
        session.set_mode("hitl")
        session.set_approver(lambda call, tool: prompt(call, tool).approved)

    state = session.ready()
    if not state.ok:
        console.print(f"[red]not ready:[/] {state.message}")
        session.close("failed")
        return 1
    for w in state.warnings:
        console.print(f"[yellow]! {w}[/]")

    console.print(f"[dim]model[/] {session.model}  ·  [dim]mode[/] {session.mode}  "
                  f"·  [dim]methodology[/] {session.planner.methodology.value}  "
                  f"·  [dim]tools[/] {len(session.registry)}")
    result = session.chat(args.goal)

    console.print()
    if result.reason == "error":
        console.print(f"[red]error:[/] {result.error}")
    elif result.reason == "loop":
        console.print(f"[yellow]{result.error}[/]")
    console.print(result.final or "[dim](no final answer)[/]")
    console.print()
    reportable = session.pipeline.reportable()
    if reportable:
        console.print(f"[bold]verified findings:[/] {len(reportable)}")
        for f in reportable[:12]:
            console.print(f"  [{f.severity.rating.value}] {f.title} · {f.target.url or f.target.host}"
                          f"{(' · ' + f.target.param) if f.target.param else ''}  (CVSS {f.severity.cvss_score})")
    deltas = session.close("completed" if result.reason != "error" else "failed")
    for host, summary in deltas.items():
        console.print(f"[dim]since last scan of {host}:[/] {summary}")
    console.print(f"[dim]reason[/] {result.reason}  ·  [dim]steps[/] {result.steps}  "
                  f"·  [dim]tool calls[/] {result.tool_calls}  ·  [dim]verified[/] {len(reportable)}")
    return 0 if result.reason != "error" else 1


def _cmd_run_lab(args: argparse.Namespace) -> int:
    """`autopwnai run --lab LAB-ID "goal"`: the goal runs in the lab, on the team server."""
    from .client import cli as team
    from .client.api import ApiError
    ignored = [flag for flag, v in (("--target", args.target), ("--authorize", args.authorize),
                                    ("--rate", args.rate), ("--profile", args.profile), ("--fallback", args.fallback),
                                    ("--operator", args.operator)) if v]
    if ignored:
        console.print(f"[red]{', '.join(ignored)} can't be used with --lab:[/] the lab sets the scope, rate and "
                      "rules, and the server records who you are")
        return 2
    api = _team_sign_in(args)
    if api is None:
        return 1
    try:
        return team.run_goal(api, args.goal, console, hitl=args.hitl, model=args.model)
    except ApiError as e:
        console.print(f"[red]{e}[/]")
        return 1
    except KeyboardInterrupt:
        console.print("\n[yellow]stopped[/]")
        return 130


def cmd_eval(args: argparse.Namespace) -> int:
    from .eval import run_external_target, run_local_benchmark
    run = run_external_target(args.target) if args.target else run_local_benchmark()
    console.print(run.report.to_markdown())
    if args.out:
        from pathlib import Path
        Path(args.out).write_text(run.report.to_json(), encoding="utf-8")
        console.print(f"[dim]wrote[/] {args.out}")
    return 1 if run.report.summary()["total_false_positives"] else 0   # CI gate on FPs


def cmd_export(args: argparse.Namespace) -> int:
    from pathlib import Path

    from .core.config import ConfigError, load_config
    from .session.engine import export_session, list_sessions, runs_root

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        console.print(f"[red]config error:[/] {e}")
        return 2
    sessions = list_sessions(runs_root(cfg), limit=200)
    if args.list:
        if not sessions:
            console.print("[muted]no saved sessions[/]")
        for s in sessions:
            console.print(f"[green]{Path(s['path']).name}[/]  {s['title']}  [muted]{s['turns']} turn(s)[/]")
        return 0
    if args.session:
        match = [s for s in sessions if Path(s["path"]).name.startswith(args.session)
                 or Path(s["path"]) == Path(args.session).expanduser()]
        if not match and Path(args.session).expanduser().is_dir():
            match = [{"path": str(Path(args.session).expanduser())}]
    else:
        match = sessions[:1]
    if not match:
        console.print(f"[red]no session matches[/] {args.session or ''}  [muted](autopwnai export --list)[/]")
        return 1
    if len(match) > 1:
        console.print(f"[orange1]{len(match)} sessions match {args.session!r} — use more of the id[/]")
        return 1
    out = Path(args.output).expanduser() if args.output else None
    path = export_session(Path(match[0]["path"]), args.format, tools=not args.clean, path=out)
    console.print(f"[green]✓[/] chat exported → {path.resolve()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="autopwnai",
                                description="AutoPwn AI — purple-team vulnerability discovery agent")
    p.add_argument("--config", "-c", help="path to config.toml")
    p.add_argument("--version", action="store_true", help="print version")
    sub = p.add_subparsers(dest="cmd")

    a = sub.add_parser("app", aliases=["tui"], help="open the interactive app (default)")
    a.set_defaults(func=cmd_app)

    st = sub.add_parser("setup", help="run the setup wizard (providers, keys, model, preferences)")
    st.set_defaults(func=cmd_setup)

    r = sub.add_parser("run", help="one-shot: run a natural-language goal and print the result")
    r.add_argument("goal", help="what to assess, in plain language")
    r.add_argument("--target", "-t", action="append", help="in-scope target (repeatable)")
    r.add_argument("--model", "-m", help="override the model id (e.g. openai/gpt-5.5)")
    r.add_argument("--fallback", action="append",
                   help="model to switch to if the active one fails (repeatable, tried in order)")
    r.add_argument("--profile", help="override the active profile (safe/standard)")
    r.add_argument("--rate", choices=["quiet", "balanced", "aggressive"],
                   help="how hard to push targets (default: the profile's rate)")
    r.add_argument("--domain", choices=["web", "network", "server", "mobile"],
                   help="target domain (selects methodology)")
    r.add_argument("--hitl", action="store_true", help="human-in-the-loop: approve every tool call")
    r.add_argument("--authorize", action="store_true",
                   help="acknowledge you are authorized to assess the targets")
    r.add_argument("--operator", help="operator name for the authorization/audit record")
    r.add_argument("--no-llm", action="store_true", help="assemble the engine without calling the model")
    r.add_argument("--lab", help="run in this lab on the team server (your PIN is asked for)")
    r.add_argument("--server", help="team server address (default: found on the LAN)")
    r.add_argument("--username", help="your username on the team server (asked for if not given)")
    r.set_defaults(func=cmd_run)

    lg = sub.add_parser("login", help="open a lab on the team server (username + PIN, asked for) and its workspace")
    lg.add_argument("--server", help="team server address (default: found on the LAN)")
    lg.add_argument("--lab", help="the lab to open (default: chosen from your labs)")
    lg.add_argument("--username", help="your username (asked for if not given)")
    lg.set_defaults(func=cmd_login)

    d = sub.add_parser("doctor", help="check that the active model is ready")
    d.set_defaults(func=cmd_doctor)

    pr = sub.add_parser("providers", help="show provider connection status")
    pr.set_defaults(func=cmd_providers)

    c = sub.add_parser("connect", help="store a provider API key locally (encrypted)")
    c.add_argument("provider", help="provider id, e.g. anthropic, openai, gemini, ollama")
    c.add_argument("--api-base", help="custom endpoint (Azure, gateways, local servers)")
    c.add_argument("--key", dest="key_prompt", action="store_true",
                   help="prompt for a key even for providers that don't require one")
    c.set_defaults(func=cmd_connect)

    m = sub.add_parser("models", help="list tool-capable models")
    m.add_argument("provider", nargs="?", help="limit to one provider")
    m.set_defaults(func=cmd_models)

    ms = sub.add_parser("mcp-serve", help="serve AutoPwn's tools over MCP (stdio) for other MCP clients")
    ms.add_argument("--target", "-t", action="append", help="in-scope target (repeatable; wildcards and CIDR ok)")
    ms.add_argument("--exclude", "-x", action="append", help="out-of-scope target (repeatable)")
    ms.add_argument("--domain", choices=["web", "network", "server", "mobile"], default="web")
    ms.add_argument("--rate", choices=["quiet", "balanced", "aggressive"],
                    help="how hard to push targets (default: the profile's rate)")
    ms.add_argument("--toolset", choices=["all", "web", "browser"], default="all",
                    help="all tools, the web set (browser + scanners + detection + reports) or only the browser")
    ms.add_argument("--authorize", action="store_true",
                    help="acknowledge you are authorized to test the targets (enables active tools)")
    ms.set_defaults(func=cmd_mcp_serve)

    tl = sub.add_parser("tools", help="list, install or update the external scanners")
    tl.add_argument("action", nargs="?", choices=["list", "install", "update"], default="list")
    tl.add_argument("names", nargs="*", help="tools to install (default: everything missing)")
    tl.add_argument("--yes", "-y", action="store_true", help="install system packages (nmap, dig, …) without asking")
    tl.add_argument("--no-system", action="store_true", help="only user-space downloads; never run the package manager")
    tl.set_defaults(func=cmd_tools)

    dt = sub.add_parser("data", help="offline vulnerability data for CVE matching (NVD, CISA KEV, EPSS)")
    dt.add_argument("action", nargs="?", choices=["status", "update"], default="status")
    dt.add_argument("--years", nargs="*", help="only these NVD years (default: all, plus recent changes)")
    dt.add_argument("--no-nvd", action="store_true", help="skip NVD")
    dt.add_argument("--no-kev", action="store_true", help="skip CISA Known Exploited Vulnerabilities")
    dt.add_argument("--no-epss", action="store_true", help="skip EPSS scores")
    dt.add_argument("--from", dest="source", help="import the feed files from this folder instead of downloading")
    dt.add_argument("--db", help=argparse.SUPPRESS)
    dt.set_defaults(func=cmd_data)

    sv = sub.add_parser("server", help="the team server: init, run, users, labs (supervisor)")
    sv.add_argument("action", nargs="?", default="status", help="status | init | run | …")
    sv.add_argument("args", nargs="*", help=argparse.SUPPRESS)
    sv.add_argument("--host")
    sv.add_argument("--port", type=int)
    sv.add_argument("--dir", help="server data folder (default: AutoPwn's data folder/server)")
    sv.add_argument("--insecure", action="store_true", help="serve plain HTTP (development only)")
    sv.add_argument("--username")
    sv.add_argument("--lab")
    sv.add_argument("--file")
    sv.set_defaults(func=cmd_server)

    svs = sub.add_parser("servers", help="team servers on the LAN and the certificates pinned on this computer")
    svs.add_argument("--timeout", type=float, default=2.0, help="seconds to listen for servers (default 2)")
    svs.set_defaults(func=cmd_servers)

    fs = sub.add_parser("forget-server", help="remove a pinned server certificate (after a server reinstall)")
    fs.add_argument("address", help="host:port as pinned")
    fs.set_defaults(func=cmd_forget_server)

    it = sub.add_parser("intel", help="threat-intelligence feeds: update, status, look up an IP/domain/URL")
    it.add_argument("action", nargs="?", choices=["status", "update", "lookup", "import", "ingest", "train",
                                                    "classify"], default="status")
    it.add_argument("value", nargs="?", help="what to look up, the CSV / STIX / MISP file to import, "
                    "or the traffic log to ingest (Zeek, Suricata eve.json, firewall, CSV, pcap)")
    it.add_argument("more", nargs="*", help=argparse.SUPPRESS)
    it.add_argument("--scope", nargs="*", help="ingest: the lab's own addresses/CIDRs (others are ignored)")
    it.add_argument("--json", action="store_true", help="ingest: also print the contacts as JSON")
    it.add_argument("--benign", nargs="*", help="train: benign domains (Tranco top-1m.csv.zip or a list)")
    it.add_argument("--malicious", nargs="*", help="train: malicious domain/URL lists (phishing, URLhaus…)")
    it.add_argument("--size", type=int, default=40_000, help="train: domains per class (default 40000)")
    it.add_argument("--eval", help="train: labelled CSV (url,label) to evaluate on, e.g. ISCX-URL2016")
    it.add_argument("--lab", default="local", help="lab a custom feed belongs to (default: local)")
    it.add_argument("--category", default="other", help="category for custom entries without one (e.g. c2)")
    it.add_argument("--feeds", nargs="*", help="only these feeds (default: all free ones)")
    it.add_argument("--from", dest="source", help="import feed files from this folder (named after each feed)")
    it.add_argument("--db", help=argparse.SUPPRESS)
    it.set_defaults(func=cmd_intel)

    ev = sub.add_parser("evidence", help="check the evidence store: every file still matches its SHA-256")
    ev.add_argument("action", nargs="?", choices=["verify"], default="verify")
    ev.add_argument("--dir", help="evidence folder (default: the data folder's evidence/)")
    ev.set_defaults(func=cmd_evidence)

    x = sub.add_parser("export", help="export a saved chat as clean text, Markdown or HTML")
    x.add_argument("session", nargs="?", help="session id (or prefix / folder); default: the latest")
    x.add_argument("--format", "-f", choices=["txt", "md", "html"], default="txt")
    x.add_argument("--clean", action="store_true", help="questions and answers only, no tool activity")
    x.add_argument("--output", "-o", help="file to write (default: <session>/exports/chat-<time>.<fmt>)")
    x.add_argument("--list", action="store_true", help="list saved sessions")
    x.set_defaults(func=cmd_export)

    e = sub.add_parser("eval", help="run the benchmark harness (offline planted target by default)")
    e.add_argument("--target", help="external target from benchmarks/external_targets.json")
    e.add_argument("--out", help="write the regression report JSON here")
    e.set_defaults(func=cmd_eval)
    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        console.print(f"autopwnai {__version__}")
        return
    if getattr(args, "func", None):
        raise SystemExit(args.func(args))
    # no subcommand → the app (needs a real terminal)
    if sys.stdin.isatty() and sys.stdout.isatty():
        raise SystemExit(cmd_app(args))
    parser.print_help()


if __name__ == "__main__":
    main()
