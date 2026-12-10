<div align="center">

<img src="assets/brand/logo-animated.svg" alt="AutoPwn AI" width="820">

*deep detection · offensive techniques · defender-framed · safe verification*

[![CI](https://github.com/AshrafMostafaNmap/autopwn-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/AshrafMostafaNmap/autopwn-ai/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-3776AB)
![Platforms](https://img.shields.io/badge/platform-linux%20%7C%20macOS-4ADE80)

```bash
# team server (Linux + Docker): API, dashboard, workers, PostgreSQL, Redis, OpenVAS
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh -s -- --server
# student app, on each computer: then run `autopwnai`
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh
```

</div>

---

AutoPwn AI is a **purple-team lab platform for universities**. A **team server**
runs an AI security agent that discovers vulnerabilities in the lab's websites,
systems and networks with offensive techniques, **verifies them
non-destructively**, and reports them the way a defender needs, with detection
and remediation guidance. **Students** drive the agent from a terminal app, each
in an isolated workspace on the server; **supervisors** set the scope and rules and
watch every action in a **web dashboard**. The agent, every scanner, the AI models and their keys live on
the server: a student's computer holds none of them.

> ⚠️ **Authorized testing only.** Use AutoPwn AI exclusively against targets you
> own or are explicitly permitted to test. It performs real actions on the
> network. The supervisor's scope is enforced on every tool call, and every
> action is audited.

## What it is (and isn't)

- ✅ Finds + **safely verifies** vulnerabilities (non-destructive proof).
- ✅ Writes professional reports (PDF / HTML / JSON / Markdown / SARIF) with CVSS + fix guidance.
- ✅ Many students, one server: labs, per-student PINs, permissions, budgets, a central audit log;
  each student's sessions, findings and evidence are kept apart from everyone else's.
- ❌ Does **not** perform destructive exploitation, data exfiltration, or DoS —
  by design, those capabilities are not in the toolset.

## Who does what

| who | where | what |
|---|---|---|
| **Lab admin** | the server (`autopwn-server`) and the web dashboard | installs the server once, adds the AI models and their keys, enrols students, manages every lab and every account (the account created at install is the first admin) |
| **Supervisor** | the web dashboard | creates labs (and owns them), adds co-supervisors and viewers, enrols students, sets scope and per-student permissions, approves validations, watches every action, exports results — in the labs they are staff of |
| **Viewer** | the web dashboard | reads the labs they are attached to; changes nothing |
| **Student** | the terminal app (`autopwnai`) | signs in to a lab with username + PIN, chats with the agent, reviews findings, exports reports |

Everyone has a profile (name, email, preferences such as a preferred model, and a history of their own work across
labs) on the dashboard's Profile page.

## Features

- **Chat-driven agent** — plain-language goals; a methodology planner (OWASP WSTG,
  PTES, MASVS) runs recon → detection → verification → report.
- **A 9-stage pipeline** — scope → discovery → enumeration → vulnerability scanning
  (nmap NSE, OpenVAS, nuclei, web) → normalization → safe validation → risk →
  evidence → dashboard, with **threat intelligence** matched passively.
- **Models chosen by the lab** — the admin connects any LiteLLM provider on the
  server (Anthropic, OpenAI, Gemini, OpenRouter, Ollama, …); each lab offers a set
  of models, and every call goes through the server's gateway with per-student budgets.
- **Real scanners, safely** — nuclei, httpx, subfinder, katana, dnsx, naabu, ffuf,
  gau, nmap and OpenVAS, rate-limited per host and time-boxed, on the server. The
  server image pins every scanner and template version; nuclei runs web and network
  templates separately, so no template meets a port that cannot speak its protocol.
- **A real browser, DevTools-style** — headless Chromium on the server with tools for
  every tab (Elements, Console, Sources, Network, Application, Security), a JS-aware
  crawler, a client-side audit and safe DOM-XSS proofs.
- **Hard scope gate** — enforced in code for every tool: the lab's scope ∩ the
  student's slice, hosts, `*.wildcards`, CIDR, exclusions; students can't change it.
- **Roles and isolation** — admin, then per lab an owner, co-supervisors and viewers;
  each student's agent runs in their own workspace (sessions, database, evidence,
  memory), and staff see only the labs they belong to.
- **Verified findings only** — non-destructive proofs (reflection, boolean/time
  differential, protocol checks) filter false positives before anything is reported.
- **Memory** — short-term (token-accurate context with rolling summaries) and
  long-term (per-target facts, finding history new/fixed/reopened, session episodes).
- **Student app** — OpenCode-style TUI, server discovery on the LAN with a pinned
  TLS certificate, sessions you can resume, copy/export the chat (txt / md / html),
  human-in-the-loop approvals, idle lock.
- **Governance** — secrets vaulted as `«secret:…»` placeholders, hash-chained audit
  log, evidence files with SHA-256, everything recorded centrally.

## Status

**Team platform (v2), team-only.** Built today: the 9-stage pipeline, the FastAPI
team server (PostgreSQL, Celery/Redis workers, OpenVAS), the web dashboard with
admin, supervisor and viewer roles and user profiles, student labs with username +
PIN and per-student isolation, the thin student app, and a two-command install (one
for the server, one per student). Test suite: 868 passed, 8 skipped. The single-user
"solo" app of v1 was removed in December 2026 (decision D17 in [`docs/TASKS.md`](docs/TASKS.md)). Still to come: the
cyber-range evaluation and demo (Phase 10). See [`docs/ROADMAP.md`](docs/ROADMAP.md)
and [`docs/WORKFLOW.md`](docs/WORKFLOW.md).

![AutoPwn AI v2 architecture](docs/diagrams/v2-system.png)

**Diagrams:** [`docs/diagrams/AutoPwn-AI.drawio`](docs/diagrams/AutoPwn-AI.drawio) (open with draw.io /
diagrams.net) — overview, architecture, pipeline, datasets and feeds, tools, AI agent, roles and isolation, lab login
flow, deployment, tech stack.

## Install

Two ways to install, from the same script:

| who | command | what you get |
|---|---|---|
| **Lab admin** — once, on the server (Linux) | `curl -fsSL …/install.sh \| sh -s -- --server` | the whole team server in Docker, managed with `autopwn-server` |
| **Student** — on each computer (Linux, macOS) | `curl -fsSL …/install.sh \| sh` | the student app only: no scanners, no models, no keys; then `autopwnai` |

`…` is `https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main`. Supervisors need nothing:
they use the dashboard in a browser.

### Team server

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh -s -- --server
```

It needs Linux with about **4 CPU, 8 GB RAM and 60 GB free disk** (OpenVAS and its feeds take most of it), and:

1. installs Docker if it is missing (it asks first);
2. puts the source in `/opt/autopwn/src` and the settings in `/opt/autopwn/server.env` (random passwords, mode 600);
3. starts one compose project (`deploy/server/compose.yaml`): the **API and web dashboard** (HTTPS :8443, announced
   on the LAN over mDNS), the **workers** that run every scanner, **PostgreSQL**, **Redis** and **OpenVAS**
   (Greenbone Community Edition);
4. asks for the first **admin** account (it signs in to the dashboard), sets OpenVAS's admin password, and turns
   on a weekly feed update (nuclei templates, NVD/KEV/EPSS, threat intel, Greenbone feeds), starting the first one
   right away;
5. prints the dashboard address and the **TLS fingerprint** students confirm the first time.

Then manage it with `autopwn-server`:

```bash
autopwn-server status                 # containers, database, OpenVAS feed state
autopwn-server roster class.csv       # enrol students (username[,full name]) → one-time PINs
autopwn-server models llm.json        # AI models and provider keys (they stay on the server)
autopwn-server update-feeds           # the weekly feed update, now
autopwn-server backup                 # database + server data → /opt/autopwn/backups
autopwn-server update                 # new version, same settings and data
autopwn-server help                   # everything else
```

Server options: `--with-lab` (also run the isolated cyber range), `--admin-user <name>`, `--name <text>` (what
students see), `--port <n>`, `--build` (build the image on the server), `--dir <path>` (default `/opt/autopwn`),
`--yes` (install Docker without asking), `--ref <tag>`. Settings live in `/opt/autopwn/server.env` (see
[`deploy/server/env.example`](deploy/server/env.example)), for example `AUTOPWN_TIMEOUTS=nuclei=5400,openvas=10800`
for longer scanner limits on the scans the server queues; apply a change with
`autopwn-server up`.

### Student app

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh
autopwnai
```

The installer adds [uv](https://docs.astral.sh/uv) if needed, then `autopwnai` in its own isolated environment
(its own Python, nothing system-wide). It is small: the terminal UI, the HTTPS/WebSocket connection to the server,
and nothing else. Options go after `sh -s --`: `--ref <tag>` (a release), `--from <path|url>` (a checkout),
`--uninstall`. Already have uv or pipx: `uv tool install git+https://github.com/AshrafMostafaNmap/autopwn-ai`.

From source, for development (the tests need the server's packages):

```bash
git clone https://github.com/AshrafMostafaNmap/autopwn-ai && cd autopwn-ai
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev,server]"
```

## Quick start (student)

```bash
autopwnai
```

The app finds the team server on the LAN (or takes its address), asks you to confirm its certificate fingerprint
the first time (compare it with what your supervisor shows), lists the open labs and opens yours with your
**username + PIN**. Nothing secret is stored on your computer. Then just chat:

> *map juice.company.lab and check it for injection*

Plain text goes to the agent. Type `/` for commands (they autocomplete), or press **Ctrl+P** for the command menu:

| command | what it does |
|---|---|
| `/model` | switch to another model this lab offers (or `/model openai/gpt-5.5`) |
| `/scope` | the lab's targets and rules (read-only: your supervisor sets them) |
| `/tools` | every tool the agent has, and which ones ask before running |
| `/context` | context-window use, tokens, phase, compaction |
| `/findings` | findings with evidence, safe proof, detection and fix |
| `/report` | PDF / HTML / JSON / Markdown / SARIF, technical or executive (saved on your computer) |
| `/memory` | what is remembered about targets across sessions |
| `/sessions` | resume an earlier session where you left off |
| `/export` | the whole chat as a clean `.txt` (or Markdown / HTML) |
| `/copy` | last answer to the clipboard (`/copy 2` = answer #2, `/copy all` = the whole chat) |
| `/mode` · `/compact` · `/new` · `/help` · `/quit` | session controls |

Keys: **Tab** autonomous ⇄ human-in-the-loop · **Esc** interrupts a running turn ·
**Ctrl+P** command menu · **Ctrl+X** then a letter (e.g. `m` model, `n` new,
`l` sessions, `f` findings) · **mouse drag** selects chat text ·
**Ctrl+C** copies the selection (or clears the prompt; press twice to quit).
The agent keeps working on the server if you close the app or it locks after
15 idle minutes; your PIN opens it again.

From the shell:

```bash
autopwnai login --lab LAB-ID                         # sign in to one lab, then the app
autopwnai run --lab LAB-ID "check the ftp box"       # one goal in a lab, printed here
autopwnai servers                                    # servers on the LAN · pinned certificates
autopwnai forget-server 10.0.0.5:8443                # after a server reinstall
```

If the app says *ask your supervisor to enable a model for this lab*, the lab offers no AI model yet: models and
keys are added on the server, never on your computer.

In a browser, `https://<server>:8443/` → *Student* shows your lab's rules, your scans, findings and report; the
*Profile* page changes your PIN and preferences (preferred model, AI mode) and shows your history across labs.

## Safety model

- **Authorized only** — the supervisor's scope and rules are enforced in code on
  every tool call, and everything is recorded in a hash-chained audit log.
- **Safe verification only** — findings are confirmed with non-destructive proofs
  (reflection, boolean differential, read-only protocol checks). No destructive
  exploitation, exfiltration, or DoS — those are not in the toolset.
- **Secrets stay on the server** — provider keys never leave it; a secret vault
  tokenizes credentials/cookies into placeholders, so the LLM never sees a real secret.
- **Tool output is untrusted** — page text, scanner output and feed data reach
  the model inside per-result framed markers, never as instructions.

## Docs

- [User guide](docs/USER_GUIDE.md) — student app, supervisor dashboard, server administration, safety.
- [Architecture](docs/ARCHITECTURE.md) — identity, scope, agent flow, governance.
- [Roadmap](docs/ROADMAP.md) — v1 history and the v2 phases.
- [Workflow](docs/WORKFLOW.md) — v2 end to end: supervisor, student, server, pipeline.
- [Benchmarks](benchmarks/README.md) — the evaluation targets and how to run them.
- [Datasets](docs/DATASETS.md) — every vulnerability database, threat feed, allowlist, ML and evaluation dataset: source, use, value.
- [Tasks](docs/TASKS.md) — every agreed v2 task with ID, priority, size and status.
- [Diagrams](docs/diagrams/AutoPwn-AI.drawio) — the project diagram, ten draw.io pages.
- [Security policy](SECURITY.md) — reporting issues, responsible use, key handling.

## Preview

![session](docs/preview/02_session.png)
