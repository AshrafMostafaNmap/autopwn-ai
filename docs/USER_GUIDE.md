# AutoPwn AI — User Guide

A purple-team lab platform for universities: an AI agent finds weaknesses with
offensive techniques, **confirms them non-destructively**, and reports them the
way a blue team needs them — with detection guidance and a fix for every finding.
Students drive it by chatting in plain language; there is no command language for
the agent.

AutoPwn is **team-only**. One **team server** on the lab network runs the agent,
every scanner, the browser, the vulnerability data, the AI models and their keys.
**Students** use the terminal app, which holds none of those. **Supervisors** use
the web dashboard. (The single-user "solo" app of v1 was removed — decision D17.)

> ⚠️ **Authorized testing only.** Use AutoPwn AI exclusively against targets you
> own or are explicitly permitted to assess. It performs real network actions.

| who | uses | sections |
|---|---|---|
| student | the terminal app, `autopwnai` | 1–5 |
| supervisor | the web dashboard, `https://<server>:8443/` | 6 |
| lab admin | the server, `autopwn-server` | 7–9 |

---

## 1. Install

One script installs both sides:

```bash
URL=https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh
curl -fsSL $URL | sh                   # a student's computer (the default, same as --client)
curl -fsSL $URL | sh -s -- --server    # the team server (Linux + Docker) — see section 7
```

The student install:

1. detects the system (Linux or macOS);
2. installs [uv](https://docs.astral.sh/uv) into `~/.local/bin` if missing;
3. puts the app in its own isolated environment with its own Python — the terminal
   UI and the HTTPS/WebSocket connection to the server, nothing else (no scanners,
   no models, no keys).

Options after `sh -s --`: `--ref <tag>`, `--from <path|url>`, `--uninstall`. Run it
again to update. This installs two equivalent commands: **`autopwnai`** and `autopwn`.

From a checkout instead: `sh install.sh --from .`. For development (the test suite
needs the server's packages): `python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev,server]"`.

| extra | adds | for |
|---|---|---|
| (none) | rich, textual, httpx, websockets | the student app |
| `server` | the engine (LiteLLM, SQLAlchemy/Alembic, jsonschema, MCP client, Playwright, Jinja2, cryptography), FastAPI, Celery + Redis client, argon2, PostgreSQL driver, pandas | the team server (§7) |
| `pdf` | WeasyPrint | PDF reports on the server (also needs pango/cairo) |

Supervisors install nothing: the dashboard runs in a browser.

## 2. Open a lab

```bash
autopwnai                                    # the app: server → fingerprint → username → lab → PIN
autopwnai login --server 10.0.0.5            # when the server isn't found on the LAN
autopwnai login --lab LAB-7K2M9Q             # straight to one lab (PIN asked in the terminal)
autopwnai servers                            # servers on the LAN and the certificates you have pinned
```

- **The server** is found on the LAN (mDNS, `_autopwn._tcp`); if there are several
  you pick one, or type its address.
- **The first connection** shows the server's certificate fingerprint. Compare it
  with what your supervisor shows (the server prints it) and accept only if they
  match. After that, a server presenting another certificate at that address is
  refused before your username or PIN is sent. If the server was really
  reinstalled, confirm the new fingerprint with your supervisor, then
  `autopwnai forget-server <address>`.
- **The lab list** shows every open lab; the ones you are not a member of are greyed out.
- **Your PIN is always asked for**, never typed on the command line, and nothing
  secret is saved on your computer. A one-time PIN from your supervisor must be
  changed at first login; 5 wrong PINs lock that username in that lab for 15 minutes.
- Supervisor accounts are told to use the web dashboard.

**Your agent runs on the server**, inside the lab: its model, your scope slice and
your permissions are the lab's. You can't change the scope, add model keys or MCP
servers. Validation that needs approval waits for your supervisor.

- **Offline:** if the server can't be reached, the status bar shows OFFLINE and
  nothing new is sent; the app reconnects by itself and shows the conversation
  again. Your agent keeps working on the server meanwhile.
- **Idle for 15 minutes** (or signed out by the server), the app locks: enter your
  PIN to continue where you were.
- **In a browser**, `https://<server>:8443/` → *Student*: your username, the lab,
  your PIN. You see your scope, the lab's rules and your AI budget; your scans (and
  can start one); your findings with their evidence; your validation requests and
  the answers; and your report, if you may export. Nothing of other students is shown.

## 3. The app

It opens on a home screen with the prompt at the bottom. Once you send a message
the session view takes over:

- **conversation** — your messages (green bar), the agent's short narration,
  every tool call on one line that updates in place (spinner → ✓ / ✗ / ⊘ with
  its duration), the answer in Markdown, and verified findings as they are
  confirmed;
- **status bar** — the lab and your username, mode badge (AUTO / HITL), model,
  current phase, scope ✓ when authorized, context use (tokens and %), session
  cost, findings count.

| key | does |
|---|---|
| Enter | send (on a half-typed `/command`, completes and runs it) |
| `/` | command autocomplete; Tab or Enter picks |
| Tab | autonomous ⇄ human-in-the-loop |
| Esc | interrupt the running turn |
| PgUp / PgDn | scroll the conversation |
| Ctrl+P | command menu (fuzzy search) |
| Ctrl+X, then a letter | shortcut: `n` new · `l` sessions · `m` model · `s` scope · `t` tools · `i` context · `c` compact · `f` findings · `r` report · `y` memory · `o` copy · `x` export · `h` help · `q` quit |
| mouse drag | select text anywhere in the chat |
| Ctrl+C | copy the selection · with nothing selected, clear the prompt · press twice to quit |

**Models.** `/model` lists the models **this lab offers** — the server decides;
pick one, or type `/model openai/gpt-5.5`. A model the lab does not offer is
refused. If the app says *ask your supervisor to enable a model for this lab*, the
lab offers none yet: models and keys are added on the server (§7), never on your
computer.

**Scope.** `/scope` shows the lab's scope and rules, read-only: in scope, out of
scope, domain (web, network, server or mobile — selects the methodology: OWASP
WSTG, PTES, MASVS), rate and authorization. Your supervisor sets them.

**The scope gate is enforced in code, on the server, not by the model.** Before any
tool that touches a target runs, its targets are checked against the lab's scope ∩
your slice; anything outside is refused with the reason. Passive tools (subdomain
discovery from public sources, archived URLs, DNS) only need the target in scope.
Subdomains found outside scope are listed but never tested. Three out-of-scope
attempts in 10 minutes alert your supervisor.

## 4. Work with the agent

Talk to it normally, for example:

- *map juice.company.lab — what is it built with and what is exposed?*
- *check the login and search endpoints for injection*
- *verify what you found, then write the executive report*

The agent follows recon → planning → detection → verification → report. Every
finding starts **detected**, and verification ends it in one of three states:

| status | meaning | in the report? |
|---|---|---|
| **confirmed** | a safe, non-destructive check reproduced it | yes |
| **unconfirmed** | the check ran and did not reproduce it | no |
| **inconclusive** | it could not be checked safely or automatically (manual proof needed, target unreachable or throttling) — the agent says what a human should check | no |

Only confirmed findings reach the report — that is the false-positive filter.
Inconclusive findings are checked again the next time the agent verifies.
`/findings` shows ✓ confirmed, • detected, ? inconclusive, ✗ unconfirmed.

**Approvals.** In human-in-the-loop mode, and for tools that always ask (browser
recon), a dialog shows the exact tool and arguments: **a** (or **y**) approves,
**d** / **n** / **Esc** declines. A declined call is reported back to the agent,
which adapts. Validation the lab gates behind your supervisor waits in their inbox.

**Sessions.** Every session is saved on the server as you go (conversation,
findings, scope). `/sessions` lists earlier ones; pick one to continue exactly
where it stopped. `/new` starts fresh and keeps the current one.

**One goal from the shell** (scripts):

```bash
autopwnai run --lab LAB-7K2M9Q "check the FTP server"          # the result is printed
autopwnai run --lab LAB-7K2M9Q --hitl --model openai/gpt-5.5 "map the web app"
```

Options: `--model` (one the lab offers), `--hitl` (approve each tool call in the
terminal), `--server`, `--username`. The lab sets the scope, rate and rules.

## 5. Findings, reports, memory, context

- **`/findings`** — every finding: status, severity, CVSS, evidence, the safe
  proof, 🔵 how to detect it, 🔵 how to fix it.
- **`/report`** — PDF, HTML, JSON, Markdown and/or SARIF; *technical* (full
  evidence) or *executive* (business summary). Built on the server from verified
  findings only, if the lab lets you export, and saved on your computer under
  AutoPwn's data folder `labs/<lab>/`.
- **`/memory`** — long-term memory per target, across sessions: facts the agent
  learned, finding history and a short summary of each past session. It is given
  to the agent at the start of every turn, and the next session reports what is
  **new / fixed / reopened**.
- **`/context`** — short-term memory: how full the model's context window is,
  measured in real tokens for the active model. When the conversation nears its
  budget, older turns are folded into a running working summary while recent
  turns stay verbatim. `/compact` forces it.

Other controls: `/mode`, `/new` (start fresh — the current session is saved),
`/help`, `/quit` (or Ctrl+C twice).

### Exporting the chat

`/export` saves the **whole** conversation — every question you asked and every
answer — even after older turns were compacted out of the model's context or the
session was resumed. Pick a format:

| choice | gives |
|---|---|
| **Text** (default) | a plain `.txt`: your questions and the answers, Markdown noise removed (tables aligned, bullets as •) |
| Text — with tool activity | the same plus the agent's narration and each tool call |
| Markdown | questions, answers, the agent's narration and each tool call (✓/✗, args, duration), verified findings |
| Markdown — conversation only | just your questions and the answers |
| HTML / HTML — conversation only | the same as a styled page (light/dark, Arabic shown right-to-left); print it to PDF from the browser |

Shortcuts: `/export txt`, `/export md`, `/export html`, `/export html clean`. The
file is made on the server (if the lab lets you export) and saved on your computer
under `labs/<lab>/`; the app shows the full path.

### Copying from the chat

- **Drag with the mouse** over any part of the chat (answers included), then
  **Ctrl+C** — it goes to the clipboard.
- **`/copy`** copies the last answer as-is (Markdown); **`/copy N`** copies
  answer number N (each answer shows its `/copy N` under it); **`/copy all`**
  copies the whole chat as clean text.

All of these are on screen: type `/` and the autocomplete offers `/copy`,
`/copy all`, `/export txt`, `/export txt full`, `/export md` and `/export html`
(arrows + Enter runs one); the same entries are in the **Ctrl+P** menu, and
**Ctrl+X o** / **Ctrl+X x** are the shortcuts for copy / export.

The clipboard is set through the terminal (OSC 52) and, on Linux/macOS, through
`wl-copy`, `xclip`, `xsel` or `pbcopy` when installed. Your terminal's own
selection still works too — usually **Shift + drag**. Secrets appear only as
`«secret:…»` placeholders, as everywhere else.

## 6. Supervisors: the web dashboard

Open `https://<server>:8443/` in a browser and sign in with your username and password. Supervisors and viewers use
only the dashboard; viewers see everything but change nothing. You stay signed in for that tab only: reloading it
signs you out, and so does the server's 15-minute idle timeout (pages that refresh themselves, such as Approvals,
count as activity).

- **Labs:** create a lab with its scope; open it for:
  - *Live sessions*: each student's state (online, running, paused), model, turns and findings; their agent's
    transcript; **pause** (they can read but not act) and **stop** (their agent is saved and they are signed out of the lab);
  - *Members*: add, remove, unlock after wrong PINs, reset a PIN, and per-student permissions and scope slice;
  - *Scans*, *Findings*, *Reports*, and *Scope & rules* (techniques, rate, validation approval, testing windows, open/close).
- **Findings:** every lab or one. Statistics (click a severity or an asset to filter), filters by severity, status,
  remediation, sign-off, student, asset or text, and sortable columns. A finding's page shows what and where,
  its validation, the proof, its **evidence files with their SHA-256** (checked each time you open it; a file that was
  changed shows "missing or changed" and can no longer be downloaded), fix and detection guidance, and its history.
  - **Sign off** a confirmed finding (with a note); you can withdraw it.
  - **Remediation:** Open → In progress → Fixed; Fixed → Reopened. A later check that still reproduces a fixed finding
    reopens it by itself.
  - **Retest** replays the finding's stored safe check, inside the student's scope and the lab's rules (your click is
    the approval): *still vulnerable* reopens it, *fixed* closes it, *cannot confirm* changes nothing.
  - Each student's findings are their own: two students who find the same issue each have a row.
- **Reports** (per lab): technical or executive, HTML or PDF (PDF needs the `pdf` extra), for the whole lab or one
  student, optionally only signed-off findings; the numbers (severity × status, per student, per asset, fix rate);
  CSV of any findings list with its filters. Everything is made on the server and downloaded; nothing is sent elsewhere.
- **Approvals** (answer with a note), **Alerts** (acknowledge), **Audit** (filter, see each entry's data and hashes,
  verify the chain, export JSONL/CSV) and **Users** (add, import a roster and download its one-time PINs, reset PINs,
  disable).

## 7. Team server

One machine on the lab network runs the server. Students connect with the app;
supervisors use the web dashboard. Scanners, the browser, vulnerability data and
model keys live only on the server and its workers.

### Install the server (one command)

On a Linux machine with about 4 CPU, 8 GB RAM and 60 GB free disk:

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh -s -- --server
```

1. **Docker:** installed from get.docker.com if missing (it asks; `--yes` doesn't). Compose 2.24+ is needed.
2. **Files:** the source goes to `/opt/autopwn/src`; the settings to `/opt/autopwn/server.env` (mode 600) with
   random passwords for PostgreSQL, Redis and OpenVAS. Re-running the installer updates and keeps them.
3. **Image:** `ghcr.io/ashrafmostafanmap/autopwn-server` (one image for the API and the workers: every scanner,
   Chromium, nmap with only `CAP_NET_RAW`, non-root). If it can't be pulled, it is built from the source.
4. **Services** (`deploy/server/compose.yaml`, one compose project named `autopwn`):

   | service | what | network |
   |---|---|---|
   | `api` | FastAPI + web dashboard, HTTPS :8443, mDNS announce | host |
   | `worker` | Celery: every scan stage and scanner | host |
   | `postgres` | AutoPwn's database | 127.0.0.1:5433 |
   | `broker` | Redis: job queue and live events | 127.0.0.1:6380 |
   | Greenbone | OpenVAS Community Edition (their own compose file, included unchanged) | its own |

   The API and workers use the host network so the LAN announcement works, the audit trail records the
   students' real addresses, and scans see the network as the server does.
5. **Supervisor:** asks for the username and password (or `--admin-user <name>` with the password in
   `AUTOPWN_SERVER_ADMIN_PASSWORD`).
6. **OpenVAS:** sets Greenbone's admin password for the workers. Its feeds load in the background for the first
   30–60 minutes; `autopwn-server status` says when it is ready.
7. **Updates:** a weekly systemd timer (`autopwn-feeds`) updates the nuclei templates, the NVD/KEV/EPSS data and
   Greenbone's feeds; the first run starts right away. `--no-auto-update` turns it off.
8. **Done:** it prints the dashboard address and the TLS **fingerprint**.

Options: `--with-lab` (also run the cyber range; `autopwn-server lab on|off` later), `--admin-user`, `--name`
(what students see), `--port`, `--build`, `--no-auto-update`, `--ref <tag>`, `--dir <path>`.

### Run the server: `autopwn-server`

| command | |
|---|---|
| `status` | containers, database, OpenVAS feed state |
| `up` · `down` · `restart` · `logs [service]` | the services (data is kept) |
| `fingerprint` | the TLS fingerprint students confirm |
| `init` · `users` · `roster <file.csv>` · `reset-pin <user>` | accounts |
| `models <llm.json>` | the AI models and provider keys (see below); restarts api and worker |
| `update-feeds` | the weekly update, now |
| `backup [dir]` · `restore <file>` | PostgreSQL + the server data (signing key, TLS certificate, evidence) |
| `update` | the latest version of the source and image, same settings and data |
| `lab on` · `lab off` | the isolated cyber range |
| `compose <args>` | any docker compose command on the project |
| `uninstall [--purge]` | remove the containers (`--purge`: also every volume) |

### Manual install (development)

The same server without Docker, from a checkout:

```bash
uv tool install ".[server]"                 # the engine, FastAPI, Celery, Redis client, argon2, PostgreSQL driver
export AUTOPWN_SERVER_DB=postgresql+psycopg://autopwn:…@db/autopwn   # default: SQLite in the server directory
export AUTOPWN_SERVER_REDIS=redis://redis:6379/0                      # optional: workers, live events across processes
autopwnai server init                       # database + the first supervisor (password prompted)
autopwnai server roster --file class.csv    # students: username[,full name]; prints one-time PINs
autopwnai server run                        # HTTPS on :8443, announced on the LAN as _autopwn._tcp
autopwnai server worker                     # one or more: these run the scans (needs Redis)
```

**What `server run` prints:** the certificate's SHA-256 fingerprint. Students compare it with what their client shows
the first time it connects; after that the client refuses a server whose certificate changed.
- To use your own certificate, set `AUTOPWN_SERVER_TLS_CERT` and `AUTOPWN_SERVER_TLS_KEY`.
- To stop the LAN announcement, set `AUTOPWN_SERVER_ANNOUNCE=0`; students then type the address.

**Without Redis**, the API server runs scans itself on two threads. That is fine for one class on one machine.

**Labs** (the dashboard, or the supervisor API): scope, rules of engagement (time windows, allowed techniques, rate
profile, whether validation needs approval), members, and for each member permissions and a scope slice.

**Students** open a lab with their **username + PIN** at every launch (§2).

**Before anything runs**, the policy checks, in order, and the first failure refuses with its reason:
1. who you are;
2. the lab is open;
3. the permission;
4. the time window;
5. every target is inside lab scope ∩ your slice.

Three out-of-scope attempts in 10 minutes raise an alert.

**Validation** that needs approval lands in the supervisor's inbox; the decision records who made it.

**Models** go through the server's gateway. List them in `<server dir>/llm.json` (mode 600):

```json
{"models": {"anthropic/claude-sonnet-5-5": {"api_key_env": "ANTHROPIC_API_KEY"},
            "ollama/llama3.1": {"api_base": "http://ollama:11434"}},
 "student_budget": 200000, "lab_budget": 0}
```

- Keys come from the server's environment (or a `"keys"` object in that file) and never reach a client.
- Each student has a token budget (their `token_budget` permission, else `student_budget`); each lab can have a total
  (`PUT /api/llm/budget/{lab}`).
- Usage and cost are recorded per call.

**Audit and live view:**
- Every change, sign-in, refusal, approval, model call and scan step goes into one hash-chained audit trail.
  `GET /api/audit/verify` recomputes it; `/api/audit/export?fmt=jsonl` exports it so it can be checked offline.
- The same events stream live over the WebSocket `/api/events`, which is the supervisor's view of every student.
  Clients resume from the last sequence number they saw.

The API is documented at `https://<server>:8443/api/docs`.

### Server-side commands

These run on the server (or inside its container: `autopwn-server compose exec api autopwnai …`). On a student's
computer they stop with *this command runs on the team server; install it there with the [server] extra*.

| command | |
|---|---|
| `autopwnai server init · run · worker · roster · users · status` | the server itself (`autopwn-server` wraps them) |
| `autopwnai tools [install·update]` | the scanners (§8) |
| `autopwnai data [update·status]` | offline CVE data (§8) |
| `autopwnai intel …` | threat intelligence (§8) |
| `autopwnai evidence verify` | every evidence file still matches its SHA-256 |
| `autopwnai eval` | the offline benchmark harness |

## 8. What the agent uses on the server

### Scanners

On the server, the agent drives well-known open-source scanners (the server image
bundles them all), and falls back to built-in Python checks when one is missing:

| tool the agent calls | scanner | what it does |
|---|---|---|
| `http_probe` | httpx | live hosts, status, title, server, technologies, CDN |
| `subdomain_discovery` | subfinder | passive subdomains (public sources only) |
| `dns_records` | dnsx | A/AAAA/CNAME/MX/NS/TXT records |
| `known_urls` | gau | historical URLs and parameters from public archives |
| `crawl` | katana | endpoints and forms, same host, depth ≤ 3 |
| `content_discovery` | ffuf | sensitive paths from a short built-in list |
| `template_scan` | nuclei | known CVEs, exposures, misconfigurations → findings |
| `network_scan` | nmap → naabu → Python | open ports and service versions |

Everything runs rate-limited and time-boxed. The **rate profile** sets how hard
targets are pushed, per host; the supervisor picks it in the lab's rules:

| rate | HTTP per host | in flight | port probes/s | nmap |
|---|---|---|---|---|
| `quiet` | 2 req/s (burst 4) | 1 | 50 | `-T2` |
| `balanced` (default) | 5 req/s (burst 10) | 2 | 200 | `-T3` |
| `aggressive` | 20 req/s (burst 40) | 4 | 1000 | `-T4` |

- **What it covers:**
  - AutoPwn's own HTTP requests (recon, detection, verification);
  - the browser's page navigations;
  - the Python connect scan.
- **External scanners** get the same limits as their own flags: nuclei, katana, ffuf, httpx, naabu, nmap.
- **429 / 503:** a "Too Many Requests" or "Service Unavailable" answer pauses that
  host. The pause follows `Retry-After` when the server sends it (capped at
  5 minutes), or else 2, 4, 8 … 60 seconds. The pause is logged as `rate.backoff`.
- **No confirmations while throttled:** verification is never confirmed from a
  throttled response.

**Timeouts** bound every network operation and every scanner run. The defaults,
in seconds:

| Group | Timeouts |
|---|---|
| Single operations | `http` 15 · `socket` 8 · `port_connect` 1 · `browser_nav` 20 |
| Whole scanner runs | `httpx` 300 · `subfinder` 240 · `dnsx` 120 · `gau` 240 · `katana` 200 · `ffuf` 180 · `nuclei` 900 · `naabu` 180 · `nmap` 240 |

- **`quiet` profile:** doubles the whole-scanner defaults, because slower pacing makes scans take longer.
- **Overrides:** set any of them in the server's `config.toml`. An explicit value is used exactly as written:

```toml
[profiles.safe.timeouts]
nuclei = 1200
http = 10
```

- **Invalid entries:** unknown names and out-of-range values are ignored and logged as `config.timeouts`.

nuclei runs in safe mode: DoS,
fuzzing, brute-force, RCE, LFI, upload and takeover templates are excluded. By
default it runs the exposure, misconfiguration, admin-panel and technology checks
(a few minutes per target); ask for a CVE sweep (`tags: cve`) or everything
(`full`) when you want it. Results for the same template and URL are merged
(e.g. one "missing security headers" result listing each header); low and above
become *detected* findings that still go through verification, informational ones
stay in the tool output.

The server image installs them when it is built (`autopwnai tools install --no-system`), and the weekly
`autopwn-feeds` timer refreshes the nuclei templates. On a server installed by hand (§7, manual install):

```bash
autopwnai tools                 # what is installed, versions, how to get the rest
autopwnai tools install         # everything missing: downloads + (after asking) nmap/dig/openssl
autopwnai tools install --yes   # same, without asking before the package manager runs
autopwnai tools install --no-system   # downloads only, never sudo
autopwnai tools update          # newer releases + fresh nuclei templates
```

They go into `~/.local/share/autopwn/bin` (or `$AUTOPWN_HOME/data/bin`). nmap,
dig and openssl come from the system's package manager — the command is printed.

### The browser (DevTools for the agent)

AutoPwn drives a real headless browser on the server — Playwright's Chromium,
bundled in the server image — so JavaScript apps, `#/routes` and API calls
are tested the way a person with DevTools would. Every tool is scope-gated: the
browser checks each navigation **and every redirect hop** against scope, and never
follows logout / delete / reset-style links.

| DevTools tab | tool | what the agent gets |
|---|---|---|
| Elements | `browser_dom`, `browser_snapshot` | forms and fields (hidden too), links, iframes, meta, HTML comments, event handlers; clickable element refs |
| Console | `browser_console` | messages and uncaught errors (stack traces, leaked paths) |
| Sources | `browser_sources` | every script, API endpoints in the code, downloadable source maps, secrets in JS |
| Network | `browser_network` | requests/responses (credentials redacted), the XHR/fetch **API map**, websockets |
| Performance · Memory | `browser_performance` | timing, resources, DOM size, JS heap, listeners |
| **Application** | `browser_application` | cookies + flags, Local/Session Storage, IndexedDB, Cache Storage, service workers, manifest, frames |
| Security | `browser_security` | TLS protocol and certificate, security headers, CSP, CORS, mixed content |
| Recorder | `browser_open`, `browser_click`, `browser_fill`, `browser_press`, `browser_login`, `browser_screenshot` | explore flows, sign in with a test account, capture evidence |

On top of them:

- **`browser_crawl`** — every page in scope, JavaScript-rendered, with forms,
  parameters and the API map;
- **`browser_audit`** — a passive audit of everything seen: headers, CSP, CORS
  with credentials, cookie flags, tokens in storage, vulnerable JS libraries,
  secrets in bundles, exposed source maps, console leaks, mixed content;
- **`browser_dom_xss`** — safe DOM-XSS proof: a harmless `<i id=marker>` goes into
  each query/`#fragment` parameter; the page creating that element is the proof,
  no script runs;
- **`web_deep_scan`** — the whole web methodology in one call: fingerprint → live
  check → browser crawl → client-side audit → security overview → DOM-XSS on every
  parameterised page → sensitive paths → nuclei → server-side checks on every
  parameterised URL and API → verification.

Values that look secret (session cookies, tokens in storage) are returned to the
model only as `«secret:…»` placeholders. For authenticated testing, store the test
account's password in the vault and let the agent call `browser_login`; the session
is saved in the session's run folder on the server for the rest of the session.

### Vulnerability data and the cyber range

**CVE matching** compares each service's product and version with an offline
copy of the public vulnerability data:
- **NVD:** every CVE with its affected versions;
- **CISA KEV:** the vulnerabilities known to be exploited;
- **EPSS:** the likelihood each one gets exploited.

The server's weekly `autopwn-feeds` timer runs `autopwnai data update`; by hand, on the server:

```bash
autopwnai data update                  # download everything (large: all NVD years)
autopwnai data update --years 2021 2022 2023 2024 2025 2026
autopwnai data update --from ./feeds   # offline: import files copied in by hand
autopwnai data status
```

A version match stays **detected**, because Linux distributions often backport
fixes without changing the version. Known-exploited CVEs come first.

**The cyber range** is an isolated Docker network with five deliberately weak
machines. It's for testing AutoPwn (the doctor's rule: test only on a range).
The machines have no internet route and nothing is published on the host.

```bash
docker compose -f deploy/lab/docker-compose.yml up -d --build
AUTOPWN_LAB=1 pytest tests/pipeline/test_cyber_range.py -v      # stages 1–4 against it
docker compose -f deploy/lab/docker-compose.yml down
```

`deploy/lab/ground_truth.json` lists what should be found.

**OpenVAS (Greenbone)** is part of the team server's compose project (§7). On its own, it runs from
`deploy/openvas/setup.sh`.
- **Resources:** it needs about 4 CPU, 8 GB RAM and 40 GB disk, and its feeds take a long time to sync the first time.
- **Setup:** `sh deploy/openvas/setup.sh pull`, then `up`, then `password`; the script downloads Greenbone's official compose file and adds a small AutoPwn override.
- **Connecting AutoPwn:** set `AUTOPWN_GMP_SOCKET` and `AUTOPWN_GMP_PASSWORD`; Stage 4 then includes it.
- **Safety:** scans are refused unless the scan configuration keeps `safe_checks=yes`.

### Threat intelligence

AutoPwn keeps a local database of known-bad IPs, domains, URLs, TLS
certificates and JA3 fingerprints, built from public feeds. Scans match against it
passively: **listed infrastructure is never contacted.**

```bash
autopwnai intel update                    # download the free feeds
autopwnai intel update --from ./feeds     # offline: files named after each feed
autopwnai intel status                    # what is loaded, how fresh, each feed's terms
autopwnai intel lookup 50.16.16.211       # is it listed? (exit code 1 = listed)
autopwnai intel import exercise.csv --lab LAB-1 --category c2   # your own CSV / STIX / MISP feed
autopwnai intel ingest conn.log eve.json --scope 172.30.66.0/24 # lab traffic vs. the feeds
autopwnai intel classify login-paypal-verify.xyz                # the domain model's hint
```

**What the feeds give you:**
- URLhaus and ThreatFox need a free abuse.ch Auth-Key (`AUTOPWN_ABUSECH_KEY`); without one they are skipped.
- The feeds' terms differ: several are free for non-commercial or research use only (`intel status` shows them).

**In a scan (Stage 4):** each host, its reverse DNS name and TLS certificate,
DNS records of domain targets, the links and scripts on its pages and what the
browser loaded are checked.
- Matches become `ioc_match` findings, confirmed passively.
- A lab host talking to a known C2 is **critical**.

**The agent** gets `intel_lookup`, `intel_matches` and `intel_feed_status`. A listed value
comes with defender actions: firewall rules, a DNS sinkhole entry and a Suricata rule.

**Outside lookups** (VirusTotal, AbuseIPDB, OTX) are **off**: they would send lab data outside the server.
- To enable them, set `[intel] external_lookups = true` and the API keys (`VT_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`).
- Even then, private addresses, internal names and anything in scope are never sent.

**The cyber range** includes a harmless beacon: `workstation` (.20) calls a fake C2 (.66) every 5 s, and
`deploy/lab/intel/lab-feed.csv` lists it.

## 9. Where things are stored

| what | where |
|---|---|
| **student computer:** pinned server certificates | `~/.config/autopwn/known_servers.json` |
| **student computer:** downloaded reports and chat exports | `~/.local/share/autopwn/labs/<lab>/` |
| **server:** settings, passwords | `/opt/autopwn/server.env` (mode 600) |
| **server:** database (users, labs, findings, scans, audit) | PostgreSQL in the compose project (`autopwn-server backup`) |
| **server:** sessions, evidence, TLS certificate, signing key, model list | the server's data volume |

Set `AUTOPWN_HOME` to keep a computer's AutoPwn files under one directory instead.

## 10. Safety & data governance

- **Scope + authorization** are the lab's, enforced on the server for every tool
  call and recorded in one hash-chained audit trail (`GET /api/audit/verify`).
- **Safe verification only** — non-destructive proofs; no exploitation,
  exfiltration or DoS (those capabilities are not in the toolset).
- **Secrets stay on the server** — model keys never reach a client; credentials and
  cookies the tools encounter are replaced by `«secret:…»` placeholders before
  anything reaches the model, and real values are re-injected only at execution.
- **Nothing secret on a student's computer** — the PIN is asked for at every
  launch and forgotten; only the server's certificate is pinned.

## 11. Troubleshooting

| symptom | fix |
|---|---|
| "ask your supervisor to enable a model for this lab" | no model is offered to you yet: the admin adds models on the server (`autopwn-server models llm.json`); a supervisor can limit each student's models in their permissions |
| "model … is not offered to you in this lab" | `/model` lists the ones you can use |
| "rate-limited upstream" on a free model | free models are shared; retry, or pick another of the lab's models in `/model` |
| no server found on the LAN | type its address in the app, or `autopwnai login --server <address>` |
| "the certificate … changed" | stop: ask your supervisor. Only if the server was reinstalled: `autopwnai forget-server <address>` |
| "attempt(s) left" / locked | wrong PIN; after 5 the username is locked in that lab for 15 minutes — your supervisor can unlock it |
| OFFLINE in the status bar | the server can't be reached; the app reconnects by itself, your agent keeps working |
| "paused by your supervisor" | you can read but not act until your supervisor resumes you |
| "blocked by the scope gate" | the target is outside the lab's scope or your slice — `/scope` shows it; ask your supervisor |
| a server command says it runs on the team server | run it on the server; a student install has none of the server's packages |
| PDF skipped in a report (server) | the server image includes the `pdf` extra; by hand: `pip install ".[server,pdf]"` plus pango/cairo |
| "nuclei is not installed" / browser unavailable (server) | ask the administrator: `autopwnai tools install` on the server |
