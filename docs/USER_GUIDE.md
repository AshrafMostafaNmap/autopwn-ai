# AutoPwn AI — User Guide

A purple-team assistant for defenders: it finds weaknesses with offensive
techniques, **confirms them non-destructively**, and reports them the way a blue
team needs them — with detection guidance and a fix for every finding. You drive
it by chatting in plain language; there is no command language for the agent.

> ⚠️ **Authorized testing only.** Use AutoPwn AI exclusively against targets you
> own or are explicitly permitted to assess. It performs real network actions.

---

## 1. Install

One script installs all three ways of running AutoPwn AI:

```bash
URL=https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh
curl -fsSL $URL | sh -s -- --server    # the team server (Linux + Docker) — see section 9d
curl -fsSL $URL | sh -s -- --client    # a student's computer: the client only, then `autopwnai login`
curl -fsSL $URL | sh                   # solo: the full app with every scanner on this computer
```

**`--client`** installs the app without scanners and without the setup wizard: in a lab, the scanners, the
models and every key live on the team server.

The solo installer:

1. detects the system — OS, distro, CPU architecture, package manager (apt, dnf,
   yum, pacman, zypper, apk, Homebrew) and whether sudo is available;
2. installs [uv](https://docs.astral.sh/uv) into `~/.local/bin` if missing and puts
   AutoPwn AI in its own isolated environment with its own Python;
3. downloads the scanners — nuclei (and its templates), httpx, subfinder, katana,
   dnsx, naabu, ffuf, gau — from their official releases, SHA-256 verified, into
   `~/.local/share/autopwn/bin` (no root);
4. asks before installing nmap, dig and openssl with your package manager — the
   only step that uses sudo, and sudo asks for your password itself;
5. offers to open the setup wizard.

Options after `sh -s --`: `--yes` (system packages without asking), `--no-system`
(never use sudo), `--no-tools` (app only), `--with-pdf`, `--no-setup` (don't open
the wizard), `--ref <tag>`, `--uninstall`. Run it again to update.

From a checkout instead: `sh install.sh --from .`, or for development
`python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"`.

This installs two equivalent commands: **`autopwnai`** and `autopwn`.

Optional extras:

| Extra | Adds | For |
|---|---|---|
| `pdf` | WeasyPrint | PDF reports (also needs pango/cairo system libraries) |
| `server` | FastAPI, SQLAlchemy/Alembic, Celery + Redis client, argon2, PostgreSQL driver, pandas | the team server (§9d) |

MCP support and Playwright (the browser tools) are built in; `autopwnai tools install`
also fetches headless Chromium (or an installed Chrome/Chromium/Edge is used). Recon/detection work with no external binaries;
`nmap`, `nuclei`, `ffuf`, `httpx`, `subfinder` are used automatically when
installed. The Docker image bundles all of them (§10).

## 2. Open the app

```bash
autopwnai
```

**First launch: setup.** A short wizard walks through:

1. **Welcome** — confirm you will only test systems you own or are authorized to
   test (recorded in the audit log), and your name for the audit trail.
2. **Providers** — tick the ones you have. Keys in your environment, keys already
   saved, AWS credentials and running Ollama / LM Studio servers are detected and
   ticked for you.
3. **Keys** — paste each key; it is **checked with the provider** (a free
   model-list call — no tokens spent) before it is saved, encrypted.
4. **Model** — the default model, from the providers you connected.
5. **Preferences** — human-in-the-loop (recommended to start) or autonomous,
   optional MCP servers, and which scanners are installed (with install commands).

Run it again any time: `autopwnai setup` or `/setup` inside the app.

It opens on a home screen with the prompt at the bottom. Once you send a
message the session view takes over:

- **conversation** — your messages (green bar), the agent's short narration,
  every tool call on one line that updates in place (spinner → ✓ / ✗ / ⊘ with
  its duration), the answer in Markdown, and verified findings as they are
  confirmed;
- **status bar** — mode badge (AUTO / HITL), model, current phase, scope ✓ when
  authorized, context use (tokens and %), session cost, findings count.

| key | does |
|---|---|
| Enter | send (on a half-typed `/command`, completes and runs it) |
| `/` | command autocomplete; Tab or Enter picks |
| Tab | autonomous ⇄ human-in-the-loop |
| Esc | interrupt the running turn |
| ↑ / ↓ | prompt history |
| PgUp / PgDn | scroll the conversation |
| Ctrl+P | command menu (fuzzy search) |
| Ctrl+X, then a letter | shortcut: `n` new · `l` sessions · `m` model · `p` provider · `g` MCP · `s` scope · `t` tools · `i` context · `c` compact · `f` findings · `r` report · `y` memory · `x` export · `h` help · `q` quit |
| F3 | cycle operator role |
| mouse drag | select text anywhere in the chat |
| Ctrl+C | copy the selection · with nothing selected, clear the prompt · press twice to save and quit |

## 3. Connect a provider and pick a model

On first run the **Providers** screen opens by itself. Choose a provider, paste
your API key, press **Save**. The key is stored **encrypted on this machine**
(`~/.config/autopwn/credentials.enc`, owner-only permissions) and is never
written to logs or sent to the model.

Then **Pick a model** (or `/model`): the list shows only models that support
tool-calling — the agent needs it — with their context size. Type to filter, or
type a full id such as `openai/gpt-5.5` and press Enter. OpenRouter's list is
fetched live and marks the **free** models; `openrouter/openrouter/free` routes
to whichever free tool-capable model is available.

| Provider | example model | key |
|---|---|---|
| Anthropic | `anthropic/claude-sonnet-5-5` | API key |
| OpenAI | `openai/gpt-5.5` | API key |
| Google Gemini | `gemini/gemini-2.5-pro` | API key |
| OpenRouter, Groq, Mistral, DeepSeek, xAI, Together, Fireworks | from the list | API key |
| Azure OpenAI | your deployment | API key + endpoint |
| AWS Bedrock | from the list | your AWS credentials |
| Ollama / LM Studio (local) | models you have pulled | none |
| any OpenAI-compatible server | `openai_compatible/<model>` | endpoint (key optional; never your OpenAI key) |

From the shell instead:

```bash
autopwnai connect anthropic            # hidden prompt, stored encrypted
autopwnai connect ollama --api-base http://10.0.0.5:11434
autopwnai models openai                # tool-capable models
autopwnai providers                    # what is connected, and from where
autopwnai doctor                       # is the active model ready?
```

Environment variables still work (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, …) and
are picked up automatically; a key stored in the app takes precedence.

### Fallback models

A turn no longer has to end because the model is busy. Give AutoPwn models to
switch to, in order:

```text
/fallback openrouter/openrouter/free ollama/llama3.1
/fallback            # show the list
/fallback off        # clear it
```

**When it switches:** if the active model is rate-limited, down, timing out,
rejects its key or is unknown, the same step is retried on the next model. The
TUI shows "switched model: … → …".

**When it doesn't:** errors caused by the request itself (it no longer fits the
context window, or is a bad request) are not retried elsewhere.

**Details:**
- Each fallback uses its own provider's key and endpoint.
- A model that failed is skipped for a minute, then tried again.
- Models the catalog knows cannot call tools are refused.

**Other ways to set it:**
- `fallbacks = [...]` under `[llm]` in `config.toml`;
- `autopwnai run … --fallback <model>` (repeatable), for that run only.

## 4. Set scope and authorization

`/scope` (do this before testing):

- **in scope** — hosts, URLs, wildcards (`*.lab.local` — also matches
  `lab.local`), IPs or CIDR ranges (`10.0.5.0/24`) the agent may assess;
- **out of scope** — never touched, even when it matches an in-scope wildcard;
- **domain** — web, network, server or mobile (selects the methodology:
  OWASP WSTG, PTES, MASVS);
- **run mode** — autonomous, or human-in-the-loop (you approve every tool call);
- **authorization** — confirm you are permitted to test these targets.

Every change is recorded in the run's tamper-evident audit log.

**The scope gate is enforced in code, not by the model.** Before any tool that
touches a target runs, its targets are checked against these lists; anything
outside is refused with the reason, and tools that send traffic (scans, probes,
crawls, templates) additionally need the authorization confirmed. Passive tools
(subdomain discovery from public sources, archived URLs, DNS) only need the target
in scope. Subdomains found outside scope are listed but never tested until you add
them.

## 5. Work with the agent

Talk to it normally, for example:

- *map juice.company.lab — what is it built with and what is exposed?*
- *check the login and search endpoints for injection*
- *verify what you found, then write the executive report*

The agent follows recon → planning → detection → verification → report. It is
not time-boxed. Every finding starts **detected**, and verification ends it in one
of three states:

| status | meaning | in the report? |
|---|---|---|
| **confirmed** | a safe, non-destructive check reproduced it | yes |
| **unconfirmed** | the check ran and did not reproduce it | no |
| **inconclusive** | it could not be checked safely or automatically (manual proof needed, target unreachable or throttling) — the agent says what a human should check | no |

Only confirmed findings reach the report — that is the false-positive filter.
Inconclusive findings are checked again the next time the agent verifies.
`/findings` shows ✓ confirmed, • detected, ? inconclusive, ✗ unconfirmed.

**Approvals.** In human-in-the-loop mode, and for tools that always ask (browser
recon, untrusted MCP servers), a dialog shows the exact tool and arguments:
**a** (or **y**) approves, **d** / **n** / **Esc** declines. A declined call is
reported back to the agent, which adapts. **F3** cycles the operator role; the
*Viewer* role cannot approve.

**Sessions.** Every session is saved as you go (conversation, findings, scope).
`/sessions` lists earlier ones; pick one to continue exactly where it stopped.
`/new` starts fresh and keeps the current one.

## 6. Scanners

The agent drives well-known open-source scanners when they are installed, and
falls back to built-in Python checks when they are not:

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
targets are pushed, per host. Pick it in `/scope`, with `--rate`, or with
`rate = …` in a `[profiles.*]` block of `config.toml`:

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
- **Overrides:** set any of them in `config.toml`. An explicit value is used exactly as written:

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

```bash
autopwnai tools                 # what is installed, versions, how to get the rest
autopwnai tools install         # everything missing: downloads + (after asking) nmap/dig/openssl
autopwnai tools install --yes   # same, without asking before the package manager runs
autopwnai tools install --no-system   # downloads only, never sudo
autopwnai tools install nuclei  # just one
autopwnai tools update          # newer releases + fresh nuclei templates
```

They go into `~/.local/share/autopwn/bin` (or `$AUTOPWN_HOME/data/bin`). nmap,
dig and openssl come from your system's package manager — the command for your
system is printed.

### The browser (DevTools for the agent)

AutoPwn drives a real headless browser — Playwright's Chromium, or the Chrome /
Chromium already on your machine — so JavaScript apps, `#/routes` and API calls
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
is saved under `runs/<id>/browser/` for the rest of the run.

## 7. MCP servers

`/mcp` lists your servers. **Enter** connects / disconnects, **p** adds a
preset, **a** adds your own, **d** removes one.

Presets (one key, no configuration):

| preset | what the agent gets | runs with |
|---|---|---|
| `fetch` | fetch any URL as Markdown | `uvx` |
| `filesystem` | read and write files inside one folder you choose | `npx` |
| `git` | inspect a repository's history and diffs | `uvx` |
| `browser` | a headless Playwright browser | `npx` |
| `thinking` | structured step-by-step reasoning (trusted) | `npx` |
| `knowledge-graph` | a persistent entity/relation memory (trusted) | `npx` |
| `time` | current time and timezone conversion (trusted) | `uvx` |

Your own server: a name and either a **command + arguments** (stdio) or a
**URL** (streamable HTTP or SSE, optional headers), optional env vars, and
whether it is **trusted** (trusted tools run without asking; untrusted ones ask
every time). Its tools join the agent's toolbox immediately (`/tools` lists them
as `server__tool`); if it exposes resources, `list_resources`/`read_resource`
are added too. Enabled servers reconnect when the app starts, and a dropped
connection is re-established once automatically. A server's own log output goes
to `runs/<id>/mcp-<name>.log`, never the screen.

Servers can also be declared for a whole project in `config.toml`:

```toml
[[mcp.servers]]
name = "filesystem"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/srv/evidence"]
trusted = false
```

### AutoPwn as an MCP server

The other direction works too: `autopwnai mcp-serve` exposes AutoPwn's own tools
(recon, scanners, detection, verification, findings, reports, memory) to any MCP
client — Claude Desktop, an IDE, another agent — with the same scope gate and audit
log. Scope is fixed when the server starts:

```json
{
  "mcpServers": {
    "autopwn": {
      "command": "autopwnai",
      "args": ["mcp-serve", "-t", "app.lab", "-t", "*.app.lab", "--authorize"]
    }
  }
}
```

Without `--authorize` only passive tools run. `--toolset browser` serves only the
browser tools (plus `web_deep_scan`, findings and reports) — a full DevTools-style
browser MCP server; `--toolset web` adds the web scanners and detection.

## 8. Findings, reports, memory, context

- **`/findings`** — every finding: status, severity, CVSS, evidence, the safe
  proof, 🔵 how to detect it, 🔵 how to fix it.
- **`/report`** — PDF, HTML, JSON, Markdown and/or SARIF (for GitHub code scanning and CI dashboards); *technical* (full evidence) or
  *executive* (business summary). Built from verified findings only; files land
  in `runs/<id>/reports/`.
- **`/memory`** — long-term memory per target, across runs (encrypted at rest):
  facts the agent learned, finding history and a short summary of each past
  session. It is given to the agent at the start of every turn, and the next
  run reports what is **new / fixed / reopened**.
- **`/context`** — short-term memory: how full the model's context window is,
  measured in real tokens for the active model. When the conversation nears its
  budget, older turns are folded into a running working summary (written by the
  model, with a deterministic fallback) while recent turns stay verbatim.
  `/compact` forces it.

Other controls: `/mode`, `/new` (start fresh — the current session is saved),
`/help`, `/quit` (or Ctrl+C — saves).

### Exporting the chat

`/export` saves the **whole** conversation — every question you asked and every
answer — even after older turns were compacted out of the model's context or
the session was resumed. Pick a format:

| choice | gives |
|---|---|
| **Text** (default) | a plain `.txt`: your questions and the answers, Markdown noise removed (tables aligned, bullets as •) |
| Text — with tool activity | the same plus the agent's narration and each tool call |
| Markdown | questions, answers, the agent's narration and each tool call (✓/✗, args, duration), verified findings |
| Markdown — conversation only | just your questions and the answers |
| HTML / HTML — conversation only | the same as a styled page (light/dark, Arabic shown right-to-left); print it to PDF from the browser |

Shortcuts: `/export txt`, `/export md`, `/export html`, `/export html clean`.
Files land in `runs/<id>/exports/chat-<time>.<txt|md|html>`; the app shows the
full path.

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
selection still works too — usually **Shift + drag**.
Secrets appear only as `«secret:…»` placeholders, as everywhere else.

From the shell, for any saved session:

```bash
autopwnai export --list                         # saved sessions
autopwnai export                                # latest → .txt
autopwnai export 20261123-1042 --format html --clean -o ~/chat.html
```

## 9. One-shot runs (scripts / CI)

```bash
autopwnai run "assess example.lab for misconfiguration and report" \
    -t example.lab --domain web --authorize
```

Options: `--model`, `--profile`, `--rate quiet|balanced|aggressive`, `--hitl`, `--operator`, `--no-llm` (assemble the
engine without calling the model). Uses the same provider/key/model as the app.

## 9b. Vulnerability data and the cyber range (v2)

**CVE matching** compares each service's product and version with an offline
copy of the public vulnerability data:
- **NVD:** every CVE with its affected versions;
- **CISA KEV:** the vulnerabilities known to be exploited;
- **EPSS:** the likelihood each one gets exploited.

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

**OpenVAS (Greenbone)** runs from `deploy/openvas/setup.sh`.
- **Resources:** it needs about 4 CPU, 8 GB RAM and 40 GB disk, and its feeds take a long time to sync the first time.
- **Setup:** `sh deploy/openvas/setup.sh pull`, then `up`, then `password`; the script downloads Greenbone's official compose file and adds a small AutoPwn override.
- **Connecting AutoPwn:** set `AUTOPWN_GMP_SOCKET` and `AUTOPWN_GMP_PASSWORD`; Stage 4 then includes it.
- **Safety:** scans are refused unless the scan configuration keeps `safe_checks=yes`.

## 9c. Threat intelligence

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

## 9d. Team server (v2)

One machine on the lab network runs the server. Students connect with the
client; supervisors use the web dashboard (Phase 8). Scanners, the browser,
vulnerability data and model keys live only on the server and its workers.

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
uv tool install ".[server]"                 # FastAPI, Celery, Redis client, argon2, PostgreSQL driver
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

**Students** open a lab with their **username + PIN** at every launch.
- The one-time PIN from the roster must be changed at first login.
- 5 wrong PINs lock that username in that lab for 15 minutes and alert the supervisor.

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

### For supervisors: the web dashboard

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

### For students: opening a lab

```bash
autopwnai login                              # the app: server → fingerprint → username → lab → PIN
autopwnai login --server 10.0.0.5            # when the server isn't found on the LAN
autopwnai run --lab LAB-7K2M9Q "check the FTP server"   # one goal in that lab, the result printed
autopwnai servers                            # servers on the LAN and the certificates you have pinned
```

- **The first connection** shows the server's certificate fingerprint. Compare it with what `server run` printed
  (your supervisor has it) and accept only if they match. After that, a server presenting another certificate at
  that address is refused before your username or PIN is sent. If the server was really reinstalled, confirm the
  new fingerprint with your supervisor, then `autopwnai forget-server <address>`.
- **Your PIN is always asked for**, never typed on the command line, and nothing secret is saved on your computer.
- **The lab list** shows every open lab; the ones you are not a member of are greyed out.
- **Your agent runs on the server**, inside the lab: its model, your scope slice and your permissions are the lab's.
  You can't change the scope, add model keys or MCP servers. Validation that needs approval waits for your
  supervisor. Reports and chat exports (if you may export) are saved under AutoPwn's data folder `labs/<lab>/`.
- **Offline:** if the server can't be reached, the status bar shows OFFLINE and nothing new is sent; the app
  reconnects by itself and shows the conversation again. Your agent keeps working on the server meanwhile.
- **Idle for 15 minutes** (or signed out by the server), the app locks: enter your PIN to continue where you were.
- Supervisor accounts are told to use the web dashboard.
- **In a browser**, `https://<server>:8443/` → *Student*: your username, the lab, your PIN. You see your scope,
  the lab's rules and your AI budget; your scans (and can start one); your findings with their evidence; your
  validation requests and the answers; and your report, if you may export. Nothing of other students is shown.

## 10. Container (zero host dependencies)

```bash
docker build -t autopwn .
docker run --rm -e ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY \
    -v "$PWD/engagements:/engagements" autopwn \
    run "assess example.lab" -t example.lab --authorize
```

Bundles `nmap`, `masscan`, `nuclei`, `httpx`, `ffuf`, `subfinder`, `katana`,
`dig`, `openssl`, `curl`; runs as a non-root user.

## 11. Where things are stored

| what | where |
|---|---|
| app settings (model, MCP servers, mode) | `~/.config/autopwn/settings.json` |
| provider keys (encrypted) | `~/.config/autopwn/credentials.enc` + `credentials.key` |
| run folders (events, state, audit, reports) | `./runs/` inside a project with `config.toml`, else `~/.local/share/autopwn/runs/` |
| cross-run target memory (encrypted) | `~/.local/share/autopwn/memory.db` |
| findings, scans, assets and evidence index (v2 database) | `~/.local/share/autopwn/autopwn.db` — or `[database] url` / `AUTOPWN_DATABASE_URL` (e.g. PostgreSQL on a team server) |

Set `AUTOPWN_HOME` to keep everything under one directory instead.

## 12. Safety & data governance

- **Scope + authorization** are part of every session and recorded in a
  hash-chained audit log (`runs/<id>/audit.jsonl`, verifiable).
- **Safe verification only** — non-destructive proofs; no exploitation,
  exfiltration or DoS (those capabilities are not in the toolset).
- **Secrets stay local** — credentials and cookies the tools encounter are
  replaced by `«secret:…»` placeholders before anything reaches the model; real
  values are re-injected only locally at execution.

## 13. Troubleshooting

| symptom | fix |
|---|---|
| ○ in the header / "no API key" | `/provider`, paste the key, Save |
| "does not support tool-calling" | `/model` and pick a listed model |
| "rate-limited upstream" on a free model | free models are shared; retry, pick `openrouter/openrouter/free`, or set `/fallback` models |
| "tool-calling support … unverified" | the model is not in the catalog (local/new); it is allowed — the first request confirms it |
| Ollama / LM Studio "not running" | start the server (`ollama serve`, or LM Studio's local server) or set its endpoint in `/provider` |
| "needs an endpoint" (Azure, OpenAI-compatible) | `/provider` → set the API base URL |
| Bedrock "needs credentials" | set `AWS_PROFILE` / `AWS_ACCESS_KEY_ID`, or `~/.aws/credentials` |
| "not found or this API key cannot access it" | the key is wrong or the model is not on your plan (Fireworks reports both this way) |
| MCP server "error" in `/mcp` | check the command/arguments; details in `runs/<id>/mcp-<name>.log` |
| PDF skipped in `/report` | `pip install ".[pdf]"` plus pango/cairo |
| browser tool unavailable | `autopwnai tools install browser` |
| "blocked by the scope gate" | the target is not in scope or not authorized — `/scope` |
| "nuclei is not installed" (or another scanner) | `autopwnai tools install` |
