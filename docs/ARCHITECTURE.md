# AutoPwn AI — Architecture & Design

> **Purple-team vulnerability discovery platform for teams and university labs.**
> Offensive techniques, safe validation, and results framed for the defender.

This document is the single source of truth for the system design.

| Release | What it is |
|---|---|
| **v1** (done, retired) | A solo, chat-driven agent in the terminal. Its engine is the core of v2; the solo app itself was removed (D17). |
| **v2** (in progress) | A **team/lab platform**, built from the doctor's specification, and the only way AutoPwn runs. Phases 1–9 and the threat-intelligence phase are built (T9.7 CI and the open items in §17 aside); Phase 10 (evaluation and demo) is open. |

Section headings say which phase built each part. Anything still to come is marked **(planned)** or **(in progress)**.
This file describes branch `feat/team-only` as of 2026-12-06 (migration 0004); that version is deployed on the
test server and verified end to end (T9.15).

- **Tasks:** [`TASKS.md`](TASKS.md)
- **Phases:** [`ROADMAP.md`](ROADMAP.md)
- **End-to-end flow:** [`WORKFLOW.md`](WORKFLOW.md)
- **Diagrams:** [`diagrams/AutoPwn-AI.drawio`](diagrams/AutoPwn-AI.drawio), ten pages: overview, architecture,
  pipeline, datasets/feeds, tools, AI agent, roles & isolation, lab login flow, deployment, tech stack (open it in
  diagrams.net / draw.io). The PNG files next to it are exports of three pages: `v2-system.png` (architecture),
  `v2-pipeline.png` (pipeline) and `v2-lab-login.png` (lab login).

---

## 1. Identity & mission

| | |
|---|---|
| **Type** | **Purple team.** Strong detection using offensive techniques, written up for the defender (evidence, detection guidance, remediation). |
| **Exploitation cap** | **Safe validation only.** Non-destructive checks: response, configuration and protocol checks, boolean/time differentials, reflection. **No** exploitation, privilege escalation, lateral movement, data exfiltration or DoS. |
| **Users** | An admin who runs the server; supervisors (the doctor) and viewers attached to labs; students in a university lab. |
| **Domains** | Networks (incl. LAN) · servers/infrastructure · web apps & APIs · Android apps. |
| **Interfaces** | React dashboard (admin, supervisors and viewers: web only; students too) · TUI and CLI (students only, a thin client of the server) · conversational AI agent, running on the server. |
| **Non-negotiable** | Authorized targets only, enforced in code; every action traceable to a person; client data never leaks; one student never sees another's work. |

---

## 2. Decision record

### v2 decisions (agreed for the team platform)

Numbered as in [`TASKS.md`](TASKS.md), which is the register.

| # | Area | Decision |
|---|---|---|
| D1 | Architecture | **A 9-stage modular pipeline is the backbone, with the AI agent on top.** Stages have typed inputs and outputs and run in a fixed, testable order. The agent drives them as tools, chooses validations, and explains and reports. |
| D2 | Stack | **Server:** FastAPI · PostgreSQL · Celery + Redis · Docker. **Dashboard:** React. (SQLite only for development and tests.) |
| D3 | Deployment | One **team server**. Scanners, browser, vulnerability data and LLM keys live on the server/workers only. Clients are thin. |
| D4 | Roles | Supervisor · student · viewer. **Extended 2026-12-05:** an **admin** runs the server; supervisors and viewers are staff **per lab** (owner / supervisor / viewer in `lab_staff`) and see only their labs (§6). |
| D5 | Login | The client finds the server automatically on the LAN (mDNS) and pins its TLS certificate on first use. At every launch: pick a lab → **username + PIN**. |
| D6 | PINs | One **per student**. It opens only the labs the student is a member of. Never stored on the client. 5 wrong attempts → 15-minute lock and a supervisor alert. |
| D7 | Supervisor login | Username + password (argon2id). |
| D8 | Truth | The server is the single source of truth. Every action is tagged with user, lab, session and IP, and audited. No offline actions. |
| D9 | Validation | Confirmed / Unconfirmed / Inconclusive. Selected validations need supervisor approval. |
| D10 | Risk | Risk = CVSS × asset criticality × exposure (§8). |
| D11 | Licenses | No GPL code imported (Scapy, python-gvm). They run as separate programs or are reimplemented. ARTEX (AGPL) is used for ideas only. |
| D12 | Out of scope | Exploitation beyond safe validation, privilege escalation, lateral movement. |
| D13 | OpenVAS | **Required.** Greenbone Community runs as a standard compose service, driven over GMP with `safe_checks` enforced. |
| D14 | Interfaces | **Staff screens are web only** (React dashboard). The TUI/CLI is the student client. |
| D15 | Threat intelligence | A database of malicious IPs, domains, URLs and certificates that the pipeline matches against and the agent queries. The LLM is not trained on it. Matching is passive only (§9a). |
| D16 | Data leaving the server | None by default. External lookup services are opt-in per lab, for public indicators only. |
| D17 | Team-only (2026-12-05) | **The solo mode is removed.** The client only connects to the team server; it never imports the engine and holds no models, keys or scanners. Its dependencies are `rich`, `textual`, `httpx`, `websockets`; the engine's go in the `[server]` extra. Supervisors use the web dashboard only. |

### v1 decisions (still valid, now on the server)

- Safe verification is also the false-positive filter.
- Hard scope gate in code.
- Autonomous and human-in-the-loop modes.
- Native + MCP tool harness (MCP servers are configured on the server, never by students).
- Secrets redacted before anything reaches the LLM.
- Externalized state with per-target memory.
- Provider-agnostic LLM through LiteLLM.
- Non-destruction guaranteed by curating the toolset.
- Reports in PDF/HTML/JSON/MD/SARIF.

---

## 3. System architecture (v2)

The current drawing is page "architecture" of [`diagrams/AutoPwn-AI.drawio`](diagrams/AutoPwn-AI.drawio)
(exported as [`diagrams/v2-system.png`](diagrams/v2-system.png)).
The same structure as a Mermaid diagram (rendered on GitHub):

```mermaid
flowchart LR
    subgraph Clients
        WEB[React dashboard<br/>supervisor · student]
        TUI[TUI / CLI<br/>student]
    end

    subgraph Server["Team server (docker compose)"]
        API[FastAPI · api process<br/>auth · roles · labs · staff · profiles · scope · reports]
        POL[Policy at dispatch<br/>identity → permission → RoE window → scope → rate]
        ORCH[Orchestrator<br/>stage jobs · resume · partial results]
        AG[Lab workspaces, in the api process<br/>one AI agent per lab × student]
        GW[LLM gateway<br/>keys · budgets · failover]
        BUS[Event bus<br/>Redis pub/sub → WebSocket, seq numbers, audience]
        AUD[Audit log<br/>hash-chained, actor-tagged]
        MDNS[mDNS announce<br/>_autopwn._tcp + TLS]
    end

    subgraph Workers["Celery worker (queued scans: dashboard, API, agent start_scan)"]
        AD[Scanner adapters<br/>nmap · nuclei · httpx · katana · ffuf · NSE · CVE matcher · OpenVAS · threat-intel]
        BR[Headless Chromium]
        VAL[Safe validators]
    end

    subgraph Data
        PG[(PostgreSQL<br/>labs · users · lab_staff · scans · findings · audit · events)]
        RD[(Redis queue)]
        EV[(Evidence store<br/>files + SHA-256)]
        WSD[(Workspace folders<br/>workspaces/lab/user: runs · autopwn.db · evidence · memory)]
        VDB[(Offline NVD · KEV · EPSS)]
        TI[(Threat-intel indicators<br/>feeds + allowlist)]
    end

    LLM[(LLM provider<br/>or local model)]
    TGT[Authorized targets<br/>cyber range]

    WEB & TUI -- HTTPS + WebSocket --> API
    API --> POL --> ORCH --> RD --> AD & VAL & BR
    AG --> POL
    AG -- start_scan: jobs.request --> ORCH
    AG <--> GW <--> LLM
    AG -. agent single-tool calls, policy-checked, in the student's work/ folder .-> TGT
    AG --> WSD
    AD & VAL & BR --> TGT
    AD & VAL --> EV
    AD --> VDB
    AD --> TI
    ORCH & API --> PG
    POL --> AUD --> PG
    ORCH --> BUS --> API
```

**Key invariants:**
1. **Every action goes through policy at dispatch,** whether it comes from a human click, the AI agent or a scheduled retest. The AI has no path around it.
2. **Only the server touches targets.** Clients never run scanners. Every pipeline scan is queued and runs on the Celery worker: from the dashboard, the API and the agent's `start_scan` alike (one path, `jobs.request`, T9.14). The agent's single-tool calls (`network_scan`, `template_scan`, the browser, safe checks) run in the api process, in the student's `work/` folder (§3a).
3. **The LLM sees placeholders, never secrets** (§10).
4. **Each stage saves its output as soon as it finishes,** so a failure never loses earlier results.
5. **One student never sees another's work** (§6a): own workspace folder, own scope key, ownership by user id, events per audience.

### 3a. Process model: what runs where

| Process | Command | Runs | Touches targets? |
|---|---|---|---|
| **api** | `autopwnai server run` (`server/app.py`) | the REST API and WebSockets (`/api/events`, `/api/workspace`), the built dashboard, mDNS, the audit chain, the LLM gateway, and **every student's lab workspace** (`server/workspace.py`: one `EngineService` + `EngineSession` per lab × student) | **yes:** the agent's single-tool calls (scanners, browser, safe checks, `validate_findings`, `retest_findings`), in-process, after `Policy.check` and inside the student's scope, in `workspaces/<lab>/<user id>/work/`. Its `start_scan` only queues a scan (`ServerScans` → `jobs.request`) |
| **worker** | `autopwnai server worker` (`server/worker.py`, Celery, queue `scans`, 2 processes, prefetch 1, late ack) | the scans queued through `jobs.request`: `POST /api/labs/{lab}/scans` (dashboard, CLI, API) and the agent's `start_scan` in a lab workspace; and dashboard retests (`autopwn.scan`, `autopwn.retest`) | yes: stages 1–8 through the `Orchestrator` (`server/jobs.py` `run_job`) |
| **postgres**, **broker** | PostgreSQL 16, Redis 7 | the database; the Celery queue and the live-event pub/sub | no |
| **Greenbone** | Greenbone's compose file | gvmd + the OpenVAS scanner, its GMP Unix socket is mounted in **both** api and worker; only the pipeline's Stage 4 uses it, so on a server with Redis it is the worker that calls it | yes, when Stage 4 asks it |

- Without Redis (development) the API runs queued scans on a 2-thread pool of its own (`jobs.py` `_ThreadDispatcher`).
- **Redelivery guard (T9.10):** Redis re-delivers an unacknowledged task after `visibility_timeout` = 12 h; `run_job` first claims the scan under a row lock (queued → running) and writes a heartbeat every 60 s, so a task that arrives twice never runs a scan again, a finished scan is never reopened, and a scan whose worker stopped beating for 5 minutes is closed as "interrupted".
- **Working directory (T9.13):** `recon/runner.py` runs every allowlisted binary in the context's `WORKDIR` (set with `working_dir()`), with `TMPDIR`/`TMP`/`TEMP` in its `tmp/`; `HOME` is unchanged, so nuclei keeps its templates. A student's agent turn runs in `<server dir>/workspaces/<lab>/<user id>/work/` (the parallel tool pool copies the context); a worker scan in `<server dir>/work/scans/<scan id>/` and a retest in `<server dir>/work/retests/…` (`jobs.scratch`), both removed when the job ends.
- **Where results land:** a queued scan (the agent's `start_scan` included) writes to the central database under the owner's scope key (`<lab>/<user id>`) and to `lab_findings`; `scan_status` adopts its findings into the agent's session when it finishes, and `list_assets` reads the server store in that scope. The agent's other work writes to the workspace's own `autopwn.db` and is copied into `lab_findings` after every turn (`Workspace.sync_findings`, which skips findings adopted from a server scan unless the agent changed them).
- **Timeouts:** `AUTOPWN_TIMEOUTS` and the lab's RoE timeouts apply to queued scans and, since 2026-12-06, to the agent's own tools in a workspace too (`RateGovernor.set_timeouts`).

### 3b. Deployment (Phase 9)

`install.sh --server` downloads the source to `/opt/autopwn/src` and hands over to `deploy/server/install.sh`,
which writes `/opt/autopwn/server.env` (mode 600, random passwords; kept on updates), pulls or builds the image,
starts the compose project `autopwn` (`deploy/server/compose.yaml`), waits for `/api/health`, creates **the admin
first** (`autopwnai server init`), sets Greenbone's admin password, and prints the dashboard URL and the TLS
fingerprint. `autopwn-server` manages it afterwards (status, up/down, logs, fingerprint, init/users/roster/reset-pin,
models, update-feeds, backup/restore, lab on/off, build, update, uninstall).

| Piece | Details |
|---|---|
| Image | `deploy/server/Dockerfile` → `ghcr.io/ashrafmostafanmap/autopwn-server`, one image for api and worker. Base `python:3.12-slim-trixie` (Debian 13, nmap 7.95). Pinned build args: nuclei v3.11.1 + templates v10.5.4, httpx v1.13.0, subfinder v2.17.0, katana v1.9.0, dnsx v1.3.1, naabu v2.8.0, ffuf v2.3.0, gau v2.2.4 (installed by `autopwnai tools install` with `AUTOPWN_TOOL_VERSIONS`, SHA-256 verified). Playwright Chromium; nmap with `cap_net_raw` only; user 10001; the build fails without nuclei templates. |
| Network | api and worker on the **host network** (mDNS reaches the LAN, the audit trail records real addresses, scans see the server's network); postgres (`127.0.0.1:5433`) and broker (`127.0.0.1:6380`) on loopback only. |
| Volumes | `autopwn_data` → `/data` (api + worker): `/data/server` = the server directory (`secret.key`, `tls/`, `llm.json`, `evidence/`, `workspaces/`, `archive/`), `/data/home/data` = AutoPwn's data (`vulndb.sqlite`, `intel.sqlite`). `gvmd_socket_vol` → `/run/gvmd` (both). `nuclei_templates`, `nuclei_config` → the runtime user's `~/nuclei-templates`, `~/.config/nuclei` (both; seeded from the image). `autopwn_pg`, `autopwn_redis`. `shm_size: 1gb` for Chromium. |
| Environment (compose) | `AUTOPWN_SERVER_DB`, `AUTOPWN_SERVER_REDIS`, `AUTOPWN_SERVER_PORT`, `AUTOPWN_SERVER_NAME`, `AUTOPWN_SERVER_ANNOUNCE`, `AUTOPWN_GMP_SOCKET`, `AUTOPWN_GMP_USER`, `AUTOPWN_GMP_PASSWORD`, `AUTOPWN_TIMEOUTS` (optional, e.g. `nuclei=5400,openvas=10800`), `AUTOPWN_ABUSECH_KEY` (optional: the URLhaus and ThreatFox feeds). |
| Environment (image) | `AUTOPWN_SERVER_DIR=/data/server`, `AUTOPWN_HOME=/data/home`, `AUTOPWN_TOOLS_FROM_PATH=1` (the image's scanners win over stale copies in `/data`), `AUTOPWN_WORDLIST` (SecLists `Web-Content/common.txt`, MIT), `AUTOPWN_NMAP_PRIVILEGED=1`. |
| Other server settings | `AUTOPWN_SERVER_SECRET`, `_HOST`, `_TLS_CERT`, `_TLS_KEY`, `_ACCESS_TTL`, `_REFRESH_TTL`, `_IDLE_TIMEOUT` (`server/settings.py`). |
| Feeds | `autopwn-server update-feeds` (weekly systemd timer `autopwn-feeds`): nuclei templates once (shared volume), `autopwnai data update` (NVD/KEV/EPSS), `autopwnai intel update` (threat intel), Greenbone feed images. |
| Optional | `compose.lab.yaml` adds the cyber range (`--with-lab` / `--no-lab`, `autopwn-server lab on` / `off`); `--no-auto-update` skips the weekly feed timer. Minimum about 4 CPU / 8 GB RAM / 60 GB disk. |

Without Docker the same `autopwnai server run | worker` commands run from a checkout with `pip install '.[server]'`.

**Team-only (D17):** there is no embedded or local mode. `autopwnai` on a student's computer is the login
screen and the lab workspace; it talks to the engine on the server through `EngineClient` (JSON commands and events
over the pinned WebSocket) and imports none of the engine's dependencies (a test and the CI client job enforce it).

---

## 4. The 9-stage pipeline (v2, built: Phases 3–4)

See also page "pipeline" of [`diagrams/AutoPwn-AI.drawio`](diagrams/AutoPwn-AI.drawio) (exported as [`diagrams/v2-pipeline.png`](diagrams/v2-pipeline.png)).

```mermaid
flowchart TD
    S1[1 · Authorization & scope] -->|approved target list + scan config| S2[2 · Asset discovery]
    S2 -->|live hosts| S3[3 · Port & service enumeration]
    S3 -->|ports · services · versions · CPE| S4[4 · Vulnerability scanning]
    S4 -->|raw findings| S5[5 · Normalization & dedup]
    S5 -->|unique findings| S6[6 · Safe validation]
    S6 -->|Confirmed / Unconfirmed / Inconclusive| S7[7 · Risk assessment]
    S7 -->|ranked findings| S8[8 · Evidence organization]
    S8 -->|evidence + risk records| S9[9 · Dashboard & reporting]
```

| # | Stage | Algorithms / techniques | Tools | Module | Reuses |
|---|---|---|---|---|---|
| 1 | Authorization & scope | CIDR validation, allowlist matching, rule-based access control | `ipaddress`, FastAPI | `pipeline/stages/scope.py`, `server/policy.py` | `govern/scope.py` |
| 2 | Asset discovery | ICMP echo, ARP, TCP probing, CIDR iteration | nmap `-sn`, Python fallback | `pipeline/stages/discovery.py` | — |
| 3 | Port & service enumeration | TCP connect, SYN, fingerprinting, banners | nmap XML, connect-scan fallback | `pipeline/stages/enumeration.py` | `recon/network.py` |
| 4 | Vulnerability scanning | Signatures, CVE/CPE matching, version checks, config checks, **threat-intel matching** | `nuclei[web]` (URLs: HTTP templates, `exposure,misconfig,kev`) and `nuclei[network]` (other `host:port`: `tcp,ssl,javascript` templates, `network,cve`), offline NVD + KEV + EPSS, NSE `safe`, OpenVAS, threat-intel adapter (§9a) | `pipeline/stages/vulnscan.py`, `adapters/*` | `recon/scanners.py`, `detect/server.py` |
| 5 | Normalization & dedup | Rule-based mapping, SHA-256 fingerprint, CVE/CPE correlation | Python, PostgreSQL | `pipeline/stages/normalize.py` | `detect/pipeline.py` |
| 6 | Safe validation | Response / configuration verification, rule-based validators | nuclei safe templates, Python checks | `pipeline/stages/validate.py` | `detect/verify.py` |
| 7 | Risk assessment | CVSS, weighted risk, rule-based priority | CVSS v3.1 (v4.0 optional) | `pipeline/stages/risk.py` | `detect/signatures.py` |
| 8 | Evidence | SHA-256, UTC timestamps, structured records | `hashlib`, JSON | `pipeline/stages/evidence.py` | `govern/audit.py` |
| 9 | Dashboard & reporting | Aggregation, filtering, sorting, severity classes | React, FastAPI, Pandas, PDF | `dashboard/`, `server/reports.py`, `server/findings.py` | `report/*` |

**Stage contract:**
- `Stage.run(input, ctx) → output`. The inputs and outputs are typed models (§7) that match the doctor's §3 exactly.
- **Adapter contract** (doctor's rule B2): `ScannerAdapter` (`adapters/base.py`) declares `name`, `capabilities` and `timeout_key`, and implements `available()`, `build_argv(job, governor)` (the rate profile's flags go in here) and `parse(result, job)`; `run()` does the rest. Adding a scanner means adding one adapter.
- **Where an agent's scan runs (T9.14):** the agent's `start_scan`, `scan_status` and `list_assets` go through the session's `ScanBackend` (`pipeline/backend.py`): `LocalScanBackend` runs the `Orchestrator` in-process (tests, eval); a lab workspace injects `ServerScans` (`server/workspace.py`), which queues the scan for the workers through `jobs.request` and reads results from the server store in the student's scope.
- **nuclei timing (T9.9):** the rate is per host: `-rl` = the profile's per-host rps × min(hosts, 10), `-bs` = hosts in parallel, `-ss host-spray`, `-mhe 5`, `-retries 1`, `-timeout 5`. The run's own timeout is sized from the job by `RateGovernor.sized_timeout()` (900–7,200 s, stretched by `quiet`) unless `AUTOPWN_TIMEOUTS` sets one; `-stats -sj` lets a timed-out run report how far it got (`partial`). A matcher with nothing to match (e.g. no threat-intel database) reports `skipped: <why>`.

---

## 5. The AI agent layer

The v1 agent (think → act → observe, with a methodology planner) stays. In v2 it runs **on the server, in the api
process, one per lab × student** (§3a, §6 "Lab workspaces"), and works **on top of** the pipeline:

| The agent… | through |
|---|---|
| starts and monitors scans | `start_scan` (on the server: queues the student's own scan for the workers), `scan_status` (`wait` 0–300 s; adopts the findings when the scan finishes) |
| reads results | `list_assets`, `list_findings` (filters), `risk_summary` |
| chooses what to validate and how | `propose_validation` → supervisor approval → `run_validation` |
| goes deeper on web targets | the existing browser and web tools (`web_deep_scan`, DevTools tools) |
| writes the narrative | executive summary and per-finding explanations in the reports |

**Agent phases and the doctor's stages:**

| Agent phase | Stages |
|---|---|
| recon | 1–3 |
| detection | 4–5 |
| verify | 6 |
| report | 7–9 |

**Hardening (Phase 1):**
- tool output is framed as untrusted data between per-message nonce markers;
- tool arguments are validated against their schemas;
- a loop detector stops repeated identical calls;
- model failover;
- a rate governor;
- the tool set is offered as a core set plus `load_tools(category)`.

---

## 6. Identity, labs & access control (v2, built: Phase 6; roles and isolation extended 2026-12-05)

Pages "roles & isolation" and "lab login flow" of [`diagrams/AutoPwn-AI.drawio`](diagrams/AutoPwn-AI.drawio) draw this section.

### Roles

An account has one **server role** (`users.role`: `admin`, `supervisor`, `viewer` or `student`). Staff accounts are
attached to labs with a **lab role** in `lab_staff` (`owner`, `supervisor`, `viewer`); students are attached as
**members** in `lab_members`.

| Role | Signs in with | Sees | Can |
|---|---|---|---|
| **Admin** (server-wide) | username + password, **web dashboard only** | every lab, every account, the `_server` event channel | everything an owner can, in every lab; create admin / supervisor / viewer accounts, reset passwords, enable / disable accounts, change roles; import accounts without a lab; the server's AI models, provider keys and default token budgets (the **Models** page, §12). The first account (`autopwnai server init`, run by the installer) is the admin. |
| **Lab owner** (`lab_staff.owner`) | as a supervisor | the labs they are staff of | everything a co-supervisor can, plus the lab's staff list (add / remove owner, co-supervisors, viewers; a lab keeps one owner) and deleting the lab. The supervisor who creates a lab becomes its owner. |
| **Co-supervisor** (`lab_staff.supervisor`) | username + password, web only | the labs they are staff of | create labs; in their labs: scope / RoE / permissions / slices / budgets, add or import students and reset their PINs, set a student's number and group, approve validations, pause or stop workspaces, sign off findings, remediation and retest, export reports and the audit of their labs |
| **Viewer** (`viewer` account, lab role viewer) | username + password, web only | the labs they are attached to | read only: dashboards, findings, transcripts, reports; changes nothing |
| **Student** | **username + PIN**, per lab, at every launch; TUI / CLI or the web student view | only their own work in the lab they opened | run what their permissions allow, use the AI, see and export their own scans, findings and requests |

Enforced in `server/deps.py`: `admin`, `supervisor` (admin or supervisor account), `staff` (any staff account),
and for routes with a `{lab_id}`: `lab_reader` (any lab role), `lab_writer` (owner, supervisor, admin) and
`lab_manager` (owner, admin). Listings use `visible_labs()` / `lab_filter()`: an admin sees every lab, other staff
their `lab_staff` labs, a student the lab of their session.

### 6a. Per-student isolation (2026-12-05, T6.14)

| Layer | How one student's work is kept apart |
|---|---|
| **Workspace folder** | `<server dir>/workspaces/<lab>/<user id>/` (`/data/server/workspaces/…` in the image): the agent's run folders (`runs/`), its own `autopwn.db` (the agent's own inventory, findings, evidence index; its `start_scan` results live in the server store), `evidence/`, `memory.db`, `keys/`, `settings.json`, and `work/` (the cwd and `TMPDIR` of its scanners, T9.13). `EngineSession.create(run_root=, database=, evidence_root=, scope_key=, workdir=)` pins them, so `AUTOPWN_RUN_ROOT` / `AUTOPWN_DATABASE_URL` cannot move them. Deleting a lab moves its workspaces to `<server dir>/archive/`. |
| **Resume** | only by the id of one of the student's own saved sessions (`Workspace.run_path()` → `contained_run`); paths, `..` and other students' runs are refused; the client never gets a server path. |
| **Scope key** | every store row (`scans`, `assets`, `services`, `findings`, `finding_sources`, `evidence`) carries a `scope_key`; a server scan uses `owner_scope(lab, user id)` = `"<lab>/<user id>"` (`db/store.py`). `findings` is keyed by `(scope_key, id)`, so identical findings of two students never overwrite each other. |
| **Ownership** | by user id, not username: `scans.owner_id`, `lab_findings.owner_id`, `approvals.requested_by_id`; `lab_findings` is unique per (lab, owner, finding). |
| **Events** | `events.audience`: `staff` (the default: activity, alerts), `user` (staff + `events.user_id`), `lab` (everyone in the lab); an event about a scan goes to the scan's owner. A student's stream skips what is not theirs (`events.visible()`), so it can have gaps in `seq`. |
| **API** | students see only their own scans, findings, evidence files, approvals, reports and LLM budget; `GET /api/labs/public` lists open labs without saying who is a member (opening a lab you are not in fails like a wrong PIN). |
| **Working directory** | each workspace's scanners run in its own `work/`; each worker scan or retest in its own folder under `<server dir>/work/`, removed afterwards (T9.13). |

### Profiles (T6.16)

`users` carries `email`, `student_number`, `group_name` and `preferences` (model, AI mode, UI). A student's
preferences are the defaults of each new lab workspace; what they choose inside a lab wins. Routes
(`server/routes/profile.py`): `GET|PATCH /api/me/profile`, `POST /api/me/password` (staff; students use
`POST /api/auth/pin`), `GET /api/me/history` (the caller's own labs, scans, findings, saved agent sessions, AI use and
exports, across labs). Staff set student number and group with `PATCH /api/users/{username}`.

### Login and lab access

![How a student opens a lab](diagrams/v2-lab-login.png)

```
autopwnai → mDNS finds server → TLS fingerprint pinned (first use) → username → every open lab
          → pick lab → PIN → lab-scoped token → workspace (live events)
dashboard → staff: username + password (POST /api/auth/supervisor)  ·  student: username → lab → PIN
```

**PINs:**
- stored hashed with argon2id;
- at least 6 digits; weak ones are refused;
- one-time PIN from roster import, which must be changed at first login;
- the supervisor can reset it.

**Lockout:** 5 failures (per user, per lab) → locked for 15 minutes + an alert to the supervisor.

**Tokens:**
- a 10-minute access token + a rotating refresh token (12 hours), held in memory only;
- the screen locks after 15 minutes idle;
- if the server's fingerprint changes, the client refuses to connect **before** sending any credential.

### Per-student permissions
| Permission | Values |
|---|---|
| discovery | allowed / denied |
| port scan | allowed / denied |
| vuln scan | allowed / denied |
| validation | off / **needs approval** / allowed |
| report export | allowed / denied |
| MCP servers · model choice | allowed / denied |
| token budget | number |
| scope slice | a subset of the lab's scope |

### Policy at dispatch
Checked in this order before every job or tool call; the first failure refuses it, and the refusal is audited:
1. valid token → user, lab, session
2. the lab exists, is open, and the user is a member (a student) or on its staff (owner / supervisor / admin; viewers run nothing)
3. permission for this action
4. inside the Rules of Engagement time window
5. **scope:** every target inside (lab scope ∩ student slice); ranges fully covered and not overlapping exclusions; at most 65,536 addresses per target

The agent's `start_scan` is checked twice: the tool gate checks identity, lab, window and scope (it carries no technique of its own), then `jobs.request` checks the permission of the deepest stage asked for, as `POST /api/labs/{lab}/scans` does: a student without `vuln_scan` can still `stop_after: enumeration`. An allowed job carries the lab's rate profile to the worker. Token budgets are enforced by the LLM gateway.

### Server internals (Phase 6)
| Piece | Module | Notes |
|---|---|---|
| App, settings, context | `server/app.py`, `settings.py`, `context.py` | FastAPI factory; `AUTOPWN_SERVER_*`; services created lazily |
| Accounts, PINs, lockout | `accounts.py`, `security.py`, `lockout.py` | roles admin / supervisor / viewer / student; profiles; argon2id; lockout per username per lab; rate limit per IP (Redis or memory) |
| Sessions | `sessions.py`, `deps.py` | JWT access token bound to the client id; rotating refresh tokens (a replay revokes the session); idle timeout |
| Labs, staff, permissions | `labs.py`, `permissions.py` | scope, RoE, members, staff (`lab_staff`, `staff_role()`); effective permissions never wider than the lab's rules |
| Routes | `routes/auth.py`, `admin.py`, `profile.py`, `scans.py`, `findings.py`, `reports.py`, `approvals.py`, `audit.py`, `events.py`, `llm.py`, `policy.py`, `workspace.py` | sign-in; users, labs, members, staff, alerts, sessions; profile; the rest per row below |
| Policy | `policy.py` | identity → lab → permission → window → scope → rate |
| Jobs | `jobs.py`, `worker.py` | `jobs.request`: the one way a scan is asked for (HTTP route and the agent's `start_scan`): `Policy.check` for the deepest stage, refusals audited `policy.denied`, then `submit(owner_id=…)`; Celery on the `scans` queue (or a thread pool without Redis); a row-lock claim + heartbeat so a redelivered task never reruns a scan (`visibility_timeout` 12 h); workers re-check the lab before running; results under the owner's scope key |
| Audit | `audit.py` | one SHA-256 chain in `audit_events`; advisory lock on PostgreSQL; JSONL/CSV export |
| Live events | `events.py` | per-lab gap-free sequence numbers in `events`; an `audience` per event; Redis pub/sub; WebSocket with resync |
| Lab workspaces | `workspace.py`, `routes/workspace.py` | one engine session per (lab, student) behind the T5.2 service, **in the api process**, in its own folder (§6a); `wss://…/api/workspace`; model via the gateway, tool calls through `Policy.check`, validation through the lab's rule; student command list only; `ServerScans` (the session's `ScanBackend`) turns `start_scan` into the student's own queued scan, audited `workspace.scan` |
| Lab findings | `findings.py`, `routes/findings.py` | `lab_findings` per (lab, student, finding) from scans (a sink beside the store) and agents (synced per turn); `finding_events` history; sign-off; remediation steps; retest on the dispatcher |
| Reports | `reports.py`, `routes/reports.py` | lab reports with the existing templates (HTML/PDF); pandas aggregates and CSV (formula cells neutralised) |
| Supervision | `routes/workspace.py` | list workspaces per lab, transcript (any lab role), pause (read-only) and stop (owner, supervisor, admin) |
| Approvals | `approvals.py` | supervisor inbox; who decided and when; expiry |
| LLM gateway | `llm.py`, `routes/llm.py` | server-held keys; per-student and per-lab budgets with reservation; cost per call; the admin's model and key management (§12) |
| TLS, discovery | `tls.py`, `mdns.py` | self-made ECDSA certificate + fingerprint; our own mDNS responder (no LGPL zeroconf) |

### Client (Phase 7)
| Piece | Module | Notes |
|---|---|---|
| Discovery, pinning | `client/connect.py` | mDNS browse (~2 s); probe the certificate, confirm on first use, refuse a changed one before sending anything; SSL context trusting only the pin |
| API | `client/api.py` | random client id per launch; tokens in memory; one rotating refresh on 401 |
| Workspace transport | `client/remote.py` | the T5.2 frames over WebSocket, multiplexed; `connection.lost / restored / signed_out` events; reports saved locally |
| Engine client | `service/client.py`, `service/types.py` | one method per student command; results as standard-library value types (`ReadyState`, `AgentResult`, `Message`, `Finding`, …), so the client never imports the engine; `offered_models` lists the lab's models |
| Screens, CLI | `tui/team.py`, `tui/app.py`, `client/cli.py` | login (server → fingerprint → username → every open lab → PIN), lock screen, the workspace; `autopwnai` (no arguments), `login`, `run --lab` with prompted PINs, `servers`, `forget-server` |

### Dashboard (Phase 8)
| Piece | Where | Notes |
|---|---|---|
| Build | `dashboard/` → `autopwn/server/web/` | React 19 + TypeScript + Vite; the built files are committed and shipped in the package; `npm run build` after a change |
| Serving | `server/web.py` | static assets, the SPA fallback, and headers: CSP `'self'` only, nosniff, frame DENY, no referrer |
| API client | `dashboard/src/api.ts` | tokens in memory (a reload signs out); a random client id per tab; one rotating refresh on 401 |
| Live | `dashboard/src/events.ts` | `/api/events` per lab, resume from the last sequence number, back-off |
| Pages | `dashboard/src/pages/` | staff: labs (overview, live sessions, members, **staff**, scans, findings, reports, scope & rules; editing hidden from viewers), findings, approvals, alerts, audit, users (an admin: every account; a supervisor: the students of their labs), **models** (admins only: `navFor()` in `Layout.tsx` and `admin: true` in `routes.tsx`); everyone: `/profile`; student: `/student` |

Develop with `cd dashboard && npm install && npm run dev` (proxies `/api` to `AUTOPWN_SERVER`, default
`https://127.0.0.1:8443`); `npm test` runs Vitest.

---

## 7. Data model (v2, built: Phase 2, extended in Phases 6 and 8 and by migration 0004)

```mermaid
erDiagram
    USER ||--o{ MEMBERSHIP : "student in"
    LAB ||--o{ MEMBERSHIP : has
    USER ||--o{ LAB_STAFF : "staff of"
    LAB ||--o{ LAB_STAFF : "run by"
    LAB ||--o{ LAB_FINDING : "per student"
    LAB_FINDING ||--o{ FINDING_EVENT : history
    LAB ||--o{ EVENT : "live, per audience"
    LAB ||--o{ APPROVAL : inbox
    LAB ||--o{ SCAN : runs
    USER ||--o{ SCAN : starts
    SCAN ||--o{ STAGE_RUN : has
    LAB ||--o{ ASSET : contains
    ASSET ||--o{ SERVICE : exposes
    SCAN ||--o{ RAW_FINDING : produces
    FINDING ||--o{ FINDING_SOURCE : "merged from"
    RAW_FINDING ||--|| FINDING_SOURCE : is
    ASSET ||--o{ FINDING : affected
    FINDING ||--o{ EVIDENCE : "proved by"
    FINDING ||--o| VALIDATION : has
    FINDING ||--o| RISK : has
    LAB ||--o{ AUDIT_EVENT : records
```

The tables are in `db/tables.py`, with Alembic migrations in `db/migrations/versions/` (`0001` the v2 store,
`0002` the team server, `0003` lab findings, `0004` isolation and profiles); the API applies them at start.

| Group | Tables | Notes |
|---|---|---|
| Pipeline store (Phase 2) | `labs`, `scans`, `stage_runs`, `stage_outputs`, `assets`, `services`, `raw_findings`, `findings`, `finding_sources`, `evidence`, `audit_events` | every row of `scans`, `assets`, `services`, `findings`, `finding_sources`, `evidence` carries a **`scope_key`**: `"<lab>/<user id>"` (`owner_scope`), in the central database for a queued scan and in the student's workspace `autopwn.db` for the agent's work. `findings` and `finding_sources` are keyed by `(scope_key, id)` (0004). `scans.owner_id` (0004) is the requester's user id; `scans.lab_id` cascades on lab delete. |
| Accounts and labs (Phase 6) | `users`, `lab_members`, `lab_staff` (0004), `sessions`, `lockouts` | `users.role` = admin / supervisor / viewer / student; profile columns `email`, `student_number`, `group_name`, `preferences` (0004). `lab_staff` (lab_id, user_id, role = owner / supervisor / viewer, added_by, added_at). `lab_members.data` holds a student's permissions, scope slice and budget. |
| Team server (Phase 6) | `approvals`, `events`, `alerts`, `llm_usage` | `approvals.requested_by_id` (0004). `events` has a gap-free `seq` per lab plus `audience` (staff / user / lab) and `user_id` (0004). |
| Lab findings (Phase 8) | `lab_findings`, `finding_events` | one row per (lab, owner, finding id) with sign-off and remediation; `owner_id` (0004); `finding_events` is the append-only history. |

Migration 0004 also back-fills the owner ids from usernames, makes the earliest supervisor the **admin** and each
lab's creator its **owner**.

**Finding v2:**

```jsonc
{
  "id": "F-12",
  "fingerprint": "sha256:9c1e…",          // asset | port | CVE or class | path | param
  "title": "MySQL 5.5.62 — known vulnerable version",
  "asset": { "ip": "10.10.0.20", "port": 3306, "service": "mysql", "cpe": "cpe:/a:mysql:mysql:5.5.62" },
  "type": { "cve": ["CVE-2020-…"], "cwe": "CWE-…", "class": "outdated_software" },
  "sources": ["cve-matcher", "nuclei"],    // every scanner that found it
  "status": "confirmed",                   // detected | confirmed | unconfirmed | inconclusive
  "validation": { "check": "mysql-handshake", "recipe": {…}, "approved_by": "supervisor", "at": "…" },
  "severity": { "cvss_score": 7.5, "cvss_vector": "CVSS:3.1/…", "kev": false, "epss": 0.12 },
  "risk": { "score": 5.25, "band": "medium", "criticality": "high", "exposure": "internal" },
  "evidence": ["E-341", "E-342"],
  "detection_guidance": "…",              // 🔵 purple
  "remediation": "…",                     // 🔵 purple
  "remediation_status": "open"            // open | in_progress | fixed | reopened
}
```

---

## 8. Risk model (v2, built: Stage 7)

`Risk = CVSS base × asset criticality × exposure`, giving a 0–10 score.

As the doctor's specification notes, this is a project-specific prioritization model, not an official CVSS formula.

| Factor | Scale |
|---|---|
| Asset criticality (set per asset by the supervisor) | Low **0.4** · Medium **0.7** · High **1.0** |
| Exposure | Isolated **0.4** · Internal **0.7** · Internet-facing **1.0** |
| Bands | Critical ≥ 9.0 · High 7.0–8.9 · Medium 4.0–6.9 · Low < 4.0 |
| Rules | A KEV-listed (known exploited) issue moves up one band · **Active communication with a known C2 = Critical**, and other findings on that host move up one band · Unconfirmed and Inconclusive findings are ranked but flagged |

---

## 9a. Threat intelligence (v2, built: Phase TI)

The doctor's dataset of IPs and domains linked to malicious websites and communications.

```
feeds (abuse.ch Feodo · SSLBL certs + JA3, URLhaus · ThreatFox [free Auth-Key], OpenPhish,
       Spamhaus DROP, FireHOL level1, ET compromised, Tor exits) + supervisor custom feeds (CSV · STIX 2.1 · MISP)
   │  scheduled download (or offline import) · SHA-256 of every snapshot kept
   ▼
normalize (lowercase · punycode · un-defang hxxp/[.] · drop private/reserved · merge sources)
   ▼
indicator store (data_dir()/intel.sqlite) ──▶ in-memory matcher (domain + parents · IP set + CIDR intervals · URL · cert/JA3)
                                     ▲ allowlist last (Tranco · CDN/cloud ranges · supervisor)
   matched against:  Stage 1 targets · Stage 2–3 IPs, reverse DNS, certificates ·
                     Stage 4 DNS records, links, browser network capture (scripts, iframes, XHR, WebSocket) ·
                     lab traffic: Zeek conn/dns, Suricata eve.json, firewall logs, pcap
   ▼
finding class `ioc_match` → passive confirmation → risk rules → evidence (record + feed snapshot hash)
```

**Indicator fields:**
- value + type: IP, CIDR, domain, URL, SHA-256, JA3, certificate SHA-1;
- category: C2 · malware distribution · phishing · botnet · scanner · spam · Tor exit · sinkhole;
- malware family, source, confidence;
- first/last seen, expiry, TLP, reference.

**Validation is passive:**
- **Confirmed:** seen in the lab's traffic, or listed by 2+ sources, or by one current high-confidence source.
- **Inconclusive:** stale or single-source.

**Rules:**
- **Never contact an indicator.** Listed infrastructure is out of scope, and the browser checks every redirect hop.
- **No lab data goes to outside lookup services** (VirusTotal, AbuseIPDB, OTX) unless the supervisor enables them for a lab, and then never private IPs.
- **Feeds are third-party text,** so they reach the LLM inside the untrusted-output envelope.
- **Licenses:** each feed's license or terms are recorded; several are free for non-commercial or academic use only.

**What the agent does with it:**
- tools: `intel_lookup`, `intel_matches`, `intel_feed_status`;
- explains each match and writes defender actions: block rules, a DNS sinkhole entry, a suggested Suricata rule.

**Research extra (optional):** an explainable classifier for domains never seen before.
- Logistic regression over 15 domain features; each score explained as weight × feature.
- Shipped model: 40k Tranco vs 40k Phishing.Database + OpenPhish; holdout F1 0.82; alert threshold set for ≤1% false positives on unseen top sites. `--eval` takes ISCX-URL2016.
- Its results are always Inconclusive until something else confirms them.

**Where it lives:**

| File | What |
|---|---|
| `intel/indicators.py`, `store.py`, `matcher.py` | indicator model and normalization, the store, the matcher |
| `intel/feeds.py`, `custom.py` | public feeds, custom CSV / STIX / MISP feeds |
| `intel/pipeline.py` | Stage 4e `ThreatIntelMatcher`, `ioc_match` raw findings |
| `intel/comms.py` | traffic ingest (Zeek, Suricata, firewall, CSV, pcap) |
| `intel/tools.py`, `defend.py` | agent tools, defender actions |
| `intel/external.py` | VirusTotal / AbuseIPDB / OTX behind the off-by-default policy |
| `intel/classifier.py` | the domain classifier |
| `deploy/lab` `c2` + `workstation` | harmless beacon simulation, the ground truth |

---

## 9. Evidence & audit

**Evidence (v2, built: Stage 8):**
- Files: `<server dir>/evidence/` for queued scans, `workspaces/<lab>/<user id>/evidence/` for a student's agent; rows are scoped by `evidence.scope_key`, and a student downloads only evidence of their own findings.
- Captured **during** scanning and validation: raw scanner output, request/response pairs, screenshots.
- Each record holds: SHA-256, UTC timestamp, source scanner, stage, asset and finding.
- Each evidence hash is appended to the audit chain.
- `autopwnai evidence verify` recomputes every hash.

**Audit (exists; v2 extends it):**
- A hash-chained log of every action: scope changes, tool calls, approvals, logins, lab opens, lockouts, findings, reports.
- **v2 adds** the actor (user / rule / model / system), lab, session and IP, and stores the log centrally in PostgreSQL.

---

## 10. Data governance (secret handling)

```
 tool/browser captures cookie / token / password
        │
        ▼
 ┌──────────────┐  real value   ┌──────────────────────┐
 │  Redaction   │ ────────────▶ │ secret vault          │  (encrypted at rest)
 │   layer      │               └──────────────────────┘
 │              │  «secret:…» placeholder ─────────────▶ LLM context
 └──────────────┘
        ▲  the placeholder is swapped for the real value only when a tool runs, on the server
```

- The LLM never receives raw secrets.
- In v2 the vault and the provider keys live on the server only. Clients hold no secrets.
- A local model keeps even the placeholders on-box.

---

## 11. Memory & context

- **Short-term (`Conversation`):** one system message (prompt + rolling working summary), then the turns verbatim.
  - The budget is in real tokens per model: `(window − reply reserve − system) × 0.85`, capped at 150k.
  - The oldest turns are folded into the summary. Tool calls and their results are never split.
- **Long-term (`TargetMemory`):** encrypted per-target facts, finding history (new / fixed / reopened) and episode summaries. A brief of it is injected into the prompt every turn.
- **Transcript and sessions:** a full event transcript; sessions can be resumed and exported.
- **v2:** the pipeline's database becomes the shared memory. The agent retrieves assets and findings on demand instead of carrying them in context.

---

## 12. LLM integration

`LLMProvider` is a thin adapter over **LiteLLM**: one API to 100+ providers and local models, tool calling normalized across them, and streaming and cost tracking. It sits behind our own types, so the library can be swapped.

**v2** puts it behind the server's **LLM gateway**, which adds:
- keys held on the server;
- per-student and per-lab budgets;
- an ordered failover list.

**Configuration** lives in `<server dir>/llm.json` (models with their `api_base` / `api_key_env`, `keys`,
`student_budget`, `lab_budget`, `lab_budgets`). Two writers, one file: `autopwn-server models llm.json` and the
admin's **Models** page (T8.8). Writes are atomic (a private `mkstemp` file in the same folder, mode 600 from the
start, then `os.replace`) and keep the fields they don't manage; models from `AUTOPWN_SERVER_MODELS` stay out of the
file. `LlmGateway.config` compares the file's (inode, size, mtime) with what it last read on every access and reloads
when they differ, so every process that reads it (each API process; the scan workers don't call models) sees a change
at its next call, without a restart; a file that doesn't parse is ignored and the last good configuration kept.

| Endpoint | Who | Does |
|---|---|---|
| `GET /api/llm/models` | anyone signed in | the offered models (a student: those their permissions allow, and their own budget) |
| `POST /api/llm/chat` | a student's lab session | one call through the policy and the budgets |
| `GET /api/llm/usage` | staff (their labs) | tokens and cost per lab, student and model |
| `PUT /api/llm/budget/{lab}` | lab writer | the lab's total token budget |
| `GET /api/llm/config` | **admin** | models (`id`, `api_base`, `api_key_env`, `key_set`, `source`), key slots (`name`, `set`, `source`, a `…abcd` hint, `used_by`; never a value), `student_budget`, `lab_budget`, the provider catalog (`catalog.PROVIDERS`: label, env var, needs a key, default API base, featured models) |
| `PUT /api/llm/models/{provider/model}` | **admin** | add or update (`api_base`, `api_key_env`; a new model gets its provider's defaults). The id is `provider/model` with a known provider; Azure and OpenAI-compatible need an API base |
| `DELETE /api/llm/models/{provider/model}` | **admin** | stop offering it (409 for one from the environment) |
| `PUT /api/llm/keys/{NAME}` · `DELETE …` | **admin** | set (`{"value"}`) or remove a key; `NAME` is an environment-variable-like name |
| `PUT /api/llm/defaults` | **admin** | `student_budget`, `lab_budget` |
| `POST /api/llm/test` | **admin** | `{model}`: a 16-token prompt through the gateway's provider (no retries): `ok`, `latency_ms`, or the provider's `error` with any key removed |

Audited as `llm.model.set`, `llm.model.remove`, `llm.key.set`, `llm.key.remove`, `llm.defaults`, `llm.test`, with
names only: a key's value is never in a response, the audit trail or a log.

---

## 13. Tech stack

| Layer | Team server (`[server]` extra) | Student client (base install) |
|---|---|---|
| Language | Python 3.12+ | same |
| API | **FastAPI** | `httpx` (REST) + `websockets` (the lab workspace) |
| Database | **PostgreSQL** (SQLAlchemy + Alembic); SQLite for development and tests | — |
| Jobs | **Celery + Redis** | — |
| Dashboard | **React + TypeScript** (Vite), Pandas for aggregates | — |
| Terminal UI | — | **Textual + Rich**, an API client |
| LLM | LiteLLM behind the LLM gateway | — |
| Browser | Playwright (Chromium), on the workers | — |
| Scanners | nmap 7.95 (Debian trixie) + NSE `safe`, nuclei v3.11.1 (templates v10.5.4), httpx, subfinder, katana, dnsx, naabu, ffuf (SecLists word list), gau — versions pinned in the image; offline NVD/KEV/EPSS; **OpenVAS** (Greenbone containers, GMP, safe checks) | — |
| Crypto | `cryptography`, SHA-256, argon2id (passwords/PINs), TLS certificate | the standard library's `ssl`: certificate pinning |
| Reports | Jinja2 + WeasyPrint, dashboard exports | downloaded from the server |
| Packaging | `install.sh --server` → **docker compose** (`deploy/server/`: api, worker, postgres, broker, Greenbone; optional cyber range), image on `python:3.12-slim-trixie`, and the `autopwn-server` command (§3b). Minimum about 4 CPU / 8 GB RAM / 60 GB disk | `install.sh` (default `--client`) → `uv tool install`: `rich`, `textual`, `httpx`, `websockets` only |

---

## 14. Repository layout

```
AutoPwn AI/
├── autopwn/                 # the Python package (`autopwnai` → autopwn/cli.py)
│   ├── cli.py               # every `autopwnai` command (student + server/admin); `python -m autopwn` too
│   ├── core/                # config + settings, run context and log, findings model, per-run store
│   ├── session/             # EngineSession (the one place the engine is assembled), chat transcript
│   ├── setup/               # what machine the server runs on (OS, package manager) for the scanner installer
│   ├── agent/               # loop, tools, planner, conversation, modes, prompts, envelope, loop guard
│   ├── llm/                 # LiteLLM adapter, model catalog, tokens, failover
│   ├── mcp/                 # MCP client and presets (the engine's extra tools, on the server)
│   ├── govern/              # scope gate, rate governor, vault, redaction, audit chain
│   ├── browser/             # Playwright engine, DevTools tools, web_deep_scan
│   ├── recon/               # allowlisted runner (per-job working dir), scanners, installer, network/TLS, target model
│   ├── detect/              # signatures, safe verification, findings pipeline, coverage
│   ├── models/              # typed v2 records: scope, assets, services, findings, evidence
│   ├── adapters/            # ScannerAdapter + nmap XML, NSE, OpenVAS, web and passive adapters
│   ├── pipeline/            # Stage base, orchestrator, stages/ (1–8), scan backends, evidence store, validators, retest
│   ├── vulndb/              # offline NVD / KEV / EPSS mirror and CPE matcher
│   ├── intel/               # threat-intel feeds, store, matcher, traffic ingest, classifier
│   ├── db/                  # SQLAlchemy tables, Alembic migrations 0001–0004, the v2 store (scope keys)
│   ├── service/             # the command/event API between the client and the engine (T5.2); stdlib wire types
│   ├── server/              # FastAPI team server: accounts, labs + staff, policy, jobs + worker, audit, events,
│   │                        #   LLM gateway, workspaces, findings, reports; routes/ (incl. profile); web/ (built dashboard)
│   ├── client/              # team-server client: discovery, certificate pinning, API, remote workspace
│   ├── report/              # JSON / MD / HTML / PDF / SARIF renderers and templates
│   ├── memory/ eval/        # per-target memory and compaction; benchmark harness
│   ├── playbooks/           # methodology notes per domain
│   └── tui/ ui/             # the student app (Textual): login, workspace, dialogs; banner and theme
├── dashboard/               # React + TypeScript + Vite source of the web dashboard
├── tests/                   # pytest, one folder per package (tests/server/ ↔ autopwn/server/)
├── deploy/                  # server/ (compose, image, installer, autopwn-server, env.example, wordlists/),
│                            #   lab/ (cyber range), openvas/ (Greenbone's compose file, downloaded)
├── benchmarks/              # external evaluation targets
├── docs/                    # this file, user guide, roadmap, workflow, TASKS.md, diagrams/ (AutoPwn-AI.drawio), previews
├── tools/                   # make_logo.py (README banner), server_e2e.py (end-to-end check of a server)
├── assets/brand/            # the README banner
├── install.sh  pyproject.toml  config.toml
└── .github/workflows/       # CI: lint + tests, the thin-client install, server compose + image; release
```

### Runtime

```
student computer                              team server (api process)
autopwnai ──▶ tui.AutoPwnApp ─┐               server.workspace (one per lab × student, STUDENT_COMMANDS only,
                              │                 folder workspaces/<lab>/<user id>/)
autopwnai run --lab ──────────┴▶ EngineClient ══ pinned TLS WebSocket ══▶ EngineService ──▶ EngineSession
             (service/client.py, stdlib types)                                    (session/engine.py)
                                                  ┌──▶ LLMProvider ─▶ LLM gateway ─▶ LiteLLM ─▶ any provider
                                  EngineSession ──┼──▶ ToolRegistry: native tools + MCP
                                                  ├──▶ ScopeGuard · Vault · Redactor · AuditLog · lab policy
                                                  ├──▶ FindingsPipeline · SafeVerifier · Coverage
                                                  ├──▶ ScanBackend (ServerScans): start_scan ─▶ jobs.request ─▶ Celery worker
                                                  └──▶ TargetMemory · KnowledgeBase · Conversation
```

- **Scope gate:** `ToolRegistry.dispatch` asks `ScopeGuard` before any scoped tool runs.
  - Hosts, wildcards and URLs must match an in-scope entry and no exclusion.
  - **A CIDR target must be fully covered by the scope, must not overlap an exclusion, and may cover at most 65,536 addresses.** nmap-style ranges are refused.
  - Active tools also need the authorization acknowledgement.
- **Scanners** run through an allowlisted, argv-only runner with time limits, in the context's working directory (`recon/runner.py` `WORKDIR`, §3a). nuclei excludes intrusive tags.
- **MCP:** each server runs on its own event-loop thread; untrusted servers' tools need approval.

---

## 15. The doctor's boundary rules → enforcement

| Rule | Enforced by |
|---|---|
| Reject targets outside the approved scope | `ScopeGuard` (range-aware) + policy at dispatch + a re-check in every worker |
| B1 Configurable timeouts and rate limits | Profile timeouts per adapter, `AUTOPWN_TIMEOUTS` on the server (queued scans and the agents' own tools), job-sized nuclei timeouts; rate governor (token bucket per host, 429/503 backoff); scanner rate flags (nuclei per host) |
| B2 Separate scanner adapters | `ScannerAdapter` interface |
| B3 Normalize before presenting | Stage 5; the dashboard and reports read only normalized findings |
| B4 Detected ≠ validated | Finding status (`detected` vs Confirmed/Unconfirmed/Inconclusive); shown separately |
| B5 Evidence + traceable source | Evidence records (SHA-256) + `sources[]` on every finding |
| B6 No lost results on scanner failure | Per-stage persistence, retry with backoff, `partial` stage status (a timed-out scanner keeps what it found), resume; a redelivered queued scan is never run twice |
| B7 Isolated cyber range | `deploy/lab` Docker network of vulnerable machines + a simulated C2 beacon host; evaluation runs only there |

---

## 16. Evaluation

- **v1:** a benchmark harness with ground truth. 100% detection and 0 false positives on the planted server-side target; 8 of 8 client-side issues on the planted single-page app.
- **v2:**
  - **Per-stage metrics on the cyber range:** host discovery recall, port/service accuracy, detection rate, false positives, dedup ratio, validation accuracy, time per stage.
  - **One automated test per boundary rule.**
  - **The demo scenario** for the doctor.
- **Measured on the test server:** a lone `nuclei[network]` run on the cyber range finished in 351 s with 18 unique matches. After the deployment (2026-12-06) two full scans ran both `nuclei[web]` and `nuclei[network]` to completion; the second completed all 8 stages in 2,663 s with all six Stage-4 scanners, OpenVAS included (Stage 4 ≈ 32 min), and found every ground-truth item. Per-run nuclei timing was not measured separately.

---

## 17. Open items (2026-12-06)

| Item | State |
|---|---|
| T9.15 Deploy the team-only version on the test server: deployed 2026-12-06 (snapshot, backup, `up` with migration 0004, `update-feeds`) and verified end to end: a full scan of the cyber range completed through all 8 stages with all six Stage-4 scanners and every ground-truth item found. With the rebuilt image applied (`sudo autopwn-server up`), a third full scan (S-5BD7BD4F, 2,563 s) confirmed the Stage 5 correlation: Redis without a password, weak SSH algorithms and the exposed `.git` are each one confirmed finding from 2–3 scanners (84 → 75 findings). The VM snapshots were deleted afterwards in a disk cleanup; the database backup remains | done |
| T9.7 CI green on GitHub (the branch is not pushed; `main` was last pushed 2026-11-23) | in progress |
| T9.16 First release: license, version (`0.1.0` package vs `2.0.0` dashboard), README screenshots | open |
| TI.7 Threat-intel dashboard panel · Phase 10 (T10.1–T10.4) | open |
| Cancelling or pausing the agent's turn or workspace does not cancel a server scan it already queued; cancel it from the dashboard (`POST /api/scans/{id}/cancel`); there is no `cancel_scan` agent tool | known limitation |
| The agent learns that a queued scan finished only by polling `scan_status` | known limitation |
| `autopwnai intel ingest` prints the contacts it finds but never creates findings | known limitation |
| After the server boots, ospd-openvas can load no VTs until Greenbone's feed containers finish copying; `autopwn-server restart ospd-openvas` fixes it (AutoPwn reports it in `status` and fails the OpenVAS run with the fix) | known limitation |
| Workspaces do not read a server config file (`config.toml`): they use the defaults, so e.g. threat-intel external lookups stay off | known limitation |
