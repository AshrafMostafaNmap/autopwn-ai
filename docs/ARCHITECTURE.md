# AutoPwn AI — Architecture & Design

> **Purple-team vulnerability discovery platform for teams and university labs.**
> Offensive techniques, safe validation, and results framed for the defender.

This document is the single source of truth for the system design.

| Release | What it is |
|---|---|
| **v1** (done, retired) | A solo, chat-driven agent in the terminal. Its engine is the core of v2; the solo app itself was removed (D17). |
| **v2** (in progress) | A **team/lab platform**, built from the doctor's specification, and the only way AutoPwn runs. Phases 1–9 and the threat-intelligence phase are built; Phase 10 (evaluation and demo) is open. |

Section headings say which phase built each part. Anything still to come is marked **(planned)**.

- **Tasks:** [`TASKS.md`](TASKS.md)
- **Phases:** [`ROADMAP.md`](ROADMAP.md)
- **End-to-end flow:** [`WORKFLOW.md`](WORKFLOW.md)

---

## 1. Identity & mission

| | |
|---|---|
| **Type** | **Purple team.** Strong detection using offensive techniques, written up for the defender (evidence, detection guidance, remediation). |
| **Exploitation cap** | **Safe validation only.** Non-destructive checks: response, configuration and protocol checks, boolean/time differentials, reflection. **No** exploitation, privilege escalation, lateral movement, data exfiltration or DoS. |
| **Users** | A supervisor (the doctor) and students in a university lab; small security teams. |
| **Domains** | Networks (incl. LAN) · servers/infrastructure · web apps & APIs · Android apps. |
| **Interfaces** | React dashboard (supervisor, web only; students too) · TUI and CLI (students, a thin client of the server) · conversational AI agent. |
| **Non-negotiable** | Authorized targets only, enforced in code; every action traceable to a person; client data never leaks. |

---

## 2. Decision record

### v2 decisions (agreed for the team platform)

| # | Area | Decision |
|---|---|---|
| D1 | Architecture | **A 9-stage modular pipeline is the backbone, with the AI agent on top.** Stages have typed inputs and outputs and run in a fixed, testable order. The agent drives them as tools, chooses validations, and explains and reports. |
| D2 | Stack | **Server:** FastAPI · PostgreSQL · Celery + Redis · Docker. **Dashboard:** React. (SQLite only for development and tests.) |
| D3 | Deployment | One **team server**. Scanners, browser, vulnerability data and LLM keys live on the server/workers only. Clients are thin. |
| D4 | Roles | Supervisor · student · viewer. |
| D5 | Login | The client finds the server automatically on the LAN (mDNS) and pins its TLS certificate on first use. At every launch: pick a lab → **username + PIN**. |
| D6 | PINs | One **per student**. It opens only the labs the student is a member of. Never stored on the client. 5 wrong attempts → 15-minute lock and a supervisor alert. |
| D7 | Supervisor login | Username + password (argon2id). |
| D8 | Truth | The server is the single source of truth. Every action is tagged with user, lab, session and IP, and audited. No offline actions. |
| D9 | Validation | Confirmed / Unconfirmed / Inconclusive. Selected validations need supervisor approval. |
| D10 | Risk | Risk = CVSS × asset criticality × exposure (§8). |
| D11 | Licenses | No GPL code imported (Scapy, python-gvm). They run as separate programs or are reimplemented. ARTEX (AGPL) is used for ideas only. |
| D12 | OpenVAS | **Required.** Greenbone Community runs as a standard compose service, driven over GMP with `safe_checks` enforced. |
| D13 | Interfaces | **Supervisor screens are web only** (React dashboard). The TUI/CLI is the student client. |
| D14 | Threat intelligence | A database of malicious IPs, domains, URLs and certificates that the pipeline matches against and the agent queries. The LLM is not trained on it. Matching is passive only (§9a). |
| D15 | Data leaving the server | None by default. External lookup services are opt-in per lab, for public indicators only. |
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

![v2 system architecture](diagrams/v2-system.png)

The same structure as a Mermaid diagram (rendered on GitHub):

```mermaid
flowchart LR
    subgraph Clients
        WEB[React dashboard<br/>supervisor · student]
        TUI[TUI / CLI<br/>student]
    end

    subgraph Server["Team server (docker compose)"]
        API[FastAPI<br/>auth · RBAC · labs · scope · reports]
        POL[Policy at dispatch<br/>identity → permission → RoE window → scope → rate]
        ORCH[Orchestrator<br/>stage jobs · resume · partial results]
        AG[AI agent service<br/>pipeline stages as tools]
        GW[LLM gateway<br/>keys · budgets · failover]
        BUS[Event bus<br/>Redis pub/sub → WebSocket, seq numbers]
        AUD[Audit log<br/>hash-chained, actor-tagged]
        MDNS[mDNS announce<br/>_autopwn._tcp + TLS]
    end

    subgraph Workers["Celery workers (tools installed here)"]
        AD[Scanner adapters<br/>nmap · nuclei · httpx · katana · ffuf · NSE · CVE matcher · OpenVAS · threat-intel]
        BR[Headless Chromium]
        VAL[Safe validators]
    end

    subgraph Data
        PG[(PostgreSQL)]
        RD[(Redis queue)]
        EV[(Evidence store<br/>files + SHA-256)]
        VDB[(Offline NVD · KEV · EPSS)]
        TI[(Threat-intel indicators<br/>feeds + allowlist)]
    end

    LLM[(LLM provider<br/>or local model)]
    TGT[Authorized targets<br/>cyber range]

    WEB & TUI -- HTTPS + WebSocket --> API
    API --> POL --> ORCH --> RD --> AD & VAL & BR
    AG --> POL
    AG <--> GW <--> LLM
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
2. **Only workers touch targets.** Clients never run scanners.
3. **The LLM sees placeholders, never secrets** (§10).
4. **Each stage saves its output as soon as it finishes,** so a failure never loses earlier results.

**Deployment (Phase 9):** `install.sh --server` starts the compose project in `deploy/server/`: `api`
(`autopwnai server run`) and `worker` (`autopwnai server worker`, Celery) from one image on the host network,
`postgres` and `broker` (Redis) on 127.0.0.1, and Greenbone's own compose file included unchanged; the worker
reaches gvmd over its GMP socket volume. `autopwn-server` manages it. Without Docker the same commands run from
a checkout; without Redis, scans run on a thread pool inside the API process.

**Team-only (D17):** there is no embedded or local mode. `autopwnai` on a student's computer is the login
screen and the lab workspace; it talks to the engine on the server through `EngineClient` (JSON commands and events
over the pinned WebSocket) and imports none of the engine's dependencies (a test and the CI client job enforce it).

---

## 4. The 9-stage pipeline (v2, built: Phases 3–4)

See also the diagram [`diagrams/v2-pipeline.png`](diagrams/v2-pipeline.png).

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
| 4 | Vulnerability scanning | Signatures, CVE/CPE matching, version checks, config checks, **threat-intel matching** | nuclei, offline NVD + KEV + EPSS, NSE `safe`, OpenVAS, threat-intel adapter (§9a) | `pipeline/stages/vulnscan.py`, `adapters/*` | `recon/scanners.py`, `detect/server.py` |
| 5 | Normalization & dedup | Rule-based mapping, SHA-256 fingerprint, CVE/CPE correlation | Python, PostgreSQL | `pipeline/stages/normalize.py` | `detect/pipeline.py` |
| 6 | Safe validation | Response / configuration verification, rule-based validators | nuclei safe templates, Python checks | `pipeline/stages/validate.py` | `detect/verify.py` |
| 7 | Risk assessment | CVSS, weighted risk, rule-based priority | CVSS v3.1 (v4.0 optional) | `pipeline/stages/risk.py` | `detect/signatures.py` |
| 8 | Evidence | SHA-256, UTC timestamps, structured records | `hashlib`, JSON | `pipeline/stages/evidence.py` | `govern/audit.py` |
| 9 | Dashboard & reporting | Aggregation, filtering, sorting, severity classes | React, FastAPI, Pandas, PDF | `dashboard/`, `server/reports.py`, `server/findings.py` | `report/*` |

**Stage contract:**
- `Stage.run(input, ctx) → output`. The inputs and outputs are typed models (§7) that match the doctor's §3 exactly.
- **Adapter contract** (doctor's rule B2): `ScannerAdapter` (`adapters/base.py`) declares `name`, `capabilities` and `timeout_key`, and implements `available()`, `build_argv(job, governor)` (the rate profile's flags go in here) and `parse(result, job)`; `run()` does the rest. Adding a scanner means adding one adapter.

---

## 5. The AI agent layer

The v1 agent (think → act → observe, with a methodology planner) stays. In v2 it works **on top of** the pipeline:

| The agent… | through |
|---|---|
| starts and monitors scans | `start_scan`, `scan_status` |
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

## 6. Identity, labs & access control (v2, built: Phase 6)

### Roles
| Role | Signs in with | Can |
|---|---|---|
| Supervisor | username + password, **web dashboard only** | create labs and accounts, import rosters, set scope / RoE / permissions, approve validations, monitor, pause or stop sessions, sign off findings, export reports |
| Student | **username + PIN**, per lab, at every launch | open the labs they belong to, run what their permissions allow, use the AI, see their own scans and findings |
| Viewer | username + password | read-only dashboards and reports |

### Login and lab access

![v2 lab login](diagrams/v2-lab-login.png)

```
autopwn → mDNS finds server → TLS fingerprint pinned (first use) → lab list
        → pick lab → username + PIN → lab-scoped token → workspace (live events)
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
2. the lab exists, is open, and the user is a member
3. permission for this action
4. inside the Rules of Engagement time window
5. **scope:** every target inside (lab scope ∩ student slice); ranges fully covered and not overlapping exclusions; at most 65,536 addresses per target

An allowed job carries the lab's rate profile to the worker. Token budgets are enforced by the LLM gateway.

### Server internals (Phase 6)
| Piece | Module | Notes |
|---|---|---|
| App, settings, context | `server/app.py`, `settings.py`, `context.py` | FastAPI factory; `AUTOPWN_SERVER_*`; services created lazily |
| Accounts, PINs, lockout | `accounts.py`, `security.py`, `lockout.py` | argon2id; lockout per username per lab; rate limit per IP (Redis or memory) |
| Sessions | `sessions.py`, `deps.py` | JWT access token bound to the client id; rotating refresh tokens (a replay revokes the session); idle timeout |
| Labs, permissions | `labs.py`, `permissions.py` | scope, RoE, members; effective permissions never wider than the lab's rules |
| Policy | `policy.py` | identity → lab → permission → window → scope → rate |
| Jobs | `jobs.py`, `worker.py` | Celery on the `scans` queue (or a thread pool without Redis); workers re-check the lab before running |
| Audit | `audit.py` | one SHA-256 chain in `audit_events`; advisory lock on PostgreSQL; JSONL/CSV export |
| Live events | `events.py` | per-lab gap-free sequence numbers in `events`; Redis pub/sub; WebSocket with resync |
| Lab workspaces | `workspace.py`, `routes/workspace.py` | one engine session per (lab, student) behind the T5.2 service; `wss://…/api/workspace`; model via the gateway, tool calls through `Policy.check`, validation through the lab's rule; student command list only |
| Lab findings | `findings.py`, `routes/findings.py` | `lab_findings` per (lab, student, finding) from scans (a sink beside the store) and agents (synced per turn); `finding_events` history; sign-off; remediation steps; retest on the dispatcher |
| Reports | `reports.py`, `routes/reports.py` | lab reports with the existing templates (HTML/PDF); pandas aggregates and CSV (formula cells neutralised) |
| Supervision | `routes/workspace.py` | list workspaces per lab, transcript, pause (read-only), stop |

### Client (Phase 7)
| Piece | Module | Notes |
|---|---|---|
| Discovery, pinning | `client/connect.py` | mDNS browse (~2 s); probe the certificate, confirm on first use, refuse a changed one before sending anything; SSL context trusting only the pin |
| API | `client/api.py` | random client id per launch; tokens in memory; one rotating refresh on 401 |
| Workspace transport | `client/remote.py` | the T5.2 frames over WebSocket, multiplexed; `connection.lost / restored / signed_out` events; reports saved locally |
| Engine client | `service/client.py`, `service/types.py` | one method per student command; results as standard-library value types (`ReadyState`, `AgentResult`, `Message`, `Finding`, …), so the client never imports the engine; `offered_models` lists the lab's models |
| Screens, CLI | `tui/team.py`, `tui/app.py`, `client/cli.py` | login (server → fingerprint → lab → PIN), lock screen, the workspace; `autopwnai` (no arguments), `login`, `run --lab` with prompted PINs |
| Approvals | `approvals.py` | supervisor inbox; who decided and when; expiry |
| LLM gateway | `llm.py` | server-held keys; per-student and per-lab budgets with reservation; cost per call |
| TLS, discovery | `tls.py`, `mdns.py` | self-made ECDSA certificate + fingerprint; our own mDNS responder (no LGPL zeroconf) |

### Dashboard (Phase 8)
| Piece | Where | Notes |
|---|---|---|
| Build | `dashboard/` → `autopwn/server/web/` | React 19 + TypeScript + Vite; the built files are committed and shipped in the package; `npm run build` after a change |
| Serving | `server/web.py` | static assets, the SPA fallback, and headers: CSP `'self'` only, nosniff, frame DENY, no referrer |
| API client | `dashboard/src/api.ts` | tokens in memory (a reload signs out); a random client id per tab; one rotating refresh on 401 |
| Live | `dashboard/src/events.ts` | `/api/events` per lab, resume from the last sequence number, back-off |
| Pages | `dashboard/src/pages/` | staff: labs (sessions, members, scans, findings, reports, rules), findings, approvals, alerts, audit, users; student: `/student` |

Develop with `cd dashboard && npm install && npm run dev` (proxies `/api` to `AUTOPWN_SERVER`, default
`https://127.0.0.1:8443`); `npm test` runs Vitest.

---

## 7. Data model (v2, built: Phase 2, extended in Phases 6 and 8)

```mermaid
erDiagram
    USER ||--o{ MEMBERSHIP : has
    LAB ||--o{ MEMBERSHIP : has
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

The tables are in `db/tables.py`, with Alembic migrations in `db/migrations/`. The team server adds `users`,
`lab_members`, `sessions`, `lockouts`, `approvals`, `events`, `alerts` and `llm_usage` (Phase 6), and
`lab_findings` with its `finding_events` history (Phase 8).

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
indicator store (data/intel.sqlite) ──▶ in-memory matcher (domain + parents · IP set + CIDR intervals · URL · cert/JA3)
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
| Scanners | nmap, nuclei, httpx, subfinder, katana, dnsx, naabu, ffuf, gau, nmap NSE `safe`, offline NVD/KEV/EPSS, **OpenVAS** (Greenbone containers, GMP, safe checks) | — |
| Crypto | `cryptography`, SHA-256, argon2id (passwords/PINs), TLS certificate | the standard library's `ssl`: certificate pinning |
| Reports | Jinja2 + WeasyPrint, dashboard exports | downloaded from the server |
| Packaging | `install.sh --server` → **docker compose** (`deploy/server/`: api, worker, postgres, broker, Greenbone; optional cyber range) and the `autopwn-server` command. Minimum about 4 CPU / 8 GB RAM / 60 GB disk | `install.sh` (default `--client`) → `uv tool install`, a few MB |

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
│   ├── recon/               # allowlisted runner, scanners, installer, network/TLS, target model
│   ├── detect/              # signatures, safe verification, findings pipeline, coverage
│   ├── models/              # typed v2 records: scope, assets, services, findings, evidence
│   ├── adapters/            # ScannerAdapter + nmap XML, NSE, OpenVAS, web and passive adapters
│   ├── pipeline/            # Stage base, orchestrator, stages/ (1–8), evidence store, validators, retest
│   ├── vulndb/              # offline NVD / KEV / EPSS mirror and CPE matcher
│   ├── intel/               # threat-intel feeds, store, matcher, traffic ingest, classifier
│   ├── db/                  # SQLAlchemy tables, Alembic migrations, the v2 store
│   ├── service/             # the command/event API between the client and the engine (T5.2); stdlib wire types
│   ├── server/              # FastAPI team server: accounts, labs, policy, jobs, audit, events,
│   │                        #   LLM gateway, workspaces, findings, reports; routes/; web/ (built dashboard)
│   ├── client/              # team-server client: discovery, certificate pinning, API, remote workspace
│   ├── report/              # JSON / MD / HTML / PDF / SARIF renderers and templates
│   ├── memory/ eval/        # per-target memory and compaction; benchmark harness
│   ├── playbooks/           # methodology notes per domain
│   └── tui/ ui/             # the student app (Textual): login, workspace, dialogs; banner and theme
├── dashboard/               # React + TypeScript + Vite source of the web dashboard
├── tests/                   # pytest, one folder per package (tests/server/ ↔ autopwn/server/)
├── deploy/                  # server/ (compose, image, installer, autopwn-server), lab/ (cyber range), openvas/
├── benchmarks/              # external evaluation targets
├── docs/                    # this file, user guide, roadmap, workflow, TASKS.md, diagrams, previews
├── tools/                   # make_logo.py (README banner), server_e2e.py (end-to-end check of a server)
├── assets/brand/            # the README banner
├── install.sh  pyproject.toml  config.toml
└── .github/workflows/       # CI: lint + tests, the thin-client install, server compose + image; release
```

### Runtime

```
student computer                              team server
autopwnai ──▶ tui.AutoPwnApp ─┐               server.workspace (one per lab × student, STUDENT_COMMANDS only)
autopwnai run --lab ──────────┴▶ EngineClient ══ pinned TLS WebSocket ══▶ EngineService ──▶ EngineSession
             (service/client.py, stdlib types)                                    (session/engine.py)
                                                  ┌──▶ LLMProvider ─▶ LLM gateway ─▶ LiteLLM ─▶ any provider
                                  EngineSession ──┼──▶ ToolRegistry: native tools + MCP
                                                  ├──▶ ScopeGuard · Vault · Redactor · AuditLog · lab policy
                                                  ├──▶ FindingsPipeline · SafeVerifier · Coverage
                                                  └──▶ TargetMemory · KnowledgeBase · Conversation
```

- **Scope gate:** `ToolRegistry.dispatch` asks `ScopeGuard` before any scoped tool runs.
  - Hosts, wildcards and URLs must match an in-scope entry and no exclusion.
  - **A CIDR target must be fully covered by the scope, must not overlap an exclusion, and may cover at most 65,536 addresses.** nmap-style ranges are refused.
  - Active tools also need the authorization acknowledgement.
- **Scanners** run through an allowlisted, argv-only runner with time limits. nuclei excludes intrusive tags.
- **MCP:** each server runs on its own event-loop thread; untrusted servers' tools need approval.

---

## 15. The doctor's boundary rules → enforcement

| Rule | Enforced by |
|---|---|
| Reject targets outside the approved scope | `ScopeGuard` (range-aware) + policy at dispatch + a re-check in every worker |
| B1 Configurable timeouts and rate limits | Profile timeouts per adapter; rate governor (token bucket, 429/503 backoff); scanner rate flags |
| B2 Separate scanner adapters | `ScannerAdapter` interface |
| B3 Normalize before presenting | Stage 5; the dashboard and reports read only normalized findings |
| B4 Detected ≠ validated | Finding status (`detected` vs Confirmed/Unconfirmed/Inconclusive); shown separately |
| B5 Evidence + traceable source | Evidence records (SHA-256) + `sources[]` on every finding |
| B6 No lost results on scanner failure | Per-stage persistence, retry with backoff, `partial` stage status, resume |
| B7 Isolated cyber range | `deploy/lab` Docker network of vulnerable machines + a simulated C2 beacon host; evaluation runs only there |

---

## 16. Evaluation

- **v1:** a benchmark harness with ground truth. 100% detection and 0 false positives on the planted server-side target; 8 of 8 client-side issues on the planted single-page app.
- **v2:**
  - **Per-stage metrics on the cyber range:** host discovery recall, port/service accuracy, detection rate, false positives, dedup ratio, validation accuracy, time per stage.
  - **One automated test per boundary rule.**
  - **The demo scenario** for the doctor.
