# AutoPwn AI — Roadmap

> **v1** (the solo, chat-driven agent) is complete and retired: its engine runs on
> the team server, and the solo app was removed on 2026-12-05 (D17).
> **v2** makes AutoPwn a **team/lab platform** — the only way it runs — built from
> the doctor's specification:
> - a 9-stage pipeline;
> - a supervisor who controls scope and permissions and watches every action;
> - students who open labs with username + PIN;
> - all tools running on one server.
>
> - **Every task, with IDs:** [`TASKS.md`](TASKS.md)
> - **Design:** [`ARCHITECTURE.md`](ARCHITECTURE.md)
> - **End-to-end flow:** [`WORKFLOW.md`](WORKFLOW.md)

---

## v1 — Solo agent (complete, retired by D17)

| Phase | Outcome |
|---|---|
| P0 Foundation | config, run context, LLM adapter (LiteLLM), SQLite state |
| P1 Agent core | think → act → observe loop, tool registry, MCP client, planner, HITL/autonomous modes |
| P2 Recon + governance | web/network/server/mobile recon, real browser, secret vault + redaction, findings store |
| P3 Detection + verify | playbooks, nuclei, safe verification (false-positive filter), findings pipeline, coverage signal |
| P4 Reporting | PDF/HTML/JSON/MD/SARIF, technical + executive |
| P5 Memory | per-target memory, context compaction, knowledge base |
| P6 TUI | Textual app wired to the engine |
| P7 Evaluation | benchmark harness: 100% detection / 0 false positives on the planted targets |
| P8 Packaging | Docker image, audit log, docs |
| v1.1 | hard scope gate, scanner installer, MCP server mode, setup wizard, one-line installer, CI |

---

## v2 — Team / lab platform

### Status

| Phase | State |
|---|---|
| P1 Safety · P2 Data model · P3 Stages 1–4 · P4 Stages 5–8 · TI Threat intel · P5 Orchestrator + agent | done |
| P6 Team server · P7 Clients · P8 Dashboard | done |
| T6.14–T6.16, T8.7 Per-student isolation, admin role + lab-scoped staff, profiles (migration 0004, 2026-12-05) | done |
| P9 Deployment & setup: T9.1–T9.6 | done |
| T9.8 Team-only: solo mode removed, thin client (D17) | done |
| T9.9–T9.12 Server tools: nuclei web/network split + per-host rate, redelivery guard, one intel database, pinned trixie image | done; both nuclei runs completed in three full scans on the test server (per-run time not measured separately) |
| T9.7 CI | in progress: the jobs are written and go green on GitHub after the push |
| T9.13 Per-user scanner working directory · T9.14 the agent's `start_scan` queued on the Celery workers (2026-12-06) | done |
| T9.15 Deploy the team-only version on the test server | done (2026-12-06): deployed and verified end to end; with the rebuilt image a third full scan completed all 8 stages and the same issue from several scanners is one finding (84 → 75) |
| T9.16 First team release (license, version, screenshots) | open |
| TI.7 Threat-intel dashboard panel | open |
| P10 Evaluation & demo | open |

**Tasks:** 93 · 86 done · 1 in progress · 6 open (details and the same numbers in [`TASKS.md`](TASKS.md)).

**Where it runs today:** everything above is on `feat/team-only` (886 tests pass, 8 skipped), not pushed yet
(GitHub `main` was last pushed 2026-11-23), and **deployed on the test server** (2026-12-06, T9.15): migration 0004
applied, feeds updated, and a full scan of the cyber range completed through all 8 stages (2,663 s) with every
ground-truth item found. With the rebuilt image applied, a third full scan (2,563 s, all six Stage-4 scanners)
confirmed the cross-scanner merging: Redis without a password, weak SSH algorithms and the exposed `.git` are each one
confirmed finding (84 → 75). The test VM was then cleaned up (pruned Docker cache, snapshot layers merged into one
qcow2, both VM snapshots deleted: there is no VM snapshot now; the database backup remains). Next: the push (T9.7
goes green) and T9.16.

### Guiding decisions
- **The pipeline is the backbone; the AI sits on top.** The stages run in a fixed, testable order with typed inputs and outputs. The agent drives them as tools, chooses what to validate, and explains and writes up the results.
- **Server-side everything.** Scanners, the browser, vulnerability data, LLM keys, the database and the audit log all live on the team server. Clients are thin and hold no secrets.
- **Team-only (D17, 2026-12-05).** The solo mode is removed: the student app only connects to the team server and never imports the engine; it installs with four small dependencies (rich, textual, httpx, websockets), and the engine's go in the `[server]` extra. Supervisors use the web dashboard only.
- **One student never sees another's work (2026-12-05).** Each (lab, student) has its own workspace folder and database scope on the server; staff are attached per lab (owner / supervisor / viewer) and an admin runs the server.

### Build order

```
P1 Safety & tool-calling ─┐
                          ├─▶ P3 Stages 1–4 ─▶ P4 Stages 5–8 ─▶ TI Threat intel ─▶ P5 Orchestrator + agent ─┐
P2 Data model & contracts ┘        │                                                                      │
                                   └─▶ (T3.8 cyber range v0, used by every later phase)                   │
                                                                                        ▼
                      P9 Deployment ◀── P8 Dashboard ◀── P7 Clients ◀── P6 Team server
                            │
                            ▼
                      P10 Evaluation & demo ──▶ v2.0
```

- P1 and P2 can run in parallel.
- The threat-intel phase needs P2 and P4. Its dashboard panel (TI.7) waits for P8, and server upload of traffic logs waits for P6.
- P6 needs the service boundary from P5 (T5.2).
- P8 needs the P6 API.
- P9 can start once P6 has a skeleton.

---

### Phase 1 — Safety & tool-calling hardening
**Goal:** make today's engine safe and reliable before it becomes multi-user.

**Covers:**
- scope range checks (T1.1);
- rate governor and timeouts (doctor rule B1);
- untrusted-output envelope;
- argument validation;
- loop detector;
- model failover;
- tool visibility fix.

**DoD:** a range wider than the scope is refused; every adapter respects the rate profile and its timeout; every tool result reaches the model framed as data; all tests green.

### Phase 2 — Core data model & stage contracts
**Goal:** the common language every stage, scanner, the database and the UI share.

**Covers:**
- domain models;
- the Confirmed / Unconfirmed / Inconclusive statuses;
- the `Stage` and `ScannerAdapter` interfaces (rule B2);
- schema v2 (SQLAlchemy + Alembic);
- the existing engine ported over.

**DoD:** existing features run on the v2 models with no regressions; adding a scanner = adding one adapter.

### Phase 3 — Pipeline stages 1–4 (collection)
**Goal:** from authorized targets to raw findings.

**Covers:**
- Stage 1: scope + Rules of Engagement;
- Stage 2: host discovery;
- Stage 3: nmap XML, SYN/connect scans, CPE;
- Stage 4: nuclei, CVE matching (NVD + KEV + EPSS), safe NSE configuration checks, **OpenVAS** (required);
- cyber range v0.

**DoD:** on the cyber range, a CIDR goes in and the output is live hosts → services with versions and CPEs → raw findings from nuclei, the CVE matcher, NSE and OpenVAS. Out-of-scope addresses are never probed.

### Phase 4 — Stages 5–8 (analysis & evidence)
**Goal:** from raw findings to ranked, validated findings backed by evidence.

**Covers:**
- Stage 5: SHA-256 fingerprint dedup and cross-scanner merge;
- Stage 6: safe validation with 3 states;
- Stage 7: Risk = CVSS × criticality × exposure;
- Stage 8: hashed evidence records linked to the audit chain;
- retest;
- reports v2.

**DoD:** the same issue found by two scanners appears once with two sources; every finding has an evidence record whose hash verifies; reports separate detected from validated (rule B4).

### Phase TI — Threat intelligence
**Goal:** the doctor's dataset of malicious IPs, domains and communications.

**Covers:**
- **Indicator store:** feeds from abuse.ch, OpenPhish, Spamhaus, FireHOL, ET and Tor, with the Tranco allowlist; normalization and expiry.
- **Matcher:** domains, IP/CIDR prefix tree, URLs, certificates/JA3.
- **Pipeline use:**
  - Stage 4 threat-intel adapter, which includes the browser's network capture;
  - finding class `ioc_match`;
  - passive confirmation;
  - risk rules (active C2 = Critical);
  - evidence = feed snapshot hash.
- **Communications ingest:** Zeek / Suricata / pcap / firewall logs.
- **Agent:** tools that also write defender actions.
- **Supervisor:** custom feeds; external lookups off by default.
- **Cyber range:** a beacon simulation.
- **Research extra:** an optional ML classifier for unknown domains.

**DoD:**
- On the cyber range, the simulated beacon host is reported as Critical "communicating with a known C2".
- A page loading a script from a listed domain is flagged.
- No listed indicator is ever contacted.
- Every match shows its source and the feed snapshot hash.

### Phase 5 — Orchestrator, service boundary & AI agent
**Goal:** stages run as resumable jobs; the TUI and the agent use one API.

**Covers:**
- orchestrator with resume and partial results (rule B6);
- engine behind a command/event API;
- pipeline tools for the agent;
- network methodology;
- AI-proposed validations and narrative.

**DoD:** if a scanner is killed mid-scan, the scan resumes and nothing is lost; the agent can run a full pipeline scan from one sentence; the TUI no longer calls the engine directly.

### Phase 6 — Team server (FastAPI)
**Goal:** the multi-user server the doctor asked for.

**Covers:**
- FastAPI + PostgreSQL + Celery/Redis;
- accounts: supervisor password; student username + PIN with roster import;
- labs and membership;
- lockout;
- tokens and sessions;
- per-student permissions;
- policy checked at dispatch;
- central audit with the actor recorded;
- live events with sequence numbers;
- approval routing;
- LLM gateway with budgets;
- mDNS announcement and TLS.

**Added 2026-12-05 (T6.14–T6.16):** per-student isolation (workspace folders, scope keys, ownership by user id,
events per audience), the admin role and lab-scoped staff (`lab_staff`), profiles and a cross-lab history.

**DoD:**
- A student can open only their own labs, only with the right PIN.
- A student never sees or overwrites another student's scans, findings, evidence, sessions or events; a supervisor sees only the labs they are staff of.
- 5 wrong PINs cause a lock and an alert.
- Every action is in the audit log with user, lab and session.
- A request outside the student's scope slice is refused server-side.

### Phase 7 — Clients (TUI & CLI)
**Goal:** the student experience. The TUI/CLI is for students; supervisors use the web dashboard.

**Covers:**
- automatic server discovery;
- certificate pinning;
- lab list + username/PIN at every launch;
- lab workspace through the API;
- offline pause and idle lock;
- CLI with prompted secrets.

**DoD:** on a fresh client, `autopwnai` finds the server, logs in to a lab and runs a scan; a changed server certificate is refused before any credential is sent.

### Phase 8 — Dashboard (React) — Stage 9
**Goal:** monitoring and reporting.

**Covers:**
- supervisor console: labs, students, permissions, live sessions, approval inbox, audit, alerts. **Supervisor screens are web only;**
- findings statistics, filters, sign-off;
- remediation tracking + retest;
- reports;
- student view.

**DoD:** the supervisor creates a lab, enrols students, approves a validation, watches the scan live and exports the signed-off report.

### Phase 9 — Deployment & setup
**Goal:** one-command server, light clients.

**Covers:**
- docker compose (api — which also serves the web dashboard —, worker, postgres, Redis `broker`, Greenbone OpenVAS; optional lab);
- worker image with every tool and nmap's raw-socket capability;
- `install.sh --server`;
- client-only install (the default; team-only since D17);
- scheduled data updates;
- backups;
- CI integration job;
- server tools that finish in time and never run twice (T9.9–T9.12): nuclei split into web and network runs with a per-host rate and a job-sized timeout, redelivered tasks refused, one threat-intel database, a pinned image;
- each scanner job in its own working directory (T9.13): a student's agent turns in `workspaces/<lab>/<user id>/work/`, worker scans and retests in `work/scans/<id>/` and `work/retests/…` (removed afterwards);
- the agent's `start_scan` queued on the workers like a dashboard scan (T9.14): one path (`jobs.request`) for both, followed with `scan_status`; the agent's single-tool calls still run in the api process, in the student's `work/` folder;
- deployed on the test server (T9.15, 2026-12-06): a full scan of the cyber range completed with all six Stage-4 scanners, OpenVAS included; what it found led to an extra enumeration run for unauthenticated-service ports, OpenVAS reading `safe_checks` from the scanner, one finding per issue across NSE/nuclei/OpenVAS, and a server image that rebuilds in about a minute after a code change; with that image applied, a third full scan confirmed one finding per issue across scanners (84 → 75 findings);
- still open: the first release (T9.16).

**DoD:** on a clean machine with Docker, the server is up and the first lab is created in under 10 minutes; a full scan of the cyber range finishes with every scanner inside its time limit.

### Phase 10 — Evaluation & demo
**Goal:** prove it on an isolated cyber range, as the doctor requires (rule B7).

**Covers:**
- cyber range v1 with ground truth;
- metrics for each stage;
- one automated test per doctor rule;
- the demo scenario and guides.

**DoD:** the stage metrics report is published; all boundary tests pass; the demo runs end to end.

---

## Milestones

| Milestone | Phases | Outcome |
|---|---|---|
| **M5 — Safe engine** | P1–P2 | hardened engine on the v2 data model |
| **M6 — Full pipeline** | P3–P5 + TI | all 9 stages + threat intelligence working, driven by the agent (built while a solo mode still existed) |
| **M7 — Team server** | P6–P7 | labs, username + PIN, permissions, audit, per-student isolation, lab-scoped staff, students on thin clients |
| **M8 — Product** | P8–P10 | dashboard, one-command deploy, evaluated on the cyber range → **v2.0** |
