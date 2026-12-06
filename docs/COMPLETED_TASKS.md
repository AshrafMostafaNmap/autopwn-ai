# AutoPwn AI — Completed tasks

Generated from [`TASKS.md`](TASKS.md) on 2026-12-06: **87 of 94 tasks done** (92.6%). The full description, decisions and evidence of each task are in `TASKS.md`.

| Phase | Done |
|---|---|
| Phase 1 — Safety & tool-calling hardening | 10 / 10 ✅ |
| Phase 2 — Core data model & stage contracts | 6 / 6 ✅ |
| Phase 3 — Pipeline stages 1–4 (collection) | 8 / 8 ✅ |
| Phase 4 — Stages 5–8 (analysis & evidence) | 6 / 6 ✅ |
| Phase TI — Threat intelligence (after Phase 4) | 9 / 10 |
| Phase 5 — Orchestrator, service boundary & AI agent | 5 / 5 ✅ |
| Phase 6 — Team server (FastAPI) | 16 / 16 ✅ |
| Phase 7 — Clients (TUI & CLI) | 5 / 5 ✅ |
| Phase 8 — Dashboard (React) — Stage 9 | 8 / 8 ✅ |
| Phase 9 — Deployment & setup | 14 / 16 |
| Phase 10 — Evaluation & demo | 0 / 4 |
| **Total** | **87 / 94** |

## Phase 1 — Safety & tool-calling hardening

| # | Task | Priority | Status |
|---|---|---|---|
| T1.1 | Scope range checks | Must | ✅ done |
| T1.2 | Rate governor | Must | ✅ done |
| T1.3 | Timeouts everywhere | Must | ✅ done |
| T1.4 | Untrusted-output envelope | Must | ✅ done |
| T1.5 | Argument validation | Should | ✅ done |
| T1.6 | Loop detector | Should | ✅ done |
| T1.7 | Model failover | Should | ✅ done |
| T1.8 | Tool visibility fix | Should | ✅ done |
| T1.9 | Parallel read-only calls | Could | ✅ done |
| T1.10 | One result shape | Could | ✅ done |

## Phase 2 — Core data model & stage contracts

| # | Task | Priority | Status |
|---|---|---|---|
| T2.1 | Domain models | Must | ✅ done |
| T2.2 | Finding status v2 | Must | ✅ done |
| T2.3 | Stage interface | Must | ✅ done |
| T2.4 | Scanner adapter interface | Must | ✅ done |
| T2.5 | Storage schema v2 | Must | ✅ done |
| T2.6 | Port existing engine to v2 models | Must | ✅ done |

## Phase 3 — Pipeline stages 1–4 (collection)

| # | Task | Priority | Status |
|---|---|---|---|
| T3.1 | Stage 1: Authorization & scope | Must | ✅ done |
| T3.2 | Stage 2: Asset discovery | Must | ✅ done |
| T3.3 | Stage 3: Port & service enumeration | Must | ✅ done |
| T3.4 | Stage 4a: Signature-based detection | Must | ✅ done |
| T3.5 | Stage 4b: CVE matching | Must | ✅ done |
| T3.6 | Stage 4c: Configuration checks | Must | ✅ done |
| T3.7 | Stage 4d: OpenVAS adapter | Must | ✅ done |
| T3.8 | Cyber range v0 | Must | ✅ done |

## Phase 4 — Stages 5–8 (analysis & evidence)

| # | Task | Priority | Status |
|---|---|---|---|
| T4.1 | Stage 5: Normalization & deduplication | Must | ✅ done |
| T4.2 | Stage 6: Safe validation | Must | ✅ done |
| T4.3 | Stage 7: Risk assessment | Must | ✅ done |
| T4.4 | Stage 8: Evidence | Must | ✅ done |
| T4.5 | Retest | Should | ✅ done |
| T4.6 | Reports v2 | Must | ✅ done |

## Phase TI — Threat intelligence (after Phase 4)

| # | Task | Priority | Status |
|---|---|---|---|
| TI.1 | Indicator model & store | Must | ✅ done |
| TI.2 | Feed connectors & updates | Must | ✅ done |
| TI.3 | Matcher | Must | ✅ done |
| TI.4 | Pipeline integration | Must | ✅ done |
| TI.5 | Communications ingest | Must | ✅ done |
| TI.6 | Agent tools & playbook | Must | ✅ done |
| TI.7 | Dashboard & lookup policy | Must | ⬜ to do |
| TI.8 | Custom feeds | Should | ✅ done |
| TI.9 | Cyber-range beacon simulation | Must | ✅ done |
| TI.10 | ML classifier for unknown domains | Could | ✅ done |

## Phase 5 — Orchestrator, service boundary & AI agent

| # | Task | Priority | Status |
|---|---|---|---|
| T5.1 | Orchestrator | Must | ✅ done |
| T5.2 | Service boundary | Must | ✅ done |
| T5.3 | Pipeline tools for the agent | Must | ✅ done |
| T5.4 | Network methodology | Must | ✅ done |
| T5.5 | AI-assisted validation and narrative | Should | ✅ done |

## Phase 6 — Team server (FastAPI)

| # | Task | Priority | Status |
|---|---|---|---|
| T6.1 | API skeleton | Must | ✅ done |
| T6.2 | Workers | Must | ✅ done |
| T6.3 | Accounts | Must | ✅ done |
| T6.4 | Labs | Must | ✅ done |
| T6.5 | Lockout & login rate limit | Must | ✅ done |
| T6.6 | Sessions & tokens | Must | ✅ done |
| T6.7 | Per-student permissions | Must | ✅ done |
| T6.8 | Policy at dispatch | Must | ✅ done |
| T6.9 | Audit v2 | Must | ✅ done |
| T6.10 | Live events | Must | ✅ done |
| T6.11 | Approval routing | Must | ✅ done |
| T6.12 | LLM gateway | Must | ✅ done |
| T6.13 | Discovery & TLS | Must | ✅ done |
| T6.14 | Per-student isolation | Must | ✅ done |
| T6.15 | Admin role and lab-scoped staff | Must | ✅ done |
| T6.16 | Profiles and history | Should | ✅ done |

## Phase 7 — Clients (TUI & CLI)

| # | Task | Priority | Status |
|---|---|---|---|
| T7.1 | Server discovery | Must | ✅ done |
| T7.2 | Certificate pinning | Must | ✅ done |
| T7.3 | Lab list + lab login | Must | ✅ done |
| T7.4 | Lab workspace | Must | ✅ done |
| T7.5 | CLI | Must | ✅ done |

## Phase 8 — Dashboard (React) — Stage 9

| # | Task | Priority | Status |
|---|---|---|---|
| T8.1 | App shell | Must | ✅ done |
| T8.2 | Supervisor console | Must | ✅ done |
| T8.3 | Findings views | Must | ✅ done |
| T8.4 | Remediation tracking | Must | ✅ done |
| T8.5 | Reports & exports | Must | ✅ done |
| T8.6 | Student view | Must | ✅ done |
| T8.7 | Dashboard: profile, lab staff, accounts | Should | ✅ done |
| T8.8 | Admin Models page | Should | ✅ done |

## Phase 9 — Deployment & setup

| # | Task | Priority | Status |
|---|---|---|---|
| T9.1 | docker compose | Must | ✅ done |
| T9.2 | Worker image | Must | ✅ done |
| T9.3 | Server install | Must | ✅ done |
| T9.4 | Client install | Must | ✅ done |
| T9.5 | Scheduled updates | Should | ✅ done |
| T9.6 | Backup & restore | Should | ✅ done |
| T9.7 | CI | Must | 🔄 in progress |
| T9.8 | Team-only: remove the solo mode | Must | ✅ done |
| T9.9 | nuclei: separate web and network runs, per-host rate, job-sized timeout | Must | ✅ done |
| T9.10 | Redelivered scans never run twice | Must | ✅ done |
| T9.11 | One threat-intel database | Should | ✅ done |
| T9.12 | Server image and tools: reproducible and shared | Must | ✅ done |
| T9.13 | Per-user scanner working directory | Should | ✅ done |
| T9.14 | The agent's `start_scan` through the Celery worker | Should | ✅ done |
| T9.15 | Deploy the team-only version on the test server | Must | ✅ done |
| T9.16 | First team release | Must | ⬜ to do |

## Phase 10 — Evaluation & demo

| # | Task | Priority | Status |
|---|---|---|---|
| T10.1 | Cyber range v1 | Must | ⬜ to do |
| T10.2 | Stage metrics | Must | ⬜ to do |
| T10.3 | Boundary tests | Must | ⬜ to do |
| T10.4 | Demo & guides | Must | ⬜ to do |

## Still open

- **TI.7** Dashboard & lookup policy (to do)
- **T9.7** CI (in progress)
- **T9.16** First team release (to do)
- **T10.1** Cyber range v1 (to do)
- **T10.2** Stage metrics (to do)
- **T10.3** Boundary tests (to do)
- **T10.4** Demo & guides (to do)
