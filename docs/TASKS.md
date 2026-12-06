# AutoPwn AI v2 — Tasks

Every task we agreed on for v2, the team/lab platform built from the doctor's
specification (kept privately, not in this repository).

- **Phases and goals:** [`ROADMAP.md`](ROADMAP.md)
- **Design:** [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **End-to-end flow:** [`WORKFLOW.md`](WORKFLOW.md)

**Legend:**
- `[x]` done · `[~]` in progress · `[ ]` to do
- **S / M / L** = small / medium / large
- **Must** = needed for the doctor's specification · **Should** = strong improvement · **Could** = later
- **Stage n** = the doctor's pipeline stage · **B n** = the doctor's boundary rule n (listed at the end)

> **Team-only since 2026-12-05 (D17).** The solo mode was removed. "Done" notes of earlier tasks that mention
> solo mode, `LocalTransport`, the setup wizard, `/provider`, `/mcp` or `mcp-serve` describe the code when the
> task was built; T9.8 records what changed. The same day added per-student isolation, the admin role with
> lab-scoped staff, and profiles (T6.14–T6.16, T8.7, migration 0004), and the server-tools fixes (T9.9–T9.12).

**Summary (2026-12-06):** 94 tasks · **87 done** · 1 in progress (T9.7) · 6 to do (TI.7, T9.16,
T10.1–T10.4). T7.6 was dropped and is not counted.

---

## Decisions already taken

| # | Decision |
|---|---|
| D1 | **Architecture:** a modular 9-stage pipeline is the backbone. The AI agent sits on top: every stage is also a tool, and the agent chooses validations, explains results and writes the reports. |
| D2 | **Tech stack:** the doctor's suggested stack: Python + FastAPI, PostgreSQL, Celery + Redis, React, Docker. SQLite only for development and tests (the solo mode is gone, D17). |
| D3 | **Deployment:** one team server; the scanners, browser and vulnerability data are installed **on the server/workers only**. Clients are thin. |
| D4 | **Roles:** supervisor (the doctor), student, viewer. **Extended 2026-12-05:** an **admin** runs the server (every lab, every account); supervisors and viewers are staff **per lab** (`lab_staff`: owner / supervisor / viewer) and see only the labs they are staff of; the first account the installer creates is the admin. |
| D5 | **Login:** the client finds the server on the LAN by itself (mDNS) and pins the server's TLS certificate on first use. At **every launch** the student picks a lab and opens it with **username + personal PIN**. |
| D6 | **PINs:** one per student, not one shared per lab. A PIN opens only the labs the supervisor added that student to. It is never stored on the client. 5 wrong attempts → 15-minute lock and a supervisor alert. |
| D7 | **Supervisor login:** username + password (argon2id). |
| D8 | **Source of truth:** the server. Every action is tagged with user, lab, session and IP, and audited. No actions while offline. |
| D9 | **Validation statuses:** Confirmed / Unconfirmed / Inconclusive. Only safe, non-destructive checks; selected validations need supervisor approval. |
| D10 | **Risk model:** Risk = CVSS × asset criticality × exposure (normalized, documented scales) → Critical / High / Medium / Low. |
| D11 | **Licenses:** no GPL code imported into AutoPwn (Scapy, python-gvm). These run as separate programs (nmap, gvm-cli) or are reimplemented. ARTEX (AGPL) is used for ideas only. |
| D12 | **Out of scope:** exploitation beyond safe validation, privilege escalation, lateral movement. |
| D13 | **OpenVAS is required.** Greenbone runs as a standard compose service, with safe checks enforced. |
| D14 | **Supervisor screens are web only** (React dashboard). The TUI/CLI is the student client. |
| D15 | **Threat intelligence:** IPs, domains and URLs linked to malicious sites and communications form a threat-intelligence database. The pipeline matches against it and the agent queries it; the LLM is not trained on it. Matching is passive only: AutoPwn never contacts a listed indicator. |
| D16 | **No lab data leaves the server by default.** External lookup services stay off unless the supervisor enables them for a lab. |
| D17 | **Team-only, solo mode removed (2026-12-05).** AutoPwn is for university labs with many students. The client only connects to the team server (mDNS discovery, TLS pinning, username + per-student PIN); the agent, every tool, the LLM keys and all data live on the server; supervisors use the web dashboard only. The client never imports the engine: its dependencies are `rich`, `textual`, `httpx`, `websockets`, and everything else is in the `[server]` extra. |

**Open questions:**
- the license (the repository is public, `pyproject.toml` says `LicenseRef-Proprietary`);
- the version of the first team release: `0.1.0` (the package today) or `2.0.0` (the dashboard, the docs' "v2");
- demo date/deadline;
- the doctor's confirmation of the threat-intelligence goals (a + b, with c as a research extra);
- whether the lab can provide traffic (mirror port or Zeek/Suricata logs);
- whether the server may download feeds from the internet.

---

## Phase 1 — Safety & tool-calling hardening

Works in today's solo mode and doesn't depend on the server.

- [x] **T1.1 Scope range checks** (Must · S · Stage 1 · doctor priority 1)
  - **Rules:** a CIDR target must be fully inside the scope (adjacent ranges merged) and must not overlap any exclusion. Maximum 65,536 addresses per target.
  - **Refused:** invalid CIDRs and nmap-style ranges (`1-50`, `*`).
  - **Where entries are validated:** `set_scope`, the TUI scope dialog, and the `run` / `mcp-serve` CLI commands.
  - **Resume:** an invalid saved scope starts the session with nothing in scope.
  - **Status:** done (branch `fix/scope-cidr-ranges`, 30 tests).
- [x] **T1.2 Rate governor** (Must · M · B1)
  - Profiles `quiet` (2 req/s), `balanced` (5), `aggressive` (20), as a per-host token bucket with jitter.
  - Back off on 429/503, honouring `Retry-After`.
  - Applied to every httpx client (`detect/web.py`, `detect/verify.py`, `recon/web.py`) and the browser route handler.
  - Passed to the scanners: nuclei `-rl`, katana `-rl`, ffuf `-rate`, naabu `-rate`, nmap `--max-rate`.
  - `rate_limit_rps` is finally enforced.
  - **Done:**
    - `govern/rate.py`, one governor per session;
    - browser: navigations and side requests paced, every response feeds back-off;
    - Python connect scan paced by the port rate;
    - the verifier never confirms a finding from a throttled (429/503) response;
    - time-based checks use `response.elapsed`, so governor waits can't cause false positives;
    - `--rate` on `run` / `mcp-serve`, and a rate selector in `/scope`;
    - the rate is saved with the session and audited;
    - nmap now honours an explicit port list (part of T3.3);
    - 23 tests.
- [x] **T1.3 Timeouts everywhere** (Must · S · B1)
  - Per-stage and per-adapter timeouts set by the profile.
  - A test checks that every adapter declares one.
  - **Done:**
    - defaults in `govern/rate.py`;
    - `[profiles.<name>.timeouts]` overrides, with invalid values dropped and logged;
    - `quiet` doubles the whole-scanner defaults;
    - covers every scanner run, the HTTP clients, sockets (TLS inspect, protocol checks), connect-scan probes and browser navigation;
    - a static test fails if any scanner `run(...)` lacks a timeout;
    - 10 tests.
    - Per-stage timeouts follow once stages exist (T2.3).
- [x] **T1.4 Untrusted-output envelope** (Must · S)
  - Tool results are framed between markers carrying a nonce that changes per result.
  - Any marker text inside the data is neutralized.
  - A rule in the prompt says framed text is data, never instructions.
  - Oversized output is cut and stored as an artifact the model can be pointed to.
  - **Done:**
    - `agent/envelope.py`; every tool result is framed with `<<<TOOL_OUTPUT id=<8-hex> tool=… trust=untrusted>>>`;
    - forged markers in the data are defused, and tool names are sanitized;
    - results over 20k characters keep their head and tail, with the full text saved under `runs/<id>/tool-output/` and readable through the new `read_output` tool (path-safe, paged);
    - the RULES prompt tells the model to treat framed text as data and report injection attempts;
    - 13 tests, including an end-to-end prompt-injection case.
- [x] **T1.5 Argument validation** (Should · S)
  - Tool arguments are checked against the tool's JSON schema before dispatch.
  - Malformed JSON (`_raw`) returns a clear error so the model can retry, instead of running the handler with missing arguments.
  - **Done:**
    - `agent/arguments.py` checks arguments in `ToolRegistry.dispatch` (jsonschema; draft from `$schema`);
    - errors list each problem plus the expected parameters;
    - obvious slips are corrected: `"5"`→5, `"true"`→true, string→list, and numbers are clamped to the schema bounds;
    - unusable MCP schemas are passed through;
    - the scope gate and the handler see the corrected arguments;
    - the call is shown as failed in the TUI;
    - 13 tests.
- [x] **T1.6 Loop detector** (Should · S)
  - Same tool + same arguments + same result N times → a corrective note is added.
  - If it continues, the turn is stopped.
  - **Done:**
    - `agent/loopguard.py` fingerprints tool + arguments + result per turn;
    - the 3rd repeat gets a `[runtime note]` placed after the untrusted frame;
    - the 5th stops the turn with reason `loop`, answering every pending call;
    - polling whose result changes never counts;
    - the TUI and CLI show why the turn stopped;
    - 9 tests.
- [x] **T1.7 Model failover** (Should · S)
  - An ordered fallback list of models (LiteLLM `fallbacks`), used on rate limits and provider errors.
  - **Done:**
    - built as our own `llm/failover.py` instead of LiteLLM `fallbacks`, so each model uses its own key and endpoint;
    - `LLMError.kind` now carries the exception type, so it only switches on errors another model could avoid;
    - a failed model cools down for 60 s;
    - fallbacks are built lazily;
    - set with `/fallback`, `[llm] fallbacks`, or `run --fallback` (that run only);
    - models known not to support tools are refused;
    - the TUI shows each switch;
    - 13 tests.
- [x] **T1.8 Tool visibility fix** (Should · M)
  - A core tool set is always offered, plus `load_tools(category)`.
  - Browser exploration tools are available in detection.
  - `web_deep_scan` is available in recon/planning.
  - **Done:**
    - one table in `agent/toolsets.py` gives every native tool a category and the phases it appears in;
    - tools can now belong to several phases;
    - always offered: memory, findings, playbook and control tools;
    - browser exploration is offered in recon, detection and verify;
    - `web_deep_scan` is offered in recon, planning and detection;
    - `load_tools(category)` unlocks a category for the session, and without an argument lists the categories;
    - a test fails if a native tool isn't classified;
    - 9 tests.
- [x] **T1.9 Parallel read-only calls** (Could · S)
  - Independent read-only tool calls run concurrently; results are kept in the original order.
  - **Done:**
    - contiguous runs of read-only tools (`PARALLEL_SAFE`: memory, findings, scan status, assets, DNS, TLS, passive OSINT…) run together, up to 4 at once;
    - results go back in call order, and nothing runs ahead of an earlier call, so a lookup after `verify_findings` sees its results;
    - tools that need approval (and everything in human-in-the-loop mode) stay one at a time;
    - 4 tests.
- [x] **T1.10 One result shape** (Could · S)
  - Every tool returns: summary, data, evidence references, suggested next steps.
  - **Done:**
    - `ToolResult` gains `evidence` and `next`; `render()` gives one shape: `error` or `summary`, the data, then `evidence` / `next` when present (existing keys unchanged);
    - `next` is filled on the methodology tools: detect_* → verify_findings; verify_findings → report, or what to check by hand; nuclei; start_scan → explain in risk order / report / name any stage that didn't finish cleanly, plus its evidence ids;
    - 2 tests.

## Phase 2 — Core data model & stage contracts

- [x] **T2.1 Domain models** (Must · M)
  - Lab, ScopeSpec + RulesOfEngagement, Asset, Service (port, protocol, name, product, version, CPE, banner), RawFinding (scanner-native + source), Finding v2, Evidence, RiskAssessment, Scan, StageRun.
  - **Done:**
    - `autopwn/models/` holds dataclasses with one generic dict serializer (`to_dict` / `from_dict`; unknown keys are ignored);
    - `ScopeSpec.approve()` produces the Stage 1 output (approved targets plus each rejection with its reason) using the hard scope gate;
    - the most specific criticality entry wins;
    - Criticality and Exposure weights follow the documented risk scales;
    - Rules of Engagement time windows are time-zone aware;
    - SHA-256 helpers for evidence;
    - 15 tests.
- [x] **T2.2 Finding status v2** (Must · S · B4)
  - Detected → Confirmed | Unconfirmed | Inconclusive.
  - Migrate the old `suspected` / `verified` values.
  - Reports always show detected and validated findings separately.
  - **Done:**
    - `Status` is DETECTED / CONFIRMED / UNCONFIRMED / INCONCLUSIVE;
    - v1 names are kept as aliases, and v1 values (`suspected` / `verified`) load as their v2 equivalents in saved sessions and in store rows;
    - each `VerifyResult` says whether its check reached a verdict (`conclusive`), so a check that ran gives UNCONFIRMED and one that couldn't run (manual, throttled, unreachable) gives INCONCLUSIVE;
    - INCONCLUSIVE findings are rechecked on the next round; UNCONFIRMED ones wait for a retest;
    - Finding v2 fields: fingerprint, sources, cve, cpe, port, validation, risk, evidence ids, remediation status;
    - tools, prompt, playbooks, TUI and reports now use the new words;
    - 8 tests.
    - Separate detected/validated sections in reports are part of T4.6.
- [x] **T2.3 Stage interface** (Must · M · B6)
  - `Stage.run(input, ctx) -> output`, with typed input/output exactly as in the doctor's §3, plus a stage registry.
  - Each stage saves its output as soon as it finishes.
  - **Done:**
    - `pipeline/base.py`: `Stage.execute(inputs, ctx)` plus a common `run_stage`;
    - the rules of engagement skip a stage whose technique isn't allowed, or when outside the testing window;
    - a `StageRun` records status, timing, item count and how each adapter did;
    - output is saved to the sink before the stage ends;
    - one failed adapter makes the stage PARTIAL, and all failing makes it FAILED; exceptions are contained;
    - cancellation is checked between adapters;
    - `ctx.in_scope()` re-checks targets inside workers;
    - `MemorySink` for now; the database sink comes with T2.5;
    - 9 tests.
- [x] **T2.4 Scanner adapter interface** (Must · M · B2)
  - Each adapter provides: `name`, `capabilities`, `available()`, `build_argv(job)`, `parse(raw)`, `timeout`, `rate_flags(profile)`.
  - Adding a scanner = adding one adapter.
  - Port the existing wrappers (nmap, naabu, httpx, nuclei, katana, ffuf, subfinder, dnsx, gau) to it.
  - **Done:**
    - `autopwn/adapters/` has 9 adapters returning Assets, Services and RawFindings;
    - registering an adapter fails without a known timeout;
    - the agent's scanner tools and `network_scan` now run through the adapters, with unchanged behaviour (the existing scanner tests pass);
    - an architecture test fails if any other module starts a scanner directly;
    - fixed along the way: the nmap parser dropped the service after any line without a version;
    - 10 tests.
- [x] **T2.5 Storage schema v2** (Must · M)
  - SQLAlchemy models + Alembic migrations.
  - SQLite in solo mode, PostgreSQL on the server.
  - Tables: labs, scans, stage_runs, assets, services, raw_findings, findings, finding_sources, evidence, audit.
  - **Done:**
    - `autopwn/db/`: SQLAlchemy 2.0 tables, with queryable columns plus the full record as JSON;
    - `scope_key` keeps each lab's data separate (`local` in solo mode);
    - Alembic migrations, with the first one generated from the tables; `Database.open()` upgrades in place;
    - a test fails if the tables change without a migration;
    - `Store` repository with portable upserts (re-discovered assets and services merge), plus the links from findings to their scanner sources;
    - `DbSink` saves every stage's state and output (B6);
    - PostgreSQL through the optional `[server]` extra (psycopg); the same tests run against it when `AUTOPWN_TEST_PG_URL` is set;
    - 9 tests.
- [x] **T2.6 Port existing engine to v2 models** (Must · M)
  - FindingsPipeline, SafeVerifier, the report renderers and TargetMemory move over with no regressions; all existing tests stay green.
  - **Done:**
    - every session opens the v2 database (`[database] url` / `AUTOPWN_DATABASE_URL`, default `data/autopwn.db`) and saves every finding and status change to it as well as to the run's own store;
    - if the database can't be opened, the session keeps working and logs `db.unavailable`;
    - candidates name their detector (`source`), and duplicates collect every source and CVE;
    - findings carry `sources` / `cve` / `port`, which the Markdown and JSON reports show;
    - SafeVerifier, the report renderers and TargetMemory already work on Finding v2 (statuses in T2.2, new fields here);
    - 7 tests; all existing tests pass.

## Phase 3 — Pipeline stages 1–4 (collection)

- [x] **T3.1 Stage 1: Authorization & scope** (Must · M)
  - **Input:** targets, ranges, domains, Rules of Engagement: time window, schedule, allowed techniques, rate profile, asset criticality, and the SHA-256 of the authorization document.
  - **Output:** the approved target list (exclusions removed) + the scan configuration.
  - **Done:**
    - `pipeline/stages/scope.py` checks the lab's scope itself, then every requested target;
    - **ranges are split around excluded hosts** (`10.10.0.0/24` minus the router becomes 8 sub-ranges), so excluded addresses never reach a scanner;
    - each rejection is saved and emitted with its reason;
    - the rules-of-engagement rate is applied to the scan;
    - a missing authorization document is noted;
    - `StageOutput.error` lets a stage refuse to go on;
    - 6 tests.
- [x] **T3.2 Stage 2: Asset discovery** (Must · M · doctor priority 2)
  - `nmap -sn`: ICMP echo/timestamp, TCP SYN/ACK probes, ARP on the local network.
  - Pure-Python fallback: walk the CIDR with `ipaddress`, TCP connect probes, ICMP through `ping`.
  - Every address is scope-checked before it is probed.
  - **Output:** live hosts.
  - **Done:**
    - `adapters/nmap_xml.py` is a shared nmap XML parser (hosts, ports, services, CPEs, NSE scripts);
    - the `nmap-discovery` adapter runs `-sn -n` with ICMP echo/timestamp, ARP and TCP probes, plus rate flags; unprivileged nmap falls back to TCP probes by itself;
    - Stage 2 (`pipeline/stages/discovery.py`) re-checks scope before probing;
    - if nmap is missing or fails, a Python sweep walks each range with TCP connect probes (an answer or a refusal means the host is up), threaded and paced by the port rate;
    - each asset records how it was found (arp/icmp/tcp), its MAC address and the names it was given, and is weighted with the lab's criticality and exposure;
    - 8 tests, including real nmap and a real socket on localhost.
- [x] **T3.3 Stage 3: Port & service enumeration** (Must · M · doctor priorities 3–4)
  - Parse nmap XML (`-oX -`) instead of text output.
  - Connect or SYN scan (SYN when raw sockets are permitted).
  - Honour the port list / top-N (fixes `ports` being ignored when nmap is installed).
  - Service fingerprint, banner and **CPE**; batches of hosts; optional UDP top ports.
  - **Done:**
    - the nmap adapter now reads XML (product, version, extra info, TLS tunnel, CPEs);
    - SYN scans as root, or with raw-socket capability plus `--privileged` (worker image, `AUTOPWN_NMAP_PRIVILEGED=1`); connect scans otherwise;
    - explicit ports, or a top-N set by the profile (quiet 100, others 1000); optional UDP top ports when privileged;
    - Stage 3 (`pipeline/stages/enumeration.py`) re-checks scope and scans hosts in batches of 16;
    - fallback: naabu, then the Python connect scan with banners;
    - 6 tests, including real nmap fingerprinting a local service with its CPE.
- [x] **T3.4 Stage 4a: Signature-based detection** (Must · S · doctor priority 5)
  - nuclei adapter run on the discovered HTTP services plus its network templates.
  - Intrusive tags stay excluded.
  - **Done:**
    - Stage 4 (`pipeline/stages/vulnscan.py`) gives nuclei the discovered HTTP services as URLs and the other TCP services as `host:port` for its network templates (`-pt http,network`);
    - default tags: exposure, misconfig, panel, tech, network, cve; intrusive tags are still excluded;
    - matchers that need no external program (the CVE matcher) plug in as ServiceMatchers;
    - a failing source makes the stage partial.
- [x] **T3.5 Stage 4b: CVE matching** (Must · L)
  - Offline mirror of the NVD 2.0 data; CPE match with real version-range comparison.
  - **CISA KEV** and **EPSS** enrichment.
  - Version-only matches stay `detected`, because distributions backport fixes.
  - `autopwnai data update` refreshes the mirror.
  - **Done:**
    - `autopwn/vulndb/` imports NVD JSON 2.0 (yearly plus modified feeds), CISA KEV and EPSS into `data/vulndb.sqlite`, keeping only vulnerable CPE matches;
    - the SHA-256 of every imported snapshot is recorded;
    - version comparison handles `8.9p1`, `rc`/`beta` and `1.0 == 1.0.0`;
    - CPE 2.2 and 2.3 parsing, with vendor aliases (mysql→oracle, nginx→f5, …);
    - the `cve-matcher` is on by default in Stage 4. Matches stay DETECTED with confidence 0.4 (backports), "every version" entries are ignored, and results are ordered KEV, then EPSS, then CVSS, capped at 25 per service;
    - `autopwnai data update|status` (`--years`, `--no-…`, `--from DIR` for offline import);
    - 20 tests, including an import of the real NVD 2002, KEV and EPSS files.
- [x] **T3.6 Stage 4c: Configuration checks** (Must · M)
  - nmap NSE scripts in the `safe` category: TLS ciphers, SMB signing, SSH algorithms, HTTP headers…
  - Plus the existing TLS/header checks.
  - **Done:**
    - `adapters/nse.py` runs 18 curated scripts, all in nmap's `safe` category; a test checks them against nmap's own `script.db`;
    - `ssl-enum-ciphers` and `ssh-auth-methods` are left out because nmap classes them as intrusive;
    - rules turn script output into findings: Heartbleed, POODLE, Ticketbleed, Logjam, SSLv2, expired / self-signed / weak-key / weak-signature certificates, weak SSH algorithms, SMB signing not required, SMBv1, anonymous FTP, RDP without NLA, unauthenticated VNC / Redis / MongoDB / memcached, cleartext Telnet;
    - each finding carries its CVE/CWE where one applies, plus remediation;
    - hosts are batched with their open ports.
- [x] **T3.7 Stage 4d: OpenVAS adapter** (Must · L)
  - Greenbone Community Edition runs in its own containers and is driven over GMP through `gvm-cli` or our own client. No GPL import.
  - **Scans:** target = the Stage 3 hosts with their open-port list; `safe_checks=yes` is enforced; DoS and brute-force NVT families are excluded; `max_hosts` / `max_checks` follow the rate profile.
  - **Results:** the XML report is parsed and its results go through Stage 5.
  - **Data mapping:** NVT OID, CVE, CVSS and QoD (quality of detection) are kept on the finding.
  - **Feeds:** a feed-sync status check; scans are refused until the feed is ready, with a clear message.
  - **Health:** if OpenVAS is down, the stage is marked `partial` and the other adapters still count (B6).
  - **Tests:** a recorded GMP fixture, so CI doesn't need Greenbone.
  - **Done (code):**
    - `adapters/openvas.py` is our own small GMP client over gvmd's Unix socket or TLS (no GPL import);
    - flow: authenticate → refuse if feeds are syncing → **refuse unless safe_checks is on** → target with the Stage 3 hosts and ports → Full-and-fast task with max_hosts/max_checks from the rate profile → poll → report (QoD ≥ 70, Log dropped) → clean up;
    - when the time budget ends, the task is stopped and the results so far are kept;
    - on by default in Stage 4; skipped if gvmd isn't running;
    - 7 tests against a fake gvmd on a real Unix socket.
  - **Done (real run, 2 Dec 2026):** Greenbone CE (gvmd 26.43, about 196k NVTs) against the cyber range in 10 minutes at the balanced profile:
    - found all four weaknesses planted for it: Redis without a password (7.5), anonymous FTP (6.4), weak SSH key exchange (5.3) and the exposed `.git` (5.0); also cleartext FTP, weak SSH ciphers and MACs, and TCP/ICMP timestamps; nothing above low on the MariaDB host;
    - each finding keeps its NVT OID, CVSS and QoD;
    - the nginx CVE-2021-23017 isn't reported, by design: Greenbone's only network check for it is a version banner with QoD 30, below our min QoD of 70. Stage 4c's version matcher covers it;
    - fixed along the way: gvmd 26 reports `safe_checks` as `1`, not `yes`, so the guard refused every scan. Both now count as on; off or unset is still refused;
    - `tests/test_lab.py::test_openvas_finds_the_planted_weaknesses` repeats the run (needs `AUTOPWN_LAB=1` and `AUTOPWN_GMP_SOCKET` / `AUTOPWN_GMP_PASSWORD`).
- [x] **T3.8 Cyber range v0** (Must · M · B7)
  - An isolated Docker network with 3–4 intentionally vulnerable machines for development and tests.
  - **Done:**
    - `deploy/lab` is an isolated (`internal: true`) network 172.30.66.0/24 built from one Alpine 3.12 image;
    - machines: nginx 1.18 with `.git`, anonymous vsftpd, SSH with weak algorithms, Redis without auth, MariaDB;
    - `ground_truth.json` lists the expected results; MariaDB has a healthcheck;
    - `tests/pipeline/test_cyber_range.py` (`AUTOPWN_LAB=1`) waits for the services, runs stages 1–4 through the database sink, and **passes**: all 5 hosts, all 5 ports, and anonymous FTP, weak SSH and unauthenticated Redis found;
    - the nuclei `.git` check and the nginx CVE are checked automatically once nuclei templates or NVD data are installed;
    - fixed along the way: Alpine's MariaDB config disables networking.

## Phase 4 — Stages 5–8 (analysis & evidence)

- [x] **T4.1 Stage 5: Normalization & deduplication** (Must · M · doctor priority 6 · B3)
  - All raw findings → Finding v2.
  - **SHA-256 fingerprint** over asset | port | CVE or class | path | param. It is left empty when any part is ambiguous, so unrelated findings never merge.
  - Findings from different scanners are merged into one record that lists every source.
  - CVE/CPE correlation.
  - Fixes nuclei findings being lost on resume.
  - **Done:**
    - `pipeline/stages/normalize.py` gives every raw report the common Finding format, tied to its asset and port (taken from the URL when needed);
    - rule-based correlation through a union-find: reports on the same asset, port, path and parameter merge when they share a CVE or a correlated issue key (the `CORRELATION` table: anonymous FTP, unauthenticated Redis, SMB signing, `.git` exposure, weak SSH, …);
    - the merged finding keeps every source, the highest CVSS with its vector, every CVE, and the best title (OpenVAS > nuclei > NSE > CVE matcher);
    - SHA-256 fingerprint = the finding's ID, so a rescan updates the same finding;
    - unidentifiable reports are never merged; informational ones are dropped;
    - KEV/EPSS go to `risk` for Stage 7;
    - `Finding.description` added;
    - 7 tests.
- [x] **T4.2 Stage 6: Safe validation** (Must · L · doctor priority 7)
  - Rule-based validators per vulnerability class: response verification, configuration verification, nuclei safe templates, custom Python checks.
  - Every result is Confirmed / Unconfirmed / Inconclusive.
  - The validation recipe is stored so it can be replayed.
  - Hook for the "needs supervisor approval" permission.
  - **Done:**
    - `pipeline/validators.py` holds read-only checks:
      - response verification: anonymous FTP login, Redis PING, memcached version, HTTP GET of a leaked `.git`;
      - configuration verification: re-reading the TLS certificate, reading the SSH key-exchange offer (no login);
      - rule-based recheck: re-running only the original curated NSE script or nuclei template;
      - version-only CVE matches are INCONCLUSIVE, with what a human should check;
    - Stage 6 (`pipeline/stages/validate.py`) needs `validation` allowed by the rules of engagement and the target in scope;
    - when the lab requires approval, each check goes through `approve(finding, recipe)` first; without approval nothing is touched;
    - the recipe, outcome, note, approver and time are stored for retest;
    - 9 tests against local servers;
    - **on the cyber range, stages 1–6 confirm anonymous FTP, Redis without auth, weak SSH and the leaked .git against the real services.**
- [x] **T4.3 Stage 7: Risk assessment** (Must · M · doctor priority 8)
  - CVSS v3.1 base score (v4.0 optional).
  - Risk = CVSS × criticality × exposure, normalized to 0–10, with documented scales.
  - Rule: a KEV-listed issue moves up one band.
  - Bands Critical / High / Medium / Low; ranked list.
  - **Done:**
    - `pipeline/stages/risk.py`: score = CVSS × criticality (0.4 / 0.7 / 1.0, taken from the lab's per-asset map) × exposure (0.4 / 0.7 / 1.0);
    - bands: critical ≥ 9, high ≥ 7, medium ≥ 4, low below that;
    - a KEV-listed issue moves up one band; findings that aren't confirmed are flagged;
    - ranking: band, then confirmed first, then score, then EPSS;
    - the result is saved in `Finding.risk` (score, band, factors and the rules applied);
    - the doctor's worked example (7.5 × 1.0 × 0.7 = 5.25, Medium) is a test;
    - 4 tests.
- [x] **T4.4 Stage 8: Evidence** (Must · M · doctor priority 9 · B5)
  - Evidence is captured during scanning and validation. Each record: SHA-256, UTC timestamp, source scanner, stage, asset, finding.
  - Evidence hashes are chained into the audit log.
  - `autopwnai evidence verify` checks integrity.
  - **Done:**
    - `pipeline/evidence.py`: a content-addressed, write-once `EvidenceStore` (each file is named by its SHA-256 and made read-only; identical output is stored once); each record can be appended to the hash-chained audit log;
    - while each stage runs, every scanner's output is kept as evidence (source, stage, command, targets) and linked to the raw findings it produced; Stage 5 carries those links onto the merged finding;
    - Stage 8 (`pipeline/stages/evidence.py`) stores each finding's proof, links every record, and notes findings without evidence;
    - `autopwnai evidence verify` recomputes every hash and exits 1 if a file changed;
    - 7 tests, including tamper detection.
- [x] **T4.5 Retest** (Should · M)
  - Replays the stored validation recipe → Still vulnerable / Fixed / Cannot confirm.
  - Updates the remediation status.
  - **Done:**
    - `pipeline/retest.py` replays each finding's stored recipe:
      - still vulnerable → CONFIRMED, and REOPENED if it had been marked fixed;
      - fixed → UNCONFIRMED, remediation FIXED;
      - cannot confirm → INCONCLUSIVE;
    - same scope, rules-of-engagement, testing-window and approval rules as Stage 6;
    - each finding keeps its retest history (last 20) and the result is saved through the sink;
    - 2 tests (fixed, then reopened, against a real local FTP server). The agent tool `retest_findings` came with T5.3; supervisors retest from the dashboard (T8.4).
- [x] **T4.6 Reports v2** (Must · M · Stage 9)
  - Detected and validated findings shown separately; risk ranking; evidence index with hashes; scanner sources; per-asset view.
  - Technical + executive styles; PDF / HTML / JSON / MD / SARIF.
  - **Done:**
    - confirmed findings are ranked by Stage 7 risk (CVSS order when there's no risk), with a Risk column, a risk summary, and each finding's factors and rules;
    - new **"Detected, not confirmed"** section with each finding's status and *why* (its validation note) (B4);
    - new **Assets** table per host;
    - new **Evidence index** with SHA-256 hashes, and each finding's evidence IDs (technical style);
    - "Validated by" shows the method, note and approver;
    - JSON carries all of this; SARIF stays confirmed-only;
    - the report tool and `/report` pass every finding plus the evidence from the v2 database;
    - 5 tests.

## Phase TI — Threat intelligence (after Phase 4)

The doctor asked for a dataset of IPs and domains linked to malicious websites and communications.
- **Approach:** it is used as a **threat-intelligence database** that the pipeline matches against and the agent can query. **The LLM is not trained on it.**
- **Goals:**
  - (a) match the lab's assets and web content against known-bad feeds;
  - (b) analyse the lab's own network traffic;
  - (c) optionally, an ML model for domains never seen before.
- **Dependencies:**
  - TI.1–TI.4 need the Phase 2 models and the Phase 4 stages.
  - TI.7 needs the Phase 8 dashboard.
  - TI.5 can start with local log files, then gain server upload in Phase 6.

- [x] **TI.1 Indicator model & store** (Must · M)
  - **Indicator types:** IPv4/IPv6, CIDR, domain, URL, SHA-256, JA3, TLS certificate SHA-1.
  - **Fields on each indicator:**
    - category: c2, malware distribution, phishing, botnet, scanner/attacker, spam, Tor exit, sinkhole;
    - malware family, source, confidence 0–100;
    - first seen, last seen, expiry, TLP, reference.
  - **Normalization:** lowercase; punycode for international domain names; undo defanging (`hxxp`, `[.]`); URL → host + path.
  - **Cleaning:** private and reserved addresses in feeds are dropped; duplicates merged, keeping every source.
  - **Allowlist:** Tranco top sites, CDN and cloud ranges, supervisor additions.
  - **Expiry:** per feed, roughly 30–90 days.
  - **Done:**
    - `intel/indicators.py`: kinds, categories, and normalization (refanging `hxxp` / `[.]`, lowercase, punycode, URL→canonical, /32→IP, hash kinds by length);
    - `intel/store.py` keeps `data/intel.sqlite`, one row per kind/value/source/lab, so every source is named;
    - public feeds drop private/reserved IPs, and lab feeds may keep them;
    - expiry per category (phishing 30 days, Tor 7 days, others 90) counted from `last_seen`;
    - allowlist; the SHA-256, record count and license of each feed snapshot are recorded.
- [x] **TI.2 Feed connectors & updates** (Must · M)
  - **Feeds:**
    - abuse.ch: URLhaus, ThreatFox, Feodo Tracker, SSLBL;
    - OpenPhish community; PhishTank (account needed);
    - Spamhaus DROP; FireHOL level1; Emerging Threats compromised IPs;
    - Tor exit list; Tranco (allowlist).
  - **Updates:** scheduled, with ETag / If-Modified-Since; the SHA-256 of every feed snapshot is kept as evidence.
  - **Feed health:** age, entry count, last error.
  - **Offline import** for servers without internet access.
  - **Licenses:** each feed's license and terms are recorded, and the source is shown on every match.
  - **Done:**
    - `intel/feeds.py` adds Feodo (C2), SSLBL certificates and JA3, OpenPhish, Spamhaus DROP (JSON), FireHOL level1, ET compromised, Tor exits, and Tranco (allowlist), parsed against samples of the real feeds;
    - **since 21 Oct 2026 abuse.ch's URLhaus/ThreatFox exports need a free Auth-Key**: they run via their APIs when `AUTOPWN_ABUSECH_KEY` is set and are skipped with that reason otherwise;
    - a failure is recorded per feed and doesn't stop the others;
    - offline import with `--from DIR`;
    - `autopwnai intel update|status|lookup`;
    - whole-site URLs (e.g. OpenPhish's `http://host/`) also match their host;
    - 7 tests.
- [x] **TI.3 Matcher** (Must · M)
  - Exact domain + parent-domain match.
  - IP/CIDR prefix tree.
  - URL match, plus certificate and JA3 hash match.
  - In memory on the workers; reloaded after each feed update.
  - Allowlist applied last.
  - Target speed: about 100k lookups/second.
  - **Done:**
    - `intel/matcher.py`: exact and parent-domain matching, an IP set plus sorted CIDR intervals (bisect with a running maximum), URL plus URL-host matching, and hash sets;
    - expired indicators are skipped, and the allowlist (including allowlisted parents) is applied last;
    - reloads automatically when the store changes;
    - 18 tests, including a speed check of more than 20k lookups per second over 25k indicators.
- [x] **TI.4 Pipeline integration** (Must · M)
  - **Stage 1:** warns the supervisor if an in-scope target is itself listed.
  - **Stages 2–3:** check discovered IPs, reverse DNS and TLS certificates.
  - **Stage 4e, new threat-intel adapter**, checks:
    - DNS records (MX/NS/CNAME/SPF includes);
    - page links;
    - scripts, iframes, XHR and WebSocket destinations from the browser's network capture (skimmers, cryptojackers, malicious redirects).
  - **Stage 5:** new finding class `ioc_match` with fingerprint `asset │ indicator │ category`.
  - **Stage 6, passive confirmation only:**
    - Confirmed if seen in traffic, or listed by 2+ sources, or by 1 high-confidence source that is still current;
    - Inconclusive if stale or single-source.
  - **Stage 7 rules:** active C2 communication = Critical; other findings on that host move up one band.
  - **Stage 8:** evidence = the matching record or log line + the feed snapshot hash.
  - **Done:**
    - `intel/pipeline.py` adds `ThreatIntelMatcher` (on by default in Stage 4), which checks each scanned host, its reverse DNS name, its TLS certificate SHA-1, CNAME/MX/NS/SPF includes of domain targets (dnsx), the links/scripts/iframes/forms on its pages, and the session browser's requests from its pages;
    - only in-scope targets are contacted, through the governor, and indicators never are;
    - Stage 1 adds the `intel.target_listed` event and a scope note;
    - Stage 5: `risk.class = ioc_match`, fingerprint `asset │ ioc_match │ indicator │ category`, and detection guidance;
    - the Stage 6 `intel-passive` recipe confirms if the indicator was seen in traffic, listed by 2+ sources, or listed by one current (≤30 days) source with confidence ≥75; it is Inconclusive otherwise, and Unconfirmed once the indicator drops out of the feeds;
    - Stage 7: active C2 communication is Critical, and the host's other findings move up one band;
    - Stage 8 evidence is the match record plus each feed's snapshot SHA-256;
    - the engine opens `data/intel.sqlite` when present;
    - 6 tests.
- [x] **TI.5 Communications ingest** (Must · L)
  - Lab traffic as Zeek `conn.log` / `dns.log`, Suricata `eve.json`, firewall logs, or pcap (Zeek/tshark run on the worker).
  - Supplied by upload, or from a lab tap / mirror port.
  - Destination IPs, DNS queries, TLS SNI and JA3 are matched against the indicators.
  - **Output:** "host X contacted indicator Y (category, source) N times between t1 and t2".
  - Scope: only traffic from the lab's own hosts is analysed.
  - **Done:**
    - `intel/comms.py` detects the format from the content: Zeek conn/dns/ssl (TSV with `#fields`, or JSON), Suricata `eve.json` (flows, DNS, TLS SNI/JA3, HTTP host), iptables/ufw `SRC= DST=` lines, CSV with src/dst columns, and pcap via tshark;
    - only sources inside the lab scope are analysed;
    - contacts are grouped per host and indicator, giving the sentence "host X contacted indicator Y (category, sources) N times between t1 and t2", with sample lines as evidence;
    - `raw_findings()` feeds them to Stages 5–7: seen in traffic → Confirmed, C2/botnet → Critical;
    - `autopwnai intel ingest FILE… --scope CIDR [--json]`;
    - 9 tests;
    - upload from the client and a lab tap come with Phase 6.
  - **Not covered (known limitation):** `autopwnai intel ingest` prints the contacts it finds but creates no findings: nothing outside the tests calls `raw_findings()`.
- [x] **TI.6 Agent tools & playbook** (Must · S)
  - Tools: `intel_lookup(value)`, `intel_matches(asset)`, `intel_feed_status`.
  - Feed text reaches the model through the untrusted-output envelope (T1.4).
  - **The agent writes defender actions:** firewall block rules, a DNS sinkhole entry, a suggested Suricata rule.
  - **Done:**
    - `intel/tools.py` adds `intel_lookup` (matches, sources, families, last seen, plus defender actions), `intel_matches` (ioc_match findings, per asset, with evidence ids) and `intel_feed_status` (counts, feed age, flags feeds older than 48 h);
    - they form the new `intel` toolset (recon/detection/verify/report), are parallel-safe, and their output reaches the model through the untrusted envelope like all tool output;
    - `intel/defend.py` produces iptables/ip6tables/nftables rules, an Unbound `always_nxdomain` entry plus BIND RPZ records, and Suricata rules (ip, dns.query, tls.sni, http.host+uri, ja3.hash, tls.cert_fingerprint) with escaped messages and local SIDs from 9.1M;
    - `playbooks/intel.md`;
    - 5 tests.
- [ ] **TI.7 Dashboard & lookup policy** (Must · M)
  - A "Threat intel" panel: matches per host, category, source, first/last seen; a feed health page.
  - **External lookups** (VirusTotal / AbuseIPDB / OTX) are **off by default**, because they would send lab data outside.
    - The supervisor can enable them per lab, for public indicators only, never private IPs.
  - **Lookup policy done** (box stays open for the dashboard panel, Phase 8):
    - `intel/external.py` adds VirusTotal / AbuseIPDB / OTX lookups behind `refusal()`;
    - they are off by default (`[intel] external_lookups = false`);
    - private/reserved IPs, ranges, reserved names (.lab, .local, .internal, .invalid, .corp…) and anything in the lab's scope are never sent;
    - URLs are reduced to their host;
    - every provider call is audited (`intel.external_lookup`);
    - `intel_lookup(value, external=true)`;
    - 16 tests;
    - the per-lab switch comes with the lab model in Phase 6/8.
- [x] **TI.8 Custom feeds** (Should · S)
  - The supervisor uploads indicators (CSV / STIX 2.1 / MISP) for exercises; they are scoped to one lab.
  - **Done:**
    - `intel/custom.py` imports CSV (value, category, confidence, family), STIX 2.1 bundles (indicator patterns: IP, domain, URL, file SHA-256, certificate SHA-1) and MISP events (attributes and objects, tag categories);
    - custom feeds are scoped to one lab and may list private lab addresses;
    - `autopwnai intel import FILE --lab … --category …`;
    - `deploy/lab/intel/lab-feed.csv` holds the cyber range's simulated C2;
    - 3 tests.
- [x] **TI.9 Cyber-range beacon simulation** (Must · S · B7)
  - A lab host runs a harmless script that beacons to a fake C2 domain inside the lab, and a local feed lists that domain.
  - This is the ground truth for TI.4 / TI.5 and for the demo. No real malware.
  - **Done:**
    - range services `c2` (172.30.66.66, an nginx that answers "ok" and logs `ts,src_ip,dst_ip,dst_port,host`) and `workstation` (172.30.66.20, `beacon.sh`: a plain `wget` to `c2.lab.invalid` every 5 s);
    - the network is internal, with no route out;
    - `lab-feed.csv` lists the C2, and `ground_truth.json` → `intel` holds the beacons and listed hosts;
    - the lab test ingests the C2 log (TI.5) and finds 172.30.66.20 → 172.30.66.66 (IP + name), and Stage 4e flags .66 as C2;
    - the CSV reader also takes a host/query column as a DNS name.
- [x] **TI.10 ML classifier for unknown domains** (Could · M)
  - An explainable model (e.g. gradient boosting on domain features: length, entropy, n-grams, TLD).
  - Trained on Tranco (benign) vs URLhaus / OpenPhish (malicious); evaluated on ISCX-URL2016.
  - Its results are always Inconclusive until something else confirms them.
  - **Done:**
    - `intel/classifier.py` is a pure-Python logistic regression over 15 domain features (length, entropy, digits, hyphens, depth with `co.uk`-style suffixes and `www.` handled, risky TLD, phishing words, brand outside its domain, punycode, free hosting…);
    - every score is explained as weight × feature;
    - `autopwnai intel train --benign tranco.zip --malicious … [--eval iscx.csv]`; benign service subdomains (mail./docs./api.…) are added so depth alone is not "bad";
    - the alert threshold is set for ≤1% false positives on unseen top sites;
    - **shipped model** (`intel/domain_model.json`): 40k Tranco vs 40k Phishing.Database (MIT) + OpenPhish; holdout F1 0.82, precision 0.85; threshold 0.817;
    - Stage 4e reports unlisted page/browser/DNS domains above the threshold as `domain-classifier` hints (low), and the `ml-hint` recipe keeps them **always Inconclusive**;
    - `intel_lookup` adds a `model_hint` for unlisted domains, and `autopwnai intel classify`;
    - 6 tests;
    - evaluation on ISCX-URL2016 is ready (`--eval`) once the dataset is downloaded.

**Optional research datasets** (for TI.5 / TI.10 evaluation): CTU-13 (botnet captures), CIC-IDS2017/2018, UNSW-NB15, ISCX-URL2016.

## Phase 5 — Orchestrator, service boundary & AI agent

- [x] **T5.1 Orchestrator** (Must · M · B6)
  - Runs the stages in order as jobs (in-process executor in solo mode), with status per stage.
  - Resumes from the last unfinished stage.
  - A failing adapter is retried with backoff and then marked `partial`; the results of other adapters are kept.
  - **Done:**
    - `pipeline/orchestrator.py` runs scope → discovery → enumeration → vulnscan → normalize → validate → risk → evidence through `run_stage`;
    - a FAILED stage stops the scan with its reason; a stage that finds nothing ends it cleanly; `stop_after` and cancellation are supported;
    - **resume** reloads every finished stage's output from the database and continues from the first unfinished stage;
    - a failing adapter is retried with backoff (2 s, 4 s, …) before being marked failed (stage PARTIAL); a missing adapter isn't retried;
    - 6 tests;
    - **on the cyber range the full pipeline (stages 1–8) confirms the planted issues with risk and evidence in one call.**

- [x] **T5.2 Service boundary** (Must · M)
  - The engine sits behind a command/event API, and the TUI uses only that API.
  - Solo mode runs an embedded local server, so the same code path runs everywhere.
  - **Done:** `autopwn/service`: `EngineService` owns the session (and replaces it on new / resume) and exposes 45 named commands with JSON arguments and JSON results; engine events go out as JSON. Approvals are events (`approval.request`, `approval.withdrawn`) answered by the `approval.answer` command; closing the session refuses any pending approval. The wire format is `{id, cmd, args}` → `{id, ok, result | error{type, message}}` plus `{event}`. Solo mode runs the service embedded (`LocalTransport`), but every message really crosses as JSON frames, the same frames a network transport carries. `EngineClient` is all the TUI holds: it turns results back into the value types the TUI renders (Finding, ReadyState, AgentResult, ExportMeta, MCPServerConfig) and re-raises ValueError and friends by type. The TUI moved onto it: one state snapshot per refresh; settings changes go through `update_settings` / `audit`; approval dialogs are driven by events and close themselves when an approval is withdrawn. `app.session` remains only as a test/debug handle on the embedded engine; a test checks the TUI never uses it and imports the engine only in its factory. 7 new tests; all 58 TUI tests pass unchanged.
- [x] **T5.3 Pipeline tools for the agent** (Must · M)
  - `start_scan`, `scan_status`, `list_assets`, `list_findings` (with filters), `propose_validation`, `run_validation`, `risk_summary`.
  - All of them go through the same permission and scope checks as a human click.
  - **Done:**
    - `pipeline/tools.py` adds `start_scan` (the orchestrator on in-scope targets; optional ports, scanners and stop_after), `scan_status`, `list_assets`, `retest_findings`;
    - `start_scan` is an active, scoped tool, so the scope gate and authorization apply;
    - in human-in-the-loop mode each Stage 6 check goes through the session's approval gate (`approve_validation`, audited);
    - scan findings join the session (`FindingsPipeline.adopt`), so `/findings` and reports include them;
    - classified in the visibility table; 5 tests, including the agent driving a scan from a plain-language request.
- [x] **T5.4 Network methodology** (Must · S)
  - A planner methodology + playbook that follows stages 1–9.
  - **Done:** the network playbook and the tool prompt start network, server and range work with `start_scan` (stages 1–8), then explain confirmed findings in risk order and reason about DETECTED/INCONCLUSIVE ones.
- [x] **T5.5 AI-assisted validation and narrative** (Should · M)
  - The agent proposes which detected findings to validate and how, then writes the executive summary.
  - **Done:** Three agent tools. `plan_validation` lists detected / inconclusive findings, highest risk first, each with only the safe checks that fit it, what each check sends, and whether the target is in scope; findings with no safe check are marked for a human. `validate_findings` runs the agent's plan `[{id, check, reason}]` through the same `check_one` path as Stage 6 (now factored out): a check that doesn't fit the finding, an out-of-scope target or a finding already validated is refused; parameters always come from the check itself, never from the model; the rules of engagement and the approval gate apply (in HITL the operator sees the agent's reason). Each finding records `proposed: {by: agent (model), reason}` and each run is audited. `write_executive_summary` stores the agent's narrative only if every CVE and IP address it names belongs to a confirmed finding (max 4,000 characters). JSON, Markdown and HTML reports print it under Executive Summary, labelled as written by the AI assistant (HTML-escaped). The system prompt now points the verify and report phases at these tools. 6 tests.
## Phase 6 — Team server (FastAPI)

- [x] **T6.1 API skeleton** (Must · M)
  - FastAPI, settings, health endpoint, OpenAPI, SQLAlchemy on PostgreSQL, Alembic.
  - **Done:** `autopwn/server/` contains the app factory (`create_app`), `ServerSettings` (env `AUTOPWN_SERVER_*`, signing key generated as `secret.key` with mode 600), and `/api/health` (DB and schema check), `/api/version`, `/api/docs` and `/api/openapi.json`. Alembic revision 0002 adds the server tables (users, lab_members, sessions, lockouts, approvals, events, alerts, llm_usage), verified on PostgreSQL 16. `autopwnai server status|run`; the `server` extra adds FastAPI, uvicorn, Celery, redis, argon2-cffi and PyJWT. 4 tests.
- [x] **T6.2 Workers** (Must · M)
  - Celery + Redis run the stage jobs. Only the workers run scanners.
  - **Done:** `server/jobs.py` + `server/worker.py`: `POST /api/labs/{lab}/scans` runs the policy check for the deepest requested stage (enumeration → port_scan, later → vuln_scan), stores the scan as queued with sanitised options, and dispatches it: a Celery task on the `scans` queue when Redis is set (`autopwnai server worker`; acks late, prefetch 1), otherwise a 2-thread pool in the API process. The worker re-checks everything that may have changed while the job was queued (lab open, time window, account active, still a member) and refuses with an audited `scan.refused`. It builds the stage context from the lab: the student's scope (lab ∩ slice), rate profile, evidence store and threat intel under the server directory. Validation goes through the approval inbox when the student's effective permission is "approval" (the lab rule already folded in); denied or unanswered means skipped. Validation off stops at normalize. Stage events go to the lab's live stream. Cancel works while queued or between steps. Also `GET /api/labs/{lab}/scans`, `GET /api/scans/{id}` and `/findings`; students see only their own. 6 tests, plus an end-to-end check: API → Redis → separate Celery worker process → completed.
- [x] **T6.3 Accounts** (Must · M)
  - **Supervisor:** username + password (argon2id).
  - **Student:** username + PIN (argon2id). At least 6 digits; weak PINs are refused (`123456`, repeats, sequences).
  - **Enrolment:** roster CSV import → one-time PINs, which must be changed at first login. The supervisor can reset a PIN.
  - **Done:** `server/security.py` hashes passwords and PINs with argon2id (64 MiB, t=3, p=4) and checks unknown users at the same cost. PIN rules: 6–12 ASCII digits, refusing repeated digits, sequences (wrapping too), short repeated patterns, fewer than 3 different digits and a common-PIN list; passwords need 12+ characters. `server/accounts.py` creates, looks up and checks users (with rehash on login), sets/changes PINs (old PIN required, the same PIN refused), resets to a one-time PIN, enables/disables users and imports a roster CSV with one-time PINs. CLI: `autopwnai server init | users | roster --file | reset-pin --username`. The API endpoints come with T6.6. 21 tests.
- [x] **T6.4 Labs** (Must · M)
  - Lab ID generation; per lab: scope + Rules of Engagement + time window + rate profile + asset criticality + exposure.
  - Membership (supervisor adds students); open/closed status.
  - A lab opens only with username + PIN of a member.
  - **Done:** `server/labs.py` generates readable lab IDs (`LAB-` plus 6 characters, with no 0/O/1/I/L/U). Each lab holds scope (in/out, criticality, exposure) and RoE (time windows with time zone, techniques, rate, validation approval), validated on create and on every update (updates merge). Membership: add/remove students with per-member data (permissions and scope slice come in T6.7). Open/closed. `authenticate(lab, username, PIN)` works only for an active student member of an open lab, gives one message for every credential failure and always pays the argon2 cost. The public lab summary shows only id, name and open. 8 tests.
- [x] **T6.5 Lockout & login rate limit** (Must · S)
  - 5 failed attempts → 15-minute lock, counted per user per lab, and a supervisor alert.
  - The login endpoint is rate-limited.
  - **Done:** `server/lockout.py` LoginGuard: 5 wrong attempts per username per lab within 15 minutes → a 15-minute lock and a `login.locked` supervisor alert with the address. It counts the username string, so locks reveal nothing about whether an account exists. A success clears the counter, the supervisor can unlock, and supervisor sign-in uses lab "". The per-IP RateLimiter uses a sliding minute, in Redis (shared by workers) or in process. `server/alerts.py` stores the alert inbox with listeners for live events. 5 tests.
- [x] **T6.6 Sessions & tokens** (Must · M)
  - Short-lived access token + refresh token, bound to the client session.
  - Logout, and an idle timeout of 15 minutes.
  - Every request is tagged with user, lab, session and IP.
  - **Done:** `server/sessions.py` issues a 10-minute HS256 access token naming user, session, lab and role, bound to the client instance id (`X-AutoPwn-Client`, a random id made at each client launch). The refresh token is opaque, stored as SHA-256 and rotated on every use; a replayed old one revokes the session. Idle timeout 15 minutes, session life 12 hours, logout, and ending all of a user's sessions on PIN reset, disable or removal from a lab. `deps.py` puts the Principal (user, lab, session, IP) on every request and blocks everything except the PIN change until a one-time PIN is changed; roles: supervisor, or staff (supervisor + read-only viewer). Endpoints: `GET /api/labs/public` (id, name, open only), `POST /api/auth/lab|supervisor|refresh|logout|pin`, `GET /api/me`, plus supervisor endpoints for users (create with one-time PIN, CSV roster, reset PIN, enable/disable), labs (CRUD, members, unlock), alerts and sessions. 7 HTTP tests.
- [x] **T6.7 Per-student permissions** (Must · M)
  - discovery · port scan · vuln scan · validation (off / needs approval / allowed) · report export · MCP · model choice · token budget.
  - The student's scope slice ⊆ the lab's scope.
  - **Done:** `server/permissions.py` defines `Permissions`: discovery, port_scan, vuln_scan, web, browser (on/off), validation (off/approval/allowed), report_export, mcp, models and token_budget, with strict validation. `effective()` caps a member by the lab's RoE (a forbidden technique is off for everyone, and validation needing approval wins over "allowed"). `check_slice()` keeps a student's scope slice inside the lab scope minus exclusions, and `student_scope()` = lab scope ∩ slice. API: `PUT /api/labs/{lab}/members/{user}/permissions | scope`; `/api/me` shows the student's effective permissions and scope. 4 tests.
- [x] **T6.8 Policy at dispatch** (Must · M)
  - Server-side check before every job or tool call: identity → permissions → time window → scope (`ScopeGuard` fed by lab scope ∩ student slice) → rate profile.
  - **Done:** `server/policy.py` `Policy.check(principal, lab, technique, targets, model)` runs identity (active; viewers run nothing; students only in the lab they opened, as members) → lab open → permission (effective, plus allowed models) → time window (names the window) → scope (lab ∩ slice through `ScopeGuard`, listing each rejected target) → rate profile; it also reports `needs_approval` for validation. The first failing step is named. 3 scope violations in 10 minutes raise one `scope.violations` alert. Tool → technique mapping from the agent's toolset categories (intel/core always allowed, unknown tools treated as vuln_scan, `mcp__*` as mcp). `POST /api/policy/check`. 5 tests.
- [x] **T6.9 Audit v2** (Must · M)
  - Actor (user / rule / model / system), lab, session, IP, action, result.
  - Hash-chained and stored centrally; exportable.
  - Repeated scope violations raise an alert.
  - **Done:** `server/audit.py` CentralAudit keeps one SHA-256 chain in `audit_events` (seq, time, actor, actor type user/rule/model/system, lab, session, IP, action, result, details). Appends are serialized by a process lock plus a PostgreSQL advisory lock: 200 concurrent appends from two "processes" on PostgreSQL 16 gave an intact chain. `verify()` finds edited or deleted rows; export is JSONL (verifiable offline with `verify_export`) or CSV. What is recorded: every state-changing request via middleware (method, route, status), sign-in outcomes (opened / denied / locked, with lab, session and IP), refresh replays, logout, PIN changes, policy refusals (actor type rule, with the step), alerts (system) and server start. Repeated scope violations raise an alert (T6.8). API: `GET /api/audit`, `/api/audit/verify`, `/api/audit/export?fmt=jsonl|csv`. 4 tests.
- [x] **T6.10 Live events** (Must · M)
  - Redis pub/sub → WebSocket.
  - Sequence numbers per lab, and resync from a given sequence number after a disconnect.
  - **Done:** `server/events.py` EventBus stores each event first with the next gap-free sequence number for its lab (serialized, with a PostgreSQL advisory lock per lab), then publishes it on Redis `autopwn:events:<lab>` or in process. `subscribe(lab, since)` subscribes first (waits for Redis to confirm), then yields the backlog after `since`, then live events, skipping duplicates and filling any gap from the table. WebSocket `/api/events`: the first message is `{token, client, lab_id, since}` (browsers cannot set headers); then hello with last_seq, then the events in order. Students get only their own lab; staff any lab or `_server`. `GET /api/events?lab_id&since` is the polling/resync form. Every audited action becomes an `activity` event and every alert an `alert` event, which is the supervisor's live monitor. Audit writes in the middleware run off the event loop. 5 tests (the Redis one passed against Redis 7).
- [x] **T6.11 Approval routing** (Must · S)
  - Requests needing approval go to the supervisor's inbox; the decision records who made it.
  - **Done:** `server/approvals.py` stores requests (validation / tool / scan / export) as pending in the lab's inbox, with what, why and details. A supervisor decides with a note; the record keeps who and when; a second decision is refused (409, naming who decided). Requests expire after 30 minutes. `wait()` lets workers block on a decision. Each request and decision is audited and published as `approval.requested` / `approval.decided` events. API: `POST /api/approvals` (student lab session), `GET /api/approvals` (students see only their own; staff by lab), `GET /api/approvals/{id}`, `POST /api/approvals/{id}/decide` (supervisor). 3 tests.
- [x] **T6.12 LLM gateway** (Must · M)
  - Provider keys live on the server only.
  - Per-student and per-lab token budgets; cost accounting.
  - **Done:** `server/llm.py` LlmGateway: models and provider keys are configured only on the server (`<server dir>/llm.json`, mode 600, or the server environment plus `AUTOPWN_SERVER_MODELS`); keys are never returned, logged or audited. `POST /api/llm/chat` (student lab session) runs the policy (lab open, window, model allowed for the student), then checks two budgets: the student's (`token_budget` permission, else the default of 200k) and the lab's total (`PUT /api/llm/budget/{lab}`, 0 = none). Tokens are reserved before the call (prompt estimate + max_tokens) and settled to real usage after, so concurrent calls cannot overspend (5 parallel calls against a 6k budget: 2 allowed, 3 refused). A failed call releases its reservation. Cost comes from the provider's reported cost, else catalog pricing. Each call is stored in `llm_usage` and audited with actor type model. Running out returns 429 and raises an `llm.budget` alert. `GET /api/llm/models` lists the models offered (filtered per student) with budget left; `GET /api/llm/usage` gives staff totals per lab, student and model. 5 tests.
- [x] **T6.13 Discovery & TLS** (Must · S)
  - The server announces itself over mDNS as `_autopwn._tcp`.
  - It generates its TLS certificate and shows the fingerprint.
  - **Done:** `server/tls.py`: on first start the server makes its own ECDSA P-256 certificate (5 years; SANs for the host name, `<host>.local`, localhost, 127.0.0.1 and its LAN addresses), with the key at mode 600 under `<server dir>/tls/`. It is renewed 30 days before expiry. An operator certificate (`AUTOPWN_SERVER_TLS_CERT` / `_TLS_KEY`) is used as is. `server run` prints the SHA-256 fingerprint (it matches `openssl x509 -fingerprint -sha256`). `server/mdns.py` is our own mDNS/DNS-SD (no zeroconf, LGPL): a DNS encoder and decoder (compression pointers, loop-safe) and an Announcer that answers PTR / SRV / TXT / A for `_autopwn._tcp.local` and the DNS-SD meta query, with known-answer suppression, legacy-unicast replies, two announcements at start and a TTL-0 goodbye on stop. TXT carries name, path, tls and the start of the fingerprint. `browse()` / `collect()` are for the client (T7.1). `server run` announces unless `AUTOPWN_SERVER_ANNOUNCE=0`. 6 tests (a live announce + browse on this machine passed); smoke-tested `server run` over HTTPS with the generated certificate and found it by mDNS.
- [x] **T6.14 Per-student isolation** (Must · L · 2026-12-05)
  - Nothing one student does is visible to, or can overwrite, another student's work in the same lab.
  - **Done:**
    - **a workspace folder per (lab, student):** `<server dir>/workspaces/<lab>/<user id>/` holds that student's run folders, own `autopwn.db` (the agent's scans, assets, findings, evidence index), evidence files, long-term memory, keys and `settings.json`. The engine session gets `run_root`, `database`, `evidence_root` and `scope_key` pinned (`session/engine.py`, `core/context.py`), so `AUTOPWN_RUN_ROOT` / `AUTOPWN_DATABASE_URL` cannot move it (the server image no longer sets `AUTOPWN_RUN_ROOT`);
    - **resume only by run id:** `Workspace.run_path()` takes the bare id of one of the student's own saved sessions (`contained_run`); paths, `..` and other students' runs are refused, and the client is never sent a server path;
    - **scope keys:** a server scan's results are stored under `owner_scope(lab, user id)` = `"<lab>/<user id>"`; `findings` is keyed by `(scope_key, id)` and `finding_sources` follows, so two students who find the same issue each keep their own; `evidence.scope_key` scopes the evidence rows;
    - **ownership by user id, not username:** `scans.owner_id`, `lab_findings.owner_id`, `approvals.requested_by_id`; every "is this yours?" check uses them;
    - **events per audience:** `events.audience` is `staff` (the default: activity, alerts), `user` (staff + one student, `events.user_id`) or `lab`; an event about a scan goes to the scan's owner; a student's stream skips the rest (`server/events.py` `visible()`);
    - **the public lab list no longer says who is a member** (`GET /api/labs/public` returns id and name; `username` is ignored), so the client lists every open lab and the PIN check decides;
    - a student's budget view shows only their own use; deleting a lab signs its members out and moves its workspaces to `<server dir>/archive/`;
    - migration **0004** (`db/migrations/versions/0004_isolation_and_profiles.py`) adds the columns, re-keys `findings` / `finding_sources` and back-fills the owner ids;
    - tests: `tests/server/test_isolation.py`, `tests/db/test_migration_0004.py`, `tests/session/test_run_root.py`.
- [x] **T6.15 Admin role and lab-scoped staff** (Must · M · 2026-12-05 · D4)
  - **Done:**
    - roles: `admin` (server-wide: every lab, every account) and staff **per lab** in the new `lab_staff` table: `owner` / `supervisor` (co-supervisor) / `viewer`. A supervisor or viewer account sees only the labs it is staff of; a viewer account stays a viewer whatever its row says;
    - `server/deps.py`: `admin`, `supervisor` (admin or supervisor), `staff`, and per lab `lab_reader` (any staff role), `lab_writer` (owner, supervisor, admin) and `lab_manager` (owner, admin: the staff list and deleting the lab);
    - the supervisor who creates a lab becomes its owner; a lab keeps at least one owner;
    - only an admin creates admin / supervisor / viewer accounts, resets passwords, enables or disables accounts and changes roles (`POST /api/users/{username}/reset-password | active | role`); a supervisor creates or imports students into one of their labs (`POST /api/users`, `POST /api/users/import?lab_id=`) and manages only their own students;
    - endpoints: `GET|POST /api/labs/{lab}/staff`, `DELETE /api/labs/{lab}/staff/{username}`, `DELETE /api/labs/{lab}`;
    - upgrade: migration 0004 makes the earliest supervisor the admin and each lab's creator its owner. New server: `autopwnai server init` (and so the installer) creates the admin first; later runs with `--username` add supervisors.
- [x] **T6.16 Profiles and history** (Should · M · 2026-12-05)
  - **Done:** `users` gains `email`, `student_number`, `group_name` and `preferences` (model, AI mode, UI; a student's preferences are the defaults of each new lab workspace, and what they chose in a lab wins). `server/routes/profile.py`: `GET|PATCH /api/me/profile`, `POST /api/me/password` (staff; students change their PIN with `POST /api/auth/pin`), `GET /api/me/history` (your own labs, scans, findings, saved agent sessions, AI use and exports across labs, never anyone else's). Staff set student number and group with `PATCH /api/users/{username}`; roster CSV: `username[,display name[,email[,student number[,group]]]]`.
## Phase 7 — Clients (TUI & CLI)

- [x] **T7.1 Server discovery** (Must · S)
  - Listen for mDNS for about 2 seconds; pick the server automatically when only one is found; manual address as a fallback.
  - **Done:** `client/connect.py` `discover()` listens for `_autopwn._tcp` for about 2 seconds with our own mDNS browser (T6.13) and returns name, address and the fingerprint prefix each server announces. The app picks a single server automatically and accepts a typed address as the fallback (T7.3). `autopwnai servers` lists what is on the LAN next to the pinned certificates and flags a server announcing a different certificate. The server package now imports lazily, so the client needs no FastAPI (checked with the server libraries blocked).
- [x] **T7.2 Certificate pinning** (Must · S)
  - Confirm the fingerprint the first time.
  - If it changes, refuse to connect and never send the PIN or password.
  - **Done:** `open_connection()` fetches the certificate with the bare TLS handshake before anything else. A new server: `confirm(fingerprint, address)` must accept it, then the certificate is pinned in `~/.config/autopwn/known_servers.json` (public certificates only, nothing secret). Declined: nothing is pinned or sent. A changed certificate raises `PinMismatch` without asking and before any username, PIN or password is sent (the test server received zero application bytes). Every later connection uses an SSL context that trusts exactly the pinned certificate (partial-chain, so a CA-issued leaf works too), so an impostor fails at the TLS layer as well. Accepting a reinstalled server is deliberate: `autopwnai forget-server <address>`. 5 tests on real TLS sockets.
- [x] **T7.3 Lab list + lab login** (Must · M)
  - List every active lab; labs the student isn't a member of are greyed out.
  - Username + PIN at every launch; nothing secret is stored on the client.
  - **Done:** `tui/team.py` `TeamLoginScreen`: server (the one found is chosen automatically, several are listed, an address can be typed) → first-time fingerprint confirmation (T7.2) → username → every open lab, the ones the student is not a member of greyed out and unselectable → PIN (masked) → a one-time PIN must be changed before the workspace opens. `GET /api/labs/public?username=` adds `member` per lab (an unknown username looks like a student in no lab; rate-limited per address). `client/api.py` `ApiClient`: random client id per launch, tokens in memory only, a 401 refreshes once (rotating) and retries, `Offline` on transport errors. Nothing secret touches the disk; the PIN is kept only until a one-time PIN is changed. A supervisor or viewer who signs in with the right password gets "use the web dashboard" (403, audited, no failure counted, no token); a wrong password gets the usual 401. 5 tests (API against the real server app; the screen end to end with Textual's pilot, pinned and new; a changed certificate stops at the server step).
  - **Changed 2026-12-05 (T6.14):** the server no longer says who is a member of which lab, so the client lists every open lab and a lab the student is not in fails like a wrong PIN.
- [x] **T7.4 Lab workspace** (Must · M)
  - Chat, scans and findings, all through the API; tied to one lab.
  - Offline → "actions paused". Idle → screen lock.
  - **Done:** The student's agent runs on the server: `server/workspace.py` keeps one engine session per (lab, student) behind the T5.2 service, reached at `wss://…/api/workspace` with the same JSON frames (requests multiplexed by id, events pushed). On the server the session is fenced in: the model only through the LLM gateway (`GatewayProvider`: server keys, budgets, audit, budget alert); scope = lab ∩ slice, fixed; every tool call passes a new registry `policy` hook → `Policy.check` (identity, lab open, permission, window, scope, so out-of-scope agent calls count toward the violation alert) and is audited as `tool.call`; every validation check passes a new session `validation_gate` (off → skipped, allowed, or a supervisor approval per check, also inside scans and retests); only student commands are accepted (no keys, no settings, no scope, no MCP servers, which would run programs on the server; `set_model` only among offered models; reports and chat exports need report_export and arrive as files, never server paths). Each request first checks that the sign-in is still alive (a WebSocket outlives tokens). The session survives disconnects, unanswered approval requests are re-sent on reattach, and the workspace is closed (saved) on server shutdown. Client: `client/remote.py` `RemoteTransport` (websockets, BSD; the pinned SSL context; refresh once on an expired token). Offline → `connection.lost`: the status bar shows OFFLINE, prompts are refused with the text kept, reconnects with back-off, `connection.restored` replays the conversation from the server. Idle 15 minutes or signed out by the server → `LockScreen`: socket closed, tokens dropped, PIN to reopen the same running session. Known limit: the agent's own tools run in the API server process (policy-checked, scoped, audited); pipeline scans still go to the workers. 6 tests: real uvicorn over TLS with the pinned certificate (refused port scan and out-of-scope lookup audited, budget used, fenced commands, export saved locally, reconnect keeps the session, supervisor ending the session signs the client out, supervisor validation approval and "off"), transport offline/restore/sign-out, and the TUI in team mode (chat, offline pause, idle lock, PIN unlock).
- [x] **T7.5 CLI** (Must · S)
  - `autopwn login` and `autopwn run --lab <ID>`.
  - Password and PIN are always prompted for, never passed as arguments.
  - **Done:** `autopwnai login` opens the app in team mode (the login screen; with `--server/--lab/--username` the terminal signs in first). `autopwnai run --lab <ID> "goal"` signs in from the terminal (server found or `--server`, fingerprint confirmed by typing yes the first time, lab chosen when not given, PIN through getpass, three tries, a one-time PIN replaced with a new one typed twice), runs the goal in the lab workspace, prints tool progress, notices and confirmed findings, answers HITL approvals on the terminal (off the reader thread), then closes the session and signs out. There is no `--pin` or `--password` (the parser refuses them); `--target/--authorize/--rate/--profile/--fallback/--operator` are refused with `--lab` (the lab sets them). Fingerprints are printed without Rich emoji parsing (`:CD:` was turning into 💿). Docs: USER_GUIDE "For students", ARCHITECTURE client table, CHANGELOG. 4 tests against the live TLS server.
- ~~**T7.6 Supervisor TUI views**~~ — dropped: supervisor screens are web only (D14). If a supervisor account signs in from the TUI, it is told to use the dashboard.
## Phase 8 — Dashboard (React) — Stage 9

- [x] **T8.1 App shell** (Must · M)
  - React + TypeScript (Vite), login, routing by role.
  - **Done:** `dashboard/`: React 19 + TypeScript + Vite 7 (MIT dependencies only), React Router 7, plain CSS in the TUI's palette. `npm run build` writes into `autopwn/server/web/` (committed and shipped as package data, so the server needs no Node); `npm run dev` proxies `/api` and its WebSockets to a local server. The API server serves the app for every non-API path (`server/web.py`, registered last) with strict headers: CSP `default-src 'self'` with no inline script or style, no framing, nosniff, no referrer; index is `no-store`; a page that says how to build it when the build is missing. Sign-in page: supervisor/viewer with password, or student with username → lab list (non-member labs disabled) → PIN, then a forced PIN change after a one-time PIN. Tokens in memory only (a reload signs out), a random client id per tab, one rotating refresh on 401, `onSignedOut` back to the login. Routing by role: staff → labs, findings, approvals, alerts, audit, users; students → their lab. `useLabEvents` follows `/api/events` from the last sequence number with back-off. Tests: 2 Python (routes, headers, assets, API precedence, traversal, missing build) and 5 Vitest.
- [x] **T8.2 Supervisor console** (Must · L)
  - Labs, students/roster, permissions, live sessions (pause / stop / view transcript), approval inbox, audit viewer, scope alerts.
  - **Done:** Pages: Labs (list, create with scope); a lab with tabs Live sessions, Members, Scans, Scope & rules (name, scope, exclusions, allowed techniques, rate profile, validation-needs-approval, testing windows per day and time zone, notes, open/close); Members (add from the student list, remove, unlock after a lockout, reset PIN shown once, per-student permissions: the seven switches, validation off/approval/allowed, token budget, models, plus the scope slice, saved with the effective result); Users (filter by role, add with a one-time PIN shown once, roster import from text or a CSV file with a downloadable PIN list, disable/enable, reset PIN); Approvals (waiting/approved/denied/expired, approve or deny with a note, polled every 5 s); Alerts (acknowledge, include acknowledged); Audit (filter by lab/actor/action, row detail with data and hashes, verify the chain, export JSONL/CSV). Live sessions: new server endpoints `GET /api/labs/{lab}/workspaces` (each member: sign-in sessions plus the workspace: online, running, paused, model, turns, findings, last seen, IP), `GET …/workspaces/{user}` (the agent transcript, without the system prompt; audited as workspace.view), `POST …/pause {paused}` (the student can read but not act: commands, tool calls and model calls are refused and a running turn is cancelled; the student gets a notice) and `POST …/stop` (agent stopped, workspace saved and closed, the student signed out of the lab). The lab page follows `/api/events` and refreshes on activity. Checked in Chrome against a seeded local server: sign-in, every page, approving with a note, chain verification, no console or CSP errors. Tests: 1 Python end to end over TLS (transcript, pause refuses and notifies, resume, stop signs out, 409 without a workspace) and 2 Vitest.
- [x] **T8.3 Findings views** (Must · M)
  - Statistics; filter/sort by severity, asset and status.
  - Finding detail with evidence and hashes; supervisor sign-off.
  - **Done:** New table `lab_findings` (migration 0003), one row per (lab, student, finding), so two students who find the same issue keep their own; filled by server scans (a lab sink beside the store, evidence included) and by the student's agent (synced at the end of every turn and on close). A re-detection updates the scanner's part, never the sign-off or remediation, and an unchanged one writes nothing. `finding_events` keeps the history (found, status changes, sign-off, remediation, retests). API: `GET /api/findings` (filters: lab, student, severity list, status, remediation, asset, text, signed off; sort by severity, CVSS, risk, asset, status, student, updated), `/stats` (by severity, status, remediation, sign-offs, top 10 assets, per student), `/{id}` (finding, evidence records with a live SHA-256 check, history), `/{id}/evidence/{sha256}` (the file, only while it still matches its hash; audited), `POST /{id}/signoff` (confirmed only, once; withdraw). Students see only their own findings in their lab. Dashboard: a Findings page (every lab or one) and a Findings tab per lab: statistics with severity bars and the most exposed assets (both click to filter), filters, sortable columns; a finding page with what/where, validation, proof, evidence files with hash and integrity state and download, fix and detection guidance, history, and supervisor sign-off with a note. Tests: 6 Python, 3 Vitest; checked in Chrome.
- [x] **T8.4 Remediation tracking** (Must · S)
  - Open → In progress → Fixed / Reopened, plus a Retest button.
  - **Done:** Open → In progress → Fixed, Fixed → Reopened, and back (`POST /api/findings/{id}/remediation`, other moves refused with the allowed ones listed; audited and in the history with the note). A new check that reproduces a fixed finding reopens it by itself. Retest button (`POST /api/findings/{id}/retest`, supervisor, needs a stored check): runs on the dispatcher (thread pool, or the Celery task `autopwn.retest`) with the student's scope and the lab's rules, the supervisor being the approval: still vulnerable → confirmed and reopened, fixed → unconfirmed and fixed, cannot confirm → unchanged; a closed lab or validation off for the student refuses it. The page updates live from the lab events. Remediation states have their own colours.
- [x] **T8.5 Reports & exports** (Must · S)
  - Technical / executive PDF and HTML.
  - Aggregates and CSV export with Pandas.
  - **Done:** Lab reports from the findings table with the existing templates: `GET /api/reports/labs/{lab}?style=technical|executive&fmt=html|pdf&owner=&signed_only=` (the whole lab or one student; signed-off findings only on request; PDF through WeasyPrint, 501 without it). Pandas (added to the server extra): `GET /api/reports/aggregates` (severity × status matrix, per student: findings, confirmed, critical/high confirmed, signed off, fixed, assets, mean and max CVSS; per asset: findings, distinct, students, worst, max CVSS; remediation counts; fix rate = fixed ÷ real issues) and `GET /api/reports/findings.csv` with the same filters as the list (cells that would run as a spreadsheet formula are neutralised). Every export is audited. Students: only their own findings, and only with the report-export permission (looking at the numbers needs none). Dashboard: a Reports tab per lab (whole lab or one student, signed-off only, technical/executive HTML/PDF, CSV, the aggregates) and a CSV button on every findings list that keeps its filters. Nothing leaves the server but the download (D16). Tests: 5 Python (PDF included), 1 Vitest; checked in Chrome.
- [x] **T8.6 Student view** (Must · S)
  - My labs, my scans, my findings.
  - **Done:** A student who signs in to a lab in the browser (username, lab, PIN) gets `/student`: My lab (their scope slice and exclusions, allowed techniques, validation rule, speed, testing windows, notes, AI budget used/left, models, and the labs they belong to), My scans (start one, inside their scope, policy-checked on the server; list; cancel their own), My findings (their own only, the same statistics, filters and detail page, without supervisor actions), My requests (every validation request and its answer: `GET /api/approvals?status=all`), My report (technical/executive HTML/PDF and CSV, if they may export). `/api/me` now also returns the lab, its rules and whether the window is open, and the budget. Docs: USER_GUIDE "For supervisors: the web dashboard" and the student web view, ARCHITECTURE dashboard table, CHANGELOG. Tests: 3 Python (what /api/me says, every list is theirs only, staff endpoints refused, requests with answers), 1 Vitest; checked in Chrome as a student.
- [x] **T8.7 Dashboard: profile, lab staff, accounts** (Should · M · 2026-12-05)
  - **Done:** a **Profile** page for every role (`pages/Profile.tsx`: details, preferences, password change for staff, and the cross-lab history from `/api/me/history`); a **Staff** tab per lab (`pages/lab/Staff.tsx`: owner, co-supervisors and viewers; the owner or an admin adds and removes them); the **Users** area split by role: an admin manages every account (create staff, reset passwords, disable, change role), a supervisor sees and manages only the students of their labs (email, student number, group); lab pages hide editing from viewers (lab-scoped editing). Login and routing know the admin role.
- [x] **T8.8 Admin Models page** (Should · M · 2026-12-06)
  - The server's AI models and provider keys from the browser, for the admin: no more editing `llm.json` and running `autopwn-server models` for every change.
  - **Done:** Admin-only endpoints (`deps.admin`; supervisors, viewers and students get 403): `GET /api/llm/config` (models with `api_base`, key name and whether it is set; key slots with `set`, source and a `…abcd` hint, never a value; default budgets; the provider catalog), `PUT`/`DELETE /api/llm/models/{provider/model}` (id checked: `provider/model`, known provider, safe characters; Azure and OpenAI-compatible need an API base; a new model gets its provider's key name and default API base), `PUT`/`DELETE /api/llm/keys/{NAME}`, `PUT /api/llm/defaults`, `POST /api/llm/test` (a 16-token prompt through the gateway's provider, no retries: ok and latency, or the provider's error with any key removed). They write the same `<server dir>/llm.json` as `autopwn-server models`: atomic (`mkstemp`, mode 600 from the start, `os.replace`), fields they don't manage kept, `AUTOPWN_SERVER_MODELS` models kept out of the file. `LlmGateway.config` reloads the file when its inode, size or mtime change, so every API process and every workspace's `offered_models` see a change at once, with no restart; a file that doesn't parse keeps the last good configuration. Audited by name only (`llm.model.set`, `llm.model.remove`, `llm.key.set`, `llm.key.remove`, `llm.defaults`, `llm.test`). Dashboard: **Models** in the menu for admins only (`navFor`, `admin: true` route guard): the models with key ✓/✗, API base, Test with its result and Remove; add a model (provider → suggested models or free text, key name, a password field for the key that is only sent, API base for Ollama / LM Studio / Azure / OpenAI-compatible); key slots with Set / Replace / Remove; the default student and lab budgets. Supervisors keep the per-student Models and Token budget fields. Tests: 14 Python (`tests/server/test_llm_admin.py`), 3 Vitest.
## Phase 9 — Deployment & setup

- [x] **T9.1 docker compose** (Must · M)
  - Services: api, worker, postgres, redis, web, **openvas** (Greenbone Community containers).
  - Optional profile: `lab`.
  - Documented minimum for the server: about 4 CPU / 8 GB RAM / 40 GB disk, mostly for OpenVAS and its feeds.
  - **Done:** `deploy/server/compose.yaml`, one project named `autopwn`:
    - `api` (`server run`, which also serves the dashboard) and `worker` (`server worker`) from one image, on the **host network**: the mDNS announcement reaches the LAN, the audit trail records real client addresses, and scans see the network as the server does;
    - `postgres` (16) and `broker` (Redis 7, password) publish on 127.0.0.1 only; the API applies the migrations, and the worker waits for the API to be healthy;
    - Greenbone's official compose file is **included unchanged** (downloaded, not shipped); the worker mounts its `gvmd_socket_vol` and signs in over GMP;
    - `compose.lab.yaml` adds the cyber range (`deploy/lab`, included) and puts Greenbone's scanner on its network. The server's Redis is named `broker` because the range has a `redis` machine and compose merges same-named services across files;
    - real minimum: the feeds take about 30 GB, so the documented disk is 60 GB.
- [x] **T9.2 Worker image** (Must · M)
  - Every scanner + Chromium + the NVD/KEV/EPSS data.
  - nmap with only the raw-socket capability, running as non-root.
  - **Done:** `deploy/server/Dockerfile` (`ghcr.io/ashrafmostafanmap/autopwn-server`): the `server` and `pdf` extras, Playwright's Chromium with its libraries, the Go scanners through AutoPwn's own verified installer, the nuclei templates through AutoPwn's updater (the build fails without them; `git` is there for its clone fallback), nmap with `cap_net_raw` only and `AUTOPWN_NMAP_PRIVILEGED=1`, user 10001. `/data` is a volume shared by api and worker (server directory, evidence, AutoPwn home). The NVD/KEV/EPSS data is fetched into that volume on first start and weekly (T9.5) rather than baked into the image. A `.dockerignore` keeps `.venv`, `node_modules` and `runs/` out of every build.
- [x] **T9.3 Server install** (Must · S)
  - `install.sh --server`: creates the supervisor account, generates TLS, prints the fingerprint.
  - **Done:** `install.sh --server` downloads the source (`--ref`) into `/opt/autopwn/src` and hands over to `deploy/server/install.sh`: checks the machine (CPU/RAM/disk), installs Docker if missing (asks; `--yes`), needs Compose 2.24+, writes `/opt/autopwn/server.env` (random passwords, mode 600, kept on updates), pulls the image or builds it, starts the project, waits for `/api/health`, creates the supervisor (prompted, or `--admin-user` + `AUTOPWN_SERVER_ADMIN_PASSWORD`), sets Greenbone's admin password, and prints the dashboard URL and the TLS fingerprint. It installs **`autopwn-server`**: status, up/down/restart/logs, fingerprint, init/users/roster/reset-pin, models (`llm.json`), lab on/off, update-feeds, backup/restore, update, compose, uninstall. Options: `--with-lab`, `--build`, `--name`, `--port`, `--dir`, `--no-auto-update`.
- [x] **T9.4 Client install** (Must · S)
  - `uv tool install autopwnai`. No scanners and no API keys on clients.
  - **Done:** `install.sh --client`: the app through uv without scanners, system packages or the setup wizard, then it points to `autopwnai login`. **Decided and done (D17, T9.8):** the client is the default mode of `install.sh`, and the engine's dependencies (LiteLLM, Playwright, MCP, SQLAlchemy/Alembic, jsonschema, Jinja2, cryptography, tenacity) moved into the `server` extra, so a client installs only rich, textual, httpx and websockets.
- [x] **T9.5 Scheduled updates** (Should · S)
  - nuclei templates, the NVD / KEV / EPSS feeds, and the Greenbone feed sync.
  - **Done:** `autopwn-server update-feeds` (nuclei templates in the worker and the API through AutoPwn's updater, `autopwnai data update` into the shared volume, Greenbone's feed images pulled and re-run), weekly through the systemd timer `autopwn-feeds` (randomized, persistent); the first run starts at install. `--no-auto-update` for servers without internet access.
- [x] **T9.6 Backup & restore** (Should · S)
  - PostgreSQL + the evidence store.
  - **Done:** `autopwn-server backup [dir]`: `pg_dump` (custom format) + the `/data` volume (signing key, TLS certificate, `llm.json`, evidence; not the re-downloadable CVE database) + the settings, in one mode-600 archive. `autopwn-server restore <file>` stops api and worker, recreates the database, restores both and starts them again.
- [~] **T9.7 CI** (Must · S)
  - A compose-based integration test job; build and publish images on release.
  - **Done:** `ci.yml` adds `client-install` (Ubuntu and macOS: `install.sh` in its default client mode; since D17 it checks the client is thin: websockets present, no server package installed or imported, server commands refuse with a clear message) and `server-compose` (ShellCheck on the installers, both compose models validated, the server image built, then api + PostgreSQL + Redis started from the compose file: health, supervisor, roster, status, fingerprint). `release.yml` publishes the `autopwn-server` image (the solo `autopwn-ai` image was dropped with D17); it also fixes the image name, which must be lowercase while the owner name isn't. Checked locally (YAML, ShellCheck, both compose models, the same steps on the test server); **open until the jobs have run green on GitHub.**
- [x] **T9.8 Team-only: remove the solo mode** (Must · M · D17)
  - The client only connects to the team server; no local engine, keys, scanners or MCP servers.
  - **Done:** CLI: `app/tui`, `setup`, `doctor`, `providers`, `connect`, `models`, `mcp-serve`, `export`, `--config` and the local one-shot `run` are gone; `run` needs `--lab`; `autopwnai` with no arguments opens the team login. Server/admin commands (`server`, `tools`, `data`, `intel`, `evidence`, `eval`) import lazily and, on a client-only install, say they run on the team server. TUI: only the team path; the setup wizard, provider and MCP dialogs, `/provider /mcp /setup /fallback`, the F3 operator roles and the embedded `EngineService` are removed; `/scope` is read-only; `/model` lists the models the lab offers (`offered_models`, answered by the workspace); with no model offered the app says "ask your supervisor to enable a model for this lab". Service: `LocalTransport` and the solo-only commands (provider keys, scope, rate, fallbacks, settings, MCP management) are removed; `service/types.py` holds standard-library copies of the result types, kept in step with the engine's by a test. Deleted: `setup/onboarding.py`, `llm/keycheck.py`, `mcp/server.py`, `tui/setup.py`, the root `Dockerfile` (solo image), `tools/preview.py`. Engine messages point students to their supervisor instead of `/provider`. Dependencies split (T9.4). `install.sh`: `--client` (default) or `--server`. Tests: the app tests run against an in-process lab workspace that answers like the server; new thin-client tests (no heavy import in a fresh interpreter with the server packages blocked, solo commands gone, login on no arguments).
- [x] **T9.9 nuclei: separate web and network runs, per-host rate, job-sized timeout** (Must · M · B1 · 2026-12-05)
  - Why: the first full scan on the test server ended with nuclei timed out after 900 s and no results: one run sent ~7,600 templates (HTTP + TCP) to every target, HTTP templates to non-HTTP ports (~50% errors), at a global 5 requests/s.
  - **Done** (`adapters/web.py`, `govern/rate.py`, `pipeline/stages/vulnscan.py`):
    - Stage 4 and the agent's template scan split the targets: URLs and web ports go to **`nuclei[web]`** (HTTP templates, tags `exposure,misconfig,kev`, low severity and up), every other `host:port` to **`nuclei[network]`** (`tcp,ssl,javascript` templates, tags `network,cve`); intrusive tags stay excluded;
    - **per-host rate:** `-rl` = the profile's per-host rps × min(hosts, 10), `-bs` = hosts worked in parallel, `-ss host-spray`, `-mhe 5`, `-retries 1`, `-timeout 5` per request;
    - **job-sized timeout:** `sized_timeout()` from hosts and requests per host, between 900 s and 7,200 s (stretched by the `quiet` profile); `AUTOPWN_TIMEOUTS` (or `[profiles.*.timeouts]`) still wins;
    - **progress:** `-stats -sj -si 60`; a run stopped by its timeout is `partial` and says how far it got (matches, % done, requests, errors);
    - ffuf uses the server's SecLists word list (`AUTOPWN_WORDLIST`); a matcher with nothing to match reports `skipped: <why>`;
    - **measured on the test server:** the network run finished in 351 s with 18 unique matches (before the deployment). After the deployment (T9.15) both `nuclei[web]` and `nuclei[network]` completed in two full scans of the cyber range; the time of each run was not measured separately (the whole Stage 4 took ≈32 min with OpenVAS).
- [x] **T9.10 Redelivered scans never run twice** (Must · S · B6 · 2026-12-05)
  - **Done:** Celery acknowledges late and Redis re-delivered unacknowledged tasks after 1 h, shorter than a full scan: `visibility_timeout` is now 12 h (`server/worker.py`). `run_job` claims the scan under a row lock (queued → running) and beats every 60 s; a task that arrives again for a running scan is left alone, a finished scan is never reopened, and a running scan whose worker stopped beating for 5 minutes is closed as failed "interrupted" (audited `scan.redelivered`). `save_scan` merges the row's data, so a heartbeat or a cancel request is not wiped by the next save. `tests/server/test_jobs_redelivery.py`.
- [x] **T9.11 One threat-intel database** (Should · S · 2026-12-05)
  - **Done:** server scans read the indicators where `autopwnai intel update` writes them (`data_dir()/intel.sqlite`, i.e. `AUTOPWN_HOME/data/` = `/data/home/data/` in the image), not the server directory; with none, Stage 4's threat-intel check reports `skipped: no intel database`. `autopwn-server update-feeds` now also runs `autopwnai intel update`.
- [x] **T9.12 Server image and tools: reproducible and shared** (Must · M · 2026-12-05)
  - **Done:**
    - base image `python:3.12-slim-trixie` (Debian 13: nmap 7.95 and its 2024 NSE scripts);
    - every Go scanner and the templates pinned by build args (nuclei v3.11.1, templates v10.5.4, httpx v1.13.0, subfinder v2.17.0, katana v1.9.0, dnsx v1.3.1, naabu v2.8.0, ffuf v2.3.0, gau v2.2.4) through `AUTOPWN_TOOL_VERSIONS`;
    - `AUTOPWN_TOOLS_FROM_PATH=1`: the image's scanners win over stale copies in the data volume (`autopwn-server up` / `build` delete those); in team mode a missing tool says "ask your administrator";
    - ffuf word list: SecLists `Web-Content/common.txt` (MIT, `deploy/server/wordlists/`);
    - compose: api and worker share one definition: Greenbone's GMP socket and `AUTOPWN_GMP_*` in **api too** (the agents' `start_scan` ran there until T9.14), named volumes for `~/nuclei-templates` and `~/.config/nuclei` shared by both (one `update-feeds` serves both), `shm_size: 1gb` for Chromium, optional `AUTOPWN_TIMEOUTS`; `AUTOPWN_RUN_ROOT` removed;
    - the installer creates the admin first (`autopwnai server init`).
- [x] **T9.13 Per-user scanner working directory** (Should · S · 2026-12-06)
  - Before: the scanners of every workspace and every worker job ran with the container's working directory `/data`, so whatever a scanner wrote to its working directory landed in one folder shared by every student.
  - **Done:** `recon/runner.py`: the context variable `WORKDIR`, set with `working_dir(path, cleanup=)`, is the default `cwd` of every allowlisted binary, and `TMPDIR`/`TMP`/`TEMP` point at its `tmp/` (`HOME` is left alone, so nuclei keeps its templates). A lab workspace runs each agent turn in `<server dir>/workspaces/<lab>/<user id>/work/` (`EngineSession(workdir=)`); the agent loop's parallel tool pool runs each call in a copy of the turn's context, so the folder follows it. Worker scans run in `<server dir>/work/scans/<scan id>/` and retests in `<server dir>/work/retests/<row>-<ns>/` (`jobs.scratch`), both removed when the job ends. `tests/recon/test_workdir.py`.
- [x] **T9.14 The agent's `start_scan` through the Celery worker** (Should · M · 2026-12-06)
  - Before: a pipeline scan started by a student's agent ran inside the API process; scans from the dashboard/API went to the worker.
  - **Done:** `pipeline/backend.py`: the agent's `start_scan`, `scan_status` and `list_assets` go through the session's `ScanBackend`: `LocalScanBackend` (the in-process Orchestrator; tests and eval) or, in a lab workspace, `ServerScans` (`server/workspace.py`). Agent and dashboard scans share one path, `jobs.request`: `Policy.check` for the deepest stage asked for, refusals audited `policy.denied`, then `jobs.submit(owner_id=…)` (the student's own scan, lab and scope) to the scan workers; `routes/scans.py` uses it too, and an accepted agent scan is audited `workspace.scan`. `start_scan` returns "queued"; the agent follows with `scan_status` (`wait` 0–300 s), which adopts the findings into the session when the scan finishes; `list_assets` reads the server store in the student's owner scope. Results live in the server store, not the workspace `autopwn.db`; `sync_findings` does not file findings adopted from a server scan again unless the agent changed them. The tool gate no longer classes `start_scan`, `scan_status` and `list_assets` as `vuln_scan`: `jobs.request` checks the permission per stage, so a student without `vuln_scan` can still `stop_after: enumeration`, as on the HTTP route. `AUTOPWN_TIMEOUTS` (and the lab's RoE timeouts) now apply to the agent's own tools in a workspace too (`RateGovernor.set_timeouts`). The agent's other tools (network_scan, template_scan, the browser, …) still run in the API process, in the student's `work/` folder. `tests/server/test_workspace_scans.py`.
  - **Not covered:** cancelling or pausing the agent's turn or workspace does not cancel a server scan it already queued (cancel it from the dashboard, `POST /api/scans/{id}/cancel`; there is no `cancel_scan` tool); the agent learns a scan finished only by polling `scan_status`.
- [x] **T9.15 Deploy the team-only version on the test server** (Must · S)
  - The test VM ran the previous version. Steps: snapshot the VM → rebuild the image (`autopwn-server build`) → `autopwn-server up` (the API applies migration 0004) → `autopwn-server update-feeds` → `tools/server_e2e.py` end to end → measure a full scan's `nuclei[web]` run.
  - **Done (2026-12-06): deployed and verified end to end.**
    - **Deployment:** snapshot `pre-team-only` before any change, then `sudo sh ~/deploy-team-only.sh </dev/null`. The first attempt hung: `autopwn-server backup`'s `docker compose exec -T` read the terminal and job control stopped it; fixed in `6f685d7` (every non-interactive exec reads `/dev/null`). Backup `/opt/autopwn/backups/autopwn-20261206-134430.tar.gz` (43 MB). `autopwn-server up`: new image, migration 0004 applied (schema 0004), the earliest supervisor account `supervisor` became admin. In the api container: `AUTOPWN_RUN_ROOT` unset, GMP socket present, nuclei from `/usr/local/bin`.
    - **`update-feeds`:** nuclei templates; NVD 419,898 CVEs, KEV 1,814, EPSS 419,895; threat intel created for the first time: 7 feeds, ≈19,000 indicators (cert_sha1 11,413 · cidr 6,375 · ip 632 · ja3 97 · url 299); tor-exits timed out this time; URLhaus/ThreatFox skipped (need `AUTOPWN_ABUSECH_KEY`); Greenbone feeds pulled (VT feed 202612040556 → 202612050546).
    - **After the VM boot** ospd-openvas failed to load its VTs until the feed containers had finished copying; restarting ospd-openvas fixed it (the known after-reboot issue, which AutoPwn reports).
    - **End-to-end check** (`tools/server_e2e.py` inside the api container against `https://127.0.0.1:8443`, with a dedicated test supervisor account). The script now also requires that the public lab list reveals no membership (`7c9564d`), and `--require-adapters nuclei` covers `nuclei[web]` and `nuclei[network]` (`0359911`).
      - API part: supervisor sign-in, lab, student with a one-time PIN then their own PIN, no membership revealed, out-of-scope scan refused 403 (step `scope`): all passed.
      - **Full scan #1** (5 cyber-range hosts, profile `balanced`): `partial`. OpenVAS refused ("safe_checks unset") and the Redis host .13 was never enumerated; `nuclei[web]` and `nuclei[network]` both completed (the first time on the server); 63 findings.
      - **Fixes from it (`0359911`):** (1) enumeration adds a second short nmap run on `EXTRA_SERVICE_PORTS` (2375, 2376, 2379, 5984, 6379, 9042, 9200, 10250, 11211, 27017): services often open without authentication whose ports are not in nmap's top 1000; (2) Greenbone's feed of 2026-12-06 no longer puts scanner preferences in "Full and fast" and gvmd 26 ignores them there, so OpenVAS now accepts the scan configuration's `safe_checks` when present, otherwise the scanner's own `safe_checks` parameter as gvmd reports it (it is 1/on); a refusal says which one was off.
      - **Full scan #2** (same targets, with those fixes copied into the running containers): **completed** through all 8 stages in 2,663 s (vulnscan ≈32 min, OpenVAS included). All six Stage-4 scanners completed (`nuclei[web]`, `nuclei[network]`, `nse`, `openvas`, `cve-matcher`, `threat-intel`); enumeration found 5 services including Redis 6379; 94 raw findings → 84 after Stage 5; 70 safe validation checks approved by the supervisor. Every ground-truth item was found: .10 git-config confirmed (+ CVE-2021-23017 from cve-matcher), .11 anonymous FTP confirmed (NSE + OpenVAS merged), .12 weak SSH algorithms confirmed (NSE + OpenVAS merged), .13 Redis without authentication confirmed critical (+ 4 Redis CVEs from nuclei), .14 MariaDB 10.3.23. 56 of the 84 are version-only CVE matches, kept inconclusive by design.
    - **Found in that result and fixed (`e6ae98a`, not yet re-measured on the server):** the same issue still appeared several times (Redis no-auth ×3, weak SSH ×2+, `.git` ×2) because nuclei results carried no port and the correlation keys included the URL path. Now nuclei results carry their port; correlation rules cover today's ids (nuclei `exposed-redis` and OpenVAS 105291; OpenVAS 150713 and nuclei `ssh-weak-*`/cbc/sha1); a correlated issue reported without a path joins the report that located it (different paths stay separate).
    - **Server image restructured (`c96dda6`):** third-party libraries first, then Chromium and the pinned scanners (from a 4-module `/bootstrap` of the installer), AutoPwn's code last, so a code change rebuilds in about a minute instead of over an hour. Being rebuilt on the VM.
    - Tests: 886 passed, 8 skipped; ruff clean.
  - **Done (third e2e, rebuilt image):** the user applied the rebuilt image (`sudo autopwn-server up`); scan S-5BD7BD4F completed all 8 stages in 2,563 s with all six Stage-4 scanners; the same issue now merges across scanners: Redis without a password, weak SSH algorithms and the exposed `.git` are each one confirmed finding from 2–3 scanners; 84 → 75 findings. OpenVAS did not report the FTP host's issues this run (run-to-run variation; NSE still confirms anonymous FTP).
  - **VM disk cleaned (6 Dec):** Docker build cache and unused images pruned (≈27 GB), `fstrim`, the snapshot layers merged live into one disk (172 GB → 67 GB, no VM snapshots left), and the host's old snapper snapshots from 4–5 Dec deleted by the user.
- [ ] **T9.16 First team release** (Must · S)
  - Decide the license and the version (`0.1.0` in the package, `2.0.0` in the dashboard), retake the README screenshots for the team-only app, push `feat/team-only` (GitHub `main` was last pushed 2026-11-23), tag a release so `release.yml` publishes the `autopwn-server` image.

## Phase 10 — Evaluation & demo

- [ ] **T10.1 Cyber range v1** (Must · M · B7)
  - An isolated lab network with ground truth for each machine.
- [ ] **T10.2 Stage metrics** (Must · M)
  - Host discovery recall, port/service accuracy, detection rate, false positives, dedup ratio, validation accuracy, time per stage.
- [ ] **T10.3 Boundary tests** (Must · S)
  - One automated test per doctor rule (B1–B7).
- [ ] **T10.4 Demo & guides** (Must · M)
  - The demo scenario for the doctor.
  - Supervisor guide, student guide, updated user guide.

## Backlog (later)

- Knowledge pack: WSTG / CWE / ATT&CK identifiers, regenerated from the official sources with attribution.
- Skill packs (`SKILL.md` folders).
- Notifications: webhook / Telegram / email.
- `ask_operator` browser handoff (CAPTCHA / 2FA / SSO).
- Side questions.
- Session cost budget with automatic wrap-up.
- Orchestrator + sub-agents.
- Scheduled retests.

---

## Traceability

**Doctor's 9 priority algorithms → tasks**

| # | Algorithm | Tasks |
|---|---|---|
| 1 | CIDR and IP range validation | T1.1, T3.1 |
| 2 | Host discovery | T3.2 |
| 3 | TCP port scanning | T3.3 |
| 4 | Service fingerprinting | T3.3 |
| 5 | Signature-based detection | T3.4, T3.5, T3.6 |
| 6 | Hash-based deduplication | T4.1 |
| 7 | Rule-based validation | T4.2 |
| 8 | CVSS + weighted risk scoring | T4.3 |
| 9 | SHA-256 hashing | T4.4, T6.9 |

**Doctor's boundary rules → tasks**

| Rule | Tasks |
|---|---|
| Reject targets outside the approved scope | T1.1, T3.1, T6.8 |
| B1 Configurable timeouts and rate limits | T1.2, T1.3, T9.9, T9.14 |
| B2 Separate scanner adapters | T2.4 |
| B3 Normalize before presenting | T4.1 |
| B4 Detected ≠ validated | T2.2, T4.2, T4.6 |
| B5 Evidence + traceable source for every finding | T4.4, T4.1 |
| B6 Scanner failure loses no results | T2.3, T5.1, T9.10 |
| B7 Isolated cyber range for testing | T3.8, T10.1 |

**Doctor's shared components → tasks**

| Component | Tasks |
|---|---|
| Backend API | T6.1 |
| Orchestration engine | T5.1, T9.14 |
| Task queue | T6.2, T9.10, T9.14 |
| Central database | T2.5, T6.1 |
| Evidence storage | T4.4 |
| Authentication + RBAC | T6.3–T6.7, T6.14, T6.15 |
| Audit logging | T6.9 |

**Doctor's threat-intelligence request → tasks**

| Need | Tasks |
|---|---|
| Dataset of suspicious IPs and domains | TI.1, TI.2, TI.8 |
| Matching against the lab's assets and web content | TI.3, TI.4 |
| Suspicious communications | TI.5, TI.9 |
| The agent uses the data | TI.6 |
| Visible to the supervisor | TI.7 |
| Unknown suspicious domains (research) | TI.10 |
