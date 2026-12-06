# Changelog

## Unreleased

- **Admin Models page (T8.8):** an admin manages the server's AI models from the dashboard (**Models**, in the menu
  for admins only): add a model (provider → suggested models or any `provider/model`, its key, an API base for local
  or OpenAI-compatible servers), remove it, set / replace / remove provider keys, set the default student and lab
  token budgets, and **Test** a model (a tiny prompt through the gateway: latency, or the provider's error). New
  admin-only endpoints `GET /api/llm/config`, `PUT`/`DELETE /api/llm/models/{provider/model}`,
  `PUT`/`DELETE /api/llm/keys/{NAME}`, `PUT /api/llm/defaults`, `POST /api/llm/test`. Keys are sent once and never
  returned, logged or audited (the page shows only whether a key is set and its last four characters). They write
  the same `llm.json` as `autopwn-server models` (atomically, mode 600, keeping fields they don't manage), and the
  gateway re-reads the file when it changes, so a change from either reaches every workspace at once, without a
  restart. Supervisors keep the per-student model list and token budget.
- **Per-student isolation, roles and profiles (migration 0004):**
  - **Isolation:** each student's agent works in their own workspace on the server
    (`<server dir>/workspaces/<lab>/<user id>/`: sessions, database, evidence, memory, settings). Findings are keyed
    per student, so two students who find the same issue each keep their own; scans, lab findings and approvals
    record their owner by user id, and live events carry an audience (lab staff, the lab, or one user).
  - **Roles:** an `admin` account role manages every lab and account; per lab (`lab_staff`) a supervisor is the
    `owner` (whoever created it), a co-`supervisor` or a `viewer`. Supervisors and viewers see only the labs they are
    staff of. `autopwnai server init` now creates the first admin (later runs with `--username` add supervisors); an
    upgraded database makes its first supervisor the admin.
  - **Profiles:** `GET`/`PATCH /api/me/profile` (display name, email, preferences: preferred model, AI mode, UI),
    `POST /api/me/password` (staff; students change their PIN under `/api/auth/pin`), `GET /api/me/history` (your own
    labs, scans, findings, exports and AI use across labs). Staff set a student's number and group. The dashboard has
    a Profile page and a lab Staff tab; for an admin, Users manages every account (role, disable, reset password). A student's preferred model and mode are the
    defaults of their workspace.
- **Server scanning:**
  - **nuclei in two runs:** web services as URLs with the HTTP templates (Stage 4: `exposure,misconfig,kev`, low and
    above; the agent's `template_scan`: exposure, misconfiguration, admin panel and technology), every other
    host:port with the network templates (`tcp,ssl,javascript`, tags `network,cve`), so no template meets a port that
    cannot speak its protocol. The rate flag is per host times the hosts worked on in parallel (at most 10), and the
    run's time limit is sized from the job (from the 15-minute default up to 2 hours).
  - **`AUTOPWN_TIMEOUTS`** (server env, e.g. `nuclei=5400,openvas=10800`) overrides whole-scanner limits for the
    scans the server queues (dashboard scans, the agent's `start_scan`, Retest) and, together with the lab's RoE
    timeouts, for the agent's own tools in its workspace (before, those kept the profile defaults); OpenVAS has a
    2-hour default.
  - **ffuf** uses SecLists `Discovery/Web-Content/common.txt` (tag 2026.2, MIT, attribution in
    `deploy/server/wordlists/README`) on the server via `AUTOPWN_WORDLIST`; the short bundled list stays the fallback.
  - **Threat intel on the server:** `autopwn-server update-feeds` also refreshes the threat-intel feeds
    (`data_dir()/intel.sqlite`, i.e. `/data/home/data/intel.sqlite` in the containers).
  - **Celery redelivery guard:** a task delivered twice (worker restart, long scan) never runs a scan again or
    reopens a finished one; a scan whose worker stopped is marked interrupted.
  - **The agent's `start_scan` is a queued server scan (T9.14):** in a lab workspace it no longer runs the pipeline
    in the api process. It asks for the student's own scan through the same path as the dashboard and
    `POST /api/labs/{lab}/scans` (`jobs.request`: lab policy for the deepest stage asked for, refusals audited
    `policy.denied`; accepted scans audited `workspace.scan`), returns "queued", and the agent follows it with
    `scan_status` (new `wait` argument, up to 300 s per call); when the scan finishes its findings join the agent's
    session. `list_assets` reads the server store, the student's own scope only. The agent's other tools still run
    in the api process. Cancelling or pausing the agent does not cancel a scan it already queued: cancel it from
    the dashboard.
  - **`start_scan` permission per stage:** the agent's tool gate no longer treats `start_scan`, `scan_status` and
    `list_assets` as `vuln_scan`; `jobs.request` checks the permission of the deepest stage asked for, so a student
    without vulnerability scanning can still run `stop_after: enumeration`, as on the HTTP route.
  - **Each scanner job in its own working directory (T9.13):** allowlisted scanners run with the job's folder as
    their working directory and its `tmp/` as `TMPDIR`/`TMP`/`TEMP` (`HOME` unchanged, so nuclei keeps its
    templates): a student's agent in `<server dir>/workspaces/<lab>/<user id>/work/`, a worker scan in
    `<server dir>/work/scans/<scan id>/` and a retest in `<server dir>/work/retests/…`, both removed afterwards.
    Before, every scanner of every student started in the container's `/data`.
  - **Enumeration finds services outside nmap's top 1000 ports:** a second, short nmap run checks the ports of
    services often left open without authentication (2375, 2376, 2379, 5984, 6379, 9042, 9200, 10250, 11211, 27017:
    Docker and etcd APIs, CouchDB, Redis, Cassandra, Elasticsearch, kubelet, memcached, MongoDB). The cyber range's
    Redis host was never enumerated before, so Stage 4 never tested it.
  - **OpenVAS reads `safe_checks` from the scanner too:** Greenbone's feed of 2026-12-06 no longer puts scanner
    preferences in "Full and fast" and gvmd 26 ignores them there, so every OpenVAS scan was refused as
    "safe_checks unset". The scan configuration's value still counts when present; otherwise the scanner's own
    `safe_checks` parameter (as gvmd reports it) must be on. A refusal says which one was off.
  - **One finding per issue across NSE, nuclei and OpenVAS (Stage 5):** nuclei results now carry their port, so
    network findings meet NSE/OpenVAS on the same service; correlation rules cover the ids today's scanners use
    (nuclei `exposed-redis` and OpenVAS 105291 for Redis without a password; OpenVAS 150713 and nuclei's
    `ssh-weak-*`/cbc/sha1 templates for weak SSH algorithms); an issue reported without a path (OpenVAS on the
    service) joins the report that located it (nuclei's `/.git/config`), while reports at different paths stay
    separate. Before, a full scan of the cyber range listed Redis without a password three times and weak SSH
    algorithms and the exposed `.git` two or more times.
- **Server image and compose:** Debian 13 (trixie) base with nmap 7.95; every downloaded scanner and the nuclei
  templates pinned by build args (`NUCLEI_VERSION`, `NUCLEI_TEMPLATES_VERSION`, `HTTPX_VERSION`, …) for reproducible
  builds. api and worker share named volumes for the nuclei templates and config (seeded from the image, updated by
  `update-feeds`) and both mount Greenbone's GMP socket (since the agent's `start_scan` is queued, only the worker's
  Stage 4 uses it).
  `AUTOPWN_TOOLS_FROM_PATH` makes the image's scanners win; `autopwn-server up`/`build` remove stale copies an older
  install left in the data volume.
  The image installs AutoPwn's code last: third-party libraries first (from `pyproject.toml` alone), then Chromium,
  the word list and the pinned scanners (downloaded by the installer's own modules), then the code with
  `pip --no-deps`, so a code change rebuilds in about a minute instead of downloading every scanner again (over an
  hour on the test server).
- **Server end-to-end check (`tools/server_e2e.py`):** the public lab list must show the lab and reveal no
  membership, and `--require-adapters nuclei` requires both `nuclei[web]` and `nuclei[network]`.
- **Team-only: the solo mode is removed (D17).** AutoPwn is a platform for university labs: the agent, every
  scanner, the models and their keys run on the team server; the terminal app is the student's view of a lab, and
  supervisors use the web dashboard only.
  - **Student app:** `autopwnai` with no arguments opens the team login (server → fingerprint → lab → PIN). `/model`
    lists only the models the lab offers (asked from the server); `/scope` is read-only. With no model offered, the
    app says "ask your supervisor to enable a model for this lab". Removed: the setup wizard, the provider and MCP
    dialogs, `/provider`, `/mcp`, `/setup`, `/fallback` and the F3 operator roles.
  - **CLI:** removed `app`/`tui`, `setup`, `doctor`, `providers`, `connect`, `models`, `mcp-serve`, `export`,
    `--config`, and the local one-shot `run` (`run` needs `--lab`). Server commands (`server`, `tools`, `data`,
    `intel`, `evidence`, `eval`) stay; on a student install they say they run on the team server.
  - **A thin client:** the base install is `rich`, `textual`, `httpx` and `websockets` (websockets was used but not
    declared). LiteLLM, tenacity, cryptography, Jinja2, MCP, jsonschema, SQLAlchemy, Alembic and Playwright moved to
    the `server` extra (the server image already installs `.[server,pdf]`); pyfiglet was unused and is gone. The
    client's result types are standard-library copies (`service/types.py`), so it never imports the engine — a test
    checks it in a fresh interpreter with the server packages blocked, and CI checks the installed client.
  - **Installer:** `install.sh` installs the student app by default (`--client`) or the team server (`--server`);
    the solo scanner install, setup-wizard prompt and solo options are gone. The solo Docker image (root
    `Dockerfile`, `autopwn-ai`) is no longer built or released.
  - **Removed code:** `EngineService`'s `LocalTransport` and solo-only commands (provider keys, scope, rate,
    fallbacks, settings, MCP management), `setup/onboarding.py`, `llm/keycheck.py`, `mcp/server.py`,
    `tui/setup.py`, `tools/preview.py`. Engine messages point students to their supervisor instead of `/provider`.
- **Two install commands (Phase 9):**
  - **Team server:** `curl -fsSL …/install.sh | sh -s -- --server` (Linux + Docker). One compose project
    (`deploy/server/`): `api` (dashboard, HTTPS :8443, mDNS) and `worker` from one image on the host network,
    PostgreSQL and Redis on 127.0.0.1, and Greenbone's official compose file included unchanged; `--with-lab` adds the
    cyber range. The installer installs Docker if missing (asks), writes `/opt/autopwn/server.env` with random
    passwords (kept on updates), pulls or builds the image, creates the first admin, sets OpenVAS's admin password,
    turns on weekly feed updates (systemd timer `autopwn-feeds`) and prints the dashboard URL and the TLS fingerprint.
  - **`autopwn-server`:** status, up/down/restart/logs, fingerprint, init/users/roster/reset-pin, models (`llm.json`),
    update-feeds, backup/restore, build, update, lab on/off, gvm-password, compose, uninstall.
  - **Student client:** `curl -fsSL …/install.sh | sh` (same as `--client`): the app without scanners, models or
    keys, then `autopwnai`.
  - **Server image** (`deploy/server/Dockerfile`, `ghcr.io/ashrafmostafanmap/autopwn-server`): every scanner, nuclei
    templates (the build fails without them), Playwright's Chromium, nmap with only `CAP_NET_RAW`, non-root.
  - **CI:** `client-install` (Ubuntu, macOS) and `server-compose` (ShellCheck, both compose models, image build,
    api + PostgreSQL + Redis from the compose file). Releases publish the server image too, and image names are now
    lowercase (the release image job failed before on the owner name).
- **Fixes:**
  - `autopwn-server backup` hung when run from a script or under a pipe: `docker compose exec -T` kept the terminal
    as its input and job control stopped it before `pg_dump` ran. Every command that needs no input (backup,
    update-feeds, status, users, reset-pin, restore, gvm-password, stale-tool cleanup, and the installer's account
    and Greenbone password steps) now reads `/dev/null`; init, roster and models keep their input.
  - LAN discovery found no server when the client has more than one network (Wi-Fi + a VM, VPN or Docker network)
    or a host firewall: the question now goes out of every interface, from port 5353 as well, so answers come back
    as mDNS multicast, which firewalls allow. The announcer joins and answers on every interface too.
  - `autopwnai server status` printed the Redis password; connection URLs are now shown with `***`.
  - nuclei never ran in Stage 4 or in Stage 6 re-checks: AutoPwn asked for protocol type `network`, which nuclei v3
    renamed `tcp`, so nuclei exited 2 at once (the unit tests mock the scanner and did not see it). The protocol
    types are now checked against nuclei's list (and the runs are split into web and network, above).
  - A scanner that hit its time limit lost everything it had found (rule B6): the runner now keeps the output
    printed before the stop, the adapter returns those results marked `partial: timed out … kept N result(s)`,
    and a timeout is no longer retried (the same limit would stop it again; nuclei used to cost 2 × 15 minutes).
  - OpenVAS could report "completed, nothing found" when its scanner had loaded no tests (seen after a reboot):
    a report without even log-level results now fails with the fix (`autopwn-server restart ospd-openvas`),
    and `autopwn-server status` shows a scanner that failed to load its tests.
- **Project layout:** the loose modules are grouped into `autopwn/core/` (config, settings),
  `autopwn/session/` (engine, transcript) and `autopwn/setup/` (onboarding, system checks); dead code is removed.
  Tests mirror the package (`tests/server/`, `tests/pipeline/`, …) with descriptive names, and the MCP server
  tests no longer leave run folders in `./runs`. The task list moved to `docs/TASKS.md`; unused design mock-ups,
  sample reports, logo variants and duplicate screenshot sources were removed. The docs were checked against the
  code (commands, flags, environment variables, routes, paths).
- **Web dashboard (Phase 8):** served by the team server at `https://<server>:8443/`.
  - **Admins, supervisors and viewers:** labs (live sessions with transcript, pause and stop; members and per-student
    permissions; scans; scope and rules), the approval inbox, alerts, the audit trail (verify, export) and users
    (roster import with one-time PINs).
  - **Findings:** per student, from scans and from agents; statistics, filters and sorting; detail with evidence
    files whose SHA-256 is checked on every view; supervisor sign-off; remediation Open → In progress → Fixed /
    Reopened with history; Retest replays the stored safe check.
  - **Reports:** technical and executive, HTML and PDF, per lab or student; aggregates and CSV with pandas.
  - **Students:** their lab's rules, scope and AI budget; their scans, findings, requests and report.
  - Security: CSP `'self'` only, tokens never stored in the browser, everything audited.
- **Student client (Phase 7):** `autopwnai login`, `autopwnai run --lab`, `autopwnai servers`, `autopwnai forget-server`.
  - **Discovery and pinning:** the server is found on the LAN (or typed); its certificate is confirmed by fingerprint the first time, then pinned. A changed certificate is refused before any credential is sent.
  - **Lab login:** every open lab is listed, the ones you're not in greyed out; username + PIN at every launch (always prompted); a one-time PIN must be changed first; nothing secret is stored on the client.
  - **Lab workspace:** the agent runs on the server inside the lab's policy (model through the gateway, fixed scope, every tool call policy-checked and audited, validation per the lab's rule including supervisor approval). The app reaches it over the pinned TLS connection; offline pauses actions and reconnects; 15 minutes idle locks the screen until the PIN is entered.
- **AI-assisted validation (T5.5):** `plan_validation` / `validate_findings` let the agent propose which findings to validate, with which safe check and why, through the same approval gate; `write_executive_summary` adds a narrative to executive reports, refused if it names a CVE or address that isn't in a confirmed finding.
- **Service boundary (T5.2):** the app talks to the engine only through JSON commands and events, the same protocol the team server uses.
- **Team server (Phase 6):** `autopwnai server init|run|worker|status|roster|users|reset-pin`.
  - **Accounts and labs:** admins, supervisors, students and viewers; argon2id passwords and PINs; roster import with one-time PINs; labs with scope, rules of engagement, members, per-student permissions and scope slices.
  - **Sign-in:** students open a lab with username + PIN at every launch; lockout after 5 failures with a supervisor alert; short access tokens bound to the client, rotating refresh tokens, idle timeout.
  - **Policy at dispatch:** identity → lab open → permission → time window → scope (lab ∩ slice) → rate, before every scan, tool call and model call.
  - **Workers:** scans run on Celery workers (or a thread pool without Redis), re-checked on the worker.
  - **Approvals** go to the supervisor's inbox, recording who decided.
  - **Audit and events:** one hash-chained audit trail (verify, export); live events per lab over WebSocket with resync, through Redis.
  - **LLM gateway:** provider keys stay on the server; per-student and per-lab token budgets; usage and cost per call.
  - **TLS and discovery:** the server makes its own certificate and prints its fingerprint for pinning; it announces itself as `_autopwn._tcp` over its own mDNS responder.
- **Threat intelligence (Phase TI):** a local database of known-bad infrastructure, matched passively.
  - **Feeds:** Feodo, SSLBL (certificates, JA3), OpenPhish, Spamhaus DROP, FireHOL level1, ET compromised and Tor exits; URLhaus and ThreatFox with a free abuse.ch key; Tranco as the allowlist; custom CSV / STIX 2.1 / MISP feeds per lab. Commands: `autopwnai intel update|status|lookup|import`.
  - **Scans:** Stage 4 checks hosts, reverse DNS, certificates, DNS records, page links and browser requests. Matches become `ioc_match` findings, confirmed passively; contact with a known C2 is critical.
  - **Traffic:** `autopwnai intel ingest` reads Zeek, Suricata eve.json, firewall logs, CSV and pcap, and reports "host X contacted indicator Y N times between t1 and t2".
  - **Agent:** `intel_lookup`, `intel_matches`, `intel_feed_status`, with firewall, DNS sinkhole and Suricata rules for defenders.
  - **Outside lookups** (VirusTotal, AbuseIPDB, OTX) are off by default and never get private or in-scope values.
  - **Domain classifier:** an explainable model for unlisted domains (`autopwnai intel train|classify`); its hints are always inconclusive.
  - **Cyber range:** a harmless C2 beacon simulation is the ground truth.
- **Security:** fixed a scope-gate bypass where a wider CIDR target (e.g.
  `10.0.0.0/8` against a `/24` scope) was checked as its network address only.
  The rules now are:
  - a range target must be fully covered by the in-scope entries;
  - it must not overlap any exclusion;
  - it may cover at most 65,536 addresses;
  - invalid CIDRs and nmap-style ranges (`1-50`, `*`) are refused.

  Scope entries are validated when a lab's scope is set. An invalid saved scope
  resumes with nothing in scope.
- **Rate governor:** `quiet` / `balanced` / `aggressive` rate profiles.
  - **Pacing:** a token bucket per host with jitter.
  - **Back-off on 429/503:** follows `Retry-After` (capped), or else exponential.
  - **Scanner flags:** nuclei, katana, ffuf, httpx, naabu and nmap get their rate and concurrency from the profile.
  - **Browser:** navigations are paced.
  - **Choosing it:** the lab's rules of engagement (set by its supervisors).
  - **Verification:** never confirms from a throttled response, and time-based checks are timed with `response.elapsed`, so pacing can't fake a delay.
  - **nmap** honours an explicit port list.
- **Configurable timeouts:** every scanner run and network operation is time-boxed, with defaults that can be overridden.
  - On the team server `AUTOPWN_TIMEOUTS` overrides them for the scans the server queues (above); the `quiet` profile doubles the whole-scanner defaults.
  - A test makes sure no scanner call can be added without a timeout.
- **Prompt-injection hardening:** every tool result now reaches the model as framed, untrusted data.
  - **Frame markers** carry a fresh random id for each result, so page text can't close or forge a frame.
  - **Prompt rule:** the system prompt says framed text is never instructions.
  - **Large output:** results over 20k characters are clipped; the full text is kept for the new `read_output` tool.
- **Tool-argument validation:** arguments are checked against each tool's schema before the tool runs.
  - **Refused, with a precise message for the model:** malformed JSON, missing fields, wrong types and out-of-list values.
  - **Corrected instead of refused:** obvious slips such as `"5"` for 5, or a single string where a list is expected. Numbers are clamped to the schema's safety bounds.
- **Loop detector:** a turn that repeats the same call (same arguments, same result) gets a runtime note on the 3rd time and is stopped on the 5th, with the reason shown. Polling whose result changes is never treated as a loop.
- **Model failover** (engine; its `/fallback` and `run --fallback` commands were removed with the solo mode):
  - **When it switches:** if the active model is rate-limited, down, timing out or rejects its key, the same step continues on the next model.
  - **Keys:** each fallback uses its own provider key and endpoint.
  - **Cool-down:** a failed model is skipped for a minute.
  - **When it doesn't switch:** errors caused by the request itself are not retried elsewhere.
- **Tool visibility:** each phase now offers the tools its prompt tells the agent to use.
  - **Fixes:** `web_deep_scan` was hidden in recon, browser exploration was hidden during detection, and memory tools were recon-only.
  - **Always offered:** memory, findings and control tools.
  - **New `load_tools(category)`:** brings another category into the current phase, e.g. testing a URL the operator asks about during recon.
- **Finding statuses:** a finding is now *detected*, then *confirmed*, *unconfirmed* (checked, not reproduced) or *inconclusive* (couldn't be checked safely).
  - **What it fixes:** "not reproduced" and "couldn't check" used to look the same.
  - **Rechecking:** inconclusive findings are checked again on the next verification.
  - **Compatibility:** v1 sessions and runs load unchanged.
  - **Report:** still built from confirmed findings only.
- **v2 data layer:**
  - **Domain models** for the 9-stage pipeline.
  - **Scanner adapters:** every scanner sits behind one interface.
  - **Stage contract:** every pipeline stage follows the same rules for rules of engagement, saving its output immediately, and PARTIAL/FAILED status.
  - **Database:** SQLAlchemy and Alembic (SQLite locally, PostgreSQL on a server).
  - **Findings** are now also kept in `autopwn.db`, with the detectors that reported them, CVEs and port.
- **Fix:** the nmap output parser dropped the service after any line without a version.
- **Docs:** v2 team/lab platform design: architecture, roadmap, end-to-end
  workflow, `docs/TASKS.md`, and the draw.io diagram `docs/diagrams/AutoPwn-AI.drawio`.

## 0.1.0

First public release.

- Chat-driven purple-team agent with a methodology planner (recon → detection →
  verification → report) for web, network, server and Android targets.
- Provider-agnostic through LiteLLM: 15 providers including OpenRouter free models,
  local Ollama / LM Studio and any OpenAI-compatible server; keys verified with the
  provider and stored encrypted.
- Hard scope gate enforced in code (hosts, wildcards, CIDR, exclusions, authorization).
- Real browser for the agent (headless Chromium/Chrome): one tool per DevTools tab —
  Elements, Console, Sources, Network, Performance/Memory, Application, Security —
  plus a JS-aware crawler, a passive client-side audit, safe DOM-XSS proofs, login
  with vaulted credentials, and `web_deep_scan`; navigation and every redirect hop
  are scope-checked. Nine new client-side vulnerability classes.
- `autopwnai mcp-serve --toolset browser|web|all`.
- Scanner integration: nuclei, httpx, subfinder, katana, dnsx, naabu, ffuf, gau, nmap;
  `autopwnai tools` installs them from official releases with SHA-256 verification.
- Safe, non-destructive verification; only verified findings are reported.
- Reports: PDF, HTML, Markdown, JSON, SARIF; technical and executive styles.
- MCP client (presets + stdio / HTTP / SSE) and MCP server mode (`autopwnai mcp-serve`).
- Short- and long-term memory; resumable sessions; chat export and copy.
- OpenCode-style terminal app with a first-run setup wizard.
- One-line installer, Docker image, CI on Python 3.12–3.14.
