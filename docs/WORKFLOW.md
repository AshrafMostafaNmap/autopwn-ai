# AutoPwn AI v2 — End-to-End Workflow

How one engagement runs, from the people at the keyboards to the server and back: **admin → supervisor → student**.
Every step describes what the code on branch `feat/team-only` does (2026-12-06, migration 0004), with the routes and
commands it uses. Tasks are tracked in [`TASKS.md`](TASKS.md); the design is in [`ARCHITECTURE.md`](ARCHITECTURE.md).
The drawings are in [`diagrams/AutoPwn-AI.drawio`](diagrams/AutoPwn-AI.drawio) (pages "lab login flow", "pipeline",
"roles & isolation", "deployment").

**Running example:**
- Lab **LAB-7K2Q9M, "Network Pentest 101"**, scope `10.10.0.0/24`.
- The admin `it.admin` (runs the server), the supervisor `dr.mona` (the doctor, owner of the lab), a teaching
  assistant `ta.omar` (co-supervisor), and one student, `ahmed.s`.

---

## The people and the parts

```
 PEOPLE                     CLIENTS                       TEAM SERVER (docker compose project "autopwn")
 ──────                     ───────                       ───────────────────────────────────────────────
 Admin       ─▶ autopwn-server (shell) + web dashboard ┐  ┌─▶ api      FastAPI · dashboard · mDNS · audit · LLM gateway
 Supervisor  ─▶ web dashboard ─────────────────────────┼──┤            + every student's AI workspace (agent + its tools)
 Viewer      ─▶ web dashboard ─────────────────────────┤  ├─▶ worker   Celery: every queued scan (dashboard / API / agent)
 Student     ─▶ TUI / CLI (or the web student view) ───┘  ├─▶ postgres labs · users · staff · scans · findings · audit · events
                         HTTPS + WebSocket, pinned TLS     ├─▶ broker   Redis: job queue + live events
                                                           └─▶ Greenbone OpenVAS (GMP socket, safe checks only)
```

- Clients never run scanners or hold API keys; everything that touches a target runs on the server.
- **Where the agent runs:** each student's AI agent lives in the **api** process, one per lab × student, in its own
  folder `workspaces/<lab>/<user id>/`. Its single-tool calls (`network_scan`, `template_scan`, the browser, safe
  checks) execute there, policy-checked, scoped and audited, with the scanners working in the folder's `work/`.
- **Where scans run:** every pipeline scan runs on the **worker**, in its own folder `work/scans/<scan id>/` (removed
  afterwards): those queued through `POST /api/labs/{lab}/scans` and those the agent's `start_scan` queues (T9.14).

---

## Step 0 — The admin sets up the server (once)

1. **Install:** `curl -fsSL …/install.sh | sh -s -- --server` on a Linux machine (about 4 CPU / 8 GB RAM / 60 GB
   disk). It installs Docker if needed (asks first, or `--yes`), writes `/opt/autopwn/server.env` (random passwords,
   mode 600), pulls or builds the image, and starts the project: api, worker, PostgreSQL, Redis (`broker`) and
   Greenbone OpenVAS (`deploy/server/`). Optional: `--with-lab` adds the cyber range.
2. The server image already contains, at pinned versions: nmap 7.95 (only the raw-socket capability), nuclei and its
   templates, httpx, subfinder, katana, dnsx, naabu, ffuf with a SecLists word list, gau, and Chromium.
3. **The first account is the admin:** the installer runs `autopwnai server init` and asks for the admin's username
   and password (or `--admin-user` + `AUTOPWN_SERVER_ADMIN_PASSWORD`).
4. The server generates its TLS certificate and the installer prints the **dashboard URL** and the **fingerprint**
   (`autopwn-server fingerprint` later). The admin gives the fingerprint to the students.
5. **Models:** `autopwn-server models llm.json` installs the model list and provider keys — on the server only.
6. **Data:** the first `autopwn-server update-feeds` starts at install and then weekly (systemd timer
   `autopwn-feeds`): nuclei templates, NVD/KEV/EPSS (`autopwnai data update`), threat-intel feeds
   (`autopwnai intel update`) and Greenbone's feeds. `autopwn-server status` says when OpenVAS is ready
   (30–60 minutes the first time).
7. **Staff accounts:** in the dashboard (Users), the admin creates `dr.mona` and `ta.omar` as supervisors
   (`POST /api/users` with `role: supervisor` and a password); only an admin creates admin, supervisor and viewer
   accounts, resets passwords, disables accounts or changes roles (`POST /api/users/{username}/reset-password | active
   | role`).
8. The server announces itself on the LAN over mDNS (`_autopwn._tcp`).

Each student installs the client: `curl -fsSL …/install.sh | sh` (the default `--client` mode: `rich`, `textual`,
`httpx`, `websockets`, no scanners, no keys).

---

## Step 1 — The supervisor prepares the lab (Stage 1 input)

`dr.mona` opens `https://<server>:8443/` and signs in with username + password (`POST /api/auth/supervisor`).
A supervisor sees only the labs they are staff of; the admin sees every lab.

**Creating the lab** (`POST /api/labs`): the server generates the ID **LAB-7K2Q9M** and makes `dr.mona` its **owner**
(a row in `lab_staff`).

| Field | Example |
|---|---|
| In scope | `10.10.0.0/24` |
| Out of scope | `10.10.0.1` (router) |
| Rules of Engagement | testing windows (weekdays 09:00–17:00, time zone), allowed techniques, validation needs approval, notes |
| Rate profile | `balanced` (5 requests/s per host) |
| Asset criticality | `10.10.0.20` = High (database), others = Medium |
| Exposure | internal |
| Authorization document | its SHA-256 is recorded |

**Staff** (Staff tab, owner or admin only: `POST /api/labs/LAB-7K2Q9M/staff`): `dr.mona` adds `ta.omar` as
co-supervisor (lab role `supervisor`) and could add a viewer account as a read-only `viewer`.

**Enrolling students** (Members tab; owner or co-supervisor):
- Import the **class roster (CSV)** into the lab: `POST /api/users/import?lab_id=LAB-7K2Q9M` with
  `username[,display name[,email[,student number[,group]]]]`, or add one student (`POST /api/users` with `lab_id`).
- Each new student gets a **one-time PIN**, shown once, which must be changed at first login.
- For `ahmed.s`:
  - **Scope slice** (`PUT …/members/ahmed.s/scope`): `10.10.0.0/25`. It must fit inside the lab's scope, or the server refuses it.
  - **Permissions** (`PUT …/members/ahmed.s/permissions`): discovery ✅ · port scan ✅ · vulnerability scan ✅ · validation ⚠️ *needs approval* · report export ❌.
  - **Token budget:** 300k.
- Staff set a student's number and group with `PATCH /api/users/ahmed.s`.

**Server side:**
- **Role checks:** creating a lab needs an admin or supervisor account; changing it needs a lab role of owner,
  supervisor or admin (`lab_writer`); the staff list and deleting the lab need owner or admin (`lab_manager`);
  viewers change nothing.
- **Scope validator:** every entry must be a valid IP, CIDR, domain or URL; ranges larger than `/16` (65,536
  addresses) are refused; exclusions are subtracted.
- **Audited:** every state-changing request is recorded in the hash-chained audit log by route
  (`POST /api/labs`, `POST /api/labs/{lab_id}/members`, …) with the actor, session and IP.

---

## Step 2 — The student opens the lab (every launch)

```
$ autopwnai                                   (or: autopwnai login)
  ● Cyber Lab Server  10.10.0.5  ✓ trusted            ← found automatically on the LAN (mDNS)
  Username  [ ahmed.s       ]
┌─ Labs ──────────────────────────────────────────┐
│  Network Pentest 101   LAB-7K2Q9M               │
│  Web App Security      LAB-M3XA4P               │   ← every open lab: the server never says who is a member
└─────────────────────────────────────────────────┘
          Enter ▸
┌─ Open LAB-7K2Q9M ─────────────────┐
│  PIN       [ • • • • • •   ]      │
└───────────────────────────────────┘
```

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (TUI)
    participant S as Server (FastAPI)
    participant DB as PostgreSQL
    S-->>C: mDNS announce (name, port, start of the cert fingerprint)
    C->>S: TLS connect
    Note over C: fingerprint must match the pinned one<br/>(asked to confirm the first time), else stop — no credentials are sent
    C->>S: GET /api/labs/public (open labs: id, name)
    C->>S: POST /api/auth/lab {lab_id, username, pin} + X-AutoPwn-Client
    S->>DB: user exists? student member of the lab? lab open?
    S->>S: verify PIN hash (argon2id), failure counter per user per lab
    alt wrong PIN, not a member, or unknown user (same answer)
        S-->>C: 401 (n attempts left) — the 5th: 423 locked for 15 min
        S->>DB: audit auth.lab_open (denied / locked) + alert login.locked
    else a staff account with its password
        S-->>C: 403 "use the web dashboard" (no token, no failure counted)
    else correct
        S-->>C: access token (10 min) + refresh token, scoped to LAB-7K2Q9M
        S->>DB: audit auth.lab_open {user, lab, session, ip}
        Note over C,S: a one-time PIN must be changed first: POST /api/auth/pin
        C->>S: WebSocket /api/workspace (the student's agent on the server)
        C->>S: WebSocket /api/events (lab, from the last seq)
    end
```

**How credentials are handled:**
- The PIN is asked for **at every launch** and never saved on the client; tokens live in memory only.
- After 15 minutes idle the screen locks and asks for the PIN again; the agent keeps running on the server.
- A student can also sign in from the browser (username → lab → PIN) and gets the student view `/student`.
- Closing the app detaches the workspace (`workspace.detach` in the audit log); the session stays on the server.

**What the student lands in:** their own workspace, `workspaces/LAB-7K2Q9M/<ahmed's user id>/` on the server. It
resumes only their own saved sessions (by run id), and nothing in it is visible to another student.

---

## Step 3 — The student starts a scan

There are two ways to start, and both go through the same policy:
- **A, the pipeline:** New scan (web student view, or the API) → targets `10.10.0.0/25` → all stages. This is queued
  for the **worker**.
- **B, the AI:** *"scan my range and find what's exploitable"*. The agent calls `start_scan(targets=[…])`. It goes
  through the same `jobs.request` as A (the policy below, for the deepest stage asked for; refusals audited
  `policy.denied`), is queued for the **worker** as ahmed's own scan (audited `workspace.scan`) and returns
  "queued" at once. The agent then calls `scan_status(scan_id, wait=…)` (up to 300 s per call) until the scan
  finishes; the finished scan's findings join the agent's session, so it can explain, validate and report them.

```mermaid
sequenceDiagram
    participant A as AI agent (api process, ahmed's workspace)
    participant J as jobs.request (api process)
    participant Q as Redis queue
    participant W as Celery worker
    participant DB as PostgreSQL (server store)
    A->>J: start_scan(targets, stop_after)
    J->>J: Policy.check (deepest stage) · audit
    J->>DB: scans row (queued, owner = ahmed)
    J->>Q: autopwn.scan
    J-->>A: "queued" (scan_id)
    Q->>W: run_job (in work/scans/SCAN-ID/)
    W->>DB: stages 1–8, findings under ahmed's scope key
    A->>DB: scan_status(scan_id, wait ≤ 300 s), polled
    DB-->>A: finished → findings adopted into the session
```

- Cancelling or pausing the agent does not cancel a scan it already queued: cancel it from the dashboard
  (`POST /api/scans/{id}/cancel`); there is no `cancel_scan` tool yet.

```
POST /api/labs/LAB-7K2Q9M/scans  {targets:["10.10.0.0/25"], stop_after:"evidence"}
 1. Token valid?            → user ahmed.s, lab LAB-7K2Q9M, session …
 2. Identity + lab          → active student, member of this open lab (staff: owner / supervisor / admin of it)
 3. Permissions             → discovery + port scan + vuln scan? yes
 4. Rules of Engagement     → inside the testing window? yes
 5. Scope                   → /25 ⊆ student slice ⊆ lab scope? yes · minus excluded 10.10.0.1
 6. Save                    → scans: id=S-1A2B3C4D, status=queued, owner_id=<ahmed's user id>,
                              scope_key="LAB-7K2Q9M/<ahmed's user id>"
 7. Dispatch                → Celery task autopwn.scan on the "scans" queue (Redis)
 8. Reply                   → 202 Accepted {scan_id, status, rate, follow}
```

- **If any check fails:** 403 with the step and the reason, and the refusal is audited (`policy.denied`).
- **Repeated out-of-scope attempts:** 3 within 10 minutes raise a `scope.violations` alert for the supervisor.

---

## Step 4 — The pipeline runs

![the 9-stage pipeline](diagrams/v2-pipeline.png)

**On the worker** (`server/jobs.py` `run_job`):
1. **Claim** the scan under a row lock (queued → running) and start a 60-second heartbeat. A task Redis delivers
   twice never runs the scan again; a scan whose worker stopped beating for 5 minutes is closed as "interrupted".
2. **Check the world again:** lab still open, inside the window, account active, still a member.
3. Build the stage context from the lab: the student's scope (lab ∩ slice), the rules, the rate profile, the
   evidence store, the threat-intel database, the approval hook.
4. Run the stages through the `Orchestrator`. **Each stage:** re-checks scope per host → runs its **adapters**
   with their timeouts and the rate limit → **saves its output immediately** → hashes raw output into the evidence
   store → sends progress events → the next stage.

```mermaid
flowchart TD
    S1[1 · Authorization & scope<br/>approved targets] -->|approved target list| S2
    S2[2 · Asset discovery<br/>nmap -sn: ICMP · ARP · TCP probes] -->|live hosts| S3
    S3[3 · Port & service enumeration<br/>nmap SYN/connect · -sV · XML · CPE] -->|ports, services, versions| S4
    S4[4 · Vulnerability scanning<br/>nuclei web + network · CVE match · NSE safe · OpenVAS · threat intel] -->|raw findings| S5
    S5[5 · Normalization & dedup<br/>common format · SHA-256 fingerprint] -->|unique findings| S6
    S6[6 · Safe validation<br/>Confirmed · Unconfirmed · Inconclusive] -->|validated findings| S7
    S7[7 · Risk assessment<br/>CVSS × criticality × exposure] -->|ranked findings| S8
    S8[8 · Evidence<br/>SHA-256 · timestamp · source] -->|evidence + risk records| S9
    S9[9 · Dashboard & reports]
    ORCH{{Task queue & orchestrator}} -.-> S2 & S3 & S4 & S6
    S1 & S5 & S7 & S8 & S9 -.-> DB[(Central database & audit log)]
```

| Stage | Input → output (example) |
|---|---|
| **2 Discovery** | 127 approved addresses → **5 live hosts**: `.10 .20 .30 .40 .50` |
| **3 Enumeration** | 5 hosts, in batches → `10.10.0.20:3306 mysql 5.5.62 cpe:/a:mysql:mysql:5.5.62` … |
| **4 Scanning** | services → raw findings from:<br>• **nuclei**, in two runs: `nuclei[web]` on the HTTP services (HTTP templates, `exposure,misconfig,kev`) and `nuclei[network]` on the other ports (`tcp,ssl,javascript` templates, `network,cve`), each at the per-host rate with a timeout sized from the job (900–7,200 s)<br>• **CVE matcher** (CPE + version against the offline NVD, with KEV and EPSS added)<br>• **NSE safe** scripts (SMB signing, weak TLS, SSH algorithms)<br>• **OpenVAS** (Greenbone; safe checks only, scanning the Stage 3 hosts and their open ports)<br>• **Threat intel** (IPs, domains, certificates, page resources and lab traffic against known-bad feeds; passive only; `skipped: no intel database` until `update-feeds` ran) |
| **5 Normalize** | Each finding → the common format.<br>`fingerprint = SHA-256(asset │ port │ CVE or class │ path │ param)`.<br>Same fingerprint → **merged**, with all sources listed.<br>Status: `detected`. |
| **6 Validation** | See below.<br>**Result:** Confirmed / Unconfirmed / Inconclusive. |
| **7 Risk** | MySQL on `.20`: CVSS 7.5 × High 1.0 × internal 0.7 = **5.25 → Medium**.<br>A KEV-listed issue moves up one band.<br>`10.10.0.30` seen beaconing to a known C2 → **Critical** at once. |
| **8 Evidence** | One record per item: SHA-256, UTC time, scanner, stage, asset, finding. |

**Where the results land:** the central database under `ahmed.s`'s scope key, and the lab's findings table as his
(`lab_findings`, owner `ahmed.s`). Another student who scans the same host keeps separate findings. The agent's
`start_scan` scans land there too; what its single-tool calls find lands in his workspace database and is copied
into `lab_findings` after every turn.

### Stage 6 in detail: where the AI and the human come in

```mermaid
sequenceDiagram
    participant A as AI agent (api process)
    participant API as FastAPI
    participant Sup as Supervisor or co-supervisor (dashboard)
    participant R as Runner (agent's validate_findings in the api process, or Stage 6 of a worker scan)
    A->>API: validate_findings([{F-12, "mysql-handshake", reason}])
    API->>API: Policy: validation = needs approval for ahmed.s
    API-->>Sup: approval request (approval.requested event, Approvals page)
    Sup->>API: POST /api/approvals/{id}/decide (approve + note)
    API->>R: run the safe check (scope + rate re-checked)
    R->>R: non-destructive check, request/response saved as evidence
    R-->>API: Confirmed · evidence (sha256 …)
    API-->>A: result
```

1. The AI agent reads the detected findings and **proposes** which to validate and how (`plan_validation`); the
   parameters always come from the check itself, never from the model.
2. The student's permission is "needs approval", so each check goes to the **approval inbox** of the lab's staff;
   an owner, co-supervisor or admin decides (viewers cannot). A check not approved within 15 minutes is
   skipped (the request itself expires after 30).
3. Once approved, the **non-destructive** check runs. Every request and response becomes evidence.
4. The result is Confirmed / Unconfirmed / Inconclusive; the recipe is stored so it can be **retested** later.

---

## Step 5 — Live monitoring

```
worker / workspace ─event─▶ events table (seq) ─▶ Redis pub/sub ─▶ /api/events WebSocket ─▶ dashboard / TUI
   {lab_id: "LAB-7K2Q9M", seq: 1042, kind: "stage.finish", audience: "user", user_id: "<ahmed's id>",
    data: {scan: "S-1A2B3C4D", stage: "enumeration", …}}
```

- **Who sees what:** each event has an audience: `staff` (the lab's staff only: activity, alerts), `user` (staff and
  one student: an event about a scan goes to its owner) or `lab` (everyone in the lab). `ahmed.s` sees only his own
  scans, findings, approvals and workspace; his stream simply skips the rest.
- **Student:** stage progress, findings as they appear, the AI chat.
- **Supervisor / co-supervisor / viewer (in their labs):** live workspaces (who, online, running, model, turns,
  findings, last seen, IP), any transcript (`GET /api/labs/{lab}/workspaces/{username}`, audited), the approval
  inbox and alerts.
- **Supervisor actions:** pause a workspace (the student can read but not act) or stop it (the student is signed out
  of the lab), cancel a scan (`POST /api/scans/{id}/cancel`). Viewers only watch.
- **Reconnecting:** the client sends its last `seq` and gets every event after it, with no duplicates.
- **While offline:** the TUI shows *actions paused* and queues nothing.

---

## Step 6 — When something fails (rule B6)

| Event | What happens |
|---|---|
| A scanner fails in Stage 4 | It is retried with backoff. If it still fails, the stage is marked `partial`, the other adapters' results are kept, the pipeline continues, and the scan notes the gap. |
| nuclei runs out of time | The run stops at its job-sized timeout; what it found is kept, the stage is `partial`, and the status says how far it got (matches, % done, requests, errors). |
| Redis delivers the same scan task twice | The worker's claim refuses it (`scan.redelivered` in the audit log); the scan is not run again. |
| A worker dies mid-scan | Finished stages are already saved. After 5 minutes without a heartbeat a redelivered task closes the scan as failed "interrupted: start it again". |
| The target returns 429/503 | The rate governor slows down and honours `Retry-After`. |
| The LLM provider fails | The model failover list is used; the pipeline itself doesn't depend on the LLM. |

---

## Step 7 — Review, report, remediate

1. **Sign-off:** an owner, co-supervisor or admin reviews the Confirmed findings and **signs them off**
   (`POST /api/findings/{id}/signoff`).
2. **Reports** (Stage 9): technical (full evidence and hashes) or executive (risk and priorities), as HTML or PDF,
   for the whole lab or one student (`GET /api/reports/labs/{lab}`), plus aggregates and CSV. A student exports only
   their own findings and only with the report-export permission. The agent's own report in the TUI also comes as
   JSON, Markdown or SARIF.
3. **Remediation:** each finding moves Open → In progress → Fixed (→ Reopened) (`POST /api/findings/{id}/remediation`).
4. **Retest:** replays the stored validation (`POST /api/findings/{id}/retest`, on the worker). The result is Fixed,
   Still vulnerable or Cannot confirm.
5. **Profile and history:** everyone has a Profile page (`GET|PATCH /api/me/profile`); `GET /api/me/history` lists
   your own labs, scans, findings, saved agent sessions, AI use and exports across labs.

---

## The whole flow on one page

```
Admin      ─▶ install.sh --server ─▶ admin account ─▶ models + feeds ─▶ supervisor accounts
Supervisor ─▶ create lab (owner) + co-supervisors/viewers + scope + RoE + roster + permissions   [Stage 1 input]
Student    ─▶ autopwnai ─▶ server found + pinned ─▶ username ─▶ pick lab ─▶ PIN ─▶ own workspace
FastAPI    ─▶ token → identity + lab → permissions → time window → scope → save → queue   [Stage 1]
Worker / agent ─▶ discovery → enumeration → vulnerability scanning                        [Stages 2–4]
           ─▶ normalize + SHA-256 dedup                                                    [Stage 5]
AI agent   ─▶ propose validation ─▶ supervisor approves ─▶ safe check                      [Stage 6]
           ─▶ risk = CVSS × criticality × exposure                                         [Stage 7]
           ─▶ evidence index + hash chain                                                  [Stage 8]
Dashboard  ─▶ live monitoring · sign-off · reports · remediation · retest                  [Stage 9]
   every step: saved under the student's own scope + audited with user, lab, session, IP
```

**The AI never goes around the server.** Every tool it calls goes through the same identity, permission and scope
checks as a human click, and it works only inside its student's workspace.
