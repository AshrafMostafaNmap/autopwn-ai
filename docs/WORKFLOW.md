# AutoPwn AI v2 — End-to-End Workflow

How one engagement runs, from the people at the keyboards to the server and back.
Every step describes what the code does today (Phases 1–9). Tasks are tracked in [`TASKS.md`](TASKS.md).

**Running example:**
- Lab **LAB-7K2Q9M, "Network Pentest 101"**, scope `10.10.0.0/24`.
- The supervisor (the doctor) and one student, `ahmed.s`.

---

## The people and the parts

```
 PEOPLE                 CLIENTS                     TEAM SERVER (docker compose)
 ──────                 ───────                     ────────────────────────────
 Supervisor ──▶ React dashboard ──┐            ┌──▶ FastAPI   auth · RBAC · labs · scope · API
 Student    ──▶ TUI / CLI ────────┼── HTTPS ──▶│      │
                AI agent ─────────┘ + WebSocket├──▶ PostgreSQL  labs, assets, findings, evidence index, audit
                                               ├──▶ Redis       job queue + live events
                                               ├──▶ Celery workers  nmap · nuclei · Chromium · CVE data
                                               ├──▶ OpenVAS     Greenbone, safe checks only
                                               └──▶ Evidence store  files + SHA-256
```

Clients never run scanners or hold API keys. Everything runs on the server's workers.

---

## Step 0 — Server setup (once, by the admin)

1. One command: `curl -fsSL …/install.sh | sh -s -- --server`. It installs Docker if needed and starts one
   compose project: api, worker, PostgreSQL, Redis and OpenVAS (`deploy/server/`). Afterwards the admin uses
   `autopwn-server` (status, roster, models, backup, update). Each student runs
   `curl -fsSL …/install.sh | sh -s -- --client`.
2. The server image (one for the API and the workers) already contains:
   - nmap, with only the raw-socket capability it needs for SYN scans;
   - nuclei and its templates;
   - Chromium;
   - the offline CVE data (NVD, KEV, EPSS).
3. The installer asks for the **supervisor account** (username + password).
4. The server generates a TLS certificate and prints its **fingerprint**.
5. LLM provider keys are entered **on the server only**.
6. The server starts announcing itself on the LAN over mDNS (`_autopwn._tcp`).

---

## Step 1 — The supervisor prepares the lab (Stage 1 input)

**Creating the lab.** In the dashboard, the supervisor creates a lab, and the server generates its ID, **LAB-7K2Q9M**.

| Field | Example |
|---|---|
| In scope | `10.10.0.0/24` |
| Out of scope | `10.10.0.1` (router) |
| Rules of Engagement | weekdays 09:00–17:00 · no exploitation · validation only after approval |
| Rate profile | `balanced` (5 requests/s per host) |
| Asset criticality | `10.10.0.20` = High (database), others = Medium |
| Exposure | internal |
| Authorization document | uploaded PDF (its SHA-256 is recorded) |

**Enrolling students:**
- The supervisor imports the **class roster (CSV)**.
- Each student gets an account and a **one-time PIN**, which must be changed at first login.
- The supervisor adds `ahmed.s` to LAB-7K2Q9M and sets:
  - **Scope slice:** `10.10.0.0/25`. It must fit inside the lab's scope, or the server refuses it.
  - **Permissions:** discovery ✅ · port scan ✅ · vulnerability scan ✅ · validation ⚠️ *needs supervisor approval* · report export ❌.
  - **Token budget:** 300k.

**Server side:**
- **RBAC check:** the user must be a supervisor.
- **Scope validator:** every entry must be a valid IP, CIDR, domain or URL; ranges larger than `/16` are refused; exclusions are subtracted.
- **Saved and audited:** the lab is saved, and the audit log records `lab.created` and `member.added` with the supervisor as the actor.

---

## Step 2 — The student opens the lab (every launch)

![opening a lab](diagrams/v2-lab-login.png)

```
$ autopwnai login
  ● Cyber Lab Server  10.10.0.5  ✓ trusted            ← found automatically on the LAN

┌─ Labs ──────────────────────────────────────────────────────┐
│  LAB-7K2Q9M  Network Pentest 101   Dr. Mona   ● active        │
│  LAB-M3XA4P  Web App Security      Dr. Mona   ● active  (not a member) │
└─────────────────────────────────────────────────────────────┘
          Enter ▸
┌─ Open LAB-7K2Q9M ─────────────────┐
│  Username  [ ahmed.s       ]    │
│  PIN       [ • • • • • •   ]    │
└─────────────────────────────────┘
```

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (TUI)
    participant S as Server (FastAPI)
    participant DB as PostgreSQL
    S-->>C: mDNS announce (name, port, cert fingerprint)
    C->>S: TLS connect
    Note over C: fingerprint must match the pinned one,<br/>else stop — no credentials are sent
    C->>S: GET /api/labs/public (id, name, status)
    C->>S: POST /api/auth/lab {lab_id, username, pin}
    S->>DB: user exists? member of lab? lab open now?
    S->>S: verify PIN hash (argon2id), failure counter
    alt wrong PIN (5th time)
        S-->>C: 423 locked for 15 min
        S->>DB: audit lab.lockout + alert supervisor
    else correct
        S-->>C: access token (10 min) + refresh token, scoped to LAB-7K2Q9M
        S->>DB: audit lab.open {user, lab, session, ip}
        C->>S: WebSocket /api/events (lab, from last seq)
    end
```

**How credentials are handled:**
- The PIN is asked for **at every launch** and never saved on the client.
- Tokens live in memory only.
- After 15 minutes idle, the screen locks and asks for the PIN again.
- Closing the app records `lab.close`.

---

## Step 3 — The student starts a scan

There are two ways to start, and both use the same API:
- **A, the pipeline:** New scan → targets `10.10.0.0/25` → all stages.
- **B, the AI:** *"scan my range and find what's exploitable"*. The agent calls `start_scan(targets=[…])`.

```
POST /api/labs/LAB-7K2Q9M/scans  {targets:["10.10.0.0/25"], stop_after:"evidence"}
 1. Token valid?            → user ahmed.s, lab LAB-7K2Q9M, session s-91
 2. Permissions             → discovery + port scan + vuln scan? yes
 3. Rules of Engagement     → inside 09:00–17:00? yes
 4. Scope                   → /25 ⊆ student slice ⊆ lab scope? yes · minus excluded 10.10.0.1
 5. Stage 1 output          → approved target list + scan configuration
 6. Save                    → scans: id=88, status=queued, created_by=ahmed.s
 7. Orchestrator            → enqueue Stage 2 on Redis
 8. Reply                   → 202 Accepted {scan_id: 88}
```

- **If any check fails:** the request is refused with the reason, and the attempt is audited.
- **Repeated out-of-scope attempts:** the supervisor gets an alert.

---

## Step 4 — The pipeline runs on the workers

![the 9-stage pipeline](diagrams/v2-pipeline.png)

**Every stage follows the same pattern:**
1. Take the job.
2. Check scope **again** for each host.
3. Run the **adapter**, with its timeout and the rate limit.
4. **Save the output immediately.**
5. Hash the raw output into the evidence store.
6. Send progress events.
7. Queue the next stage.

```mermaid
flowchart TD
    S1[1 · Authorization & scope<br/>approved targets] -->|approved target list| S2
    S2[2 · Asset discovery<br/>nmap -sn: ICMP · ARP · TCP probes] -->|live hosts| S3
    S3[3 · Port & service enumeration<br/>nmap SYN/connect · -sV · XML · CPE] -->|ports, services, versions| S4
    S4[4 · Vulnerability scanning<br/>nuclei · CVE match · NSE safe · OpenVAS] -->|raw findings| S5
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
| **3 Enumeration** | 5 hosts, run as parallel jobs → `10.10.0.20:3306 mysql 5.5.62 cpe:/a:mysql:mysql:5.5.62` … |
| **4 Scanning** | services → raw findings from:<br>• **nuclei** (signatures)<br>• **CVE matcher** (CPE + version against the offline NVD, with KEV and EPSS added)<br>• **NSE safe** scripts (SMB signing, weak TLS, SSH algorithms)<br>• **OpenVAS** (Greenbone; safe checks only, scanning the Stage 3 hosts and their open ports)<br>• **Threat intel** (matches IPs, domains, certificates, page resources and lab traffic against known-bad feeds; passive only) |
| **5 Normalize** | Each finding → the common format.<br>`fingerprint = SHA-256(asset │ port │ CVE or class │ path │ param)`.<br>Same fingerprint → **merged**, with all sources listed.<br>Status: `detected`. |
| **6 Validation** | Steps 1–4 are in the human-in-the-loop section below.<br>**Result:** Confirmed / Unconfirmed / Inconclusive. |
| **7 Risk** | MySQL on `.20`: CVSS 7.5 × High 1.0 × internal 0.7 = **5.25 → Medium**.<br>A KEV-listed issue moves up one band.<br>`10.10.0.30` seen beaconing to a known C2 → **Critical** at once. |
| **8 Evidence** | One record per item: SHA-256, UTC time, scanner, stage, asset, finding. Each hash is added to the audit chain. |

### Stage 6 in detail: where the AI and the human come in

```mermaid
sequenceDiagram
    participant A as AI agent
    participant API as FastAPI
    participant Sup as Supervisor (dashboard)
    participant W as Worker
    A->>API: propose_validation(finding F-12, check "mysql-handshake + anon-login")
    API->>API: student permission = needs approval
    API-->>Sup: approval request (live, WebSocket)
    Sup->>API: approve
    API->>W: enqueue safe check (scope + rate limit re-checked)
    W->>W: non-destructive check, request/response saved as evidence
    W-->>API: Confirmed · evidence E-341 (sha256 …)
    API-->>A: result
```

1. The AI agent reads the detected findings and **proposes** which to validate, and how.
2. The student's permission is "needs approval", so the proposal goes to the **supervisor's inbox**.
3. Once approved, a worker runs the **non-destructive** check. Every request and response becomes evidence.
4. The result is Confirmed / Unconfirmed / Inconclusive. The check's recipe is stored so it can be **retested** later.

---

## Step 5 — Live monitoring

```
worker ─event─▶ Redis pub/sub ─▶ FastAPI WebSocket ─▶ dashboard / TUI
   {seq: 1042, lab: "LAB-7K2Q9M", scan: 88, stage: "enumeration",
    host: "10.10.0.20", progress: "3/5", user: "ahmed.s"}
```

- **Student:** sees stage progress, findings as they appear, and the AI chat.
- **Supervisor sees:**
  - all live sessions: who, which lab, which stage, tokens and cost;
  - the approval inbox and scope alerts;
  - any transcript.

  **The supervisor can:** pause, stop or take over a scan.
- **Reconnecting:** after a disconnect, the client asks for every event after its last `seq`, so nothing is missed or duplicated.
- **While offline:** the client shows *actions paused* and queues nothing.

---

## Step 6 — When something fails (rule B6)

| Event | What happens |
|---|---|
| nuclei crashes in Stage 4 | It is retried with backoff. If it still fails, the stage is marked `partial`, the other adapters' results are kept, the pipeline continues, and the report notes the gap. |
| A worker restarts | Finished stages are already in PostgreSQL; the orchestrator resumes from the last unfinished stage. |
| The target returns 429/503 | The rate governor slows down and honours `Retry-After`. |
| The LLM provider fails | The model failover list is used; the pipeline itself doesn't depend on the LLM. |

---

## Step 7 — Review, report, remediate

1. **Sign-off:** the supervisor reviews the Confirmed findings and **signs them off** for the report.
2. **Reports** (Stage 9): technical, with full evidence and hashes, or executive, with risk and priorities. Formats: PDF, HTML, JSON, SARIF.
3. **Remediation:** each finding moves Open → In progress → Fixed (→ Reopened).
4. **Retest:** replays the stored validation. The result is Fixed, Still vulnerable or Cannot confirm.

---

## The whole flow on one page

```
Supervisor ─▶ create lab + scope + RoE + roster + permissions         [Stage 1 input]
Student    ─▶ autopwnai ─▶ server found ─▶ pick lab ─▶ username + PIN
FastAPI    ─▶ token → permissions → time window → scope → save → queue [Stage 1]
Workers    ─▶ discovery → enumeration → vulnerability scanning         [Stages 2–4]
           ─▶ normalize + SHA-256 dedup                                [Stage 5]
AI agent   ─▶ propose validation ─▶ supervisor approves ─▶ safe check  [Stage 6]
           ─▶ risk = CVSS × criticality × exposure                     [Stage 7]
           ─▶ evidence index + hash chain                              [Stage 8]
Dashboard  ─▶ live monitoring · sign-off · reports · remediation · retest [Stage 9]
   every step: saved in PostgreSQL + audited with user, lab, session
```

**The AI never goes around the server.** Every tool it calls goes through the same identity, permission and scope checks as a human click.
