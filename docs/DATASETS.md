# AutoPwn AI — Datasets and Intelligence Feeds

An inventory of every dataset and feed that AutoPwn AI integrates: vulnerability databases,
scanner rule sets, threat-intelligence indicator feeds, allowlists, machine-learning training
data, and evaluation datasets. Each entry gives the source, the data it holds, exactly where
AutoPwn uses it, and why it was chosen.

*Counts are from the test server on 6 December 2026, unless marked otherwise.*

---

## Design principles that apply to every dataset

- **Downloaded once, matched offline.** Every feed is a plain HTTPS download of a public file
  to the team server. Scans and the AI agent query local copies, so no lab data (targets,
  hosts, findings) is ever sent to a third party.
- **Passive use of indicators.** Threat-intelligence indicators are only *compared against*
  lab data. AutoPwn never contacts a listed IP, domain or URL.
- **Air-gapped servers are supported.** Every feed can be imported from a folder instead of
  downloaded (`autopwnai data update --from DIR`, `autopwnai intel update --from DIR`).
- **One update command.** `autopwn-server update-feeds` refreshes nuclei templates,
  NVD/KEV/EPSS, threat intelligence and the Greenbone feeds. A systemd timer runs it weekly.
- **Licences are tracked.** Each threat feed stores its licence or terms next to its records
  (several are free for non-commercial or research use only), and the CLI prints them
  (`autopwnai intel status`).
- **Evidence of what was matched.** When a host matches a threat feed, the SHA-256 of the
  feed snapshot is stored with the finding, so the match can be reproduced later.

---

## Summary

| # | Dataset / feed | Category | Records (test server) | Used in |
|---|---|---|---|---|
| 1 | NVD CVE (JSON 2.0) | Vulnerability DB | 419,898 CVEs | Stage 4b CVE matching |
| 2 | CISA KEV | Vulnerability DB | 1,814 CVEs | Stage 4b, Stage 7 risk |
| 3 | FIRST EPSS | Vulnerability DB | 419,895 scores | Stage 4b, Stage 7 ranking |
| 4 | Greenbone Community Feed | Scanner rules + vuln data | ≈196,000 NVTs · ≈438,000 SCAP CVEs | Stage 4d OpenVAS |
| 5 | ProjectDiscovery nuclei templates | Scanner rules | 14,633 templates (v10.5.4) | Stage 4a, Stage 6, agent |
| 6 | Nmap NSE scripts | Scanner rules | 610 scripts (18 safe ones used) | Stages 2–4c, Stage 6 |
| 7 | abuse.ch Feodo Tracker | Threat intel | 1 IP | Stage 4e, agent, traffic ingest |
| 8 | abuse.ch SSLBL (certificates) | Threat intel | 11,413 SHA-1 | Stage 4e, traffic ingest |
| 9 | abuse.ch SSLBL JA3 | Threat intel | 97 fingerprints | Traffic ingest |
| 10 | OpenPhish community feed | Threat intel | 300 URLs | Stage 4e, agent, ML training |
| 11 | Spamhaus DROP | Threat intel | 1,759 CIDR ranges | Stage 4e, traffic ingest |
| 12 | FireHOL Level 1 | Threat intel | 4,618 entries | Stage 4e, traffic ingest |
| 13 | Proofpoint ET compromised IPs | Threat intel | 630 IPs | Stage 4e, traffic ingest |
| 14 | Tor Project exit list | Threat intel | 0 (download timed out on 6 Dec) | Stage 4e, traffic ingest |
| 15 | abuse.ch URLhaus | Threat intel | needs a free key | Stage 4e, ML training |
| 16 | abuse.ch ThreatFox | Threat intel | needs a free key | Stage 4e, agent |
| 17 | Custom lab feeds (CSV / STIX 2.1 / MISP) | Threat intel | per lab | Stage 4e, traffic ingest |
| 18 | Tranco top sites | Allowlist + ML benign set | not loaded by default | Matcher allowlist, ML training |
| 19 | Domain classifier training set | ML dataset | 52,000 benign / 40,000 malicious | Explainable domain classifier |
| 20 | Lab traffic logs (Zeek, Suricata, firewall, pcap) | Traffic input | provided by the lab | Communications ingest |
| 21 | Cyber range ground truth | Evaluation dataset | 6 hosts + 1 simulated C2 | Lab tests, evaluation |
| 22 | Planted-vulnerability benchmark app | Evaluation dataset | 5 vulnerability classes | `autopwnai eval`, CI |
| 23 | External vulnerable-app catalogue | Evaluation dataset | 8 targets | `autopwnai eval --target` |
| 24 | SecLists Web-Content/common.txt | Wordlist | 4,751 paths | Agent content discovery (ffuf) |

The pipeline stages referred to above:

| Stage | Name |
|---|---|
| 1 | Scope and authorization |
| 2 | Asset discovery |
| 3 | Port and service enumeration |
| 4 | Vulnerability scanning: 4a nuclei · 4b CVE matching · 4c NSE · 4d OpenVAS · 4e threat intelligence |
| 5 | Normalization and deduplication |
| 6 | Safe validation |
| 7 | Risk assessment and prioritization |
| 8 | Evidence collection |
| 9 | Dashboard |

---

## A. Vulnerability databases

### 1. NVD CVE feeds (JSON 2.0)

- **Source:** NIST National Vulnerability Database: yearly feeds 2002–present plus the
  `modified` feed (`nvd.nist.gov/feeds/json/cve/2.0/`).
- **Data:** every published CVE with its description, CVSS scores, CWE, and CPE
  applicability (vendor, product and affected version ranges). Stored in
  `vulndb.sqlite` (≈740 MB) on the server.
- **Use in AutoPwn:**
  - **Stage 4b (CVE matching):** each service found in Stage 3 (nmap product, version and
    CPE) is matched against the CPE ranges. A match becomes a raw finding with its CVE IDs
    and CVSS.
  - **Stage 7 (risk):** the CVSS base score is the starting point of the risk score.
- **Strengths and academic value:**
  - The authoritative, standards-based (CVE, CPE, CVSS, CWE) source that other scanners and
    the literature use, so results are comparable and reproducible.
  - **False-positive control:** a version match alone is kept as *Detected*, never
    *Confirmed*. Linux distributions often backport fixes without changing the version
    number, and the finding states this explicitly; Stage 6 must confirm it with a safe check.
  - The noisiest products are capped at 25 CVEs per service (ordered KEV, then EPSS, then
    CVSS), so reports are not flooded with low-value matches.

### 2. CISA Known Exploited Vulnerabilities (KEV)

- **Source:** US Cybersecurity and Infrastructure Security Agency (`cisa.gov` KEV JSON feed).
- **Data:** CVEs with evidence of exploitation in the wild, with the date added and whether
  the CVE is known to be used in ransomware campaigns.
- **Use in AutoPwn:**
  - **Stage 4b:** each matched CVE is flagged `kev`, with `kev_added` and `ransomware`.
  - **Stage 7 (risk):** a KEV finding moves **up one risk band** (low → medium → high →
    critical).
  - **Stage 4a:** the nuclei web run includes the `kev` template tag, so known-exploited
    issues are tested directly.
- **Strengths and academic value:**
  - Turns "theoretically vulnerable" into "actively exploited", the most useful signal for
    prioritization (it is the basis of US federal patching deadlines).
  - Brings the defender's view into the ranking: what attackers use today rises first.

### 3. FIRST EPSS (Exploit Prediction Scoring System)

- **Source:** FIRST.org EPSS daily scores (`epss_scores-current.csv.gz`).
- **Data:** for each CVE, the estimated probability of exploitation in the next 30 days
  (0–1) and its percentile.
- **Use in AutoPwn:**
  - **Stage 4b:** stored on each CVE finding (`epss`, `epss_percentile`), and used to choose
    which CVEs to keep when a service matches too many.
  - **Stage 5:** when findings are merged, the highest EPSS is kept.
  - **Stage 7:** findings with the same risk score are ordered by EPSS.
- **Strengths and academic value:**
  - A data-driven, peer-reviewed model that complements CVSS: CVSS says how bad a
    vulnerability is, EPSS says how likely it is to be exploited.
  - Combining CVSS, KEV and EPSS is current practice in vulnerability prioritization
    research.

### 4. Greenbone Community Feed (OpenVAS)

- **Source:** Greenbone Networks community feed containers
  (`registry.community.greenbone.net/community/…`): vulnerability tests (NVTs), Notus data,
  SCAP data, CERT-Bund and DFN-CERT advisories, data objects and report formats.
- **Data:** ≈196,000 Network Vulnerability Tests; ≈438,000 SCAP CVE records; ≈29,900
  CERT-Bund advisories; DFN-CERT advisories; scan configurations.
- **Use in AutoPwn:** **Stage 4d.** The worker drives OpenVAS over its GMP socket and scans
  the same hosts and ports found in Stage 3. `safe_checks` is enforced, and only results with
  Quality of Detection ≥ 70 are imported.
- **Strengths and academic value:**
  - The largest open-source vulnerability test library, required by the project
    specification.
  - A second, independent scanner: when OpenVAS and nmap/nuclei report the same issue,
    Stage 5 merges them into one finding with several sources, which raises confidence.
  - The QoD threshold removes OpenVAS's lowest-confidence guesses before they reach the
    report.

---

## B. Scanner rule sets

### 5. ProjectDiscovery nuclei templates

- **Source:** `github.com/projectdiscovery/nuclei-templates`, pinned to v10.5.4 in the
  server image and refreshed by `update-feeds`.
- **Data:** 14,633 YAML detection templates (HTTP, TCP, TLS, JavaScript protocols), each
  tagged by type (CVE, exposure, misconfiguration, KEV…) and severity.
- **Use in AutoPwn:**
  - **Stage 4a:** two runs. Web services get the HTTP templates tagged
    `exposure, misconfig, kev` (severity low and above). Other ports get the network
    templates tagged `network, cve`.
  - **Stage 6:** a finding is re-checked with the same template to confirm it.
  - **Agent:** the `template_scan` tool.
- **Strengths and academic value:**
  - Signature-based detection with an exact matcher per issue, which gives low false
    positives and clear evidence (the request and response that matched).
  - **Safety:** intrusive categories are always excluded (dos, intrusive, fuzz, bruteforce,
    rce, lfi, file-upload, takeover, headless), in line with the "safe validation only"
    requirement.
  - Measured on the cyber range: the network run finished in 351 s with 18 distinct
    findings (Redis exposure and CVEs, weak SSH algorithms, MySQL).

### 6. Nmap Scripting Engine (NSE)

- **Source:** Nmap 7.95 (Debian trixie package), 610 scripts.
- **Data:** service, OS and vulnerability detection scripts.
- **Use in AutoPwn:**
  - **Stages 2–3:** host discovery, port scanning, and service/version/CPE fingerprinting.
    This is the data the CVE matcher (4b) depends on.
  - **Stage 4c:** a curated list of 18 *safe* scripts (e.g. anonymous FTP, weak SSH
    algorithms, Redis without authentication).
  - **Stage 6:** the same script re-runs to confirm a finding.
- **Strengths and academic value:** the industry-standard network scanner. Restricting NSE
  to a curated safe list keeps validation non-destructive.

---

## C. Threat-intelligence indicator feeds

All feeds are normalized into one indicator store (`intel.sqlite`). Defanged values
(`hxxp://bad[.]example`), case, international names and URL forms are reduced to one
canonical form, and each indicator carries a category, a confidence (0–100), a source and
an expiry. Phishing and scanner indicators expire after 30 days, Tor exits after 7.

**How the indicators are used (for all feeds below):**

- **Stage 4e, threat-intelligence matching.** For every in-scope host, these are checked
  against the store:
  - the address itself;
  - its reverse DNS name;
  - the TLS certificate it serves (SHA-1);
  - DNS records of domain targets (CNAME, MX, NS, SPF includes);
  - every link, script, iframe and form on its web pages;
  - the requests the agent's browser made from those pages (to catch skimmers,
    cryptojackers and malicious redirects).

  A match is reported with a severity set by its category (C2 and botnet 8.0, malware 7.5,
  phishing 6.5, scanner/spam 5.0, Tor exit 3.1). The finding's confidence is the feed's
  confidence, and the feed snapshot hash is kept as evidence. Only the in-scope targets are
  contacted (to read their pages and certificates); indicators never are.
- **Agent tools:** `intel_lookup`, `intel_matches`, `intel_feed_status`.
- **Communications ingest** (dataset 20): lab traffic is matched against the same store.
- **Defender output:** for a listed indicator AutoPwn proposes firewall rules (iptables,
  nftables), a DNS sinkhole entry (Unbound, BIND RPZ) and a Suricata rule, for the blue team
  to review. Nothing is applied automatically.

**Shared academic value:**

- The doctor asked for a dataset of IPs and domains linked to malicious sites and
  communications. These feeds are that dataset: each indicator is categorized (C2, phishing,
  malware, botnet, scanner, spam, Tor), scored and attributed to its source.
- This is the purple-team side of the project: the same scan that finds vulnerabilities
  also tells the defenders whether a lab host is already talking to known-bad
  infrastructure.

| # | Feed | Source | Indicator type | Category | Confidence |
|---|---|---|---|---|---|
| 7 | Feodo Tracker (recommended blocklist) | abuse.ch | IP | C2 | 95 |
| 8 | SSLBL | abuse.ch | TLS certificate SHA-1 | C2 | 90 |
| 9 | SSLBL JA3 | abuse.ch | JA3 TLS-client fingerprint | Malware | 70 |
| 10 | OpenPhish community | openphish.com | URL | Phishing | 80 |
| 11 | Spamhaus DROP | spamhaus.org | CIDR range | Spam / hijacked | 95 |
| 12 | FireHOL Level 1 | iplists.firehol.org | IP / CIDR | Other (aggregated) | 60 |
| 13 | Emerging Threats compromised IPs | Proofpoint ET open | IP | Scanner / compromised | 60 |
| 14 | Tor bulk exit list | Tor Project | IP | Tor exit | 100 |
| 15 | URLhaus (recent URLs) | abuse.ch | URL | Malware distribution | 80 online / 60 offline |
| 16 | ThreatFox (last 7 days of IOCs) | abuse.ch | IP / domain / URL / hash | by threat type | from the feed |

**Per-feed notes:**

- **7–9 abuse.ch Feodo / SSLBL / JA3:** high-precision lists of botnet C2 servers and the
  TLS certificates and client fingerprints they use. Certificate and JA3 matching detects C2
  traffic even when the IP or domain changes, a key detection technique for encrypted
  traffic.
- **10 OpenPhish:** live phishing URLs. Also the main malicious set for the domain
  classifier (dataset 19).
- **11 Spamhaus DROP:** "Don't Route Or Peer" ranges, netblocks hijacked or run by
  criminals. Very low false-positive rate, widely used in production firewalls.
- **12 FireHOL Level 1:** an aggregate of several block lists designed to be safe to block
  with almost no false positives; its confidence is set lower (60) because it mixes sources.
- **13 ET compromised:** hosts seen attacking or scanning; useful to explain unexpected
  inbound traffic in a lab.
- **14 Tor exits:** not malicious by itself, so its severity is the lowest (3.1). It
  documents anonymized traffic, which a defender should know about. On 6 December its
  download timed out; the weekly update retries it.
- **15–16 URLhaus and ThreatFox:** since October 2026 abuse.ch requires a free Auth-Key.
  Without `AUTOPWN_ABUSECH_KEY` in the server settings they are skipped, and the update says
  so.

### 17. Custom lab feeds (supervisor-provided)

- **Source:** the supervisor, per lab. Formats: CSV (`value,category,confidence,family`),
  STIX 2.1 bundles, MISP events.
- **Data:** any indicator, including private lab addresses (the public feeds never list
  those).
- **Use in AutoPwn:** loaded into the same store but **scoped to one lab**, and matched in
  Stage 4e and traffic ingest. The cyber range ships one (`deploy/lab/intel/lab-feed.csv`)
  listing its simulated C2 server `172.30.66.66` / `c2.lab.invalid` (family "LabRAT").
- **Strengths and academic value:** lets the doctor build exercises with known answers.
  STIX and MISP are the standard exchange formats of CTI platforms, so real-world feeds can
  be imported unchanged.

---

## D. Allowlist

### 18. Tranco top sites

- **Source:** Tranco research ranking (`tranco-list.eu`), a ranking of popular domains
  that is hardened against manipulation.
- **Data:** the top 10,000 domains (configurable).
- **Use in AutoPwn:**
  - **Matcher allowlist:** applied last. A listed domain under an allowlisted parent (for
    example a CDN) is suppressed.
  - **ML benign set** for the domain classifier (dataset 19).
- **Current state:** it is not in the default weekly update. Load it once with
  `autopwnai intel update --feeds tranco` (or import it offline); the server shows
  `allowlisted 0` until then.
- **Strengths and academic value:** the main defence against false positives from
  aggregated lists, which sometimes include shared hosting or CDN space. Tranco is
  preferred in research over the Alexa and Umbrella lists because it is stable and
  reproducible (each list has a permanent ID).

---

## E. Machine-learning dataset

### 19. Explainable domain classifier: training and evaluation set

- **Source:** benign domains from Tranco (dataset 18); malicious domains from OpenPhish and
  URLhaus hosts (datasets 10 and 15).
- **Data used for the shipped model** (`autopwn/intel/domain_model.json`):

  | Split | Size | Accuracy | Precision | Recall | F1 |
  |---|---|---|---|---|---|
  | Training | 52,000 benign + 40,000 malicious | — | — | — | — |
  | Hold-out (20%) | 18,400 | 0.851 | 0.848 | 0.796 | 0.821 |
  | Unseen benign domains | 10,000 | 0.990 | — | — | — |

- **Model:** logistic regression on 15 hand-made lexical features (length, entropy, digits,
  hyphens, subdomain depth, risky TLD, phishing words such as `login` and `verify`, brand
  names outside their own domain, punycode…). Pure Python, no ML libraries.
- **Decision threshold:** 0.817, chosen as the lowest score whose false-positive rate on the
  10,000 unseen benign domains stays at or below 1%.
- **Use in AutoPwn:**
  - In Stage 4e, outside domains that no feed lists get a score.
  - A score above the threshold becomes a **low-severity, Inconclusive** finding (CVSS 3.1),
    never Confirmed.
  - Every score is explained: each feature's weight × value is shown as its share of the
    decision.
  - Retrain with `autopwnai intel train --benign … --malicious …` (40,000 domains per class
    by default).
  - `--eval <labelled CSV>` also scores the model on an external labelled URL dataset such
    as ISCX-URL2016, for comparison with published results.
- **Strengths and academic value:**
  - Covers new domains before any feed lists them, the "zero-day domain" gap of blocklists.
  - **Explainable by design:** the supervisor and students see why a domain was flagged,
    which suits a teaching environment better than a black-box model.
  - **Conservative:** the 1% false-positive threshold and the Inconclusive status mean the
    classifier can only suggest, never accuse; another source must confirm it.
  - Reproducible: the training command, data sources and metrics are stored with the model.

---

## F. Traffic data (provided by the lab)

### 20. Lab traffic logs

- **Source:** the lab's own sensors.
- **Formats:**
  - Zeek `conn.log`, `dns.log` and `ssl.log` (TSV or JSON lines);
  - Suricata `eve.json`;
  - firewall logs (iptables/ufw lines, or CSV with `src`/`dst` columns);
  - pcap files, read with tshark.
- **Data:** connections, DNS queries, TLS SNI and JA3 fingerprints from the lab's hosts.
- **Use in AutoPwn:** `autopwnai intel ingest` matches destination IPs, DNS names, SNI and
  JA3 against the indicator store, only for traffic from in-scope lab hosts. It reports
  "host X contacted indicator Y (category, source) N times between t1 and t2".
- **Current limitation:** the ingest reports these contacts on the server but does not yet
  turn them into findings in the dashboard (listed as an open item).
- **Strengths and academic value:**
  - Moves the project from scanning only to detection: it can show that a compromised lab
    host is beaconing to a C2 server.
  - The cyber range simulates exactly that (host `.20` → C2 `.66`), with a known answer.

---

## G. Evaluation datasets

### 21. Cyber range ground truth

- **Source:** AutoPwn's own isolated lab (`deploy/lab`, subnet 172.30.66.0/24), started
  with the server when `AUTOPWN_LAB=1`.
- **Data:** `deploy/lab/ground_truth.json` lists, per host, what a correct scan must find:

  | Host | Service | Expected finding |
  |---|---|---|
  | `.10` | nginx web | exposed `.git` (nuclei `git-config`); CVE-2021-23017 |
  | `.11` | FTP | anonymous login (NSE) |
  | `.12` | SSH | weak SSH algorithms (NSE) |
  | `.13` | Redis | no authentication (NSE) |
  | `.14` | MySQL | open service |
  | `.20 → .66` | workstation → C2 | beacon to a listed C2 (threat intel) |

- **Use in AutoPwn:**
  - The lab tests (`AUTOPWN_LAB=1 pytest`) and the end-to-end server check compare real
    scans against this list.
  - Phase 10 builds the stage metrics on it (planned task T10.2).
- **Strengths and academic value:**
  - A controlled, repeatable environment with a known answer key, so detection rate and
    false positives can be measured per stage, which is what an academic evaluation needs.
  - No real malware: the C2 is simulated and uses a reserved name (`.invalid`).

### 22. Planted-vulnerability benchmark app

- **Source:** built into AutoPwn (`autopwn/eval/targets.py`). A local web app with planted
  flaws, fully offline and deterministic.
- **Data:** ground truth of 5 vulnerability classes: SQL injection, reflected XSS, security
  misconfiguration, sensitive file exposure, insecure cookie flags.
- **Use in AutoPwn:** `autopwnai eval` scores detection against the ground truth
  (precision, recall, false positives). CI runs it on every change and fails on false
  positives.
- **Strengths and academic value:** a regression test for detection quality. Any change
  that adds a false positive is caught before it ships.

### 23. External vulnerable-application catalogue

- **Source:** `autopwn/eval/external_targets.json`.
- **Targets:**
  - web: OWASP Juice Shop, DVWA, WebGoat, bWAPP;
  - network: Metasploitable2;
  - mobile: DIVA, InsecureBankv2, Pivaa.
- **Data:** each target's expected vulnerability classes (ground truth).
- **Use in AutoPwn:** `autopwnai eval --target "<name>"` against a running instance (web
  targets). Network and mobile targets are evaluated through a lab.
- **Strengths and academic value:** these are the community-standard training and benchmark
  applications, so results can be compared with other tools and published work.

### 24. SecLists Web-Content/common.txt

- **Source:** SecLists 2026.2 (Daniel Miessler et al., MIT licence), vendored in
  `deploy/server/wordlists/` with its licence and SHA-256.
- **Data:** 4,751 common web paths.
- **Use in AutoPwn:** the agent's `content_discovery` tool (ffuf) on the server. Time limits
  scale with the list size and the lab's rate.
- **Strengths and academic value:** the de-facto standard discovery wordlist. It is small
  enough to stay within a lab's rules of engagement, while finding the usual exposed paths.

---

## How the datasets work together against false positives

1. **Independent sources must agree.**
   - Stage 5 merges reports of the same issue from nuclei, NSE, OpenVAS and the CVE matcher
     into one finding listing every source.
   - Correlation rules recognize the same problem under different names (for example the
     three names of "anonymous FTP").
2. **Version matches are not trusted alone.** NVD matches stay *Detected* until Stage 6
   confirms them with a safe, read-only check.
3. **Confidence is carried through.** Feed confidences, OpenVAS QoD ≥ 70 and the classifier
   threshold (1% FPR) filter weak signals before they reach the report.
4. **Allowlists suppress known-good infrastructure** (Tranco, CDN parents).
5. **ML only suggests.** Classifier hits are always Inconclusive and low severity.
6. **Prioritization uses exploitation evidence.** CVSS × asset criticality × exposure gives
   the score; CISA KEV raises the band; EPSS orders equal scores. What attackers actually
   use comes first.

## Optional external reputation services (off)

The code supports VirusTotal, AbuseIPDB and AlienVault OTX lookups. They are **off by
default**, because a lookup sends the value outside the server. When enabled, only public
indicators are sent: never a private address, a range, a reserved name or anything in the
lab's scope. URLs are reduced to their host, and every lookup is recorded. On the team
server there is currently no setting to turn them on, so they stay off.

## Keeping the data current

| Data | Refreshed by | Frequency |
|---|---|---|
| NVD, KEV, EPSS | `autopwn-server update-feeds` → `autopwnai data update` | weekly timer |
| Threat-intel feeds (7–16) | `update-feeds` → `autopwnai intel update` | weekly timer |
| nuclei templates | `update-feeds` (shared volume for api and worker) | weekly timer |
| Greenbone feeds | `update-feeds` (pulls the feed containers) | weekly timer |
| Tranco allowlist | `autopwnai intel update --feeds tranco` | manual |
| Custom lab feeds | the supervisor, per lab | per exercise |
| Domain classifier | `autopwnai intel train` | manual |
| nmap/NSE, SecLists | the server image (pinned versions) | per release |
