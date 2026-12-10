# Network Playbook — PTES (safe, non-destructive)

## Start with the pipeline
`start_scan(targets=[...])` runs the supervisor's nine-stage pipeline in order:
1. scope check;
2. host discovery (nmap -sn, ICMP/ARP/TCP);
3. port and service enumeration (versions, CPEs);
4. vulnerability scanning (nuclei, safe nmap scripts, OpenVAS, CVE matching,
   threat-intel matching);
5. normalization and deduplication;
6. safe validation;
7. risk = CVSS × criticality × exposure;
8. evidence;
9. the report and the supervisor's dashboard, built from the stored results.

Read its summary, explain the confirmed findings in risk order, and use the
classes below to reason about anything it leaves DETECTED or INCONCLUSIVE.

Discover hosts/services, then flag weak exposure. No exploitation, no brute-force,
no destructive checks. "Default creds" means a *safe* single documented-default
probe only where protocol allows an unauthenticated banner — never a credential
spray.

## Classes to cover (v1)
- **Unauthenticated exposed datastore** — Redis, MongoDB, Elasticsearch,
  Memcached, Docker API open to the network. Verify by a read-only, no-auth
  protocol hello (e.g. Redis `PING`/`INFO`, Mongo `ismaster`) that returns data
  without credentials. Never write, never dump datasets.
- **Cleartext service** — Telnet, FTP, plain HTTP on sensitive hosts, unencrypted
  DB ports reachable. The open cleartext port is the proof.
- **Anonymous FTP** — connect, try the documented `anonymous` login, list nothing;
  the accepted anonymous banner is the proof. No file retrieval.
- **Known-vulnerable version** — map service banner/version → known CVE class
  (heuristic, advisory). Mark DETECTED unless a safe behavioural check confirms.

## Safe-verification rules
- Connect + read-only protocol query only. If confirming needs a write, an auth
  attempt beyond a documented default, or any payload — do NOT do it; leave it
  INCONCLUSIVE and note what a human should check.
