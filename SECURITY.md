# Security policy

## Reporting a vulnerability in AutoPwn AI

Please **do not open a public issue** for security problems in the tool itself.
Use GitHub's private vulnerability reporting (*Security → Report a vulnerability*)
on this repository. Include what you found, how to reproduce it and the version
(`autopwnai --version`). You will get an acknowledgement within a few days.

In scope: anything that could leak provider keys or secrets, run commands outside
the curated toolset, bypass scope/authorization, lab roles, approvals or the audit
log, let one student reach another student's workspace, or let a target, a tool's
output or a feed inject instructions that change the agent's safety behaviour.

## Responsible use

AutoPwn AI performs real network actions. Use it only against systems you own or
are explicitly authorized in writing to test, within the agreed scope. It verifies
findings non-destructively and has no exploitation, exfiltration or denial-of-service
capability by design. On the team server the lab's scope and rules of engagement
are set by its supervisors and enforced on every tool call, and every action goes
into one hash-chained (tamper-evident) audit trail.

## How keys and data are handled

- Provider keys live on the team server only: in `llm.json` in the server's data
  folder (mode 600, installed with `autopwn-server models`) or in the server's
  environment. Every model call goes through the server's gateway; keys are never
  sent to a client, written to logs or shown to the model.
- Secrets that tools encounter are replaced with `«secret:…»` placeholders
  before anything reaches the model.
- Student computers hold no keys, scanners or secrets: PINs and tokens are never
  saved on disk, only the server's pinned TLS certificate is.
- Each student's work (sessions, database, evidence, memory) is kept in their own
  workspace on the server, separate from every other student's.
- Nothing is sent anywhere except to the model providers the lab admin configures
  and the targets in the lab's scope. Threat-intelligence and vulnerability feeds
  are only downloaded; external lookup services (VirusTotal, AbuseIPDB, OTX) are off.
