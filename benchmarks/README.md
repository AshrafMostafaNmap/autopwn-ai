# AutoPwn AI — Benchmarks

Ground-truth targets for the evaluation harness (`autopwn.eval`). Each target
lists the vulnerability classes (`autopwn.detect.signatures.VULN_CLASSES` ids) it
is known to contain; the harness runs the real, non-destructive detection →
safe-verification pipeline and scores the verified findings against that list
(detection rate, **false positives**, false negatives, precision, F1).

The harness is a server-side command: it needs the `[server]` extra (a checkout
with `pip install -e ".[dev,server]"`, or the team server). On a student install
`autopwnai eval` stops with "this command runs on the team server".

## Offline (always runnable)

The **planted-web** target is an in-process, deliberately-vulnerable HTTP app
served on localhost. It needs no external services and is fully deterministic —
this is what CI runs (`autopwnai eval`, after the test suite). The command exits
with 1 if there is any false positive, so it works as a gate.

```bash
autopwnai eval                         # the planted target, Markdown report
autopwnai eval --out report.json       # also write the regression report as JSON
```

```python
from autopwn.eval import run_local_benchmark
run = run_local_benchmark()
print(run.report.to_markdown())
```

Ground truth: `sqli`, `xss_reflected`, `security_misconfig`, `sensitive_file`,
`cookie_flags`.

## External targets (require a reachable instance)

`autopwn/eval/external_targets.json` catalogues real intentionally-vulnerable apps
with their ground truth: OWASP Juice Shop, DVWA, WebGoat, bWAPP (web); Metasploitable2
(network); DIVA, InsecureBankv2, Pivaa (mobile). They are marked
`requires_instance`: stand up the instance, set its `base_url` in the JSON, then run
the harness against it. The file ships inside the package, so the command also works
in the server image (`autopwn-server compose exec api autopwnai eval --target …`):

```bash
docker run -p 3000:3000 bkimminich/juice-shop   # then:
autopwnai eval --target "OWASP Juice Shop"
```

Only **web** targets run through `autopwnai eval --target`; the harness refuses
network and mobile targets. Evaluate those through a lab instead: the agent's
recon and detection tools (or `start_scan`) against the host IP, or the APK path,
compared by hand with the ground truth listed in the JSON.

## Cyber range

The isolated cyber range (`deploy/lab/`, or `autopwn-server lab on` on a team
server) has its own ground truth in `deploy/lab/ground_truth.json`: the five weak
machines on 172.30.66.0/24 and the harmless C2 beacon (`workstation` .20 → `c2`
.66) for threat intelligence. Stages 1–4 are checked against it with:

```bash
docker compose -f deploy/lab/docker-compose.yml up -d --build
AUTOPWN_LAB=1 pytest tests/pipeline/test_cyber_range.py -v
```
