import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../../api";
import { canChange, isStaff, useAuth } from "../../auth";
import { useLabEvents } from "../../events";
import { datetime, when } from "../../format";
import { REMEDIATION_STEPS, type FindingDetail as Detail, type FindingEvent } from "../../types";
import { Badge, ErrorBox, Loading, Page, RemediationBadge, useAction, useLoad } from "../../ui";

const LABEL: Record<string, string> = { open: "Back to open", in_progress: "Start fixing", fixed: "Mark fixed", reopened: "Reopen" };

export default function FindingDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const { session } = useAuth();
  const staff = isStaff(session);
  const edit = canChange(session);
  const { data: f, error, loading, reload } = useLoad(() => api.get<Detail>(`/api/findings/${id}`), [id]);
  const [retesting, setRetesting] = useState(false);
  useLabEvents(f?.lab_id, (e) => {
    if (e.kind.startsWith("finding.") && Number(e.data.id) === f?.id) {
      if (e.kind === "finding.retest") setRetesting(false);
      reload();
    }
  });
  const [note, setNote] = useState("");
  const [run, busy, actionError] = useAction();
  const act = (path: string, body: object) => run(async () => (await api.post(`/api/findings/${id}/${path}`, body), setNote(""), reload()));
  const retest = () => run(async () => (await api.post(`/api/findings/${id}/retest`), setRetesting(true), reload()));

  if (!f) {
    return (
      <Page title="Finding">
        <ErrorBox error={error} />
        <Loading loading={loading} />
      </Page>
    );
  }
  const d = f.finding;
  const v = d.validation ?? {};
  const canRetest = !!v.recipe;
  return (
    <Page
      title={
        <>
          <button className="link" onClick={() => nav(-1)}>
            Findings
          </button>{" "}
          / {f.title}
        </>
      }
      sub={
        <span className="row">
          <Badge kind={f.severity} /> <Badge kind={f.status} /> <RemediationBadge status={f.remediation_status} />
          {f.signed_off_by && <Badge kind="approved">signed off by {f.signed_off_by}</Badge>}
          <span className="mono faint">{f.finding_id}</span>
        </span>
      }
    >
      <ErrorBox error={actionError} />
      <div className="grid2">
        <div className="panel">
          <h3>What and where</h3>
          <dl className="kv">
            <dt>Asset</dt>
            <dd className="mono">
              {f.address}
              {f.port ? `:${f.port}` : ""}
              {f.url ? ` — ${f.url}` : ""}
            </dd>
            {staff && (
              <>
                <dt>Student</dt>
                <dd>{f.owner}</dd>
                <dt>Lab</dt>
                <dd>
                  <Link to={`/labs/${f.lab_id}?tab=findings`} className="mono">
                    {f.lab_id}
                  </Link>
                </dd>
              </>
            )}
            <dt>Found by</dt>
            <dd>
              {f.source === "agent" ? "the student's agent" : "a server scan"}
              {f.scan_id ? <span className="mono faint"> {f.scan_id}</span> : null}
              {d.sources?.length ? <span className="muted"> ({d.sources.join(", ")})</span> : null}
            </dd>
            <dt>CVSS</dt>
            <dd>
              {f.cvss ? f.cvss.toFixed(1) : "—"} <span className="mono faint">{d.severity?.cvss_vector}</span>
            </dd>
            {d.risk?.score != null && (
              <>
                <dt>Risk</dt>
                <dd>
                  {d.risk.score.toFixed(1)} {d.risk.band && <Badge kind={d.risk.band} />}
                  <span className="muted">
                    {" "}
                    {[d.risk.criticality && `criticality ${d.risk.criticality}`, d.risk.exposure && `exposure ${d.risk.exposure}`].filter(Boolean).join(", ")}
                  </span>
                </dd>
              </>
            )}
            {(f.cve.length > 0 || d.cwe || d.owasp) && (
              <>
                <dt>References</dt>
                <dd className="mono">{[...f.cve, d.cwe, d.owasp].filter(Boolean).join(" · ")}</dd>
              </>
            )}
            <dt>First seen</dt>
            <dd>{datetime(f.created_at)}</dd>
            <dt>Updated</dt>
            <dd>{when(f.updated_at)}</dd>
          </dl>
          {d.description && <p>{d.description}</p>}
        </div>

        <div className="panel">
          <h3>Validation</h3>
          {f.status === "detected" ? (
            <p className="muted">Detected only: no safe check has reproduced it yet. Detected is not validated.</p>
          ) : (
            <dl className="kv">
              <dt>Outcome</dt>
              <dd>
                <Badge kind={v.outcome ?? f.status} /> {v.method && <span className="mono">{v.method}</span>}
              </dd>
              {v.approved_by && (
                <>
                  <dt>Approved by</dt>
                  <dd>{v.approved_by}</dd>
                </>
              )}
              {v.at && (
                <>
                  <dt>Checked</dt>
                  <dd>{datetime(v.at)}</dd>
                </>
              )}
              {v.note && (
                <>
                  <dt>Note</dt>
                  <dd>{v.note}</dd>
                </>
              )}
            </dl>
          )}
          {v.retests && v.retests.length > 0 && (
            <>
              <h3>Retests</h3>
              <ul className="timeline">
                {[...v.retests].reverse().map((r) => (
                  <li key={r.at}>
                    <Badge kind={r.verdict === "fixed" ? "fixed" : r.verdict === "still vulnerable" ? "reopened" : "inconclusive"}>{r.verdict}</Badge> <span className="muted">{datetime(r.at)}</span>
                    {r.note && <div className="faint">{r.note}</div>}
                  </li>
                ))}
              </ul>
            </>
          )}
          {edit && (
            <>
              <h3>Supervisor</h3>
              <input className="wide" placeholder="note (optional, kept in the history)" value={note} onChange={(e) => setNote(e.target.value)} />
              <div className="row gap-above">
                {!f.signed_off_by ? (
                  <button className="primary" disabled={busy || f.status !== "confirmed"} title={f.status !== "confirmed" ? "only confirmed findings can be signed off" : ""} onClick={() => act("signoff", { note })}>
                    Sign off
                  </button>
                ) : (
                  <button disabled={busy} onClick={() => act("signoff", { note, withdraw: true })}>
                    Withdraw sign-off
                  </button>
                )}
                {REMEDIATION_STEPS[f.remediation_status].map((s) => (
                  <button key={s} disabled={busy} onClick={() => act("remediation", { status: s, note })}>
                    {LABEL[s]}
                  </button>
                ))}
                <button disabled={busy || retesting || !canRetest} title={canRetest ? "replay the stored safe check" : "never validated: there is no check to replay"} onClick={retest}>
                  {retesting ? "Retesting…" : "Retest"}
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      {(d.evidence?.request || d.evidence?.response || d.evidence?.steps?.length || d.safe_poc) && (
        <div className="panel">
          <h3>Proof</h3>
          {d.safe_poc && <p>{d.safe_poc}</p>}
          {d.evidence?.steps && d.evidence.steps.length > 0 && (
            <ol>
              {d.evidence.steps.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ol>
          )}
          {d.evidence?.request && <pre className="block">{d.evidence.request}</pre>}
          {d.evidence?.response && <pre className="block">{d.evidence.response}</pre>}
        </div>
      )}

      <div className="panel">
        <h3>Evidence files</h3>
        {!f.evidence.length ? (
          <p className="faint">No files kept for this finding.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Kind</th>
                <th>From</th>
                <th>SHA-256</th>
                <th className="num">Size</th>
                <th>Integrity</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {f.evidence.map((e) => (
                <tr key={e.id || e.sha256}>
                  <td>{e.kind}</td>
                  <td className="muted">{[e.source, e.stage].filter(Boolean).join(" · ")}</td>
                  <td className="mono hash">{e.sha256}</td>
                  <td className="num">{e.size.toLocaleString()} B</td>
                  <td>{e.verified ? <Badge kind="confirmed">matches</Badge> : <Badge kind="failed">missing or changed</Badge>}</td>
                  <td>
                    <button className="small" disabled={!e.verified} onClick={() => run(() => api.download(`/api/findings/${f.id}/evidence/${e.sha256}`))}>
                      download
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {(d.remediation || d.detection_guidance) && (
        <div className="grid2">
          {d.remediation && (
            <div className="panel">
              <h3>How to fix it</h3>
              <p className="pre">{d.remediation}</p>
            </div>
          )}
          {d.detection_guidance && (
            <div className="panel">
              <h3>How to detect it</h3>
              <p className="pre">{d.detection_guidance}</p>
            </div>
          )}
        </div>
      )}

      <div className="panel">
        <h3>History</h3>
        <ul className="timeline">
          {[...f.history].reverse().map((h) => (
            <li key={h.id}>
              <strong>{describe(h)}</strong> <span className="muted">by {h.actor}</span> <span className="faint">{datetime(h.ts)}</span>
              {typeof h.data.note === "string" && h.data.note && <div className="muted">“{h.data.note}”</div>}
            </li>
          ))}
        </ul>
      </div>
    </Page>
  );
}

export function describe(h: FindingEvent): string {
  const d = h.data as Record<string, string | undefined>;
  const nice = (s?: string) => (s ?? "").replace(/_/g, " ");
  switch (h.kind) {
    case "found":
      return `found (${d.status}) by ${d.source === "agent" ? "the agent" : "a scan"}`;
    case "status":
      return `status ${d.from} → ${d.to}`;
    case "signoff":
      return "signed off";
    case "signoff.withdrawn":
      return "sign-off withdrawn";
    case "remediation":
      return `remediation ${nice(d.from)} → ${nice(d.to)}${d.why ? ` (${d.why})` : ""}`;
    case "retest.requested":
      return "retest requested";
    case "retest":
      return `retest: ${d.verdict}`;
    default:
      return h.kind;
  }
}
