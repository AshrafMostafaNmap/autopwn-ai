import { useState } from "react";
import { api } from "../../api";
import type { Aggregates, LabDetail, Member } from "../../types";
import { Badge, Empty, ErrorBox, Loading, useAction, useLoad } from "../../ui";

const STATUSES = ["detected", "confirmed", "unconfirmed", "inconclusive"];

export function percent(x: number | null | undefined): string {
  return x == null ? "—" : `${Math.round(x * 100)}%`;
}

/** Reports and exports for one lab (or one student's part of it). */
export function ReportPanel({ labId, owners, student = false, tick = 0 }: { labId: string; owners: string[]; student?: boolean; tick?: number }) {
  const [owner, setOwner] = useState("");
  const [signedOnly, setSignedOnly] = useState(false);
  const agg = useLoad(() => api.get<Aggregates>("/api/reports/aggregates", { lab_id: labId, owner }), [labId, owner, tick]);
  const [run, busy, error] = useAction();
  const report = (style: string, fmt: string) => run(() => api.download(`/api/reports/labs/${labId}`, { style, fmt, owner, signed_only: signedOnly || undefined }));
  const a = agg.data;

  return (
    <div>
      <div className="panel">
        <div className="row">
          {!student && (
            <select value={owner} onChange={(e) => setOwner(e.target.value)} aria-label="student">
              <option value="">the whole lab</option>
              {owners.map((o) => (
                <option key={o}>{o}</option>
              ))}
            </select>
          )}
          <label className="check" title="only findings a supervisor has signed off">
            <input type="checkbox" checked={signedOnly} onChange={(e) => setSignedOnly(e.target.checked)} /> signed-off findings only
          </label>
          <span className="grow" />
          <span className="muted">Technical</span>
          <button disabled={busy} onClick={() => report("technical", "html")}>HTML</button>
          <button disabled={busy} onClick={() => report("technical", "pdf")}>PDF</button>
          <span className="muted">Executive</span>
          <button disabled={busy} onClick={() => report("executive", "html")}>HTML</button>
          <button disabled={busy} onClick={() => report("executive", "pdf")}>PDF</button>
          <button disabled={busy} onClick={() => run(() => api.download("/api/reports/findings.csv", { lab_id: labId, owner, signed_off: signedOnly || undefined }))}>
            CSV
          </button>
        </div>
        <p className="faint">Reports list confirmed findings as findings and the rest apart, never as confirmed. They are made on the server and downloaded here; nothing is sent anywhere else.</p>
        <ErrorBox error={error} />
      </div>
      <ErrorBox error={agg.error} />
      <Loading loading={agg.loading && !a} />
      {a && !a.total && <Empty>No findings yet.</Empty>}
      {a && a.total > 0 && (
        <>
          <div className="stats">
            <div className="stat">
              <b>{a.total}</b>
              <span>findings</span>
            </div>
            <div className="stat">
              <b>{percent(a.fix_rate)}</b>
              <span>of real issues fixed</span>
            </div>
            {Object.entries(a.remediation).map(([k, n]) => (
              <div className="stat" key={k}>
                <b>{n}</b>
                <span>{k.replace(/_/g, " ")}</span>
              </div>
            ))}
          </div>
          <div className="grid2">
            <div className="panel">
              <h3>Severity × status</h3>
              <table>
                <thead>
                  <tr>
                    <th />
                    {STATUSES.map((s) => (
                      <th key={s} className="num">
                        {s}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {a.matrix.map((m) => (
                    <tr key={m.severity}>
                      <td>
                        <Badge kind={m.severity} />
                      </td>
                      {STATUSES.map((s) => (
                        <td key={s} className={`num ${m[s] ? "" : "faint"}`}>
                          {m[s]}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="panel">
              <h3>Assets</h3>
              <table>
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Worst</th>
                    <th className="num">Findings</th>
                    <th className="num">Distinct</th>
                    {!student && <th className="num">Students</th>}
                    <th className="num">Max CVSS</th>
                  </tr>
                </thead>
                <tbody>
                  {a.assets.map((x) => (
                    <tr key={x.address}>
                      <td className="mono">{x.address}</td>
                      <td>
                        <Badge kind={x.worst} />
                      </td>
                      <td className="num">{x.findings}</td>
                      <td className="num">{x.distinct}</td>
                      {!student && <td className="num">{x.students}</td>}
                      <td className="num">{x.max_cvss?.toFixed(1) ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          {!student && (
            <div className="panel">
              <h3>Per student</h3>
              <table>
                <thead>
                  <tr>
                    <th>Student</th>
                    <th className="num">Findings</th>
                    <th className="num">Confirmed</th>
                    <th className="num">Critical/high confirmed</th>
                    <th className="num">Signed off</th>
                    <th className="num">Fixed</th>
                    <th className="num">Assets</th>
                    <th className="num">Mean CVSS</th>
                  </tr>
                </thead>
                <tbody>
                  {a.students.map((s) => (
                    <tr key={s.owner}>
                      <td>{s.owner}</td>
                      <td className="num">{s.findings}</td>
                      <td className="num">{s.confirmed}</td>
                      <td className="num">{s.critical_high}</td>
                      <td className="num">{s.signed_off}</td>
                      <td className="num">{s.fixed}</td>
                      <td className="num">{s.assets}</td>
                      <td className="num">{s.mean_cvss?.toFixed(1) ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export default function Reports({ lab, tick }: { lab: LabDetail; tick: number }) {
  const owners = (Array.isArray(lab.members) ? (lab.members as Member[]) : []).map((m) => m.username).sort();
  return <ReportPanel labId={lab.id} owners={owners} tick={tick} />;
}
