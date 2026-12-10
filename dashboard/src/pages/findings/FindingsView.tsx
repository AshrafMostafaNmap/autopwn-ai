import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../../api";
import { SEVERITIES, plural, when } from "../../format";
import { FINDING_STATUSES, type FindingList, type FindingStats } from "../../types";
import { Badge, Empty, ErrorBox, Loading, RemediationBadge, useAction, useLoad } from "../../ui";

export interface Filters {
  severity: string[];
  status: string;
  remediation: string;
  address: string;
  owner: string;
  q: string;
  signed: "" | "yes" | "no";
}

export const NO_FILTERS: Filters = { severity: [], status: "", remediation: "", address: "", owner: "", q: "", signed: "" };

export function filterParams(f: Filters): Record<string, string | boolean | undefined> {
  return {
    severity: f.severity.join(","),
    status: f.status,
    remediation: f.remediation,
    address: f.address,
    owner: f.owner,
    q: f.q.trim(),
    signed_off: f.signed === "" ? undefined : f.signed === "yes",
  };
}

type Sort = "severity" | "cvss" | "risk" | "address" | "status" | "owner" | "updated" | "title";

/** Statistics, filters and the sortable list. `labId` empty = every lab;
 * `student` hides the owner column (it is always you). */
export default function FindingsView({ labId, student = false, tick = 0 }: { labId?: string; student?: boolean; tick?: number }) {
  const [f, setF] = useState<Filters>(NO_FILTERS);
  const [sort, setSort] = useState<{ by: Sort; desc: boolean }>({ by: "severity", desc: true });
  const params = { lab_id: labId, ...filterParams(f), sort: sort.by, order: sort.desc ? "desc" : "asc" };
  const list = useLoad(() => api.get<FindingList>("/api/findings", params), [JSON.stringify(params), tick]);
  const stats = useLoad(() => api.get<FindingStats>("/api/findings/stats", { lab_id: labId }), [labId, tick]);
  const set = (patch: Partial<Filters>) => setF({ ...f, ...patch });
  const toggleSeverity = (s: string) => set({ severity: f.severity.includes(s) ? f.severity.filter((x) => x !== s) : [...f.severity, s] });
  const head = (by: Sort, label: string, num = false) => (
    <th className={num ? "num" : undefined} aria-sort={sort.by === by ? (sort.desc ? "descending" : "ascending") : undefined}>
      <button onClick={() => setSort({ by, desc: sort.by === by ? !sort.desc : by !== "address" && by !== "owner" && by !== "title" })}>
        {label}
        {sort.by === by ? (sort.desc ? " ↓" : " ↑") : ""}
      </button>
    </th>
  );
  const [run, exporting, exportError] = useAction();
  const s = stats.data;
  const filtered = JSON.stringify(f) !== JSON.stringify(NO_FILTERS);

  return (
    <div>
      {s && <Stats stats={s} active={f.severity} onSeverity={toggleSeverity} onAsset={(a) => set({ address: f.address === a ? "" : a })} student={student} />}
      <div className="filters">
        <input type="search" placeholder="search title, address, ID" value={f.q} onChange={(e) => set({ q: e.target.value })} />
        <select value={f.status} onChange={(e) => set({ status: e.target.value })} aria-label="status">
          <option value="">any status</option>
          {FINDING_STATUSES.map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
        <select value={f.remediation} onChange={(e) => set({ remediation: e.target.value })} aria-label="remediation">
          <option value="">any remediation</option>
          <option value="open">open</option>
          <option value="in_progress">in progress</option>
          <option value="fixed">fixed</option>
          <option value="reopened">reopened</option>
        </select>
        <select value={f.signed} onChange={(e) => set({ signed: e.target.value as Filters["signed"] })} aria-label="sign-off">
          <option value="">signed off or not</option>
          <option value="yes">signed off</option>
          <option value="no">not signed off</option>
        </select>
        {!student && s && (
          <select value={f.owner} onChange={(e) => set({ owner: e.target.value })} aria-label="student">
            <option value="">every student</option>
            {Object.keys(s.owners)
              .sort()
              .map((o) => (
                <option key={o}>{o}</option>
              ))}
          </select>
        )}
        <input placeholder="asset (address)" value={f.address} onChange={(e) => set({ address: e.target.value.trim() })} />
        {filtered && (
          <button className="link" onClick={() => setF(NO_FILTERS)}>
            clear filters
          </button>
        )}
        <span className="grow" />
        {list.data && <span className="faint">{plural(list.data.total, "finding")}</span>}
        <button className="small" disabled={!list.data?.total || exporting} title="these findings, with the filters above, as CSV" onClick={() => run(() => api.download("/api/reports/findings.csv", { lab_id: labId, ...filterParams(f) }))}>
          CSV
        </button>
      </div>
      <ErrorBox error={list.error || stats.error || exportError} />
      <Loading loading={list.loading && !list.data} />
      {list.data && !list.data.items.length && <Empty>{filtered ? "Nothing matches these filters." : "No findings yet."}</Empty>}
      {list.data && list.data.items.length > 0 && (
        <table>
          <thead>
            <tr>
              {head("severity", "Severity")}
              {head("title", "Finding")}
              {head("address", "Asset")}
              {!student && head("owner", "Student")}
              {head("status", "Status")}
              <th>Remediation</th>
              {head("cvss", "CVSS", true)}
              {head("risk", "Risk", true)}
              {head("updated", "Updated")}
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((x) => (
              <tr key={x.id}>
                <td>
                  <Badge kind={x.severity} />
                </td>
                <td>
                  <Link to={`/findings/${x.id}`}>{x.title}</Link>
                  <div className="faint mono">
                    {x.finding_id}
                    {x.cve.length ? ` · ${x.cve.slice(0, 2).join(", ")}` : ""}
                    {x.source === "agent" ? " · agent" : ""}
                  </div>
                </td>
                <td className="mono">
                  {x.address}
                  {x.port ? `:${x.port}` : ""}
                </td>
                {!student && <td>{x.owner}</td>}
                <td>
                  <Badge kind={x.status} /> {x.signed_off_by && <span title={`signed off by ${x.signed_off_by}`}>✓</span>}
                </td>
                <td>
                  <RemediationBadge status={x.remediation_status} />
                </td>
                <td className="num">{x.cvss ? x.cvss.toFixed(1) : "—"}</td>
                <td className="num">{x.risk_score != null ? x.risk_score.toFixed(1) : "—"}</td>
                <td className="muted">{when(x.updated_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Stats({ stats, active, onSeverity, onAsset, student }: { stats: FindingStats; active: string[]; onSeverity: (s: string) => void; onAsset: (a: string) => void; student: boolean }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => stats.severity[s] ?? 0));
  const confirmed = stats.status.confirmed ?? 0;
  const fixed = stats.remediation.fixed ?? 0;
  return (
    <div className="grid2 gap-below">
      <div className="panel">
        <div className="stats">
          <div className="stat">
            <b>{stats.total}</b>
            <span>findings</span>
          </div>
          <div className="stat">
            <b>{confirmed}</b>
            <span>confirmed</span>
          </div>
          <div className="stat">
            <b>{stats.signed_off}</b>
            <span>signed off</span>
          </div>
          <div className="stat">
            <b>{fixed}</b>
            <span>fixed{stats.remediation.reopened ? ` · ${stats.remediation.reopened} reopened` : ""}</span>
          </div>
        </div>
        <table className="bars">
          <tbody>
            {SEVERITIES.map((s) => (
              <tr key={s} className={`clickable ${active.includes(s) ? "selected" : ""}`} onClick={() => onSeverity(s)} title="filter by this severity">
                <td className="bar-label">
                  <Badge kind={s} />
                </td>
                <td>
                  <div className="bar">
                    <i className={`sev-${s}`} style={{ width: `${((stats.severity[s] ?? 0) / max) * 100}%` }} />
                  </div>
                </td>
                <td className="num">{stats.severity[s] ?? 0}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="panel">
        <h3>Most exposed assets</h3>
        {!stats.assets.length && <p className="faint">None yet.</p>}
        <table>
          <tbody>
            {stats.assets.map((a) => (
              <tr key={a.address} className="clickable" onClick={() => onAsset(a.address)} title="filter by this asset">
                <td className="mono">{a.address}</td>
                <td>
                  <Badge kind={a.worst} />
                </td>
                <td className="muted">
                  {plural(a.findings, "finding")}, {a.confirmed} confirmed
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!student && Object.keys(stats.owners).length > 0 && (
          <p className="faint">
            {Object.entries(stats.owners)
              .sort((a, b) => b[1] - a[1])
              .map(([o, n]) => `${o} ${n}`)
              .join(" · ")}
          </p>
        )}
      </div>
    </div>
  );
}
