import { Fragment, useState } from "react";
import { api } from "../api";
import { canChange, useAuth } from "../auth";
import { datetime } from "../format";
import type { AuditEntry } from "../types";
import { Badge, ErrorBox, Loading, Page, useAction, useLoad } from "../ui";

interface Verify {
  ok: boolean;
  entries: number;
  broken_at?: number | null;
}

export default function Audit() {
  const { session } = useAuth();
  const [labId, setLabId] = useState("");
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [limit, setLimit] = useState(200);
  const [filters, setFilters] = useState({ labId: "", actor: "", action: "", limit: 200 });
  const { data, error, loading } = useLoad(
    () => api.get<AuditEntry[]>("/api/audit", { lab_id: filters.labId, actor: filters.actor, action: filters.action, limit: filters.limit }),
    [filters],
  );
  const [open, setOpen] = useState<number | null>(null);
  const [verify, setVerify] = useState<Verify | null>(null);
  const [run, busy, actionError] = useAction();

  return (
    <Page
      title="Audit trail"
      sub="Every change, sign-in, refusal, approval, model call and scan step, in one hash chain."
      actions={
        <>
          <button disabled={busy} onClick={() => run(async () => setVerify(await api.get<Verify>("/api/audit/verify")))}>
            Verify the chain
          </button>
          {canChange(session) && (
            <>
              <button onClick={() => run(() => api.download("/api/audit/export", { fmt: "jsonl", lab_id: filters.labId }))}>Export JSONL</button>
              <button onClick={() => run(() => api.download("/api/audit/export", { fmt: "csv", lab_id: filters.labId }))}>Export CSV</button>
            </>
          )}
        </>
      }
    >
      {verify && (
        <div className={verify.ok ? "notice" : "error"}>
          {verify.ok ? `The chain is intact: ${verify.entries.toLocaleString()} entries recomputed.` : `The chain is broken at entry ${verify.broken_at}: an entry was changed or removed.`}
        </div>
      )}
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          setFilters({ labId, actor, action, limit });
        }}
      >
        <input placeholder="lab id" value={labId} onChange={(e) => setLabId(e.target.value)} />
        <input placeholder="actor" value={actor} onChange={(e) => setActor(e.target.value)} />
        <input placeholder="action (e.g. tool.call)" value={action} onChange={(e) => setAction(e.target.value)} />
        <select value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
          {[100, 200, 500, 2000].map((n) => (
            <option key={n} value={n}>
              last {n}
            </option>
          ))}
        </select>
        <button>Filter</button>
      </form>
      <ErrorBox error={error || actionError} />
      <Loading loading={loading} />
      {data && (
        <table>
          <thead>
            <tr>
              <th className="num">#</th>
              <th>When</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Result</th>
              <th>Lab</th>
              <th>IP</th>
            </tr>
          </thead>
          <tbody>
            {data.map((e) => (
              <Fragment key={e.seq}>
                <tr className="clickable" onClick={() => setOpen(open === e.seq ? null : e.seq)}>
                  <td className="num faint">{e.seq}</td>
                  <td className="muted">{datetime(e.ts)}</td>
                  <td>
                    {e.actor} <span className="faint">{e.actor_type !== "user" ? e.actor_type : ""}</span>
                  </td>
                  <td className="mono">{e.action}</td>
                  <td>{e.result && <Badge kind={/^(ok|allowed|2\d\d)$/.test(e.result) ? "open" : /denied|refused|locked|4\d\d|error/.test(e.result) ? "refused" : "info"}>{e.result}</Badge>}</td>
                  <td className="mono">{e.lab_id ?? ""}</td>
                  <td className="mono faint">{e.ip ?? ""}</td>
                </tr>
                {open === e.seq && (
                  <tr>
                    <td colSpan={7}>
                      <pre className="block">{JSON.stringify(e.data, null, 2)}</pre>
                      <div className="mono faint">
                        hash {e.hash}
                        <br />
                        prev {e.prev}
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}
