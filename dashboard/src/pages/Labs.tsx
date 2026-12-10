import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import { canChange, useAuth } from "../auth";
import { lines, when } from "../format";
import type { LabDetail } from "../types";
import { Badge, Empty, ErrorBox, Field, Loading, Page, useAction, useLoad } from "../ui";

export default function Labs() {
  const { session } = useAuth();
  const { data, error, loading, reload } = useLoad(() => api.get<LabDetail[]>("/api/labs"));
  const [creating, setCreating] = useState(false);
  return (
    <Page
      title="Labs"
      sub="The labs you run or watch: each has a scope, rules of engagement, members and staff."
      actions={canChange(session) && <button className="primary" onClick={() => setCreating((c) => !c)}>{creating ? "Cancel" : "New lab"}</button>}
    >
      {creating && <NewLab onDone={reload} />}
      <ErrorBox error={error} />
      <Loading loading={loading && !data} />
      {data && !data.length && <Empty>No labs yet.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Lab</th>
              <th>Status</th>
              <th>Scope</th>
              <th className="num">Members</th>
              <th>Created</th>
              <th>Your role</th>
            </tr>
          </thead>
          <tbody>
            {data.map((lab) => (
              <tr key={lab.id}>
                <td>
                  <Link to={`/labs/${lab.id}`}>{lab.name}</Link> <span className="faint mono">{lab.id}</span>
                </td>
                <td>
                  <Badge kind={lab.open ? "open" : "closed"} />
                </td>
                <td className="mono">
                  {lab.scope.in_scope.slice(0, 3).join(", ")}
                  {lab.scope.in_scope.length > 3 ? " …" : ""}
                </td>
                <td className="num">{typeof lab.members === "number" ? lab.members : lab.members.length}</td>
                <td className="muted">
                  {when(lab.created_at)} by {lab.created_by}
                </td>
                <td>{lab.my_role === "supervisor" ? "co-supervisor" : lab.my_role}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}

function NewLab({ onDone }: { onDone: () => void }) {
  const nav = useNavigate();
  const [name, setName] = useState("");
  const [inScope, setInScope] = useState("");
  const [outScope, setOutScope] = useState("");
  const [run, busy, error] = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const lab = await api.post<LabDetail>("/api/labs", { name, scope: { in_scope: lines(inScope), out_of_scope: lines(outScope) } });
      onDone();
      nav(`/labs/${lab.id}`);
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="grid2">
        <div>
          <Field label="Name">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Week 3 — network services" autoFocus />
          </Field>
        </div>
        <div />
        <Field label="In scope" hint="one per line: addresses, CIDR ranges (at most /16), host names">
          <textarea value={inScope} onChange={(e) => setInScope(e.target.value)} placeholder="172.30.66.0/24" className="mono" />
        </Field>
        <Field label="Excluded" hint="never touched, even inside a range">
          <textarea value={outScope} onChange={(e) => setOutScope(e.target.value)} placeholder="172.30.66.1" className="mono" />
        </Field>
      </div>
      <ErrorBox error={error} />
      <div className="row end">
        <button className="primary" disabled={busy || !name.trim() || !inScope.trim()}>
          Create lab
        </button>
      </div>
    </form>
  );
}
