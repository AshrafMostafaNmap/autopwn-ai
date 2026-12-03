import { useEffect, useState } from "react";
import { api } from "../api";
import { canChange, useAuth } from "../auth";
import { when } from "../format";
import type { Approval } from "../types";
import { Badge, Empty, ErrorBox, Loading, Page, Tabs, useAction, useLoad } from "../ui";

type Show = "pending" | "approved" | "denied" | "expired";

export default function Approvals() {
  const { session } = useAuth();
  const edit = canChange(session);
  const [show, setShow] = useState<Show>("pending");
  const [poll, setPoll] = useState(0);
  useEffect(() => {
    const t = window.setInterval(() => setPoll((p) => p + 1), 5000);
    return () => window.clearInterval(t);
  }, []);
  const { data, error, loading, reload } = useLoad(() => api.get<Approval[]>("/api/approvals", { status: show }), [show, poll]);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [run, busy, actionError] = useAction();
  const decide = (a: Approval, approve: boolean) => run(async () => (await api.post(`/api/approvals/${a.id}/decide`, { approve, note: notes[a.id] ?? "" }), reload()));

  return (
    <Page title="Approvals" sub="Validation checks and other actions waiting for a supervisor. The decision records who made it.">
      <Tabs<Show>
        tabs={[
          ["pending", "Waiting"],
          ["approved", "Approved"],
          ["denied", "Denied"],
          ["expired", "Expired"],
        ]}
        value={show}
        onChange={setShow}
      />
      <ErrorBox error={error || actionError} />
      <Loading loading={loading && !data} />
      {data && !data.length && <Empty>{show === "pending" ? "Nothing is waiting." : "None."}</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Requested</th>
              <th>Student</th>
              <th>Lab</th>
              <th>What</th>
              <th>Why</th>
              <th>{show === "pending" ? "" : "Decided"}</th>
            </tr>
          </thead>
          <tbody>
            {data.map((a) => (
              <tr key={a.id}>
                <td className="muted">{when(a.created_at)}</td>
                <td>{a.requested_by}</td>
                <td className="mono">{a.lab_id}</td>
                <td>
                  <Badge kind={a.kind} /> <span className="mono">{a.what}</span>
                </td>
                <td className="muted">{a.why}</td>
                <td>
                  {show === "pending" && edit ? (
                    <div className="row">
                      <input placeholder="note (optional)" value={notes[a.id] ?? ""} onChange={(e) => setNotes({ ...notes, [a.id]: e.target.value })} />
                      <button className="primary small" disabled={busy} onClick={() => decide(a, true)}>
                        approve
                      </button>
                      <button className="small danger" disabled={busy} onClick={() => decide(a, false)}>
                        deny
                      </button>
                    </div>
                  ) : (
                    <span className="muted">
                      <Badge kind={a.status} /> {a.decided_by ? `by ${a.decided_by} ` : ""}
                      {when(a.decided_at)}
                      {a.note ? ` — ${a.note}` : ""}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}
