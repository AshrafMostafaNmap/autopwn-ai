import { useEffect, useState } from "react";
import { api } from "../api";
import { canChange, useAuth } from "../auth";
import { when } from "../format";
import type { Alert } from "../types";
import { Badge, Empty, ErrorBox, Loading, Page, useAction, useLoad } from "../ui";

export default function Alerts() {
  const { session } = useAuth();
  const [all, setAll] = useState(false);
  const [poll, setPoll] = useState(0);
  useEffect(() => {
    const t = window.setInterval(() => setPoll((p) => p + 1), 10000);
    return () => window.clearInterval(t);
  }, []);
  const { data, error, loading, reload } = useLoad(() => api.get<Alert[]>("/api/alerts", { all }), [all, poll]);
  const [run, busy, actionError] = useAction();
  const ack = (a: Alert) => run(async () => (await api.post(`/api/alerts/${a.id}/ack`), reload()));
  return (
    <Page
      title="Alerts"
      sub="Repeated out-of-scope attempts, lockouts after wrong PINs, budgets used up."
      actions={
        <label className="check">
          <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> include acknowledged
        </label>
      }
    >
      <ErrorBox error={error || actionError} />
      <Loading loading={loading && !data} />
      {data && !data.length && <Empty>No open alerts.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Kind</th>
              <th>Lab</th>
              <th>Message</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((a) => (
              <tr key={a.id}>
                <td className="muted">{when(a.ts)}</td>
                <td>
                  <Badge kind={a.acknowledged ? "closed" : "reopened"}>{a.kind}</Badge>
                </td>
                <td className="mono">{a.lab_id ?? "—"}</td>
                <td>{a.message}</td>
                <td>
                  {!a.acknowledged && canChange(session) && (
                    <button className="small" disabled={busy} onClick={() => ack(a)}>
                      acknowledge
                    </button>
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
