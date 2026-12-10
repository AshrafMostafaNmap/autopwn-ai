import { api } from "../../api";
import { canChange, useAuth } from "../../auth";
import { when } from "../../format";
import type { ScanRow } from "../../types";
import { Badge, Empty, ErrorBox, Loading, useAction, useLoad } from "../../ui";

export default function Scans({ lab, tick }: { lab: { id: string; my_role?: string | null }; tick: number }) {
  const { session } = useAuth();
  const mayCancel = canChange(session, lab) || session?.user.role === "student"; // a student: their own scans
  const { data, error, loading, reload } = useLoad(() => api.get<ScanRow[]>(`/api/labs/${lab.id}/scans`), [lab.id, tick]);
  const [run, busy, actionError] = useAction();
  const cancel = (id: string) => run(async () => (await api.post(`/api/scans/${id}/cancel`), reload()));
  return (
    <div>
      <ErrorBox error={error || actionError} />
      <Loading loading={loading && !data} />
      {data && !data.length && <Empty>No scans in this lab yet.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Scan</th>
              <th>By</th>
              <th>Targets</th>
              <th>Status</th>
              <th>Started</th>
              <th>Finished</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((s) => (
              <tr key={s.id}>
                <td className="mono">{s.id}</td>
                <td>{s.created_by}</td>
                <td className="mono">{s.targets.slice(0, 3).join(", ")}</td>
                <td>
                  <Badge kind={s.status} />
                </td>
                <td className="muted">{when(s.created_at)}</td>
                <td className="muted">{when(s.finished_at)}</td>
                <td>
                  {mayCancel && ["queued", "running"].includes(s.status) && (
                    <button className="small danger" disabled={busy} onClick={() => cancel(s.id)}>
                      cancel
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
