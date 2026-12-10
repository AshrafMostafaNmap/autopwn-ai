import { useEffect, useState } from "react";
import { api } from "../../api";
import { canChange, useAuth } from "../../auth";
import { when } from "../../format";
import type { ChatMessage, LabDetail, WorkspaceRow, WorkspaceSummary } from "../../types";
import { Badge, Empty, ErrorBox, Loading, useAction, useLoad } from "../../ui";

export function workspaceState(w: WorkspaceSummary | null, signedIn: boolean): string {
  if (!w) return signedIn ? "signed in" : "offline";
  if (w.paused) return "paused";
  if (w.busy) return "running";
  return w.online ? "online" : "offline";
}

export default function Sessions({ lab, tick }: { lab: LabDetail; tick: number }) {
  const { session } = useAuth();
  const edit = canChange(session, lab);
  const [poll, setPoll] = useState(0);
  useEffect(() => {
    const t = window.setInterval(() => setPoll((p) => p + 1), 10000);
    return () => window.clearInterval(t);
  }, []);
  const { data, error, loading, reload } = useLoad(() => api.get<WorkspaceRow[]>(`/api/labs/${lab.id}/workspaces`), [lab.id, tick, poll]);
  const [viewing, setViewing] = useState<string | null>(null);
  const [run, busy, actionError] = useAction();

  const pause = (u: string, paused: boolean) => run(async () => (await api.post(`/api/labs/${lab.id}/workspaces/${u}/pause`, { paused }), reload()));
  const stop = (u: string) =>
    confirm(`Stop ${u}'s agent, close the workspace and sign them out of this lab?`) && run(async () => (await api.post(`/api/labs/${lab.id}/workspaces/${u}/stop`), reload()));

  return (
    <div>
      <ErrorBox error={error || actionError} />
      <Loading loading={loading && !data} />
      {data && !data.length && <Empty>No members in this lab yet.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Student</th>
              <th>State</th>
              <th>Agent</th>
              <th className="num">Turns</th>
              <th className="num">Findings</th>
              <th>Last seen</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((r) => {
              const w = r.workspace;
              const state = workspaceState(w, r.sessions.length > 0);
              return (
                <tr key={r.username} className={viewing === r.username ? "selected" : ""}>
                  <td>
                    <strong>{r.username}</strong> <span className="muted">{r.display_name}</span>
                  </td>
                  <td>
                    <Badge kind={state} />
                    {w?.paused && <div className="faint">by {w.paused.by}</div>}
                  </td>
                  <td className="muted">
                    {w?.model ?? "—"}
                    {w?.title ? <div className="faint">{w.title}</div> : null}
                  </td>
                  <td className="num">{w?.turns ?? "—"}</td>
                  <td className="num">{w?.findings ?? "—"}</td>
                  <td className="muted">
                    {when(w?.last_seen ?? r.sessions[0]?.last_seen)}
                    {(w?.ip || r.sessions[0]?.ip) && <div className="faint mono">{w?.ip || r.sessions[0]?.ip}</div>}
                  </td>
                  <td>
<div className="row end">
                    <button className="small" disabled={!w} onClick={() => setViewing(viewing === r.username ? null : r.username)}>
                      {viewing === r.username ? "hide" : "transcript"}
                    </button>
                    {edit && w && (
                      <>
                        <button className="small" disabled={busy} onClick={() => pause(r.username, !w.paused)}>
                          {w.paused ? "resume" : "pause"}
                        </button>
                        <button className="small danger" disabled={busy} onClick={() => stop(r.username)}>
                          stop
                        </button>
                      </>
                    )}
                  </div>
</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {viewing && <Transcript lab={lab} username={viewing} tick={tick + poll} />}
    </div>
  );
}

function Transcript({ lab, username, tick }: { lab: LabDetail; username: string; tick: number }) {
  const { data, error } = useLoad(() => api.get<{ messages: ChatMessage[] }>(`/api/labs/${lab.id}/workspaces/${username}`), [lab.id, username, tick]);
  return (
    <div className="panel gap-above">
      <h3>{username}'s agent</h3>
      <ErrorBox error={error} />
      {data && !data.messages.length && <Empty>Nothing yet.</Empty>}
      <div className="transcript">
        {data?.messages.map((m, i) => (
          <div key={i} className={`msg ${m.role}`}>
            <span className="who">{m.role === "tool" ? `tool · ${m.name ?? ""}` : m.role}</span>
            {m.content}
            {m.tool_calls?.map((c) => (
              <div key={c.id} className="mono faint">
                → {c.name}({JSON.stringify(c.arguments).slice(0, 300)})
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}
