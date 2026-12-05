import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, type User } from "../../api";
import { canManage, isAdmin, useAuth } from "../../auth";
import { when } from "../../format";
import type { LabDetail } from "../../types";
import { Badge, Empty, ErrorBox, Field, useAction, useLoad } from "../../ui";

const ROLE_HELP: Record<string, string> = {
  owner: "runs the lab and decides who else does",
  supervisor: "co-supervisor: runs the lab (members, approvals, findings)",
  viewer: "reads the lab, changes nothing",
};

/** Who runs this lab: owner(s), co-supervisors, viewers. The owner or an admin
 *  hands out roles; only staff of a lab ever see it. */
export default function Staff({ lab, onChange }: { lab: LabDetail; onChange: () => void }) {
  const { session } = useAuth();
  const nav = useNavigate();
  const manage = canManage(session, lab);
  const staff = lab.staff ?? [];
  const accounts = useLoad(() => (manage ? api.get<User[]>("/api/users") : Promise.resolve([] as User[])), [lab.id, manage]);
  const [who, setWho] = useState("");
  const [role, setRole] = useState("supervisor");
  const [run, busy, error] = useAction();
  const inLab = new Set(staff.map((s) => s.username));
  const candidates = (accounts.data ?? []).filter((u) => u.role !== "student" && u.active && !inLab.has(u.username));
  const picked = candidates.find((u) => u.username === who);

  const add = () => run(async () => (await api.post(`/api/labs/${lab.id}/staff`, { username: who, role: picked?.role === "viewer" ? "viewer" : role }), setWho(""), onChange()));
  const remove = (u: string) => confirm(`Remove ${u} from the staff of ${lab.name}? They no longer see this lab.`) && run(async () => (await api.del(`/api/labs/${lab.id}/staff/${u}`), onChange()));
  const change = (u: string, r: string) => run(async () => (await api.post(`/api/labs/${lab.id}/staff`, { username: u, role: r }), onChange()));
  const deleteLab = () =>
    confirm(`Delete ${lab.name} (${lab.id})? Members are signed out; its scans, findings, approvals and events are removed; workspaces are archived on the server. This cannot be undone.`) &&
    run(async () => (await api.del(`/api/labs/${lab.id}`), nav("/labs")));

  return (
    <div>
      <ErrorBox error={error || accounts.error} />
      {staff.length ? (
        <table>
          <thead>
            <tr>
              <th>Who</th>
              <th>Role in this lab</th>
              <th>Added</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {staff.map((s) => (
              <tr key={s.id}>
                <td>
                  <strong>{s.username}</strong> <span className="muted">{s.display_name}</span>
                </td>
                <td>
                  {manage && s.role !== "viewer" ? (
                    <select value={s.lab_role} disabled={busy} onChange={(e) => change(s.username, e.target.value)}>
                      <option value="owner">owner</option>
                      <option value="supervisor">co-supervisor</option>
                      <option value="viewer">viewer</option>
                    </select>
                  ) : (
                    <Badge kind="info">{s.lab_role === "supervisor" ? "co-supervisor" : s.lab_role}</Badge>
                  )}{" "}
                  <span className="faint">{ROLE_HELP[s.lab_role]}</span>
                </td>
                <td className="muted">
                  {when(s.added_at)} by {s.added_by}
                </td>
                <td>
                  {manage && (
                    <button className="small danger" disabled={busy} onClick={() => remove(s.username)}>
                      remove
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty>No staff recorded{isAdmin(session) ? " — as admin you see it anyway" : ""}.</Empty>
      )}
      {manage && (
        <div className="panel gap-above">
          <div className="grid2">
            <Field label="Add a supervisor or viewer" hint="accounts are created by an admin under Users">
              <select value={who} onChange={(e) => setWho(e.target.value)}>
                <option value="">choose an account…</option>
                {candidates.map((u) => (
                  <option key={u.id} value={u.username}>
                    {u.username} ({u.role}){u.display_name ? ` — ${u.display_name}` : ""}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Role">
              <select value={picked?.role === "viewer" ? "viewer" : role} disabled={picked?.role === "viewer"} onChange={(e) => setRole(e.target.value)}>
                <option value="supervisor">co-supervisor</option>
                <option value="owner">owner</option>
                <option value="viewer">viewer</option>
              </select>
            </Field>
          </div>
          <div className="row end">
            <button className="primary" disabled={busy || !who} onClick={add}>
              Add to staff
            </button>
          </div>
        </div>
      )}
      {manage && (
        <div className="panel gap-above">
          <div className="row">
            <span className="grow muted">Delete this lab and everything recorded in it. The audit trail stays.</span>
            <button className="danger" disabled={busy} onClick={deleteLab}>
              Delete lab
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
