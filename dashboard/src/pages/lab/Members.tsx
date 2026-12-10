import { Fragment, useState } from "react";
import { api, type User } from "../../api";
import { canChange, useAuth } from "../../auth";
import { lines } from "../../format";
import type { LabDetail, Member, Permissions } from "../../types";
import { Badge, Empty, ErrorBox, Field, Loading, Secret, useAction, useLoad } from "../../ui";

const SWITCHES: [keyof Permissions, string][] = [
  ["discovery", "discovery"],
  ["port_scan", "port scan"],
  ["vuln_scan", "vuln scan"],
  ["web", "web"],
  ["browser", "browser"],
  ["report_export", "report export"],
  ["mcp", "MCP"],
];

export function permissionSummary(p: Partial<Permissions>): string {
  const off = SWITCHES.filter(([k]) => p[k] === false).map(([, label]) => label);
  const parts = [];
  if (off.length) parts.push(`no ${off.join(", ")}`);
  if (p.validation && p.validation !== "approval") parts.push(`validation ${p.validation}`);
  if (p.token_budget) parts.push(`${p.token_budget.toLocaleString()} tokens`);
  if (p.models?.length) parts.push(`models: ${p.models.join(", ")}`);
  return parts.join(" · ") || "lab defaults";
}

export default function Members({ lab, onChange }: { lab: LabDetail; onChange: () => void }) {
  const { session } = useAuth();
  const edit = canChange(session, lab);
  const members = (Array.isArray(lab.members) ? lab.members : []) as Member[];
  const students = useLoad(() => api.get<User[]>("/api/users", { role: "student" }), [lab.id]);
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState("");
  const [pin, setPin] = useState<{ username: string; pin: string } | null>(null);
  const [run, busy, error] = useAction();
  const inLab = new Set(members.map((m) => m.username));
  const candidates = (students.data ?? []).filter((u) => !inLab.has(u.username) && u.active);

  const add = () => run(async () => (await api.post(`/api/labs/${lab.id}/members`, { username: adding }), setAdding(""), onChange()));
  const remove = (u: string) => confirm(`Remove ${u} from ${lab.name}? Their sessions in this lab end.`) && run(async () => (await api.del(`/api/labs/${lab.id}/members/${u}`), onChange()));
  const unlock = (u: string) => run(() => api.post(`/api/labs/${lab.id}/unlock`, { username: u }));
  const resetPin = (u: string) =>
    confirm(`Give ${u} a new one-time PIN? Their current PIN stops working and they are signed out.`) &&
    run(async () => setPin({ username: u, pin: (await api.post<{ one_time_pin: string }>(`/api/users/${u}/reset-pin`)).one_time_pin }));

  return (
    <div>
      {edit && (
        <div className="row gap-below">
          <select value={adding} onChange={(e) => setAdding(e.target.value)}>
            <option value="">add a student…</option>
            {candidates.map((u) => (
              <option key={u.id} value={u.username}>
                {u.username}
                {u.display_name ? ` — ${u.display_name}` : ""}
              </option>
            ))}
          </select>
          <button onClick={add} disabled={!adding || busy}>
            Add
          </button>
          <span className="faint">New students are created on the Users page (or by roster import).</span>
        </div>
      )}
      {pin && <Secret label={`One-time PIN for ${pin.username}`} value={pin.pin} />}
      <ErrorBox error={error || students.error} />
      <Loading loading={students.loading && !students.data} />
      {!members.length && <Empty>No members yet.</Empty>}
      {members.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Student</th>
              <th>Permissions</th>
              <th>Scope slice</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {members.map((m) => (
              <Fragment key={m.id}>
                <tr>
                  <td>
                    <strong>{m.username}</strong> <span className="muted">{m.display_name}</span>{" "}
                    {m.must_change && <Badge kind="pending">one-time PIN</Badge>} {!m.active && <Badge kind="closed">disabled</Badge>}
                  </td>
                  <td className="muted">{permissionSummary(m.permissions)}</td>
                  <td className="mono">{m.scope_slice.length ? m.scope_slice.join(", ") : <span className="faint">whole lab</span>}</td>
                  <td>
<div className="row end">
                    <button className="small" onClick={() => setOpen(open === m.username ? null : m.username)}>
                      {open === m.username ? "close" : edit ? "edit" : "details"}
                    </button>
                    {edit && (
                      <>
                        <button className="small" onClick={() => unlock(m.username)} title="clear a lockout after wrong PINs">
                          unlock
                        </button>
                        <button className="small" onClick={() => resetPin(m.username)}>
                          reset PIN
                        </button>
                        <button className="small danger" onClick={() => remove(m.username)}>
                          remove
                        </button>
                      </>
                    )}
                  </div>
</td>
                </tr>
                {open === m.username && (
                  <tr>
                    <td colSpan={4}>
                      <MemberEditor lab={lab} member={m} edit={edit} onSaved={onChange} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function MemberEditor({ lab, member, edit, onSaved }: { lab: LabDetail; member: Member; edit: boolean; onSaved: () => void }) {
  const [perms, setPerms] = useState<Partial<Permissions>>({ validation: "approval", ...member.permissions });
  const [slice, setSlice] = useState(member.scope_slice.join("\n"));
  const [models, setModels] = useState((member.permissions.models ?? []).join(", "));
  const [run, busy, error] = useAction();
  const [effective, setEffective] = useState<Permissions | null>(null);

  const save = () =>
    run(async () => {
      const out = await api.put<{ effective: Permissions }>(`/api/labs/${lab.id}/members/${member.username}/permissions`, {
        ...perms,
        models: lines(models),
        token_budget: Number(perms.token_budget ?? 0) || 0,
      });
      await api.put(`/api/labs/${lab.id}/members/${member.username}/scope`, { targets: lines(slice) });
      setEffective(out.effective);
      onSaved();
    });

  return (
    <div className="grid2">
      <div>
        <h3>Permissions</h3>
        <div className="row">
          {SWITCHES.map(([k, label]) => (
            <label key={k} className="check">
              <input type="checkbox" disabled={!edit} checked={perms[k] !== false} onChange={(e) => setPerms({ ...perms, [k]: e.target.checked })} />
              {label}
            </label>
          ))}
        </div>
        <Field label="Validation">
          <select value={perms.validation} disabled={!edit} onChange={(e) => setPerms({ ...perms, validation: e.target.value as Permissions["validation"] })}>
            <option value="off">off — findings stay detected</option>
            <option value="approval">needs a supervisor's approval per check</option>
            <option value="allowed">allowed (only if the lab doesn't require approval)</option>
          </select>
        </Field>
        <Field label="Token budget" hint="0 = the server's default per student">
          <input type="number" min={0} step={1000} disabled={!edit} value={perms.token_budget ?? 0} onChange={(e) => setPerms({ ...perms, token_budget: Number(e.target.value) })} />
        </Field>
        <Field label="Models" hint="empty = every model the server offers">
          <input disabled={!edit} value={models} onChange={(e) => setModels(e.target.value)} placeholder="anthropic/claude-sonnet-5-5" />
        </Field>
      </div>
      <div>
        <h3>Scope slice</h3>
        <Field label="Targets inside the lab's scope" hint="empty = the whole lab scope; each entry must lie inside it">
          <textarea className="mono" disabled={!edit} value={slice} onChange={(e) => setSlice(e.target.value)} placeholder={lab.scope.in_scope.join("\n")} />
        </Field>
        {effective && (
          <div className="notice">
            Saved. Effective (never wider than the lab's rules): validation {effective.validation}
            {effective.port_scan ? "" : ", no port scan"}
            {effective.vuln_scan ? "" : ", no vuln scan"}.
          </div>
        )}
        <ErrorBox error={error} />
        {edit && (
          <div className="row end">
            <button className="primary" onClick={save} disabled={busy}>
              Save
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
