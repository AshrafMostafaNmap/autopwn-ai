import { useState, type FormEvent } from "react";
import { api, type User } from "../api";
import { canChange, isAdmin, useAuth } from "../auth";
import type { LabDetail } from "../types";
import { Badge, ErrorBox, Field, Loading, Page, Secret, Tabs, useAction, useLoad } from "../ui";

type Mode = "list" | "add" | "import";

interface Imported {
  username: string;
  display_name?: string;
  one_time_pin?: string;
  one_time_password?: string;
  error?: string;
}

/** Accounts. An admin manages every account (staff included); a supervisor
 *  adds and imports students into their own labs, resets their PINs and sets
 *  their student number and group; a viewer only reads. */
export default function Users() {
  const { session } = useAuth();
  const admin = isAdmin(session);
  const edit = canChange(session);
  const [role, setRole] = useState("");
  const { data, error, loading, reload } = useLoad(() => api.get<User[]>("/api/users", { role }), [role]);
  const labs = useLoad(() => (edit ? api.get<LabDetail[]>("/api/labs") : Promise.resolve([] as LabDetail[])), [edit]);
  const myLabs = (labs.data ?? []).filter((l) => canChange(session, l));
  const [mode, setMode] = useState<Mode>("list");
  const [pins, setPins] = useState<Imported[]>([]);
  const [editing, setEditing] = useState<string | null>(null);
  const [run, busy, actionError] = useAction();

  const toggle = (u: User) =>
    (u.active || confirm(`Enable ${u.username} again?`)) &&
    (!u.active || confirm(`Disable ${u.username}? They are signed out everywhere and can't sign in.`)) &&
    run(async () => (await api.post(`/api/users/${u.username}/active`, { active: !u.active }), reload()));
  const resetPin = (u: User) =>
    confirm(`Give ${u.username} a new one-time PIN? They are signed out.`) &&
    run(async () => setPins([{ username: u.username, one_time_pin: (await api.post<{ one_time_pin: string }>(`/api/users/${u.username}/reset-pin`)).one_time_pin }]));
  const resetPassword = (u: User) =>
    confirm(`Give ${u.username} a new one-time password? They are signed out and must choose a new one.`) &&
    run(async () => setPins([{ username: u.username, one_time_password: (await api.post<{ one_time_password: string }>(`/api/users/${u.username}/reset-password`)).one_time_password }]));
  const setStaffRole = (u: User, r: string) =>
    confirm(`Make ${u.username} ${r === "admin" ? "an admin (every lab, every account)" : `a ${r}`}? They are signed out.`) &&
    run(async () => (await api.post(`/api/users/${u.username}/role`, { role: r }), reload()));

  return (
    <Page
      title="Users"
      sub={
        admin
          ? "Every account on this server. Staff sign in here with a password; students use username + PIN, per lab."
          : "Students of your labs (and every student, to enrol them). Staff accounts are managed by an admin."
      }
    >
      {edit && (
        <Tabs<Mode>
          tabs={[
            ["list", admin ? "All users" : "Students"],
            ["add", admin ? "Add a user" : "Add a student"],
            ["import", "Import a roster"],
          ]}
          value={mode}
          onChange={setMode}
        />
      )}
      {pins.length > 0 && <PinList pins={pins} onClose={() => setPins([])} />}
      {mode === "add" && <AddUser admin={admin} labs={myLabs} onDone={(p) => (setPins(p ? [p] : []), reload())} />}
      {mode === "import" && <ImportRoster admin={admin} labs={myLabs} onDone={(p) => (setPins(p), reload())} />}
      {mode === "list" && (
        <>
          <div className="filters">
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="">every role</option>
              <option value="student">students</option>
              <option value="supervisor">supervisors</option>
              <option value="viewer">viewers</option>
              {admin && <option value="admin">admins</option>}
            </select>
          </div>
          <ErrorBox error={error || actionError} />
          <Loading loading={loading && !data} />
          {data && (
            <table>
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Number / group</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <strong>{u.username}</strong>
                    </td>
                    <td className="muted">{u.display_name}</td>
                    <td className="muted">{u.email}</td>
                    <td>
                      {editing === u.username ? (
                        <EditNumber user={u} onDone={() => (setEditing(null), reload())} />
                      ) : (
                        <span className="muted">
                          {[u.student_number, u.group].filter(Boolean).join(" · ") || "—"}{" "}
                          {edit && u.role === "student" && (
                            <button className="link" onClick={() => setEditing(u.username)}>
                              edit
                            </button>
                          )}
                        </span>
                      )}
                    </td>
                    <td>
                      {admin && u.role !== "student" && u.id !== session?.user.id ? (
                        <select value={u.role} disabled={busy} onChange={(e) => setStaffRole(u, e.target.value)}>
                          <option value="admin">admin</option>
                          <option value="supervisor">supervisor</option>
                          <option value="viewer">viewer</option>
                        </select>
                      ) : (
                        u.role
                      )}
                    </td>
                    <td>
                      <Badge kind={u.active ? "open" : "closed"}>{u.active ? "active" : "disabled"}</Badge>{" "}
                      {u.must_change && <Badge kind="pending">{u.role === "student" ? "one-time PIN" : "one-time password"}</Badge>}
                    </td>
                    <td>
                      <div className="row end">
                        {edit && u.role === "student" && (
                          <button className="small" disabled={busy} onClick={() => resetPin(u)}>
                            reset PIN
                          </button>
                        )}
                        {admin && u.role !== "student" && u.id !== session?.user.id && (
                          <button className="small" disabled={busy} onClick={() => resetPassword(u)}>
                            reset password
                          </button>
                        )}
                        {admin && u.id !== session?.user.id && (
                          <button className={`small ${u.active ? "danger" : ""}`} disabled={busy} onClick={() => toggle(u)}>
                            {u.active ? "disable" : "enable"}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </Page>
  );
}

function EditNumber({ user, onDone }: { user: User; onDone: () => void }) {
  const [num, setNum] = useState(user.student_number ?? "");
  const [group, setGroup] = useState(user.group ?? "");
  const [run, busy, error] = useAction();
  const save = (e: FormEvent) => {
    e.preventDefault();
    run(async () => (await api.patch(`/api/users/${user.username}`, { student_number: num, group }), onDone()));
  };
  return (
    <form className="row" onSubmit={save}>
      <input value={num} onChange={(e) => setNum(e.target.value)} placeholder="student number" size={12} />
      <input value={group} onChange={(e) => setGroup(e.target.value)} placeholder="group" size={8} />
      <button className="small primary" disabled={busy}>
        save
      </button>
      <ErrorBox error={error} />
    </form>
  );
}

function PinList({ pins, onClose }: { pins: Imported[]; onClose: () => void }) {
  const ok = pins.filter((p) => p.one_time_pin);
  const csv = "username,display_name,one_time_pin\n" + ok.map((p) => `${p.username},${p.display_name ?? ""},${p.one_time_pin}`).join("\n");
  const save = () => {
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "one-time-pins.csv";
    a.click();
    URL.revokeObjectURL(url);
  };
  const password = pins.length === 1 && pins[0].one_time_password;
  return (
    <div className="panel">
      <div className="row">
        <strong className="grow">{password ? "One-time password — shown once" : "One-time PINs — shown once"}</strong>
        {ok.length > 1 && <button onClick={save}>Download CSV</button>}
        <button onClick={onClose}>Done</button>
      </div>
      {password ? (
        <Secret label={pins[0].username} value={password} />
      ) : ok.length === 1 ? (
        <Secret label={ok[0].username} value={ok[0].one_time_pin!} />
      ) : (
        <table>
          <tbody>
            {pins.map((p) => (
              <tr key={p.username}>
                <td>{p.username}</td>
                <td className="mono">{p.one_time_pin ?? <span className="error">{p.error}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="faint">{password ? "They choose their own password at sign-in." : "Each student changes it at first sign-in."} The server keeps only a hash.</p>
    </div>
  );
}

function LabPicker({ labs, value, onChange, required }: { labs: LabDetail[]; value: string; onChange: (v: string) => void; required: boolean }) {
  return (
    <Field label="Lab" hint={required ? "the students join this lab" : "optional: also add them to a lab"}>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">{required ? "choose one of your labs…" : "no lab"}</option>
        {labs.map((l) => (
          <option key={l.id} value={l.id}>
            {l.name} ({l.id})
          </option>
        ))}
      </select>
    </Field>
  );
}

function AddUser({ admin, labs, onDone }: { admin: boolean; labs: LabDetail[]; onDone: (pin: Imported | null) => void }) {
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [number, setNumber] = useState("");
  const [group, setGroup] = useState("");
  const [role, setRole] = useState("student");
  const [lab, setLab] = useState("");
  const [password, setPassword] = useState("");
  const [run, busy, error] = useAction();
  const student = role === "student";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const u = await api.post<User & { one_time_pin?: string }>("/api/users", {
        username,
        display_name: name,
        role,
        email,
        student_number: student ? number : "",
        group: student ? group : "",
        lab_id: student && lab ? lab : null,
        password: student ? "" : password,
      });
      setUsername("");
      setName("");
      setEmail("");
      setNumber("");
      setPassword("");
      onDone(u.one_time_pin ? { username: u.username, one_time_pin: u.one_time_pin } : null);
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="grid2">
        <Field label="Username">
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus />
        </Field>
        <Field label="Full name">
          <input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Role">
          <select value={role} onChange={(e) => setRole(e.target.value)} disabled={!admin}>
            <option value="student">student (gets a one-time PIN)</option>
            {admin && <option value="supervisor">supervisor (runs the labs they create or are added to)</option>}
            {admin && <option value="viewer">viewer (reads the labs they are attached to)</option>}
            {admin && <option value="admin">admin (every lab, every account)</option>}
          </select>
        </Field>
        <Field label="Email">
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </Field>
        {student && (
          <>
            <Field label="Student number">
              <input value={number} onChange={(e) => setNumber(e.target.value)} />
            </Field>
            <Field label="Group">
              <input value={group} onChange={(e) => setGroup(e.target.value)} />
            </Field>
            <LabPicker labs={labs} value={lab} onChange={setLab} required={!admin} />
          </>
        )}
        {!student && (
          <Field label="Password" hint="12 characters or more">
            <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        )}
      </div>
      <ErrorBox error={error} />
      <div className="row end">
        <button className="primary" disabled={busy || !username.trim() || (!student && !password) || (student && !admin && !lab)}>
          Add
        </button>
      </div>
    </form>
  );
}

function ImportRoster({ admin, labs, onDone }: { admin: boolean; labs: LabDetail[]; onDone: (pins: Imported[]) => void }) {
  const [csv, setCsv] = useState("");
  const [lab, setLab] = useState("");
  const [run, busy, error] = useAction();
  const submit = () =>
    run(async () => {
      const r = await api.raw("POST", `/api/users/import${lab ? `?lab_id=${encodeURIComponent(lab)}` : ""}`, { body: csv, contentType: "text/csv" });
      onDone(await r.json());
      setCsv("");
    });
  return (
    <div className="panel">
      <LabPicker labs={labs} value={lab} onChange={setLab} required={!admin} />
      <Field label="Roster (CSV)" hint="one student per line: username[,full name[,email[,student number[,group]]]]. Each gets a one-time PIN.">
        <textarea className="mono" rows={10} value={csv} onChange={(e) => setCsv(e.target.value)} placeholder={"ali,Ali Hassan,ali@uni.edu,2024001,G1\nsara,Sara Ahmed"} />
      </Field>
      <div className="row">
        <input
          type="file"
          accept=".csv,text/csv"
          onChange={async (e) => {
            const f = e.target.files?.[0];
            if (f) setCsv(await f.text());
          }}
        />
        <span className="grow" />
        <button className="primary" onClick={submit} disabled={busy || !csv.trim() || (!admin && !lab)}>
          Import
        </button>
      </div>
      <ErrorBox error={error} />
    </div>
  );
}
