import { useState, type FormEvent } from "react";
import { api, type User } from "../api";
import { canChange, useAuth } from "../auth";
import { Badge, ErrorBox, Field, Loading, Page, Secret, Tabs, useAction, useLoad } from "../ui";

type Mode = "list" | "add" | "import";

interface Imported {
  username: string;
  display_name?: string;
  one_time_pin?: string;
  error?: string;
}

export default function Users() {
  const { session } = useAuth();
  const edit = canChange(session);
  const [role, setRole] = useState("");
  const { data, error, loading, reload } = useLoad(() => api.get<User[]>("/api/users", { role }), [role]);
  const [mode, setMode] = useState<Mode>("list");
  const [pins, setPins] = useState<Imported[]>([]);
  const [run, busy, actionError] = useAction();

  const toggle = (u: User) =>
    (u.active || confirm(`Enable ${u.username} again?`)) &&
    (!u.active || confirm(`Disable ${u.username}? They are signed out everywhere and can't sign in.`)) &&
    run(async () => (await api.post(`/api/users/${u.username}/active`, { active: !u.active }), reload()));
  const resetPin = (u: User) =>
    confirm(`Give ${u.username} a new one-time PIN? They are signed out.`) &&
    run(async () => setPins([{ username: u.username, one_time_pin: (await api.post<{ one_time_pin: string }>(`/api/users/${u.username}/reset-pin`)).one_time_pin }]));

  return (
    <Page title="Users" sub="Supervisors and viewers sign in here with a password; students use username + PIN, per lab.">
      {edit && (
        <Tabs<Mode>
          tabs={[
            ["list", "All users"],
            ["add", "Add a user"],
            ["import", "Import a roster"],
          ]}
          value={mode}
          onChange={setMode}
        />
      )}
      {pins.length > 0 && <PinList pins={pins} onClose={() => setPins([])} />}
      {mode === "add" && <AddUser onDone={(p) => (setPins(p ? [p] : []), reload())} />}
      {mode === "import" && <ImportRoster onDone={(p) => (setPins(p), reload())} />}
      {mode === "list" && (
        <>
          <div className="filters">
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="">every role</option>
              <option value="student">students</option>
              <option value="supervisor">supervisors</option>
              <option value="viewer">viewers</option>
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
                    <td>{u.role}</td>
                    <td>
                      <Badge kind={u.active ? "open" : "closed"}>{u.active ? "active" : "disabled"}</Badge> {u.must_change && <Badge kind="pending">one-time PIN</Badge>}
                    </td>
                    <td>
<div className="row end">
                      {edit && u.role === "student" && (
                        <button className="small" disabled={busy} onClick={() => resetPin(u)}>
                          reset PIN
                        </button>
                      )}
                      {edit && u.id !== session?.user.id && (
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
  return (
    <div className="panel">
      <div className="row">
        <strong className="grow">One-time PINs — shown once</strong>
        {ok.length > 1 && <button onClick={save}>Download CSV</button>}
        <button onClick={onClose}>Done</button>
      </div>
      {ok.length === 1 ? (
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
      <p className="faint">Each student changes it at first sign-in. The server keeps only a hash.</p>
    </div>
  );
}

function AddUser({ onDone }: { onDone: (pin: Imported | null) => void }) {
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState("student");
  const [password, setPassword] = useState("");
  const [run, busy, error] = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const u = await api.post<User & { one_time_pin?: string }>("/api/users", { username, display_name: name, role, password: role === "student" ? "" : password });
      setUsername("");
      setName("");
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
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="student">student (gets a one-time PIN)</option>
            <option value="supervisor">supervisor</option>
            <option value="viewer">viewer (read-only)</option>
          </select>
        </Field>
        {role !== "student" && (
          <Field label="Password" hint="12 characters or more">
            <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        )}
      </div>
      <ErrorBox error={error} />
      <div className="row end">
        <button className="primary" disabled={busy || !username.trim() || (role !== "student" && !password)}>
          Add
        </button>
      </div>
    </form>
  );
}

function ImportRoster({ onDone }: { onDone: (pins: Imported[]) => void }) {
  const [csv, setCsv] = useState("");
  const [run, busy, error] = useAction();
  const submit = () =>
    run(async () => {
      const r = await api.raw("POST", "/api/users/import", { body: csv, contentType: "text/csv" });
      onDone(await r.json());
      setCsv("");
    });
  return (
    <div className="panel">
      <Field label="Roster (CSV)" hint="one student per line: username[,full name]. Each gets a one-time PIN.">
        <textarea className="mono" rows={10} value={csv} onChange={(e) => setCsv(e.target.value)} placeholder={"ali,Ali Hassan\nsara,Sara Ahmed"} />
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
        <button className="primary" onClick={submit} disabled={busy || !csv.trim()}>
          Import
        </button>
      </div>
      <ErrorBox error={error} />
    </div>
  );
}
