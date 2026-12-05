import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api, type Preferences, type User } from "../api";
import { isStaff, useAuth } from "../auth";
import { datetime, when } from "../format";
import { Badge, Empty, ErrorBox, Field, Loading, Page, Tabs, useAction, useLoad } from "../ui";

type Tab = "profile" | "preferences" | "secret" | "history";

interface ProfileData extends Omit<User, "labs"> {
  labs: { id: string; name: string; open: boolean; role: string | null }[];
  offered_models: string[];
}

interface HistoryLab {
  id: string;
  name: string;
  exists: boolean;
  role: string | null;
  scans: { id: string; status: string; created_at: number; targets: string[] }[];
  findings: { total: number; severity: Record<string, number>; status: Record<string, number>; signed_off: number } | null;
  ai: { calls: number; tokens: number; cost_usd: number };
  sessions: { id: string; title: string; turns: number; updated: number; model: string; verified: number }[];
  decisions?: number;
}

interface History {
  totals: { labs: number; scans: number; findings: number; ai_calls: number; ai_tokens: number; ai_cost_usd: number; exports: number };
  labs: HistoryLab[];
  exports: { ts: number; lab_id: string | null; what: string | null }[];
}

export default function Profile() {
  const { session } = useAuth();
  const [tab, setTab] = useState<Tab>("profile");
  const { data, error, loading, reload } = useLoad(() => api.get<ProfileData>("/api/me/profile"));
  const staff = isStaff(session);
  return (
    <Page title="Profile" sub={staff ? "Your account, your preferences and your work across labs." : "Your account, your preferences and your work across every lab you were in."}>
      <Tabs<Tab>
        tabs={[
          ["profile", "Personal data"],
          ["preferences", "Preferences"],
          ["secret", staff ? "Password" : "PIN"],
          ["history", "History"],
        ]}
        value={tab}
        onChange={setTab}
      />
      <ErrorBox error={error} />
      <Loading loading={loading && !data} />
      {data && tab === "profile" && <Personal data={data} onSaved={reload} />}
      {data && tab === "preferences" && <Prefs data={data} onSaved={reload} />}
      {tab === "secret" && (staff ? <PasswordForm /> : <PinForm />)}
      {tab === "history" && <HistoryView />}
    </Page>
  );
}

function Personal({ data, onSaved }: { data: ProfileData; onSaved: () => void }) {
  const { updateUser } = useAuth();
  const [name, setName] = useState(data.display_name);
  const [email, setEmail] = useState(data.email ?? "");
  const [run, busy, error] = useAction();
  const [saved, setSaved] = useState(false);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setSaved(false);
    run(async () => {
      const u = await api.patch<ProfileData>("/api/me/profile", { display_name: name, email });
      updateUser({ display_name: u.display_name, email: u.email });
      setSaved(true);
      onSaved();
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="grid2">
        <Field label="Username" hint="your sign-in name; it does not change">
          <input value={data.username} disabled />
        </Field>
        <Field label="Role">
          <input value={data.role} disabled />
        </Field>
        <Field label="Full name">
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <Field label="Email">
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={254} />
        </Field>
        {data.role === "student" && (
          <>
            <Field label="Student number" hint="set by your supervisor">
              <input value={data.student_number || "—"} disabled />
            </Field>
            <Field label="Group" hint="set by your supervisor">
              <input value={data.group || "—"} disabled />
            </Field>
          </>
        )}
      </div>
      <ErrorBox error={error} />
      <div className="row end">
        {saved && <span className="muted">saved</span>}
        <button className="primary" disabled={busy}>
          Save
        </button>
      </div>
      <h3 className="gap-above">Labs</h3>
      {data.labs.length ? (
        <table>
          <tbody>
            {data.labs.map((l) => (
              <tr key={l.id}>
                <td>{data.role === "student" ? l.name : <Link to={`/labs/${l.id}`}>{l.name}</Link>}</td>
                <td className="mono faint">{l.id}</td>
                <td>{l.role}</td>
                <td>
                  <Badge kind={l.open ? "open" : "closed"} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty>{data.role === "student" ? "You are not in a lab yet." : "You are not staff of any lab yet."}</Empty>
      )}
    </form>
  );
}

function Prefs({ data, onSaved }: { data: ProfileData; onSaved: () => void }) {
  const p: Preferences = data.preferences ?? {};
  const [model, setModel] = useState(p.model ?? "");
  const [mode, setMode] = useState(p.mode ?? "autonomous");
  const [theme, setTheme] = useState(p.ui?.theme ?? "system");
  const [compact, setCompact] = useState(!!p.ui?.compact);
  const [pageSize, setPageSize] = useState(p.ui?.page_size ?? 100);
  const [run, busy, error] = useAction();
  const [saved, setSaved] = useState(false);
  useEffect(() => applyUiPreferences({ theme, compact }), [theme, compact]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setSaved(false);
    run(async () => {
      await api.patch("/api/me/profile", { preferences: { model: model || null, mode, ui: { theme, compact, page_size: pageSize } } });
      setSaved(true);
      onSaved();
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <p className="muted">These follow you into every lab. A choice you make inside one lab (in the AutoPwn app) wins there.</p>
      <div className="grid2">
        <Field label="Preferred model" hint="used when a lab offers it">
          <select value={model} onChange={(e) => setModel(e.target.value)}>
            <option value="">the lab's first model</option>
            {data.offered_models.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
            {model && !data.offered_models.includes(model) && <option value={model}>{model} (not offered now)</option>}
          </select>
        </Field>
        <Field label="AI mode" hint="human-in-the-loop asks before each active step">
          <select value={mode} onChange={(e) => setMode(e.target.value as "autonomous" | "hitl")}>
            <option value="autonomous">autonomous</option>
            <option value="hitl">human in the loop</option>
          </select>
        </Field>
        <Field label="Theme">
          <select value={theme} onChange={(e) => setTheme(e.target.value as "system" | "dark" | "light")}>
            <option value="system">follow the system</option>
            <option value="dark">dark</option>
            <option value="light">light</option>
          </select>
        </Field>
        <Field label="Rows per page" hint="findings tables, 10 to 500">
          <input type="number" min={10} max={500} value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} />
        </Field>
        <label className="check">
          <input type="checkbox" checked={compact} onChange={(e) => setCompact(e.target.checked)} /> compact tables
        </label>
      </div>
      <ErrorBox error={error} />
      <div className="row end">
        {saved && <span className="muted">saved</span>}
        <button className="primary" disabled={busy}>
          Save preferences
        </button>
      </div>
    </form>
  );
}

/** Theme and density on the page itself (kept in the profile, not the browser). */
export function applyUiPreferences(ui: { theme?: string; compact?: boolean } | undefined): void {
  const root = document.documentElement;
  if (ui?.theme && ui.theme !== "system") root.dataset.theme = ui.theme;
  else delete root.dataset.theme;
  root.classList.toggle("compact", !!ui?.compact);
}

function PasswordForm() {
  const { changePassword } = useAuth();
  const [old, setOld] = useState("");
  const [pw, setPw] = useState(["", ""]);
  const [run, busy, error, setError] = useAction();
  const [done, setDone] = useState(false);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setDone(false);
    if (pw[0] !== pw[1]) return setError("the two passwords differ");
    run(async () => {
      await changePassword(old, pw[0]);
      setOld("");
      setPw(["", ""]);
      setDone(true);
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="grid2">
        <Field label="Current password">
          <input type="password" autoComplete="current-password" value={old} onChange={(e) => setOld(e.target.value)} />
        </Field>
        <div />
        <Field label="New password" hint="12 characters or more">
          <input type="password" autoComplete="new-password" value={pw[0]} onChange={(e) => setPw([e.target.value, pw[1]])} />
        </Field>
        <Field label="Again">
          <input type="password" autoComplete="new-password" value={pw[1]} onChange={(e) => setPw([pw[0], e.target.value])} />
        </Field>
      </div>
      <ErrorBox error={error} />
      <div className="row end">
        {done && <span className="muted">password changed</span>}
        <button className="primary" disabled={busy || !old || !pw[0]}>
          Change password
        </button>
      </div>
    </form>
  );
}

function PinForm() {
  const { changePin } = useAuth();
  const [old, setOld] = useState("");
  const [pin, setPin] = useState(["", ""]);
  const [run, busy, error, setError] = useAction();
  const [done, setDone] = useState(false);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setDone(false);
    if (pin[0] !== pin[1]) return setError("the two PINs differ");
    run(async () => {
      await changePin(old, pin[0]);
      setOld("");
      setPin(["", ""]);
      setDone(true);
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="grid2">
        <Field label="Current PIN">
          <input type="password" inputMode="numeric" autoComplete="current-password" value={old} onChange={(e) => setOld(e.target.value)} />
        </Field>
        <div />
        <Field label="New PIN" hint="6 to 12 digits, not easy to guess">
          <input type="password" inputMode="numeric" autoComplete="new-password" value={pin[0]} onChange={(e) => setPin([e.target.value, pin[1]])} />
        </Field>
        <Field label="Again">
          <input type="password" inputMode="numeric" autoComplete="new-password" value={pin[1]} onChange={(e) => setPin([pin[0], e.target.value])} />
        </Field>
      </div>
      <ErrorBox error={error} />
      <div className="row end">
        {done && <span className="muted">PIN changed — it works in every lab you are in</span>}
        <button className="primary" disabled={busy || !old || !pin[0]}>
          Change PIN
        </button>
      </div>
    </form>
  );
}

function HistoryView() {
  const { data, error, loading } = useLoad(() => api.get<History>("/api/me/history"));
  if (error) return <ErrorBox error={error} />;
  if (loading || !data) return <Loading loading />;
  const t = data.totals;
  return (
    <div>
      <div className="stats">
        <div className="stat">
          <b>{t.labs}</b>
          <span>labs</span>
        </div>
        <div className="stat">
          <b>{t.scans}</b>
          <span>scans</span>
        </div>
        <div className="stat">
          <b>{t.findings}</b>
          <span>findings</span>
        </div>
        <div className="stat">
          <b>{t.ai_tokens.toLocaleString()}</b>
          <span>AI tokens ({t.ai_calls} calls)</span>
        </div>
        <div className="stat">
          <b>${t.ai_cost_usd.toFixed(2)}</b>
          <span>AI cost</span>
        </div>
        <div className="stat">
          <b>{t.exports}</b>
          <span>reports / exports</span>
        </div>
      </div>
      {!data.labs.length && <Empty>Nothing yet.</Empty>}
      {data.labs.map((l) => (
        <div className="panel" key={l.id}>
          <div className="row">
            <strong className="grow">
              {l.name} <span className="mono faint">{l.id}</span>
            </strong>
            {l.role && <Badge kind="info">{l.role}</Badge>}
            {!l.exists && <Badge kind="closed">deleted</Badge>}
          </div>
          <p className="muted">
            {l.scans.length} scan(s)
            {l.findings && ` · ${l.findings.total} finding(s), ${l.findings.status.confirmed ?? 0} confirmed, ${l.findings.signed_off} signed off`}
            {l.decisions !== undefined && ` · ${l.decisions} approval decision(s)`}
            {` · AI ${l.ai.tokens.toLocaleString()} tokens`}
          </p>
          {l.sessions.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>Agent conversation</th>
                  <th className="num">Turns</th>
                  <th className="num">Verified</th>
                  <th>Model</th>
                  <th>Last used</th>
                </tr>
              </thead>
              <tbody>
                {l.sessions.map((s) => (
                  <tr key={s.id}>
                    <td>{s.title}</td>
                    <td className="num">{s.turns}</td>
                    <td className="num">{s.verified}</td>
                    <td className="mono">{s.model}</td>
                    <td className="muted">{when(s.updated)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {l.scans.length > 0 && (
            <table className="gap-above">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Targets</th>
                  <th>Status</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {l.scans.slice(0, 20).map((s) => (
                  <tr key={s.id}>
                    <td className="mono">{s.id}</td>
                    <td className="mono">{s.targets.slice(0, 3).join(", ")}</td>
                    <td>
                      <Badge kind={s.status} />
                    </td>
                    <td className="muted">{datetime(s.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ))}
      {data.exports.length > 0 && (
        <div className="panel">
          <strong>Reports and exports</strong>
          <table>
            <tbody>
              {data.exports.map((e, i) => (
                <tr key={i}>
                  <td className="muted">{datetime(e.ts)}</td>
                  <td className="mono">{e.lab_id ?? ""}</td>
                  <td>{e.what ?? "export"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
