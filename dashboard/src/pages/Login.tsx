import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError, type LabSummary } from "../api";
import { useAuth } from "../auth";
import { ErrorBox, Field, Tabs } from "../ui";

type Mode = "staff" | "student";

export default function Login() {
  const { signInStaff, signInStudent, changePin, changePassword, session } = useAuth();
  const nav = useNavigate();
  const [mode, setMode] = useState<Mode>("staff");
  const [username, setUsername] = useState("");
  const [secret, setSecret] = useState("");
  const [labs, setLabs] = useState<LabSummary[] | null>(null);
  const [labId, setLabId] = useState("");
  const [oldPin, setOldPin] = useState("");
  const [newPin, setNewPin] = useState(["", ""]);
  const [oldPassword, setOldPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const findLabs = () =>
    run(async () => {
      // the server does not say who is in which lab; a lab you are not in refuses your PIN
      const list = await api.get<LabSummary[]>("/api/labs/public");
      setLabs(list);
      const mine = list.filter((l) => l.member !== false);
      setLabId(mine.length === 1 ? mine[0].id : "");
      if (!mine.length) setError("no lab is open right now — ask your supervisor");
    });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (mode === "staff") {
      run(async () => {
        await signInStaff(username.trim(), secret);
        setOldPassword(secret);
        setSecret("");
        nav("/");
      });
    } else if (!labs) {
      findLabs();
    } else {
      run(async () => {
        const s = await signInStudent(labId, username.trim(), secret);
        if (s.mustChangePin) setOldPin(secret);
        setSecret("");
        if (!s.mustChangePin) nav("/");
      });
    }
  };

  if (session?.mustChangePassword) {
    const save = (e: FormEvent) => {
      e.preventDefault();
      if (newPin[0] !== newPin[1]) return setError("the two passwords differ");
      run(async () => {
        await changePassword(oldPassword, newPin[0]);
        setOldPassword("");
        nav("/");
      });
    };
    return (
      <main className="login">
        <form className="card" onSubmit={save}>
          <h1>Choose your password</h1>
          <p className="sub">You signed in with a one-time password. Choose your own: 12 characters or more.</p>
          <Field label="New password">
            <input type="password" autoComplete="new-password" value={newPin[0]} onChange={(e) => setNewPin([e.target.value, newPin[1]])} autoFocus />
          </Field>
          <Field label="Again">
            <input type="password" autoComplete="new-password" value={newPin[1]} onChange={(e) => setNewPin([newPin[0], e.target.value])} />
          </Field>
          <ErrorBox error={error} />
          <button className="primary" disabled={busy || !newPin[0]}>
            Save password
          </button>
        </form>
      </main>
    );
  }

  if (session?.mustChangePin) {
    const save = (e: FormEvent) => {
      e.preventDefault();
      if (newPin[0] !== newPin[1]) return setError("the two PINs differ");
      run(async () => {
        await changePin(oldPin, newPin[0]);
        setOldPin("");
        nav("/");
      });
    };
    return (
      <main className="login">
        <form className="card" onSubmit={save}>
          <h1>Choose your PIN</h1>
          <p className="sub">That was a one-time PIN. Choose your own: 6 or more digits, not easy to guess.</p>
          <Field label="New PIN">
            <input type="password" inputMode="numeric" autoComplete="new-password" value={newPin[0]} onChange={(e) => setNewPin([e.target.value, newPin[1]])} autoFocus />
          </Field>
          <Field label="Again">
            <input type="password" inputMode="numeric" autoComplete="new-password" value={newPin[1]} onChange={(e) => setNewPin([newPin[0], e.target.value])} />
          </Field>
          <ErrorBox error={error} />
          <button className="primary" disabled={busy || !newPin[0]}>
            Save PIN
          </button>
        </form>
      </main>
    );
  }

  return (
    <main className="login">
      <form className="card" onSubmit={submit}>
        <div className="brand">
          <img src="/favicon.svg" alt="" width={28} height={28} />
          <span>AutoPwn</span>
        </div>
        <Tabs<Mode>
          tabs={[
            ["staff", "Staff"],
            ["student", "Student"],
          ]}
          value={mode}
          onChange={(m) => {
            setMode(m);
            setError("");
            setSecret("");
            setLabs(null);
          }}
        />
        <Field label="Username">
          <input autoComplete="username" value={username} onChange={(e) => (setUsername(e.target.value), setLabs(null))} autoFocus />
        </Field>
        {mode === "staff" && (
          <Field label="Password">
            <input type="password" autoComplete="current-password" value={secret} onChange={(e) => setSecret(e.target.value)} />
          </Field>
        )}
        {mode === "student" && labs && (
          <>
            <Field label="Lab">
              <select value={labId} onChange={(e) => setLabId(e.target.value)}>
                <option value="">choose a lab…</option>
                {labs.map((l) => (
                  <option key={l.id} value={l.id} disabled={l.member === false}>
                    {l.name} ({l.id}){l.member === false ? " — not a member" : ""}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="PIN">
              <input type="password" inputMode="numeric" autoComplete="current-password" value={secret} onChange={(e) => setSecret(e.target.value)} />
            </Field>
          </>
        )}
        <ErrorBox error={error} />
        <button className="primary" disabled={busy || !username.trim() || (mode === "staff" ? !secret : !!labs && (!labId || !secret))}>
          {mode === "student" && !labs ? "Continue" : "Sign in"}
        </button>
        <p className="fine">Signing in keeps you signed in for this tab only; reloading the page signs you out.</p>
      </form>
    </main>
  );
}
