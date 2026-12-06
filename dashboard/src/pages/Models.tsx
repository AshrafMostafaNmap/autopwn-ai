import { useEffect, useState, type FormEvent } from "react";
import { api } from "../api";
import { Badge, Empty, ErrorBox, Field, Loading, Page, useAction, useLoad } from "../ui";

export interface ProviderInfo {
  id: string;
  label: string;
  env_var: string;
  requires_key: boolean;
  api_base: string;
  needs_api_base: boolean;
  featured: string[];
  note: string;
}

export interface ModelRow {
  id: string;
  provider: string;
  provider_label: string;
  api_base: string;
  api_key_env: string;
  key_set: boolean;
  key_required: boolean;
  source: "server" | "environment";
}

export interface KeySlot {
  name: string;
  set: boolean;
  source: "" | "server" | "environment";
  hint: string;
  used_by: string[];
}

export interface LlmConfig {
  models: ModelRow[];
  keys: KeySlot[];
  student_budget: number;
  lab_budget: number;
  providers: ProviderInfo[];
}

interface TestResult {
  ok: boolean;
  latency_ms: number;
  reply?: string;
  error?: string;
}

/** Path of a model id for the API: each segment encoded, the slashes kept. */
export function modelPath(id: string): string {
  return id.split("/").map(encodeURIComponent).join("/");
}

/** What the key column says for a model. */
export function keyState(m: Pick<ModelRow, "api_key_env" | "key_set" | "key_required">): "set" | "missing" | "none" {
  if (m.key_set) return "set";
  return m.key_required ? "missing" : "none";
}

/** The models this server offers and the provider keys they use (admin only).
 *  Supervisors pick, per student, which of these they may use and their budget. */
export default function Models() {
  const { data, error, loading, reload } = useLoad(() => api.get<LlmConfig>("/api/llm/config"));
  const [tests, setTests] = useState<Record<string, TestResult | "running">>({});
  const [run, busy, actionError] = useAction();

  const test = async (id: string) => {
    setTests((t) => ({ ...t, [id]: "running" }));
    try {
      const r = await api.post<TestResult>("/api/llm/test", { model: id });
      setTests((t) => ({ ...t, [id]: r }));
    } catch (e) {
      setTests((t) => ({ ...t, [id]: { ok: false, latency_ms: 0, error: e instanceof Error ? e.message : String(e) } }));
    }
  };
  const remove = (id: string) =>
    confirm(`Stop offering ${id}? Students using it get another model at their next session.`) &&
    run(async () => (await api.del(`/api/llm/models/${modelPath(id)}`), reload()));

  return (
    <Page title="Models" sub="The AI models this server offers to students, and the provider keys they use. Supervisors choose, per student, which of these they may use and their token budget.">
      <div className="notice">Keys stay on this server (llm.json, readable by the server only). A key is sent once and never shown again — only whether it is set and its last four characters.</div>
      <ErrorBox error={error || actionError} />
      <Loading loading={loading && !data} />
      {data && (
        <>
          <h2>Offered models</h2>
          {data.models.length === 0 ? (
            <Empty>No model yet: add one below. Until then students can't use the agent.</Empty>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Key</th>
                  <th>API base</th>
                  <th>Test</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.models.map((m) => {
                  const t = tests[m.id];
                  const k = keyState(m);
                  return (
                    <tr key={m.id}>
                      <td>
                        <strong className="mono">{m.id}</strong>
                        <div className="faint">
                          {m.provider_label || m.provider}
                          {m.source === "environment" ? " · from AUTOPWN_SERVER_MODELS" : ""}
                        </div>
                      </td>
                      <td>
                        {k === "set" && <Badge kind="confirmed">✓ set</Badge>}
                        {k === "missing" && <Badge kind="denied">✗ missing</Badge>}
                        {k === "none" && <span className="faint">no key needed</span>}{" "}
                        {m.api_key_env && <span className="mono muted">{m.api_key_env}</span>}
                      </td>
                      <td className="mono muted">{m.api_base || "—"}</td>
                      <td>
                        <button className="small" disabled={t === "running"} onClick={() => test(m.id)}>
                          {t === "running" ? "testing…" : "Test"}
                        </button>{" "}
                        {t && t !== "running" &&
                          (t.ok ? (
                            <Badge kind="confirmed">ok · {t.latency_ms} ms</Badge>
                          ) : (
                            <div className="error">{t.error}</div>
                          ))}
                      </td>
                      <td>
                        <div className="row end">
                          {m.source === "server" && (
                            <button className="small danger" disabled={busy} onClick={() => remove(m.id)}>
                              Remove
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          <h2>Add a model</h2>
          <AddModel providers={data.providers} keys={data.keys} onDone={reload} />
          <h2>Keys</h2>
          <Keys keys={data.keys} onDone={reload} />
          <h2>Default budgets</h2>
          <Defaults student={data.student_budget} lab={data.lab_budget} onDone={reload} />
        </>
      )}
    </Page>
  );
}

function AddModel({ providers, keys, onDone }: { providers: ProviderInfo[]; keys: KeySlot[]; onDone: () => void }) {
  const [providerId, setProviderId] = useState(providers[0]?.id ?? "");
  const provider = providers.find((p) => p.id === providerId);
  const [model, setModel] = useState("");
  const [apiBase, setApiBase] = useState("");
  const [keyEnv, setKeyEnv] = useState("");
  const [key, setKey] = useState("");
  const [saved, setSaved] = useState("");
  const [run, busy, error] = useAction();
  useEffect(() => {
    const p = providers.find((x) => x.id === providerId);
    setModel(p?.featured[0] ?? (p ? `${p.id}/` : ""));
    setApiBase(p?.api_base ?? "");
    setKeyEnv(p?.env_var ?? "");
    setSaved("");
    // reset the form when the provider changes, not when the page reloads
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [providerId]);
  const showBase = !!provider && (provider.needs_api_base || !!provider.api_base);
  const slot = keys.find((k) => k.name === keyEnv);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const id = model.trim();
    run(async () => {
      await api.put(`/api/llm/models/${modelPath(id)}`, { api_base: showBase ? apiBase.trim() : null, api_key_env: keyEnv.trim() });
      if (key.trim() && keyEnv.trim()) await api.put(`/api/llm/keys/${encodeURIComponent(keyEnv.trim())}`, { value: key.trim() });
      setKey("");
      setSaved(id);
      onDone();
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="grid2">
        <Field label="Provider" hint={provider?.note}>
          <select value={providerId} onChange={(e) => setProviderId(e.target.value)}>
            {providers.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Model" hint="provider/model — pick a suggestion or type any model id the provider serves">
          <input className="mono" list="featured-models" value={model} onChange={(e) => setModel(e.target.value)} />
          <datalist id="featured-models">
            {provider?.featured.map((f) => <option key={f} value={f} />)}
          </datalist>
        </Field>
        {showBase && (
          <Field label="API base" hint={provider?.needs_api_base ? "required: where this server listens, as the team server reaches it" : "where the runtime listens, as the team server reaches it (e.g. http://ollama:11434)"}>
            <input className="mono" value={apiBase} onChange={(e) => setApiBase(e.target.value)} placeholder="http://…" />
          </Field>
        )}
        <Field label="Key name" hint={provider?.requires_key ? "the key slot this model uses; several models can share one" : "optional for this provider"}>
          <input className="mono" value={keyEnv} onChange={(e) => setKeyEnv(e.target.value)} placeholder="ANTHROPIC_API_KEY" />
        </Field>
        {keyEnv.trim() && (
          <Field label="Key" hint={slot?.set ? `already set (${slot.source}${slot.hint ? ` ${slot.hint}` : ""}): leave empty to keep it` : "sent once to the server, never shown again"}>
            <input type="password" autoComplete="new-password" value={key} onChange={(e) => setKey(e.target.value)} placeholder={slot?.set ? "keep the stored key" : "paste the provider's API key"} />
          </Field>
        )}
      </div>
      <ErrorBox error={error} />
      {saved && !error && <div className="notice">{saved} is offered now.</div>}
      <div className="row end">
        <button className="primary" disabled={busy || !model.includes("/") || model.trim().endsWith("/") || (!!provider?.needs_api_base && !apiBase.trim())}>
          Add model
        </button>
      </div>
    </form>
  );
}

function Keys({ keys, onDone }: { keys: KeySlot[]; onDone: () => void }) {
  const [editing, setEditing] = useState<string | null>(null);
  const [value, setValue] = useState("");
  const [newName, setNewName] = useState("");
  const [run, busy, error] = useAction();
  const save = (name: string) =>
    run(async () => {
      await api.put(`/api/llm/keys/${encodeURIComponent(name)}`, { value: value.trim() });
      setValue("");
      setEditing(null);
      setNewName("");
      onDone();
    });
  const remove = (k: KeySlot) =>
    confirm(`Remove the key ${k.name} from the server?${k.used_by.length ? ` ${k.used_by.join(", ")} stop working until a key is set again.` : ""}`) &&
    run(async () => (await api.del(`/api/llm/keys/${encodeURIComponent(k.name)}`), onDone()));
  const editor = (name: string) => (
    <form
      className="row"
      onSubmit={(e) => {
        e.preventDefault();
        save(name);
      }}
    >
      <input type="password" autoComplete="new-password" autoFocus value={value} onChange={(e) => setValue(e.target.value)} placeholder="paste the key" />
      <button className="small primary" disabled={busy || !value.trim()}>
        save
      </button>
      <button type="button" className="small" onClick={() => (setEditing(null), setValue(""))}>
        cancel
      </button>
    </form>
  );
  return (
    <div className="panel">
      {keys.length === 0 ? (
        <p className="faint">No key slot yet: a model's key name makes one.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Status</th>
              <th>Used by</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.name}>
                <td className="mono">{k.name}</td>
                <td>
                  {k.set ? <Badge kind="confirmed">✓ set</Badge> : <Badge kind="denied">✗ not set</Badge>}{" "}
                  <span className="faint">
                    {k.source === "environment" ? "server environment" : k.source === "server" ? "stored on the server" : ""}
                    {k.hint ? ` · ${k.hint}` : ""}
                  </span>
                </td>
                <td className="mono muted">{k.used_by.join(", ") || "—"}</td>
                <td>
                  {editing === k.name ? (
                    editor(k.name)
                  ) : (
                    <div className="row end">
                      <button
                        className="small"
                        disabled={busy}
                        onClick={() => {
                          setValue("");
                          setEditing(k.name);
                        }}
                      >
                        {k.source === "server" ? "Replace" : "Set"}
                      </button>
                      {k.source === "server" && (
                        <button className="small danger" disabled={busy} onClick={() => remove(k)}>
                          Remove
                        </button>
                      )}
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="row gap-above">
        <input className="mono" value={newName} onChange={(e) => setNewName(e.target.value.toUpperCase())} placeholder="another key name, e.g. OPENROUTER_API_KEY" size={36} />
        {newName.trim() && editing !== "+" && (
          <button className="small" onClick={() => (setValue(""), setEditing("+"))}>
            Set
          </button>
        )}
        {editing === "+" && newName.trim() && editor(newName.trim())}
      </div>
      <ErrorBox error={error} />
    </div>
  );
}

function Defaults({ student, lab, onDone }: { student: number; lab: number; onDone: () => void }) {
  const [s, setS] = useState(String(student));
  const [l, setL] = useState(String(lab));
  const [saved, setSaved] = useState(false);
  const [run, busy, error] = useAction();
  useEffect(() => {
    setS(String(student));
    setL(String(lab));
  }, [student, lab]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setSaved(false);
    run(async () => (await api.put("/api/llm/defaults", { student_budget: Number(s), lab_budget: Number(l) }), setSaved(true), onDone()));
  };
  const valid = (v: string) => /^\d+$/.test(v.trim());
  return (
    <form className="panel" onSubmit={submit}>
      <div className="grid2">
        <Field label="Tokens per student" hint="in each lab, when the supervisor sets no budget for the student (0 = no limit)">
          <input inputMode="numeric" value={s} onChange={(e) => setS(e.target.value)} />
        </Field>
        <Field label="Tokens per lab" hint="all of a lab's students together, unless the lab has its own budget (0 = no limit)">
          <input inputMode="numeric" value={l} onChange={(e) => setL(e.target.value)} />
        </Field>
      </div>
      <ErrorBox error={error} />
      {saved && !error && <div className="notice">Saved.</div>}
      <div className="row end">
        <button className="primary" disabled={busy || !valid(s) || !valid(l)}>
          Save
        </button>
      </div>
    </form>
  );
}
