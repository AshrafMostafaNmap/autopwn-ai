import { useState } from "react";
import { api } from "../../api";
import { canChange, useAuth } from "../../auth";
import { lines } from "../../format";
import { RATES, TECHNIQUES, type LabDetail, type Roe, type TimeWindow } from "../../types";
import { ErrorBox, Field, useAction } from "../../ui";

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export default function Overview({ lab, onChange }: { lab: LabDetail; onChange: () => void }) {
  const { session } = useAuth();
  const edit = canChange(session, lab);
  const [name, setName] = useState(lab.name);
  const [inScope, setInScope] = useState(lab.scope.in_scope.join("\n"));
  const [outScope, setOutScope] = useState(lab.scope.out_of_scope.join("\n"));
  const [roe, setRoe] = useState<Roe>(lab.roe);
  const [run, busy, error] = useAction();
  const [saved, setSaved] = useState(false);

  const save = () =>
    run(async () => {
      await api.patch(`/api/labs/${lab.id}`, {
        name,
        scope: { ...lab.scope, in_scope: lines(inScope), out_of_scope: lines(outScope) },
        roe,
      });
      setSaved(true);
      onChange();
    });
  const toggleOpen = () => run(async () => (await api.patch(`/api/labs/${lab.id}`, { open: !lab.open }), onChange()));
  const setWindow = (i: number, w: Partial<TimeWindow>) => setRoe({ ...roe, windows: roe.windows.map((x, j) => (j === i ? { ...x, ...w } : x)) });

  return (
    <div>
      <div className="grid2">
        <div className="panel">
          <h3>Lab</h3>
          <Field label="Name">
            <input value={name} disabled={!edit} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="In scope" hint="one per line">
            <textarea className="mono" value={inScope} disabled={!edit} onChange={(e) => setInScope(e.target.value)} />
          </Field>
          <Field label="Excluded">
            <textarea className="mono" value={outScope} disabled={!edit} onChange={(e) => setOutScope(e.target.value)} />
          </Field>
          {edit && (
            <div className="row">
              <button className={lab.open ? "danger" : ""} onClick={toggleOpen} disabled={busy}>
                {lab.open ? "Close the lab" : "Open the lab"}
              </button>
              <span className="muted">{lab.open ? "Students can sign in." : "Nobody can sign in or run anything."}</span>
            </div>
          )}
        </div>
        <div className="panel">
          <h3>Rules of engagement</h3>
          <Field label="Allowed techniques">
            <div className="row">
              {TECHNIQUES.map((t) => (
                <label key={t} className="check">
                  <input
                    type="checkbox"
                    disabled={!edit}
                    checked={roe.allowed.includes(t)}
                    onChange={(e) => setRoe({ ...roe, allowed: e.target.checked ? [...roe.allowed, t] : roe.allowed.filter((x) => x !== t) })}
                  />
                  {t.replace(/_/g, " ")}
                </label>
              ))}
            </div>
          </Field>
          <Field label="Rate profile">
            <select value={roe.rate} disabled={!edit} onChange={(e) => setRoe({ ...roe, rate: e.target.value })}>
              {RATES.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
          </Field>
          <label className="check">
            <input type="checkbox" disabled={!edit} checked={roe.validation_needs_approval} onChange={(e) => setRoe({ ...roe, validation_needs_approval: e.target.checked })} />
            Validation needs a supervisor's approval (the lab's default for every student)
          </label>
          <h3>Testing windows</h3>
          {!roe.windows.length && <p className="muted">Any time.</p>}
          {roe.windows.map((w, i) => (
            <div key={i} className="row gap-below">
              {DAYS.map((d, n) => (
                <label key={d} className="check">
                  <input
                    type="checkbox"
                    disabled={!edit}
                    checked={w.days.includes(n)}
                    onChange={(e) => setWindow(i, { days: e.target.checked ? [...w.days, n].sort() : w.days.filter((x) => x !== n) })}
                  />
                  {d}
                </label>
              ))}
              <input type="time" value={w.start} disabled={!edit} onChange={(e) => setWindow(i, { start: e.target.value })} />
              –
              <input type="time" value={w.end} disabled={!edit} onChange={(e) => setWindow(i, { end: e.target.value })} />
              <input value={w.tz} disabled={!edit} onChange={(e) => setWindow(i, { tz: e.target.value })} size={14} />
              {edit && (
                <button className="small" onClick={() => setRoe({ ...roe, windows: roe.windows.filter((_, j) => j !== i) })}>
                  remove
                </button>
              )}
            </div>
          ))}
          {edit && (
            <button className="small" onClick={() => setRoe({ ...roe, windows: [...roe.windows, { days: [0, 1, 2, 3, 4], start: "09:00", end: "17:00", tz: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" }] })}>
              add a window
            </button>
          )}
          <Field label="Notes">
            <textarea value={roe.notes} disabled={!edit} onChange={(e) => setRoe({ ...roe, notes: e.target.value })} />
          </Field>
        </div>
      </div>
      <ErrorBox error={error} />
      {saved && !error && <div className="notice">Saved.</div>}
      {edit && (
        <div className="row end">
          <button className="primary" onClick={save} disabled={busy}>
            Save changes
          </button>
        </div>
      )}
    </div>
  );
}
