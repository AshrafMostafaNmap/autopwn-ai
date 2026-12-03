import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type LabSummary } from "../../api";
import { useAuth } from "../../auth";
import { useLabEvents } from "../../events";
import { lines, plural, when } from "../../format";
import type { Approval, Permissions, Roe, Scope } from "../../types";
import { Badge, Empty, ErrorBox, Loading, Page, Tabs, useAction, useLoad } from "../../ui";
import FindingsView from "../findings/FindingsView";
import { ReportPanel } from "../lab/Reports";
import Scans from "../lab/Scans";

interface Me {
  permissions: Permissions;
  scope: Scope;
  lab: { id: string; name: string; open: boolean; window_open: boolean; roe: Roe };
  budget: { student_limit: number; student_used: number; student_left: number | null };
}

type Tab = "lab" | "scans" | "findings" | "requests" | "reports";
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const STAGES: [string, string][] = [
  ["discovery", "find live hosts"],
  ["enumeration", "…and their open ports"],
  ["vulnscan", "…and scan them for vulnerabilities"],
  ["evidence", "…and validate, rank and keep the evidence (full pipeline)"],
];

export function allowedList(p: Partial<Permissions>): string[] {
  const names: [keyof Permissions, string][] = [
    ["discovery", "discovery"],
    ["port_scan", "port scans"],
    ["vuln_scan", "vulnerability scans"],
    ["web", "web testing"],
    ["browser", "the browser"],
    ["report_export", "report export"],
    ["mcp", "MCP tools"],
  ];
  return names.filter(([k]) => p[k] !== false).map(([, label]) => label);
}

/** The student's own view (T8.6): the lab they signed in to, their scans,
 * their findings and their requests. They see nothing of other students. */
export default function Student() {
  const { session } = useAuth();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "lab";
  const [tick, setTick] = useState(0);
  const labId = session?.lab?.id;
  const live = useLabEvents(labId, () => setTick((t) => t + 1));
  const me = useLoad(() => api.get<Me>("/api/me"), [tick]);
  if (!session?.lab) {
    return (
      <Page title="My lab">
        <Empty>Sign in to a lab with your username and PIN to see it here.</Empty>
      </Page>
    );
  }
  const lab = me.data?.lab;
  return (
    <Page
      title={session.lab.name}
      sub={
        <span className="row">
          <span className="mono faint">{session.lab.id}</span>
          {lab && <Badge kind={lab.open ? "open" : "closed"} />}
          {lab && !lab.window_open && <Badge kind="paused">outside the testing window</Badge>}
          <span className={`dot ${live ? "on" : ""}`} />
          <span className="faint">{live ? "live" : "offline"}</span>
        </span>
      }
    >
      <Tabs<Tab>
        tabs={[
          ["lab", "My lab"],
          ["scans", "My scans"],
          ["findings", "My findings"],
          ["requests", "My requests"],
          ["reports", "My report"],
        ]}
        value={tab}
        onChange={(t) => setParams({ tab: t })}
      />
      <ErrorBox error={me.error} />
      <Loading loading={me.loading && !me.data} />
      {tab === "lab" && me.data && <MyLab me={me.data} username={session.user.username} />}
      {tab === "scans" && (
        <>
          {me.data && <StartScan me={me.data} onStarted={() => setTick((t) => t + 1)} />}
          <Scans lab={{ id: session.lab.id }} tick={tick} />
        </>
      )}
      {tab === "findings" && <FindingsView labId={session.lab.id} student tick={tick} />}
      {tab === "requests" && <MyRequests tick={tick} />}
      {tab === "reports" && <ReportPanel labId={session.lab.id} owners={[]} student tick={tick} />}
    </Page>
  );
}

function MyLab({ me, username }: { me: Me; username: string }) {
  const p = me.permissions;
  const roe = me.lab.roe;
  const b = me.budget;
  const others = useLoad(() => api.get<(LabSummary & { member: boolean })[]>("/api/labs/public", { username }), [username]);
  return (
    <div className="grid2">
      <div className="panel">
        <h3>Your scope</h3>
        <dl className="kv">
          <dt>Targets</dt>
          <dd className="mono">{me.scope.in_scope.join(", ") || "—"}</dd>
          <dt>Never touch</dt>
          <dd className="mono">{me.scope.out_of_scope.join(", ") || "—"}</dd>
        </dl>
        <p className="faint">Anything else is refused before it is sent, and repeated attempts alert your supervisor.</p>
        <h3>Rules of engagement</h3>
        <dl className="kv">
          <dt>Allowed</dt>
          <dd>{allowedList(p).join(", ") || "nothing yet"}</dd>
          <dt>Validation</dt>
          <dd>{p.validation === "off" ? "off: findings stay detected" : p.validation === "approval" ? "each check waits for your supervisor's approval" : "allowed"}</dd>
          <dt>Speed</dt>
          <dd>{roe.rate}</dd>
          <dt>When</dt>
          <dd>
            {roe.windows.length
              ? roe.windows.map((w, i) => (
                  <div key={i}>
                    {w.days.map((d) => DAYS[d]).join(", ")} {w.start}–{w.end} <span className="faint">{w.tz}</span>
                  </div>
                ))
              : "any time"}
          </dd>
        </dl>
        {roe.notes && <p className="pre">{roe.notes}</p>}
      </div>
      <div>
        <div className="panel">
          <h3>AI budget</h3>
          {b.student_limit ? (
            <>
              <div className="bar">
                <i style={{ width: `${Math.min(100, (b.student_used / b.student_limit) * 100)}%` }} />
              </div>
              <p className="muted">
                {b.student_used.toLocaleString()} of {b.student_limit.toLocaleString()} tokens used{b.student_left === 0 ? " — used up: ask your supervisor" : ""}
              </p>
            </>
          ) : (
            <p className="muted">{b.student_used.toLocaleString()} tokens used, no limit.</p>
          )}
          {p.models && p.models.length > 0 && <p className="faint">Models: {p.models.join(", ")}</p>}
        </div>
        <div className="panel">
          <h3>Your labs</h3>
          <ErrorBox error={others.error} />
          {others.data && (
            <ul className="plain">
              {others.data
                .filter((l) => l.member)
                .map((l) => (
                  <li key={l.id}>
                    {l.name} <span className="mono faint">{l.id}</span> {l.id === me.lab.id && <Badge kind="online">signed in</Badge>}
                  </li>
                ))}
            </ul>
          )}
          <p className="faint">Each lab has its own sign-in: sign out, then sign in to another lab with your PIN.</p>
        </div>
      </div>
    </div>
  );
}

function StartScan({ me, onStarted }: { me: Me; onStarted: () => void }) {
  const [targets, setTargets] = useState("");
  const [stop, setStop] = useState("evidence");
  const [run, busy, error] = useAction();
  const [started, setStarted] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const out = await api.post<{ scan_id: string; rate: string }>(`/api/labs/${me.lab.id}/scans`, { targets: lines(targets), stop_after: stop });
      setStarted(`${out.scan_id} queued (${out.rate})`);
      setTargets("");
      onStarted();
    });
  };
  return (
    <form className="panel" onSubmit={submit}>
      <div className="row">
        <input className="grow mono" value={targets} onChange={(e) => setTargets(e.target.value)} placeholder={me.scope.in_scope.slice(0, 2).join(", ") || "targets in your scope"} aria-label="targets" />
        <select value={stop} onChange={(e) => setStop(e.target.value)} aria-label="how far">
          {STAGES.map(([v, label]) => (
            <option key={v} value={v}>
              {label}
            </option>
          ))}
        </select>
        <button className="primary" disabled={busy || !targets.trim() || !me.lab.open}>
          Start a scan
        </button>
      </div>
      <p className="faint">Runs on the server's scanners, inside your scope and the lab's rules; the server checks again before every step.</p>
      {started && <div className="notice">{started}</div>}
      <ErrorBox error={error} />
    </form>
  );
}

function MyRequests({ tick }: { tick: number }) {
  const { data, error, loading } = useLoad(() => api.get<Approval[]>("/api/approvals", { status: "all" }), [tick]);
  return (
    <div>
      <ErrorBox error={error} />
      <Loading loading={loading && !data} />
      {data && !data.length && <Empty>You have not asked for anything yet. Validation checks that need approval appear here.</Empty>}
      {data && data.length > 0 && (
        <>
          <p className="faint">{plural(data.filter((a) => a.status === "pending").length, "request")} waiting for your supervisor.</p>
          <table>
            <thead>
              <tr>
                <th>Asked</th>
                <th>What</th>
                <th>Why</th>
                <th>Answer</th>
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id}>
                  <td className="muted">{when(a.created_at)}</td>
                  <td className="mono">{a.what}</td>
                  <td className="muted">{a.why}</td>
                  <td>
                    <Badge kind={a.status} /> {a.decided_by && <span className="muted">by {a.decided_by}</span>} {a.note && <span className="muted">— {a.note}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}
