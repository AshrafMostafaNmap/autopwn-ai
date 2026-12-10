import { describe, expect, it } from "vitest";
import { permissionSummary } from "./pages/lab/Members";
import { workspaceState } from "./pages/lab/Sessions";

describe("supervisor console", () => {
  it("summarises a member's permissions", () => {
    expect(permissionSummary({})).toBe("lab defaults");
    expect(permissionSummary({ port_scan: false, vuln_scan: false, validation: "off", token_budget: 50000 })).toBe(
      `no port scan, vuln scan · validation off · ${(50000).toLocaleString()} tokens`,
    );
    expect(permissionSummary({ validation: "approval", models: ["ollama/llama3.1"] })).toBe("models: ollama/llama3.1");
  });
  it("names a student's session state", () => {
    const base = { username: "ali", online: true, last_seen: 0, paused: null, started: true };
    expect(workspaceState(null, false)).toBe("offline");
    expect(workspaceState(null, true)).toBe("signed in");
    expect(workspaceState({ ...base, busy: true }, true)).toBe("running");
    expect(workspaceState({ ...base, paused: { by: "doctor", at: 1 }, busy: true }, true)).toBe("paused");
    expect(workspaceState({ ...base, online: false }, false)).toBe("offline");
  });
});

import { describe as describeEvent } from "./pages/findings/FindingDetail";
import { filterParams, NO_FILTERS } from "./pages/findings/FindingsView";
import { REMEDIATION_STEPS } from "./types";

describe("findings", () => {
  it("turns filters into query parameters", () => {
    expect(filterParams(NO_FILTERS)).toEqual({ severity: "", status: "", remediation: "", address: "", owner: "", q: "", signed_off: undefined });
    expect(filterParams({ ...NO_FILTERS, severity: ["critical", "high"], signed: "no", q: "  ftp " })).toMatchObject({ severity: "critical,high", signed_off: false, q: "ftp" });
  });
  it("offers only the server's remediation steps", () => {
    expect(REMEDIATION_STEPS.fixed).toEqual(["reopened"]);
    expect(REMEDIATION_STEPS.open).not.toContain("reopened");
  });
  it("describes history entries", () => {
    const h = (kind: string, data: Record<string, unknown> = {}) => describeEvent({ id: 1, ts: 0, actor: "doctor", kind, data });
    expect(h("remediation", { from: "in_progress", to: "fixed" })).toBe("remediation in progress → fixed");
    expect(h("remediation", { from: "fixed", to: "reopened", why: "reproduced by a new check" })).toBe("remediation fixed → reopened (reproduced by a new check)");
    expect(h("found", { status: "detected", source: "agent" })).toBe("found (detected) by the agent");
    expect(h("retest", { verdict: "still vulnerable" })).toBe("retest: still vulnerable");
  });
});

import { percent } from "./pages/lab/Reports";

describe("reports", () => {
  it("shows a rate as a percentage", () => {
    expect(percent(null)).toBe("—");
    expect(percent(0.5)).toBe("50%");
    expect(percent(0.333)).toBe("33%");
  });
});

import { allowedList } from "./pages/student/Student";

describe("student view", () => {
  it("lists what the student may do", () => {
    expect(allowedList({})).toContain("port scans");
    expect(allowedList({ vuln_scan: false, mcp: false })).not.toContain("vulnerability scans");
  });
});
