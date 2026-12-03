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
