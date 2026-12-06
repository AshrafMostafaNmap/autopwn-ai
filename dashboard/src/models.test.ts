import { describe, expect, it } from "vitest";
import { navFor } from "./pages/Layout";
import { keyState, modelPath } from "./pages/Models";
import { routes } from "./routes";

describe("admin Models page", () => {
  it("is in the navigation for admins only", () => {
    expect(navFor("admin").map(([to]) => to)).toContain("/models");
    for (const role of ["supervisor", "viewer", "student"]) expect(navFor(role).map(([to]) => to)).not.toContain("/models");
    expect(navFor("supervisor").map(([to]) => to)).toContain("/users");
    expect(routes.find((r) => r.path === "/models")?.admin).toBe(true);
  });
  it("addresses a model by its id, slashes kept", () => {
    expect(modelPath("openrouter/openrouter/free")).toBe("openrouter/openrouter/free");
    expect(modelPath("ollama/llama3.1:8b")).toBe("ollama/llama3.1%3A8b");
  });
  it("says whether a model's key is there", () => {
    expect(keyState({ api_key_env: "ANTHROPIC_API_KEY", key_set: true, key_required: true })).toBe("set");
    expect(keyState({ api_key_env: "ANTHROPIC_API_KEY", key_set: false, key_required: true })).toBe("missing");
    expect(keyState({ api_key_env: "", key_set: false, key_required: false })).toBe("none");
  });
});
