import { describe, expect, it } from "vitest";
import { detailMessage, query } from "./api";
import { lines, plural, severityRank, sortBy, when } from "./format";

describe("format", () => {
  it("orders severities from critical to info", () => {
    expect(["low", "critical", "info", "high", "medium"].sort((a, b) => severityRank(a) - severityRank(b))).toEqual(["critical", "high", "medium", "low", "info"]);
    expect(severityRank("weird")).toBe(5);
  });
  it("says when", () => {
    expect(when(1000, 1030)).toBe("just now");
    expect(when(1000, 1000 + 125)).toBe("2 min ago");
    expect(when(1000, 1000 + 7300)).toBe("2 h ago");
    expect(when(null)).toBe("—");
  });
  it("splits lists, sorts, pluralises", () => {
    expect(lines("10.0.0.1, 10.0.0.2\n\n 10.0.0.0/28 ")).toEqual(["10.0.0.1", "10.0.0.2", "10.0.0.0/28"]);
    expect(sortBy([{ n: 2 }, { n: 1 }, { n: 3 }], (x) => x.n, "desc").map((x) => x.n)).toEqual([3, 2, 1]);
    expect(plural(1, "finding")).toBe("1 finding");
    expect(plural(2, "finding")).toBe("2 findings");
  });
});

describe("api helpers", () => {
  it("builds query strings without empty values", () => {
    expect(query({ a: "x y", b: undefined, c: "", d: 3, e: false })).toBe("?a=x+y&d=3&e=false");
    expect(query()).toBe("");
  });
  it("reads FastAPI error details", () => {
    expect(detailMessage("locked", "x")).toBe("locked");
    expect(detailMessage({ step: "scope", reason: "outside", rejected: ["10.0.0.9: no"] }, "x")).toBe("outside: 10.0.0.9: no");
    expect(detailMessage([{ msg: "field required" }], "x")).toBe("field required");
    expect(detailMessage(null, "fallback")).toBe("fallback");
  });
});
