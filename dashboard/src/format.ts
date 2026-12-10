// Pure helpers (unit-tested): time, severity, sorting.

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export function severityRank(s: string | null | undefined): number {
  const i = SEVERITIES.indexOf((s ?? "").toLowerCase() as Severity);
  return i < 0 ? SEVERITIES.length : i;
}

export function when(ts: number | null | undefined, now: number = Date.now() / 1000): string {
  if (!ts) return "—";
  const d = Math.max(0, now - ts);
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return new Date(ts * 1000).toLocaleString();
}

export function datetime(ts: number | null | undefined): string {
  return ts ? new Date(ts * 1000).toLocaleString() : "—";
}

export function lines(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export type SortDir = "asc" | "desc";

export function sortBy<T>(items: T[], key: (t: T) => string | number, dir: SortDir = "asc"): T[] {
  const out = [...items].sort((a, b) => {
    const x = key(a);
    const y = key(b);
    return x < y ? -1 : x > y ? 1 : 0;
  });
  return dir === "asc" ? out : out.reverse();
}

export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}
