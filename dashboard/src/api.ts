// The team server API, as the dashboard uses it.
//
// Tokens live in memory only (a reload signs you out, nothing is left in the
// browser's storage). The client id is random per tab and binds the tokens to
// it; a 401 refreshes once (rotating the refresh token) and retries.

export type Role = "admin" | "supervisor" | "viewer" | "student";

export interface User {
  id: string;
  username: string;
  role: Role;
  display_name: string;
  must_change: boolean;
  active: boolean;
  email?: string;
  student_number?: string;
  group?: string;
  created_at?: number;
  labs?: string[];
  preferences?: Preferences;
}

export interface Preferences {
  model?: string;
  mode?: "autonomous" | "hitl";
  ui?: { theme?: "system" | "dark" | "light"; compact?: boolean; page_size?: number };
}

export interface LabSummary {
  id: string;
  name: string;
  open: boolean;
  member?: boolean;
}

export class ApiError extends Error {
  constructor(public status: number, message: string, public detail?: unknown) {
    super(message);
  }
}

const CLIENT_HEADER = "X-AutoPwn-Client";

function newClientId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function detailMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => (typeof d === "object" && d && "msg" in d ? String((d as { msg: unknown }).msg) : String(d))).join("; ");
  }
  if (detail && typeof detail === "object") {
    const d = detail as Record<string, unknown>;
    if (typeof d.reason === "string") return d.reason + (Array.isArray(d.rejected) && d.rejected.length ? `: ${d.rejected.join("; ")}` : "");
    if (typeof d.detail === "string") return d.detail;
  }
  return fallback;
}

type Listener = () => void;

class Api {
  clientId = newClientId();
  private access: string | null = null;
  private refreshToken: string | null = null;
  private refreshing: Promise<void> | null = null;
  private signedOutListeners: Listener[] = [];

  get signedIn(): boolean {
    return this.access !== null;
  }

  get token(): string | null {
    return this.access;
  }

  onSignedOut(fn: Listener): () => void {
    this.signedOutListeners.push(fn);
    return () => {
      this.signedOutListeners = this.signedOutListeners.filter((f) => f !== fn);
    };
  }

  setTokens(access: string, refresh: string): void {
    this.access = access;
    this.refreshToken = refresh;
  }

  clear(): void {
    this.access = this.refreshToken = null;
  }

  private async refresh(): Promise<void> {
    if (!this.refreshToken) throw new ApiError(401, "signed out");
    const r = await fetch("/api/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json", [CLIENT_HEADER]: this.clientId },
      body: JSON.stringify({ refresh_token: this.refreshToken }),
    });
    if (!r.ok) {
      this.clear();
      this.signedOutListeners.forEach((f) => f());
      throw new ApiError(401, "your session ended — sign in again");
    }
    const out = await r.json();
    this.setTokens(out.access_token, out.refresh_token);
  }

  async raw(method: string, path: string, init: { body?: BodyInit; json?: unknown; contentType?: string; auth?: boolean } = {}, retry = true): Promise<Response> {
    const headers: Record<string, string> = { [CLIENT_HEADER]: this.clientId };
    if (init.auth !== false && this.access) headers.Authorization = `Bearer ${this.access}`;
    let body = init.body;
    if (init.json !== undefined) {
      body = JSON.stringify(init.json);
      headers["Content-Type"] = "application/json";
    } else if (init.contentType) {
      headers["Content-Type"] = init.contentType;
    }
    let r: Response;
    try {
      r = await fetch(path, { method, headers, body, credentials: "omit", cache: "no-store" });
    } catch {
      throw new ApiError(0, "the server can't be reached");
    }
    if (r.status === 401 && retry && init.auth !== false && this.refreshToken) {
      const used = this.access;
      if (!this.refreshing) this.refreshing = this.refresh().finally(() => (this.refreshing = null));
      if (this.access === used) await this.refreshing;
      return this.raw(method, path, init, false);
    }
    if (!r.ok) {
      let detail: unknown = r.statusText;
      try {
        detail = (await r.json()).detail;
      } catch {
        /* not JSON */
      }
      throw new ApiError(r.status, detailMessage(detail, `${r.status} ${r.statusText}`), detail);
    }
    return r;
  }

  async request<T>(method: string, path: string, json?: unknown, opts: { auth?: boolean } = {}): Promise<T> {
    const r = await this.raw(method, path, { json, auth: opts.auth });
    const text = await r.text();
    return (text ? JSON.parse(text) : null) as T;
  }

  get<T>(path: string, params?: Record<string, string | number | boolean | undefined | null>): Promise<T> {
    return this.request<T>("GET", path + query(params));
  }

  post<T>(path: string, json?: unknown): Promise<T> {
    return this.request<T>("POST", path, json ?? {});
  }

  put<T>(path: string, json?: unknown): Promise<T> {
    return this.request<T>("PUT", path, json ?? {});
  }

  patch<T>(path: string, json?: unknown): Promise<T> {
    return this.request<T>("PATCH", path, json ?? {});
  }

  del<T>(path: string): Promise<T> {
    return this.request<T>("DELETE", path);
  }

  /** A file from the API, handed to the browser as a download. */
  async download(path: string, params?: Record<string, string | number | boolean | undefined>): Promise<void> {
    const r = await this.raw("GET", path + query(params));
    const blob = await r.blob();
    const cd = r.headers.get("Content-Disposition") ?? "";
    const name = /filename="?([^";]+)"?/.exec(cd)?.[1] ?? path.split("/").pop() ?? "download";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

export function query(params?: Record<string, string | number | boolean | undefined | null>): string {
  if (!params) return "";
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

export const api = new Api();
