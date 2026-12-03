import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, type User } from "./api";

export interface Lab {
  id: string;
  name: string;
  open: boolean;
  scope?: { in_scope: string[]; out_of_scope: string[] };
  roe?: Record<string, unknown>;
}

export interface Session {
  user: User;
  lab: Lab | null; // students: the lab they opened
  mustChangePin: boolean;
}

interface Tokens {
  access_token: string;
  refresh_token: string;
  user: User;
  lab?: Lab;
  must_change_pin?: boolean;
}

interface AuthApi {
  session: Session | null;
  signInStaff(username: string, password: string): Promise<void>;
  signInStudent(labId: string, username: string, pin: string): Promise<Session>;
  changePin(oldPin: string, newPin: string): Promise<void>;
  signOut(): Promise<void>;
}

const Ctx = createContext<AuthApi | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);

  useEffect(() => api.onSignedOut(() => setSession(null)), []);

  const signInStaff = useCallback(async (username: string, password: string) => {
    const out = await api.request<Tokens>("POST", "/api/auth/supervisor", { username, password }, { auth: false });
    api.setTokens(out.access_token, out.refresh_token);
    setSession({ user: out.user, lab: null, mustChangePin: false });
  }, []);

  const signInStudent = useCallback(async (labId: string, username: string, pin: string) => {
    const out = await api.request<Tokens>("POST", "/api/auth/lab", { lab_id: labId, username, pin }, { auth: false });
    api.setTokens(out.access_token, out.refresh_token);
    const s = { user: out.user, lab: out.lab ?? null, mustChangePin: !!out.must_change_pin };
    setSession(s);
    return s;
  }, []);

  const changePin = useCallback(async (oldPin: string, newPin: string) => {
    await api.post("/api/auth/pin", { old_pin: oldPin, new_pin: newPin });
    setSession((s) => (s ? { ...s, mustChangePin: false, user: { ...s.user, must_change: false } } : s));
  }, []);

  const signOut = useCallback(async () => {
    try {
      if (api.signedIn) await api.post("/api/auth/logout");
    } catch {
      /* the session may already be gone */
    }
    api.clear();
    setSession(null);
  }, []);

  const value = useMemo(() => ({ session, signInStaff, signInStudent, changePin, signOut }), [session, signInStaff, signInStudent, changePin, signOut]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthApi {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}

export function isStaff(s: Session | null): boolean {
  return !!s && (s.user.role === "supervisor" || s.user.role === "viewer");
}

export function canChange(s: Session | null): boolean {
  return !!s && s.user.role === "supervisor";
}
