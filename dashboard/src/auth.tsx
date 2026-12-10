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
  mustChangePassword?: boolean; // staff signed in with a one-time password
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
  changePassword(oldPassword: string, newPassword: string): Promise<void>;
  updateUser(u: Partial<User>): void;
  signOut(): Promise<void>;
}

const Ctx = createContext<AuthApi | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);

  useEffect(() => api.onSignedOut(() => setSession(null)), []);

  const signInStaff = useCallback(async (username: string, password: string) => {
    const out = await api.request<Tokens>("POST", "/api/auth/supervisor", { username, password }, { auth: false });
    api.setTokens(out.access_token, out.refresh_token);
    setSession({ user: out.user, lab: null, mustChangePin: false, mustChangePassword: !!out.user.must_change });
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

  const changePassword = useCallback(async (oldPassword: string, newPassword: string) => {
    await api.post("/api/me/password", { old_password: oldPassword, new_password: newPassword });
    setSession((s) => (s ? { ...s, mustChangePassword: false, user: { ...s.user, must_change: false } } : s));
  }, []);

  const updateUser = useCallback((u: Partial<User>) => {
    setSession((s) => (s ? { ...s, user: { ...s.user, ...u } } : s));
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

  const value = useMemo(
    () => ({ session, signInStaff, signInStudent, changePin, changePassword, updateUser, signOut }),
    [session, signInStaff, signInStudent, changePin, changePassword, updateUser, signOut],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthApi {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}

export function isStaff(s: Session | null): boolean {
  return !!s && (s.user.role === "admin" || s.user.role === "supervisor" || s.user.role === "viewer");
}

export function isAdmin(s: Session | null): boolean {
  return !!s && s.user.role === "admin";
}

/** May the signed-in user change things: in general (admin, supervisor), or in
 *  one lab (their role there: admin, owner or co-supervisor; never a viewer). */
export function canChange(s: Session | null, lab?: { my_role?: string | null }): boolean {
  if (!s || (s.user.role !== "admin" && s.user.role !== "supervisor")) return false;
  if (lab && lab.my_role !== undefined) return lab.my_role === "admin" || lab.my_role === "owner" || lab.my_role === "supervisor";
  return true;
}

/** May the signed-in user hand out a lab's staff roles or delete it (owner, admin). */
export function canManage(s: Session | null, lab?: { my_role?: string | null }): boolean {
  return !!s && (s.user.role === "admin" || lab?.my_role === "owner");
}
