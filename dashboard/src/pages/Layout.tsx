import { NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../auth";

const STAFF_NAV: [string, string][] = [
  ["/labs", "Labs"],
  ["/findings", "Findings"],
  ["/approvals", "Approvals"],
  ["/alerts", "Alerts"],
  ["/audit", "Audit"],
  ["/users", "Users"],
];

const STUDENT_NAV: [string, string][] = [["/student", "My lab"]];

export default function Layout() {
  const { session, signOut } = useAuth();
  if (!session) return null;
  const nav = session.user.role === "student" ? STUDENT_NAV : STAFF_NAV;
  return (
    <div className="shell">
      <aside className="side">
        <div className="brand">
          <img src="/favicon.svg" alt="" width={24} height={24} />
          <span>AutoPwn</span>
        </div>
        <nav>
          {nav.map(([to, label]) => (
            <NavLink key={to} to={to}>
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="who">
          <strong>{session.user.display_name || session.user.username}</strong>
          <span>
            {session.user.role}
            {session.lab ? ` · ${session.lab.name}` : ""}
          </span>
          <button className="link" onClick={() => signOut()}>
            Sign out
          </button>
        </div>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
