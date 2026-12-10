import type { ReactNode } from "react";
import Alerts from "./pages/Alerts";
import Approvals from "./pages/Approvals";
import Audit from "./pages/Audit";
import FindingDetail from "./pages/findings/FindingDetail";
import Findings from "./pages/Findings";
import LabDetail from "./pages/LabDetail";
import Models from "./pages/Models";
import Student from "./pages/student/Student";
import Labs from "./pages/Labs";
import Profile from "./pages/Profile";
import Users from "./pages/Users";

export interface AppRoute {
  path: string;
  element: ReactNode;
  staff?: boolean; // true: admins, supervisors and viewers; false: students; undefined: anyone signed in
  admin?: boolean; // true: admins only
}

export const routes: AppRoute[] = [
  { path: "/labs", element: <Labs />, staff: true },
  { path: "/labs/:labId", element: <LabDetail />, staff: true },
  { path: "/findings", element: <Findings />, staff: true },
  { path: "/findings/:id", element: <FindingDetail /> },
  { path: "/approvals", element: <Approvals />, staff: true },
  { path: "/alerts", element: <Alerts />, staff: true },
  { path: "/audit", element: <Audit />, staff: true },
  { path: "/users", element: <Users />, staff: true },
  { path: "/models", element: <Models />, staff: true, admin: true },
  { path: "/student", element: <Student />, staff: false },
  { path: "/profile", element: <Profile /> },
];
