import type { ReactNode } from "react";
import Alerts from "./pages/Alerts";
import Approvals from "./pages/Approvals";
import Audit from "./pages/Audit";
import FindingDetail from "./pages/findings/FindingDetail";
import Findings from "./pages/Findings";
import LabDetail from "./pages/LabDetail";
import Labs from "./pages/Labs";
import Users from "./pages/Users";
import { Empty, Page } from "./ui";

export interface AppRoute {
  path: string;
  element: ReactNode;
  staff?: boolean; // true: supervisors and viewers; false: students; undefined: anyone signed in
}

const soon = (title: string) => (
  <Page title={title}>
    <Empty>coming in the next step</Empty>
  </Page>
);

export const routes: AppRoute[] = [
  { path: "/labs", element: <Labs />, staff: true },
  { path: "/labs/:labId", element: <LabDetail />, staff: true },
  { path: "/findings", element: <Findings />, staff: true },
  { path: "/findings/:id", element: <FindingDetail /> },
  { path: "/approvals", element: <Approvals />, staff: true },
  { path: "/alerts", element: <Alerts />, staff: true },
  { path: "/audit", element: <Audit />, staff: true },
  { path: "/users", element: <Users />, staff: true },
  { path: "/student", element: soon("My lab"), staff: false },
];
