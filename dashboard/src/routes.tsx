import type { ReactNode } from "react";
import { Page, Empty } from "./ui";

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
  { path: "/labs", element: soon("Labs"), staff: true },
  { path: "/findings", element: soon("Findings"), staff: true },
  { path: "/approvals", element: soon("Approvals"), staff: true },
  { path: "/alerts", element: soon("Alerts"), staff: true },
  { path: "/audit", element: soon("Audit"), staff: true },
  { path: "/users", element: soon("Users"), staff: true },
  { path: "/student", element: soon("My lab"), staff: false },
];
