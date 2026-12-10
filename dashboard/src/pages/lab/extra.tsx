import type { ReactNode } from "react";
import type { LabDetail } from "../../types";
import FindingsView from "../findings/FindingsView";
import Reports from "./Reports";

// Tabs added by later parts of the dashboard (findings, reports).
export interface ExtraTab {
  id: string;
  label: string;
  render: (lab: LabDetail, tick: number) => ReactNode;
}

export const extraTabs: ExtraTab[] = [
  { id: "findings", label: "Findings", render: (lab, tick) => <FindingsView labId={lab.id} tick={tick} /> },
  { id: "reports", label: "Reports", render: (lab, tick) => <Reports lab={lab} tick={tick} /> },
];
