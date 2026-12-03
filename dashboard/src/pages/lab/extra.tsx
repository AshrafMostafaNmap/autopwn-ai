import type { ReactNode } from "react";
import type { LabDetail } from "../../types";

// Tabs added by later parts of the dashboard (findings, reports).
export interface ExtraTab {
  id: string;
  label: string;
  render: (lab: LabDetail, tick: number) => ReactNode;
}

export const extraTabs: ExtraTab[] = [];
