import { useState } from "react";
import { api } from "../api";
import type { LabDetail } from "../types";
import { Page, useLoad } from "../ui";
import FindingsView from "./findings/FindingsView";

export default function Findings() {
  const labs = useLoad(() => api.get<LabDetail[]>("/api/labs"));
  const [labId, setLabId] = useState("");
  return (
    <Page
      title="Findings"
      sub="Everything found in the labs, per student: detected, confirmed by a safe check, signed off, fixed."
      actions={
        <select value={labId} onChange={(e) => setLabId(e.target.value)} aria-label="lab">
          <option value="">every lab</option>
          {(labs.data ?? []).map((l) => (
            <option key={l.id} value={l.id}>
              {l.name}
            </option>
          ))}
        </select>
      }
    >
      <FindingsView key={labId} labId={labId || undefined} />
    </Page>
  );
}
