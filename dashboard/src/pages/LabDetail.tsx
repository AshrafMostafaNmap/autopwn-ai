import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useLabEvents } from "../events";
import type { LabDetail as Lab } from "../types";
import { Badge, ErrorBox, Loading, Page, Tabs, useLoad } from "../ui";
import Members from "./lab/Members";
import Overview from "./lab/Overview";
import Scans from "./lab/Scans";
import Sessions from "./lab/Sessions";
import Staff from "./lab/Staff";
import { extraTabs } from "./lab/extra";

export type LabTab = "overview" | "members" | "sessions" | "scans" | string;

export default function LabDetail() {
  const { labId = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") ?? "sessions") as LabTab;
  const { data: lab, error, loading, reload } = useLoad(() => api.get<Lab>(`/api/labs/${labId}`), [labId]);
  const [tick, setTick] = useState(0);
  const live = useLabEvents(labId, () => setTick((t) => t + 1));

  const tabs: [LabTab, string][] = [
    ["sessions", "Live sessions"],
    ["members", "Members"],
    ["scans", "Scans"],
    ...extraTabs.map((t) => [t.id, t.label] as [LabTab, string]),
    ["overview", "Scope & rules"],
    ["staff", "Staff"],
  ];
  const extra = extraTabs.find((t) => t.id === tab);

  return (
    <Page
      title={
        <>
          <Link to="/labs" className="muted">
            Labs
          </Link>{" "}
          / {lab?.name ?? labId}
        </>
      }
      sub={
        lab && (
          <span className="row">
            <span className="mono faint">{lab.id}</span>
            <Badge kind={lab.open ? "open" : "closed"} />
            {lab.my_role && <Badge kind="info">{lab.my_role === "supervisor" ? "co-supervisor" : lab.my_role}</Badge>}
            <span className="muted">
              <span className={`dot ${live ? "on" : ""}`} />
              {live ? "live" : "connecting…"}
            </span>
          </span>
        )
      }
    >
      <ErrorBox error={error} />
      <Loading loading={loading && !lab} />
      {lab && (
        <>
          <Tabs tabs={tabs} value={tab} onChange={(t) => setParams({ tab: t })} />
          {tab === "overview" && <Overview lab={lab} onChange={reload} />}
          {tab === "members" && <Members lab={lab} onChange={reload} />}
          {tab === "sessions" && <Sessions lab={lab} tick={tick} />}
          {tab === "scans" && <Scans lab={lab} tick={tick} />}
          {tab === "staff" && <Staff lab={lab} onChange={reload} />}
          {extra && extra.render(lab, tick)}
        </>
      )}
    </Page>
  );
}
