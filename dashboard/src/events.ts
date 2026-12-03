// Live events of one lab (or "_server") over the WebSocket /api/events.
// Resumes from the last sequence number seen; reconnects with back-off.
import { useEffect, useRef, useState } from "react";
import { api } from "./api";

export interface LabEvent {
  seq: number;
  lab_id: string;
  kind: string;
  ts: number;
  data: Record<string, unknown>;
}

export function eventsUrl(loc: Location = window.location): string {
  return `${loc.protocol === "https:" ? "wss" : "ws"}://${loc.host}/api/events`;
}

export function useLabEvents(labId: string | null | undefined, onEvent: (e: LabEvent) => void): boolean {
  const handler = useRef(onEvent);
  handler.current = onEvent;
  const [live, setLive] = useState(false);

  useEffect(() => {
    if (!labId) return;
    let ws: WebSocket | null = null;
    let since = 0;
    let stopped = false;
    let tries = 0;
    let timer: number | undefined;

    const open = () => {
      if (stopped || !api.token) return;
      ws = new WebSocket(eventsUrl());
      ws.onopen = () => ws?.send(JSON.stringify({ token: api.token, client: api.clientId, lab_id: labId, since }));
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data as string);
        if (msg.type === "hello") {
          tries = 0;
          setLive(true);
          if (!since) since = msg.last_seq; // only what happens from now on
        } else if (msg.type === "event") {
          since = Math.max(since, msg.seq);
          handler.current(msg as LabEvent);
        }
      };
      ws.onclose = () => {
        setLive(false);
        if (stopped) return;
        tries += 1;
        timer = window.setTimeout(open, Math.min(15000, 1000 * 2 ** Math.min(tries, 4)));
      };
    };
    open();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      ws?.close();
    };
  }, [labId]);
  return live;
}
