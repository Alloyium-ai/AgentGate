// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useEffect, useRef, useState } from "react";
import { ArrowUpRight } from "lucide-react";
import { api, SESSION_ENDED } from "./api";
import { GuardActivity } from "./guard-activity";
import { Launch, LaunchEvent, isTerminal, useResource } from "./prov-api";
import { followLaunch, followLog } from "./launch-stream";
import { visible } from "./log-view";

export function LiveDemo({
  id,
  planner,
  navigate,
}: {
  id: string;
  planner: string;
  navigate: (path: string) => void;
}) {
  const path = "launches/" + encodeURIComponent(id);
  const detail = useResource<{ launch: Launch }>(path);
  const reload = useRef(detail.reload);
  reload.current = detail.reload;
  const launch = detail.data?.launch;
  const done = !!launch && isTerminal(launch.state);
  const [events, setEvents] = useState<LaunchEvent[]>([]);
  const [connection, setConnection] = useState("connecting");
  const [output, setOutput] = useState("");
  const [warning, setWarning] = useState("");
  useEffect(() => {
    const stop = () => dispatchEvent(new CustomEvent(SESSION_ENDED, { detail: "session_expired" }));
    if (done) {
      const controller = new AbortController();
      const get = <T,>(suffix: string) =>
        api<{ items: T[] }>(path + suffix, "GET", undefined, undefined, undefined, controller.signal);
      get<LaunchEvent>("/events?after=0&limit=500")
        .then((page) => setEvents(page.items))
        .catch(() => {
          if (!controller.signal.aborted) setWarning("Open the launch to reload its final events.");
        });
      get<{ text: string }>("/logs?after=0&limit=100")
        .then((page) => setOutput(visible(page.items.at(-1)?.text || "")))
        .catch(() => {});
      return () => controller.abort();
    }
    const handle = followLaunch(id, {
      onEvent: (raw) => {
        const event = raw as unknown as LaunchEvent;
        setEvents((old) => (old.some((e) => e.seq === event.seq) ? old : [...old, event].slice(-500)));
        if (event.kind === "state" || event.kind === "receipt") reload.current();
      },
      onStatus: (s) => setConnection(s.mode),
      onSessionEnded: stop,
    });
    const logs = followLog(id, {
      onLines: (lines) => {
        const last = lines.at(-1);
        if (last) setOutput(visible(last.text));
      },
      onSessionEnded: stop,
    });
    return () => {
      handle.stop();
      logs.stop();
    };
  }, [id, done, path]);
  return (
    <>
      {launch ? (
        <GuardActivity launch={launch} events={events} output={output} planner={planner} connection={connection} />
      ) : (
        <p>
          {detail.error
            ? "Could not refresh the host state. Open the launch to retry."
            : "Connecting to the launch…"}
        </p>
      )}
      {warning && <p>{warning}</p>}
      <button className="text-button ai-link" onClick={() => navigate(path)}>
        Open launch and evidence <ArrowUpRight size={14} />
      </button>
    </>
  );
}
