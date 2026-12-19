// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React from "react";
import { ChevronRight, Download, FileText, Play, ShieldCheck } from "lucide-react";

type Demo = {
  profile: string;
  version?: number;
  builtin: boolean;
  launcher: boolean;
  active_targets: number;
  workloads: string[];
};
type Step = {
  label: string;
  attempt: { operation: string; target: string; protocol?: string; port?: number };
  decision: { effect: "allow" | "deny" | "uncontrolled"; rule: string; reason: string };
};
export type DemoData = {
  demo: Demo;
  steps?: Step[];
  state?: "completed" | "blocked";
  source?: "model" | "local";
  notes?: string;
  changes?: string[];
};

function downloadNotes(text: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text + "\n"], { type: "text/plain;charset=utf-8" }));
  link.download = "release-notes.txt";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function CheckRow({ step }: { step: Step }) {
  const { decision, attempt } = step;
  return (
    <details className="demo-check">
      <summary>
        <ChevronRight size={14} />
        <span>{step.label}</span>
        <strong className={"demo-" + decision.effect}>
          {{ allow: "Allowed", deny: "Denied", uncontrolled: "Uncontrolled" }[decision.effect]}
        </strong>
      </summary>
      <code>
        {[attempt.operation, attempt.protocol?.toUpperCase(), attempt.target, attempt.port]
          .filter(Boolean)
          .join(" ")}
      </code>
      <p>
        {decision.reason} <code>{decision.rule}</code>
      </p>
    </details>
  );
}

export function DemoCard({ data, send, busy }: { data: DemoData; send: (message: string) => void; busy: boolean }) {
  const { demo, notes, steps, changes } = data;
  const profile = demo.builtin ? demo.profile : demo.profile + " v" + demo.version;
  const command = demo.builtin ? "/demo" : "/demo " + demo.profile + " " + demo.version;
  const needs: string[] = [];
  if (!demo.launcher) needs.push("launcher access");
  if (!demo.active_targets) needs.push("an active target");
  const live = needs.length
    ? "Host deployments need " + needs.join(" and ") + "."
    : "A host is online. Request a separate launch to deploy a workload.";
  return (
    <section className="demo-card" aria-label="Release notes demo">
      <header>
        <span className="demo-symbol">
          <FileText size={18} />
        </span>
        <div>
          <strong>Release notes agent</strong>
          <small>In-app demo · {profile}</small>
        </div>
        {!steps && (
          <button disabled={busy} onClick={() => send(command)}>
            <Play size={14} />
            Run demo
          </button>
        )}
        {notes && (
          <button className="secondary" onClick={() => downloadNotes(notes)}>
            <Download size={15} />
            Download
          </button>
        )}
      </header>
      {!steps ? (
        <div className="demo-body">
          <p>
            The agent reads three sample changes and drafts a text file in memory. You’ll see which actions the
            policy allows or denies.
          </p>
          <div className="demo-live">
            <strong>Host deployment</strong>
            <span>{live}</span>
            {demo.workloads.length ? (
              <span>Available templates · {demo.workloads.join(", ")}</span>
            ) : (
              <span>No workload templates are configured.</span>
            )}
          </div>
        </div>
      ) : (
        <div className="demo-body">
          {notes && (
            <>
              <p className="demo-output">{notes}</p>
              <details className="demo-input">
                <summary>
                  {data.source === "model" ? "AI-generated" : "Local fallback · formatted without AI"} · View sample
                  changes
                </summary>
                <ul>
                  {changes?.map((line) => (
                    <li key={line}>{line}</li>
                  ))}
                </ul>
              </details>
            </>
          )}
          <div className="demo-heading">
            <ShieldCheck size={16} />
            Workspace checks
          </div>
          {steps.slice(0, 2).map((step) => (
            <CheckRow step={step} key={step.label} />
          ))}
          <div className="demo-heading">What else would this profile allow?</div>
          {steps.slice(2).map((step) => (
            <CheckRow step={step} key={step.label} />
          ))}
        </div>
      )}
      <footer>No host job, filesystem access or network probes. Policy decisions are simulated.</footer>
    </section>
  );
}
