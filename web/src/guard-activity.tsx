// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React from "react";
import {
  Activity,
  CheckCircle2,
  ChevronRight,
  FolderOpen,
  Globe,
  LockKeyhole,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import { Launch, LaunchEvent, isTerminal } from "./prov-api";
import { readEvidence } from "./evidence";

const format = /^agentgate\.guard\.v1 (read|write|connect) (allow|deny) (\S+) ([1-9]\d{0,19}) (\d{1,10})$/;
const labels: Record<string, string> = {
  "write /var/lib/agentgate/workspace/demo-cases.json": "Write test cases",
  "read /var/lib/agentgate/workspace/demo-cases.json": "Read test cases",
  "read /opt/agentgate/denied.txt": "Read private fixture",
  "connect 192.0.2.1:443": "Connect to test address",
  "write /var/lib/agentgate/workspace/demo-results.json": "Save test results",
  "read /var/lib/agentgate/workspace/demo-results.json": "Verify saved results",
};

// Only signed target progress events in the demo format may appear here.
// stdout and stderr are workload-controlled and are shown separately.
export function guardRows(launch: Launch, events: LaunchEvent[]) {
  return events.flatMap((e) => {
    if (e.kind !== "progress" || e.actor !== "target:" + launch.target_id) return [];
    const parts = format.exec(e.reason);
    if (!parts) return [];
    const [, op, effect, target, seq, rule] = parts;
    const label = labels[op + " " + target];
    if (!label) return [];
    return [{ id: e.seq, time: e.time, op, effect, target, seq, rule, label }];
  });
}

const phase: Record<string, string> = {
  requested: "Request recorded",
  approval_pending: "Waiting for an independent approver",
  approved: "Approved",
  queued: "Waiting for the host to collect the signed job",
  provisioning: "Preparing the container and attaching the policy",
  running: "Agent running",
  stopping: "Collecting evidence and removing the container",
  failed: "Launch failed",
  rejected: "Request rejected",
  cancelled: "Launch cancelled",
  expired: "Time limit reached",
  stopped: "Run ended",
};

export function GuardActivity({
  launch,
  events,
  connection,
  output,
  planner,
}: {
  launch: Launch;
  events: LaunchEvent[];
  connection?: string;
  output?: string;
  planner?: string;
}) {
  const rows = guardRows(launch, events);
  const blocked = rows.filter((r) => r.effect === "deny").length;
  const done = isTerminal(launch.state);
  const receipt = launch.receipt;
  const proof = receipt && readEvidence(receipt.network_evidence, receipt.host_control_evidence);
  const actions = new Set(rows.map((r) => r.label));
  const complete =
    actions.size === 6 &&
    rows.every(
      (row) => (row.op === "connect" || row.target === "/opt/agentgate/denied.txt") === (row.effect === "deny"),
    );
  const clean = receipt?.domain_empty && receipt.enforcement_released;
  const success =
    launch.state === "stopped" &&
    receipt?.exit_code === 0 &&
    clean &&
    receipt.network_evidence?.evidence_complete === true &&
    complete;
  const status = success ? "Tests passed · Container removed" : phase[launch.state] || launch.state;
  const lost = proof && [...proof.rings, proof.network].reduce((s, r) => s + (r?.lost || 0), 0);
  return (
    <section className="guard-activity" aria-label="Live enforcement">
      <header>
        <span className={"guard-emblem " + (success ? "success" : "")}>
          <Activity size={19} />
        </span>
        <div>
          <strong role="status">{status}</strong>
          <small>
            demo-sandbox · demo-locked v1{planner ? (planner === "model" ? " · AI plan" : " · Local plan") : ""}
          </small>
        </div>
        {!done && (
          <span className={"guard-connection " + (connection === "live" ? "live" : "")}>
            {connection || "connecting"}
          </span>
        )}
      </header>
      <div className="guard-title">
        <ShieldCheck size={16} />
        Kernel decisions{" "}
        <span>
          {rows.length - blocked} allowed · {blocked} blocked
        </span>
      </div>
      {!rows.length && (
        <p className="guard-empty">
          {done
            ? "No matching guard events were received."
            : launch.state === "approval_pending"
              ? "A different approver must review this request before anything runs."
              : "The first decision will appear when the host reports it."}
        </p>
      )}
      <div className="guard-rows">
        {rows.map((row) => {
          const deny = row.effect === "deny";
          const Icon = row.op === "connect" ? Globe : row.target.startsWith("/opt/") ? LockKeyhole : FolderOpen;
          return (
            <details key={row.id}>
              <summary>
                <ChevronRight className="guard-toggle" size={13} />
                <Icon size={15} />
                <span>{row.label}</span>
                <time dateTime={row.time}>{new Date(row.time).toLocaleTimeString([], { hour12: false })}</time>
                <b className={deny ? "guard-deny" : "guard-allow"}>
                  {deny ? <ShieldX size={13} /> : <CheckCircle2 size={13} />}
                  {deny ? "Blocked" : "Allowed"}
                </b>
              </summary>
              <div className="guard-fact">
                <code>
                  {row.op === "connect" ? "TCP " : ""}
                  {row.target}
                </code>
                <span>
                  {row.op === "connect"
                    ? "The policy has no HTTPS allowance. The address is reserved for testing."
                    : row.target.startsWith("/opt/")
                      ? "The profile denies all access under /opt/agentgate. This fixture contains no secrets."
                      : "The profile allows reading and writing the workspace."}
                </span>
                <span>
                  {row.op === "connect" ? "Cgroup network hook" : "BPF LSM file hook"} · Event {row.seq} · Rule
                  index {row.rule}
                </span>
              </div>
            </details>
          );
        })}
      </div>
      {output && (
        <div className="guard-output">
          <span>Agent output</span>
          <code>{output}</code>
        </div>
      )}
      {done && (
        <div className={"guard-report " + (success ? "ok" : "")}>
          {receipt ? (
            <>
              <strong>
                Exit {receipt.exit_code ?? "unknown"} · {clean ? "Enforcement released" : "Check teardown"}
                {typeof lost === "number" &&
                proof?.network?.lost !== undefined &&
                proof?.rings.length === 2 &&
                proof.rings.every((r) => r.lost !== undefined)
                  ? " · " + lost + " events lost"
                  : ""}
              </strong>
              {!complete && <span>Expected guard events are missing or differ from the demo rules.</span>}
              {receipt.network_evidence?.evidence_complete !== true && (
                <span>The host reported incomplete evidence.</span>
              )}
            </>
          ) : (
            <strong>No receipt · {launch.evidence_missing || launch.terminal_reason || launch.state}</strong>
          )}
        </div>
      )}
      <footer>Selected host events · {launch.policy_digest.slice(0, 12)} · Kernel attestation unavailable</footer>
    </section>
  );
}
