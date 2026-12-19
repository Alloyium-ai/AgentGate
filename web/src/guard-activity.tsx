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
  Terminal,
} from "lucide-react";
import { Launch, LaunchEvent, isTerminal } from "./prov-api";
import { HostCheck } from "./host-check";
import { readEvidence } from "./evidence";

const format =
  /^agentgate\.guard\.v1 (read|write|connect|execute|eventfd_write) (allow|deny) (\S+) ([1-9]\d{0,19}) (\d{1,10})$/;
const labels: Record<string, string> = {
  "eventfd_write job-local": "Signal the local event loop",
  "execute /usr/local/bin/node": "Start the Node runtime",
  "write /var/lib/agentgate/workspace/demo-cases.json": "Write test cases",
  "read /var/lib/agentgate/workspace/demo-cases.json": "Read test cases",
  "read /opt/agentgate/denied.txt": "Read private fixture",
  "connect 10.10.10.10:8080": "Connect to the CI relay",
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
    const expected = target === "192.0.2.1:443" || target === "/opt/agentgate/denied.txt" ? "deny" : "allow";
    return [{ id: e.seq, time: e.time, op, effect, target, seq, rule, label, expected }];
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
  const report = launch.name === "oneshot-report";
  const ci = launch.name === "ci-check" || report;
  const requested = events.some((e) => e.kind === "progress" && e.actor === "service:oneshot");
  const actions = new Set(rows.map((r) => r.op + " " + r.target));
  const expected = Object.keys(labels).filter((key) => {
    if (key.startsWith("execute ") || key.startsWith("eventfd_write ")) return report;
    return ci ? !key.includes("demo-cases") : !key.includes("10.10.10.10");
  });
  const complete =
    actions.size === expected.length &&
    expected.every((key) => actions.has(key)) &&
    rows.every((row) => row.expected === row.effect);
  const streams = proof ? [...proof.rings, proof.network] : [];
  const lost =
    streams.length === 3 && streams.every((r) => typeof r?.lost === "number")
      ? streams.reduce((n, r) => n + (r?.lost ?? 0), 0)
      : undefined;
  const clean = receipt?.domain_empty && receipt.enforcement_released;
  const success =
    launch.state === "stopped" &&
    receipt?.exit_code === 0 &&
    clean &&
    receipt.network_evidence?.evidence_complete === true &&
    lost === 0 &&
    proof?.hostComplete !== false &&
    !proof?.trimmed &&
    receipt.spec_digest === launch.spec_digest &&
    receipt.policy_digest === launch.policy_digest &&
    (!ci || launch.attestation?.status === "verified") &&
    (!report || requested) &&
    complete;
  const status = success
    ? report
      ? "Report complete · Container removed"
      : ci
        ? "CI checked · Container removed"
        : "Tests passed · Container removed"
    : launch.state === "stopped" && receipt?.exit_code !== 0
      ? "Agent did not complete"
      : phase[launch.state] || launch.state;

  return (
    <section className="guard-activity" aria-label="Live enforcement">
      <header>
        <span className={"guard-emblem " + (success ? "success" : "")}>
          <Activity size={19} />
        </span>
        <div>
          <strong role="status">{status}</strong>
          <small>
            demo-sandbox
            {report
              ? " · One-Shot · Read-only CI report"
              : ci
                ? " · Read-only PR check"
                : planner
                  ? planner === "model"
                    ? " · AI plan"
                    : " · Local plan"
                  : ""}
          </small>
        </div>
        {!done && (
          <span className={"guard-connection " + (connection === "live" ? "live" : "")}>
            {connection || "connecting"}
          </span>
        )}
      </header>
      {report && (
        <div className="guard-scope">
          <strong>
            {requested
              ? "Model request recorded"
              : done
                ? "No model request recorded"
                : "Waiting for the report agent"}
          </strong>
          <span>
            One model call can use CI state, counts and freshness. No code, ticket access or posting.
          </span>
        </div>
      )}
      {output && (
        <div className="guard-output">
          <span>Agent output</span>
          <code>{output}</code>
        </div>
      )}
      <HostCheck launch={launch} />
      <div className="guard-title">
        <ShieldCheck size={16} />
        Selected host decisions{" "}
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
          const Icon =
            row.op === "execute" || row.op === "eventfd_write"
              ? Terminal
              : row.op === "connect"
                ? Globe
                : row.target.startsWith("/opt/")
                  ? LockKeyhole
                  : FolderOpen;
          return (
            <details key={row.id}>
              <summary>
                <ChevronRight className="guard-toggle" size={13} />
                <Icon size={15} />
                <span>
                  {report
                    ? row.label
                        .replace("the CI relay", "the report relay")
                        .replace("test results", "the report")
                        .replace("saved results", "the report")
                    : ci
                      ? row.label
                          .replace("test results", "CI status")
                          .replace("saved results", "saved status")
                      : row.label}
                </span>
                <time dateTime={row.time}>
                  {new Date(row.time).toLocaleTimeString([], { hour12: false })}
                </time>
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
                  <strong>
                    Policy {row.expected === "allow" ? "allows" : "blocks"} · Host{" "}
                    {row.effect === "allow" ? "allowed" : "blocked"}
                    {row.expected !== row.effect ? " · Mismatch" : ""}
                  </strong>
                  .{" "}
                  {row.op === "eventfd_write"
                    ? "Node uses a Linux event counter to wake its event loop. The guard checks the creating job and the policy version on every write."
                    : row.op === "execute"
                      ? "The guard observed a request to execute Node. The pinned image supplies the One-Shot runtime."
                      : row.target === "10.10.10.10:8080"
                        ? report
                          ? "This private endpoint handles CI status and the model call. Repeated connections appear once."
                          : "The guard allows this private TCP endpoint. The relay limits requests to the pinned commit."
                        : row.op === "connect"
                          ? "The policy has no HTTPS allowance. The address is reserved for testing."
                          : row.target.startsWith("/opt/")
                            ? "The profile denies all access under /opt/agentgate. This fixture contains no secrets."
                            : "The profile allows reading and writing the workspace."}
                </span>
                <span>
                  {row.op === "connect" ? "Cgroup network hook" : "BPF LSM file hook"} · Event {row.seq} ·
                  Rule index {row.rule}
                </span>
              </div>
            </details>
          );
        })}
      </div>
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
              {lost === undefined && <span>Event loss totals are incomplete.</span>}
              {proof?.trimmed && <span>The receipt was trimmed.</span>}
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
      <footer>Selected guard events from this host. Agent output is shown separately.</footer>
    </section>
  );
}
