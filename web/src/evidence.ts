// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf

// Reads the evidence blocks of a launch receipt (hostproto.Receipt). The
// network and host-control blocks are carried verbatim from the host's guard
// (cmd/pilot-network-diagnostic), so every field is optional here and
// anything unexpected is reported as "not reported" rather than guessed.

export type OpCount = { operation: string; allowed: number; denied: number };
export type Denial = { operation: string; path: string; pid?: number; target?: number; sequence?: number };
export type Ring = {
  name: string;
  operations: OpCount[];
  denials: Denial[];
  denialsTruncated: boolean;
  lost?: number;
  decisions?: number;
  observed?: number;
  complete?: boolean;
  object?: string;
  objectSHA256?: string;
};
export type Evidence = {
  rings: Ring[];
  network?: Ring;
  hostComplete?: boolean;
  networkFacts: { label: string; value: string }[];
  trimmed: boolean;
};

const obj = (v: unknown): Record<string, unknown> | undefined => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const bool = (v: unknown) => (typeof v === "boolean" ? v : undefined);
const str = (v: unknown) => (typeof v === "string" ? v : undefined);

function counts(v: unknown): OpCount[] {
  const o = obj(v);
  if (!o) return [];
  return Object.entries(o)
    .map(([operation, c]) => ({ operation, allowed: num(obj(c)?.allowed) ?? 0, denied: num(obj(c)?.denied) ?? 0 }))
    .sort((a, b) => b.denied - a.denied || a.operation.localeCompare(b.operation));
}

function ring(name: string, v: unknown, opsKey = "operations"): Ring | undefined {
  const o = obj(v);
  if (!o) return undefined;
  const denials = Array.isArray(o.denials)
    ? o.denials
        .map(obj)
        .filter(Boolean)
        .map((d) => ({ operation: str(d!.operation) ?? "", path: str(d!.path) ?? "", pid: num(d!.pid), target: num(d!.target_pid), sequence: num(d!.sequence) }))
    : [];
  return {
    name,
    operations: counts(o[opsKey]),
    denials,
    denialsTruncated: Boolean(o.denials_truncated || o.events_truncated),
    lost: num(o.lost),
    decisions: num(o.decisions),
    observed: num(o.observed),
    complete: bool(o.complete),
    object: str(o.object),
    objectSHA256: str(o.object_sha256),
  };
}

export function readEvidence(network: unknown, host: unknown): Evidence {
  const h = obj(host);
  const n = obj(network);
  const rings: Ring[] = [];
  for (const key of ["filesystem", "process"]) {
    const r = ring(key, h?.[key]);
    if (r) rings.push(r);
  }
  const guard = obj(n?.guard);
  const stream = ring("network", guard?.network, "hooks");
  const facts: { label: string; value: string }[] = [];
  const fact = (label: string, v: unknown) => {
    if (v === undefined || v === null || v === "") return;
    facts.push({ label, value: Array.isArray(v) ? (v.length ? v.join(", ") : "none") : typeof v === "object" ? JSON.stringify(v) : String(v) });
  };
  fact("Launcher state", n?.state);
  fact("Launcher reason", n?.launcher_reason);
  fact("Evidence complete", n?.evidence_complete);
  fact("Evidence missing", n?.evidence_missing);
  fact("Effective policy digest", n?.effective_policy_digest);
  fact("Guard receipt SHA-256", n?.guard_receipt_sha256);
  fact("Image id", n?.image_id);
  fact("Setup error", n?.setup_error);
  fact("Cleanup errors", n?.cleanup_errors);
  fact("Mount identity errors", n?.mount_identity_errors);
  fact("Reconciled after restart", n?.reconciled);
  return {
    rings,
    network: stream,
    hostComplete: bool(h?.complete),
    networkFacts: facts,
    trimmed: Boolean(h?.trimmed || guard?.trimmed),
  };
}

export const MISSING_TEXT: Record<string, string> = {
  not_started: "The launch never reached its host, so nothing ran and there is no evidence to show.",
  lost_host: "The host stopped sending verified heartbeats. A stop job waits for the host; a receipt that arrives later is attached to this launch.",
  receipt_missing: "The host ended the launch without returning an evidence receipt.",
};
export const missingText = (code: string) => MISSING_TEXT[code] || `The host reported the code ${code} instead of a receipt.`;

// Unsigned diagnostic files stay separate from host receipts and trust decisions.
export const MAX_DIAGNOSTIC_BYTES = 16 << 20;
export type DiagnosticItem = { name: string; detail: string; ok?: boolean };
export type DiagnosticStage = {
  label: string; status: "Passed" | "Failed" | "Skipped" | "Incomplete";
  detail: string; items: DiagnosticItem[];
};
const stageNames = [
  ["preflight", "Guest kernel"],
  ["bpf-load", "BPF programs"],
  ["deny-overrides-allow", "Deny precedence"],
  ["probes", "Guarded launch"],
] as const;

export function readKernelReport(raw: string) {
  let report: ReturnType<typeof obj>;
  try {
    report = obj(JSON.parse(raw));
  } catch {
    throw new Error("This file is not valid JSON. Choose a complete verifier report.");
  }
  const instance = str(report?.instance);
  if (report?.version !== "agentgate.kernel-verification.v1" || !Array.isArray(report.checks) ||
      !instance || !/^[a-z0-9][a-z0-9-]{0,31}$/.test(instance)) {
    throw new Error("Choose the JSON report created by verify-kernel.sh. Launch receipts and policies use a different format.");
  }
  if (report.checks.length === 1 && obj(report.checks[0])?.stage === "self-check")
    throw new Error("This is a self-check. Run the full verifier on a disposable VM to collect program and launch results.");
  const checks = report.checks;
  const invalid = () => new Error("This report has missing, repeated or invalid checks. Choose the original report from the VM.");
  function list(value: unknown, max: number) {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value) || value.length > max) throw invalid();
    return value.map((v) => { const row = obj(v); if (!row) throw invalid(); return row; });
  }
  if (checks.length !== stageNames.length) throw invalid();
  const shorten = (value: unknown, max = 1000) => {
    const text = str(value) || "";
    return text.length > max ? text.slice(0, max) + "…" : text;
  };
  const denials: DiagnosticItem[] = [];
  const stages = stageNames.map(([key, label]): DiagnosticStage => {
    const check = obj(checks.find((item) => obj(item)?.stage === key));
    if (!check || bool(check.ok) === undefined) throw invalid();
    const detail = shorten(check.detail, 4000);
    const data = obj(check.data);
    const items: DiagnosticItem[] = [];
    let incomplete = false;
    if (key === "preflight") incomplete = !str(data?.kernel) || report?.kernel !== data?.kernel;
    if (key === "bpf-load") {
      const expected = new Set(["network_policy.bpf.o", "fs_access.bpf.o", "process_guard.bpf.o", "runtime_anonymous.bpf.o"]);
      for (const file of list(data?.objects, 4)) {
        const object = shorten(file.object, 80);
        if (!expected.delete(object)) throw invalid();
        const programs = list(file.programs, 64);
        if (!programs.length || file.error || (file.ok !== true && programs.every((p) => p.ok === true))) {
          items.push({ name: object, detail: shorten(file.error) || "Program results are missing or inconsistent.", ok: false });
        }
        for (const program of programs) {
          if (!str(program.name)) throw invalid();
          const log = str(program.verifier_log);
          items.push({ name: shorten(program.name, 120), ok: bool(program.ok),
            detail: [object, shorten(program.error), log && log.slice(-4000)].filter(Boolean).join("\n") });
        }
      }
      incomplete ||= expected.size > 0;
    }
    if (key === "probes") {
      for (const probe of list(data?.probes, 256)) {
        if (!str(probe.name)) throw invalid();
        items.push({ name: shorten(probe.name, 120), ok: bool(probe.ok),
          detail: [shorten(probe.errno), shorten(probe.note), shorten(probe.launch_id)].filter(Boolean).join(" · ") });
      }
      for (const denial of list(data?.denials, 128)) {
        denials.push({ name: shorten(denial.operation, 100) || "Unknown operation", detail: shorten(denial.path) || "No path recorded" });
      }
      incomplete = !items.length || !denials.length;
    }
    if (key !== "deny-overrides-allow" && data?.ok !== true) incomplete = true;
    const failed = !check.ok || data?.ok === false || items.some((row) => row.ok === false);
    const status = failed ? (!check.ok && detail.startsWith("skipped because ") ? "Skipped" : "Failed")
      : incomplete || items.some((row) => row.ok !== true) ? "Incomplete" : "Passed";
    return { label, status, detail, items };
  });
  return { instance, kernel: shorten(report.kernel, 128) || "Unknown kernel", stages, denials,
    complete: report.ok === true && stages.every((stage) => stage.status === "Passed") };
}
