// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useEffect, useState } from "react";
import { readEvidence } from "./evidence";
import { ChevronDown, ShieldCheck, ShieldAlert, RefreshCw } from "lucide-react";
import { Launch, Target, isTerminal } from "./prov-api";

const explanations: Record<string, string> = {
  offline: "The target needs a current heartbeat.",
  unavailable: "The verifier did not return a report. Check its service and private socket.",
  mismatch: "The enrolled key or verification settings changed.",
  rejected: "The report failed signature, freshness or binding checks.",
  untrusted: "The authority for this run is no longer pinned.",
};

type Props = { launch?: Launch; target?: Target; compact?: boolean; refresh?: () => void };

export function HostCheck({ launch, target, compact, refresh }: Props) {
  const a = launch?.attestation ?? target?.attestation;
  const r = a?.report;
  const c = r?.challenge;
  const signed = a?.envelope;
  // Target status expires on screen. A launch describes a specific moment
  // in its history even after the challenge response has expired.
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!target || !r) return;
    setNow(Date.now());
    const timer = setTimeout(() => setNow(Date.now()), Math.max(1, r.expires_ms - Date.now() + 20));
    return () => clearTimeout(timer);
  }, [target, r]);
  const same =
    c &&
    (launch
      ? c.launch_id === launch.id &&
        c.target_id === launch.target_id &&
        c.policy_digest === launch.policy_digest &&
        c.spec_digest === launch.spec_digest &&
        c.job_id
      : target?.online && c.target_id === target.id && c.host_key_id === target.host_key_id && !c.launch_id);
  const matches =
    a?.status === "verified" &&
    same &&
    r?.inputs &&
    signed?.domain === "agentgate.attestation.v1" &&
    a.checked_ms &&
    r.expires_ms > a.checked_ms &&
    signed.key_id !== c?.host_key_id;
  const expired = !!(matches && target && now >= r.expires_ms);
  const verified = !!matches && !expired;
  const pending =
    launch && !isTerminal(launch.state) && launch.plan?.target?.verifier_key_id && !a && !launch.started_at;
  const label = verified
    ? launch
      ? "VM boot verified at dispatch"
      : "VM boot inputs verified"
    : expired
      ? "Host check expired"
      : pending
        ? "Host check pending"
        : a
          ? "Host check unavailable"
          : "No independent host check";
  const reason = expired
    ? "Refresh to check the running VM again."
    : pending
      ? "The host must pass before the job is delivered."
      : a
        ? (explanations[a.status] ?? "This report does not match the selected host or launch.")
        : launch
          ? launch.terminal_reason?.includes("attestation")
            ? "The job was withheld because the verifier could not confirm this host."
            : "No signed boot report was recorded for this run."
          : "An administrator can pin a separate verifier for this target.";
  const Icon = verified ? ShieldCheck : ShieldAlert;
  const title = (
    <>
      <Icon size={16} aria-hidden="true" />
      <strong>{label}</strong>
    </>
  );
  if (compact) return <span className={"check-compact" + (verified ? " confirmed" : "")}>{title}</span>;
  const receipt = launch?.receipt;
  const evidence = receipt && readEvidence(receipt.network_evidence, receipt.host_control_evidence);
  const rings = evidence ? [...evidence.rings, evidence.network] : [];
  const complete =
    receipt?.network_evidence?.evidence_complete === true &&
    evidence?.hostComplete !== false &&
    !evidence?.trimmed &&
    rings.length === 3 &&
    rings.every((r) => r?.lost === 0 && r.complete !== false);
  const hostFact = receipt
    ? complete
      ? "Signed receipt received"
      : "Partial host receipt"
    : launch && isTerminal(launch.state)
      ? "No host receipt"
      : "Waiting for the host receipt";
  return (
    <section aria-label="Evidence sources" className={"host-check" + (verified ? " confirmed" : "")}>
      {launch && (
        <div className="evidence-layers">
          <div>
            <small>Requested policy</small>
            <strong>
              {String(launch.plan?.profile?.name ?? "Inline policy")}
              {launch.plan?.profile?.version ? " v" + launch.plan.profile.version : ""}
            </strong>
            <code title={launch.policy_digest}>{launch.policy_digest.slice(0, 12)}</code>
          </div>
          <div>
            <small>Observed by host</small>
            <strong>{hostFact}</strong>
            <span>
              {receipt
                ? "Exit " +
                  (receipt.exit_code ?? "unknown") +
                  " · " +
                  (receipt.domain_empty && receipt.enforcement_released ? "Cleanup confirmed" : "Check teardown")
                : "Signed host events"}
            </span>
          </div>
        </div>
      )}
      <div className="check-row-head">
        <div>
          <small>Independent verification</small>
          <div className="check-title">{title}</div>
        </div>
        {refresh && (
          <button type="button" className="text-button" onClick={refresh} aria-label="Refresh host check">
            <RefreshCw size={14} /> Refresh
          </button>
        )}
      </div>
      {verified && r && signed ? (
        <>
          <p>
            The verifier matched QEMU, KVM, the kernel, initrd and boot arguments. The guest reports runtime
            decisions.
          </p>
          <details className="check-details">
            <summary>
              <ChevronDown size={14} />
              Signed measurements · {new Date(r.measured_ms).toLocaleString()}
            </summary>
            <dl>
              {Object.entries({
                "Verifier key": signed.key_id,
                "Host key": r.challenge.host_key_id,
                "VM instance": r.instance,
                Baseline: r.baseline_sha256,
                Kernel: r.inputs.kernel_sha256,
                Initrd: r.inputs.initrd_sha256,
                QEMU: r.inputs.qemu_sha256,
                Arguments: r.inputs.argv_sha256,
                ...(launch
                  ? { Job: r.challenge.job_id, Policy: r.challenge.policy_digest, Spec: r.challenge.spec_digest }
                  : {}),
                Challenge: r.challenge.nonce,
                Signature: signed.signature,
              }).map(([key, value]) => (
                <React.Fragment key={key}>
                  <dt>{key}</dt>
                  <dd>
                    <code>{value}</code>
                  </dd>
                </React.Fragment>
              ))}
            </dl>
            <p>
              The verifier runs on the hypervisor. This check excludes the writable guest disk, running guard code
              and individual decisions. No hardware TPM quote was used.
            </p>
          </details>
        </>
      ) : (
        <p>{reason}</p>
      )}
    </section>
  );
}
