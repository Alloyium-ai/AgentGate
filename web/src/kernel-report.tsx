// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useRef, useState } from "react";
import { CheckCircle2, CircleAlert, FileSearch, FileUp, MinusCircle } from "lucide-react";
import { Modal } from "./components";
import { DiagnosticItem, MAX_DIAGNOSTIC_BYTES, readKernelReport } from "./evidence";

function Results({ rows }: { rows: DiagnosticItem[] }) {
  return (
    <ul className="diagnostic-items">
      {rows.map(({ name, ok, detail }, index) => (
        <li key={index}>
          <div>
            <code>{name}</code>
            {ok !== undefined && <span className={ok ? "diagnostic-pass" : "diagnostic-fail"}>{ok ? "Passed" : "Failed"}</span>}
          </div>
          {detail && <p>{detail}</p>}
        </li>
      ))}
    </ul>
  );
}

function Inspector({ close }: { close: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [report, setReport] = useState<ReturnType<typeof readKernelReport>>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function read(file?: File) {
    if (!file) return;
    setReport(undefined);
    setError("");
    setBusy(true);
    try {
      if (file.size > MAX_DIAGNOSTIC_BYTES) throw new Error("The report exceeds the 16 MiB file limit.");
      setReport(readKernelReport(await file.text()));
    } catch (e) {
      setError(e instanceof Error ? e.message : "The file could not be read.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Inspect kernel report" onClose={close}>
      <div className="kernel-report">
        <p>This unsigned file stays in your browser. It cannot establish which host ran the checks or change the target’s verification status.</p>
        <div className="diagnostic-source">
          <input ref={input} type="file" accept=".json,application/json" aria-label="Local kernel report" hidden
            onChange={(event) => { void read(event.target.files?.[0]); event.target.value = ""; }} />
          <button className="secondary" disabled={busy} onClick={() => input.current?.click()}>
            <FileUp size={16} aria-hidden="true" />{busy ? "Reading…" : report ? "Choose another file" : "Choose JSON report"}
          </button>
          <span>Local only · 16 MiB max</span>
        </div>
        {error && <p role="alert" className="diagnostic-fail">{error}</p>}
        {!report && !busy && (
          <div className="diagnostic-guide">
            <strong>Where to find the file</strong>
            <p>On a configured disposable QEMU guest, run the full <code>verify-kernel.sh</code> check with <code>--report ./verify-report.json</code>. Open that file here to inspect the four stages.</p>
          </div>
        )}
        {report && (
          <>
            <div role="status" className="diagnostic-heading">
              <strong>{report.complete ? "All four stages reported a pass" :
                report.stages.every((s) => s.status === "Passed") ? "The overall result conflicts with the stages" :
                  `${report.stages.filter((s) => s.status === "Passed").length} of 4 stages passed`}</strong>
              <span>Instance {report.instance} · {report.kernel}</span>
            </div>
            {report.stages.map(({ label, detail, status, items }) => {
              const passed = status === "Passed";
              const Icon = passed ? CheckCircle2 : status === "Skipped" ? MinusCircle : CircleAlert;
              const tone = passed ? "diagnostic-pass" : status === "Skipped" ? "" : "diagnostic-fail";
              return (
                <details key={label} open={status === "Failed" || status === "Incomplete"}>
                  <summary>
                    <Icon size={16} aria-hidden="true" className={tone} />
                    <strong>{label}</strong>
                    <span className={tone}>{status}</span>
                  </summary>
                  {detail && <p>{detail}</p>}
                  {!items.length && !detail && <p>No additional details.</p>}
                  {!!items.length && <Results rows={[...items].sort((a, b) => Number(a.ok === true) - Number(b.ok === true))} />}
                </details>
              );
            })}
            {!!report.denials.length && (
              <details>
                <summary><FileSearch size={16} aria-hidden="true" /><strong>Recorded denials</strong><span>{report.denials.length}</span></summary>
                <Results rows={report.denials} />
              </details>
            )}
          </>
        )}
      </div>
    </Modal>
  );
}

export function KernelReport() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button className="text-button" onClick={() => setOpen(true)}><FileSearch size={15} aria-hidden="true" /> Inspect local report</button>
      {open && <Inspector close={() => setOpen(false)} />}
    </>
  );
}
