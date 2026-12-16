// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useState } from "react";
import { CheckCircle2, CircleSlash2, FileText, FlaskConical, Globe, Info } from "lucide-react";
import { api } from "./api";
import { ErrorBox, Modal } from "./components";
import type { GrantEdit, ProfileVersion } from "./prov-api";

type Outcome = { effect: "allow" | "deny" | "uncontrolled"; rule: string; reason: string; selector?: string };
type Response = {
  version: number;
  digest: string;
  current: Outcome;
  preview?: Outcome;
  preview_digest?: string;
  operation: string;
};
type Props = { version: ProfileVersion; profileName: string; proposed?: { digest: string; edits: GrantEdit[] } };

export function Decision({ label, value }: { label: string; value: Outcome }) {
  const [Icon, text, tone] =
    value.effect === "allow"
      ? ([CheckCircle2, "Allowed", "allowed"] as const)
      : value.effect === "deny"
        ? ([CircleSlash2, "Denied", "denied"] as const)
        : ([Info, "Uncontrolled", "pending"] as const);
  return (
    <section className="access-decision" aria-label={label}>
      <header>
        <strong>{label}</strong>
        <span className={"badge " + tone}>
          <Icon size={14} aria-hidden="true" />
          {text}
        </span>
      </header>
      <p>{value.reason}</p>
      <code>
        {value.rule}
        {value.selector && " · " + value.selector}
      </code>
    </section>
  );
}

function EvaluateDialog({ version, profileName, proposed, onClose }: Props & { onClose: () => void }) {
  const doc = version.document;
  const [operation, setOperation] = useState("connect");
  const [ip, setIP] = useState("1.1.1.1");
  const [protocol, setProtocol] = useState("tcp");
  const [port, setPort] = useState("80");
  const [path, setPath] = useState("/etc/shadow");
  const [busy, setBusy] = useState(false);
  const [data, setData] = useState<Response>();
  const [error, setError] = useState<unknown>();
  const network = operation === "connect";
  const clear = () => {
    setData(undefined);
    setError(undefined);
  };
  function endpoint(address: string, protocol: string, port: number) {
    clear();
    setIP(address);
    setProtocol(protocol);
    setPort(String(port));
  }
  function file(op: string, target: string) {
    clear();
    setOperation(op);
    setPath(target);
  }
  return (
    <Modal title="Test access" onClose={onClose}>
      <div className="access-context">
        <span>
          {profileName} · v{version.number}
        </span>
        {proposed && <span>Compare with dry run</span>}
      </div>
      <form
        className="access-test"
        onChange={clear}
        onSubmit={async (event) => {
          event.preventDefault();
          if (busy) return;
          clear();
          setBusy(true);
          try {
            const attempt = network
              ? { operation, target: ip.trim(), protocol, port: Number(port) }
              : { operation, target: path };
            const reply = await api<Response>(
              `profiles/${version.profile_id}/versions/${version.number}/evaluate`,
              "POST",
              {
                attempt,
                ...(proposed ? { edits: proposed.edits, preview_digest: proposed.digest } : {}),
              },
            );
            if (
              reply.digest !== version.digest ||
              reply.version !== version.number ||
              reply.operation !== operation ||
              !reply.current ||
              reply.preview_digest !== proposed?.digest ||
              Boolean(reply.preview) !== Boolean(proposed)
            )
              throw new Error("The result belongs to a different policy. Reload this version and try again.");
            setData(reply);
          } catch (e) {
            setError(e);
          } finally {
            setBusy(false);
          }
        }}
      >
        <fieldset disabled={busy}>
          <legend className="sr-only">Simulate an operation</legend>
          <div className="editor-modes" role="group" aria-label="Access type">
            <button
              type="button"
              aria-pressed={network}
              onClick={() => {
                clear();
                setOperation("connect");
              }}
            >
              <Globe size={15} />
              Network
            </button>
            <button
              type="button"
              aria-pressed={!network}
              onClick={() => {
                if (network) {
                  clear();
                  setOperation("read");
                }
              }}
            >
              <FileText size={15} />
              Files
            </button>
          </div>
          {network ? (
            <>
              <div className="access-attempt">
                <label>
                  IP address
                  <input
                    className="mono"
                    required
                    spellCheck={false}
                    value={ip}
                    maxLength={45}
                    onChange={(e) => setIP(e.target.value)}
                  />
                </label>
                <label>
                  Protocol
                  <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                </label>
                <label>
                  Port
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    required
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </label>
              </div>
              <div className="access-examples">
                <span>Try</span>
                <button type="button" onClick={() => endpoint("1.1.1.1", "tcp", 80)}>
                  HTTP
                </button>
                <button type="button" onClick={() => endpoint("1.1.1.1", "tcp", 443)}>
                  HTTPS
                </button>
                {doc.dns.resolvers?.[0] && (
                  <button type="button" onClick={() => endpoint(doc.dns.resolvers[0], "udp", 53)}>
                    DNS
                  </button>
                )}
                {doc.taskboard && (
                  <button type="button" onClick={() => endpoint(doc.taskboard.address, "tcp", doc.taskboard.port)}>
                    Task board
                  </button>
                )}
                <button type="button" onClick={() => endpoint("192.168.1.5", "tcp", 443)}>
                  Private IP
                </button>
              </div>
            </>
          ) : (
            <>
              <div className="access-attempt file">
                <label>
                  Operation
                  <select value={operation} onChange={(e) => setOperation(e.target.value)}>
                    <option value="read">Read</option>
                    <option value="write">Write</option>
                    <option value="execute">Execute</option>
                  </select>
                </label>
                <label>
                  Container path
                  <input
                    className="mono"
                    value={path}
                    maxLength={4095}
                    required
                    spellCheck={false}
                    onChange={(e) => setPath(e.target.value)}
                  />
                </label>
              </div>
              <div className="access-examples">
                <span>Try</span>
                <button type="button" onClick={() => file("read", "/etc/shadow")}>
                  Protected file
                </button>
                <button
                  type="button"
                  onClick={() =>
                    file("write", (doc.filesystem?.workspace || "/var/lib/agentgate/workspace") + "/build.log")
                  }
                >
                  Workspace
                </button>
                <button type="button" onClick={() => file("execute", "/usr/bin/python3")}>
                  Run Python
                </button>
              </div>
            </>
          )}
          <button className="evaluate-button" type="submit" disabled={busy}>
            <FlaskConical size={16} />
            {busy ? "Evaluating…" : proposed ? "Compare results" : "Evaluate"}
          </button>
        </fieldset>
        <div aria-live="polite" aria-atomic="true">
          {Boolean(error) && <ErrorBox error={error} />}
          {data && (
            <div className="access-outcomes">
              <Decision label={"Saved v" + version.number} value={data.current} />
              {data.preview && <Decision label="Dry run" value={data.preview} />}
            </div>
          )}
        </div>
        <p className="form-note">
          This simulation checks the base policy only.{" "}
          {network
            ? "No connection is made. Launch settings can replace the private endpoint."
            : "Use a resolved path inside the container. The service never opens the file."}{" "}
          The result is recorded in the audit log.
        </p>
      </form>
    </Modal>
  );
}

export function TestAccess(props: Props) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className="secondary" onClick={() => setOpen(true)}>
        <FlaskConical size={16} />
        {props.proposed ? "Test staged changes" : "Test access"}
      </button>
      {open && <EvaluateDialog {...props} onClose={() => setOpen(false)} />}
    </>
  );
}
