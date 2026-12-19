// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useState } from "react";
import {
  Activity,
  Boxes,
  ChevronDown,
  Cpu,
  FileText,
  Fingerprint,
  Layers,
  Network,
  RotateCcw,
  ScrollText,
  Settings2,
  Shield,
  TerminalSquare,
  Workflow,
} from "lucide-react";
import { ErrorBox } from "./components";
import { PolicyFields } from "./policy-fields";
import { FieldIssue, PolicyContract, PolicyDocument, emptyKernelDocument } from "./policy-schema";

export function DraftMetadata({
  parentID,
  name,
  setName,
  description,
  setDescription,
  hasParent,
}: {
  parentID?: string;
  name: string;
  setName: (value: string) => void;
  description: string;
  setDescription: (value: string) => void;
  hasParent: boolean;
}) {
  return (
    <section className="panel draft-meta">
      <h2>{parentID ? "Version details" : "Policy details"}</h2>
      <div>
        <label>
          Policy name
          <input
            value={name}
            placeholder="Build worker"
            onChange={(event) => setName(event.target.value)}
            required
            minLength={2}
            maxLength={100}
            readOnly={hasParent}
          />
        </label>
        <label>
          Description
          <textarea
            value={description}
            rows={1}
            placeholder="What does this policy protect?"
            onChange={(event) => setDescription(event.target.value)}
            maxLength={1000}
            readOnly={hasParent}
          />
        </label>
      </div>
    </section>
  );
}

const sectionDetails: Record<string, [typeof FileText, string]> = {
  files: [FileText, "Paths, selectors and allowed operations"],
  programs: [TerminalSquare, "Executables and approval conditions"],
  network: [Network, "Destinations, protocols and port ranges"],
  sockets: [Workflow, "Socket operations and options"],
  identity: [Fingerprint, "User and group restrictions"],
  lifecycle: [Activity, "Baseline version and runtime limits"],
  evidence: [ScrollText, "Audit and reporting requirements"],
  runtime: [Cpu, "System calls, memory, signals and IPC"],
  runtime_templates: [Boxes, "No reviewed templates available"],
  defaults: [Shield, "Deny unmatched operations"],
  extensions: [Layers, "Additional schema fields"],
};

export function GuidedPolicy({
  contract,
  document,
  dirty,
  issues,
  update,
}: {
  contract: PolicyContract;
  document: PolicyDocument;
  dirty: boolean;
  issues: FieldIssue[];
  update: (value: PolicyDocument) => void;
}) {
  const [reset, setReset] = useState(false);
  const sections = Object.entries(contract.schema.properties || {}).filter(
    ([name]) => name in document && !["schema_version", "profile", "required_capabilities"].includes(name),
  );
  return (
    <section className="panel rule-book">
      <div className="panel-title">
        <h2>Permission rules</h2>
        <button className="secondary" type="button" disabled={dirty} onClick={() => setReset(true)}>
          <RotateCcw size={14} /> Reset to deny
        </button>
      </div>
      {reset && (
        <div className="reset-note" role="alert">
          <p>Remove all draft rules and reset the baseline? Your saved versions will stay intact.</p>
          <button type="button" className="secondary" onClick={() => setReset(false)}>
            Cancel
          </button>
          <button
            type="button"
            className="danger-solid"
            onClick={() => {
              update(emptyKernelDocument(contract));
              setReset(false);
            }}
          >
            Reset document to deny
          </button>
        </div>
      )}
      <fieldset disabled={dirty} className="policy-form-shell">
        {sections.map(([name, schema]) => {
          const [Icon, hint] = sectionDetails[name] || [Settings2, ""];
          const count = document[name]?.rules?.length;
          const invalid = issues.some(
            (i) => i.path.startsWith("policy." + name + ".") || i.path === "policy." + name,
          );
          return (
            <details
              className="policy-section"
              data-section={name}
              key={name}
              open={name === "files" || undefined}
            >
              <summary>
                <Icon size={18} />
                <span>
                  {schema["x-section"] || name.replaceAll("_", " ")}
                  <small>{hint}</small>
                </span>
                {invalid ? (
                  <small className="field-error">Check fields</small>
                ) : (
                  typeof count === "number" && (
                    <small>
                      {count} {count === 1 ? "rule" : "rules"}
                    </small>
                  )
                )}
                <ChevronDown size={15} />
              </summary>
              <PolicyFields
                schema={{ ...schema, title: schema["x-section"] || name }}
                root={contract.schema}
                value={document[name]}
                onChange={(value) => update({ ...document, [name]: value })}
                path={`policy.${name}`}
                issues={issues}
              />
            </details>
          );
        })}
      </fieldset>
    </section>
  );
}

export function AdvancedPolicy({
  format,
  source,
  dirty,
  validated,
  onFormat,
  onSource,
  onApply,
  onDiscard,
}: {
  format: string;
  source: string;
  dirty: boolean;
  validated: boolean;
  onFormat: (value: string) => void;
  onSource: (value: string) => void;
  onApply: () => void;
  onDiscard: () => void;
}) {
  return (
    <section className="panel">
      <h2>Advanced JSON / YAML</h2>
      <p>
        Validate the source to apply it to the guided draft. The API rejects unknown fields, invalid defaults, and
        incorrect capability declarations.
      </p>
      <label>
        Full policy source format
        <select
          aria-label="Full policy source format"
          value={format}
          onChange={(event) => {
            onFormat(event.target.value);
          }}
        >
          <option value="json">JSON</option>
          <option value="yaml">YAML</option>
        </select>
      </label>
      <label>
        Full policy source
        <textarea
          aria-label="Full policy source"
          rows={18}
          spellCheck={false}
          value={source}
          onChange={(event) => {
            onSource(event.target.value);
          }}
        />
      </label>
      <div className="version-actions">
        <button type="button" className="secondary" onClick={onApply} disabled={!source.trim()}>
          Validate and apply full source
        </button>
        {dirty && (
          <button type="button" className="secondary" onClick={onDiscard}>
            Discard source edits
          </button>
        )}
      </div>
      {dirty && (
        <p role="status">The source differs from the guided draft. Validate and apply it before saving.</p>
      )}
      {validated && <p role="status">The API validated this contract. Enforcement remains unqualified.</p>}
    </section>
  );
}

export function SavePolicyDraft({
  reason,
  setReason,
  showIssues,
  pendingSource,
  issues,
  error,
  busy,
  disabled,
  onLocate,
}: {
  reason: string;
  setReason: (value: string) => void;
  showIssues: boolean;
  pendingSource: boolean;
  issues: FieldIssue[];
  error: unknown;
  busy: boolean;
  disabled: boolean;
  onLocate: () => void;
}) {
  function locate(path: string) {
    onLocate();
    requestAnimationFrame(() => {
      const element = document.getElementById(path);
      for (let parent = element?.parentElement; parent; parent = parent.parentElement) {
        if (parent instanceof HTMLDetailsElement) parent.open = true;
      }
      element?.scrollIntoView({ block: "center" });
      element?.focus();
    });
  }
  return (
    <section className="draft-save">
      {!pendingSource &&
        !showIssues &&
        issues.some((issue) => issue.path === "policy.lifecycle.baseline_version") && (
          <button
            className="text-button"
            type="button"
            onClick={() => locate("policy.lifecycle.baseline_version")}
          >
            Set the required baseline version
          </button>
        )}
      <label>
        Draft reason
        <textarea
          placeholder="Why is this access needed?"
          value={reason}
          onChange={(event) => setReason(event.target.value)}
          required
          minLength={3}
          maxLength={512}
        />
      </label>
      {showIssues && issues.length > 0 && (
        <div id="draft-issues" tabIndex={-1} className="error-box" role="alert">
          <div>
            <strong>Complete the policy fields</strong>
            <ul>
              {issues.map((issue, i) => (
                <li key={i}>
                  <a
                    href={`#${issue.path}`}
                    onClick={(event) => {
                      event.preventDefault();
                      locate(issue.path);
                    }}
                  >
                    {issue.path}
                  </a>
                  : {issue.message}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
      {Boolean(error) && <ErrorBox error={error} />}
      <button type="submit" disabled={disabled}>
        {busy ? "Saving validated draft…" : "Save full contract draft"}
      </button>
      <p className="form-note">Saving creates an immutable draft. It grants no access.</p>
    </section>
  );
}
