// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React from "react";
import { ArrowUpRight, Download } from "lucide-react";
import { DemoCard, DemoData } from "./assistant-demo";
import { LiveDemo } from "./assistant-live";
import { Reply } from "./assistant-actions";
import { PlanView } from "./launch-form";
import { downloadPolicy } from "./profiles";
import { AccessSummary, DiffTable, ServerMessages } from "./prov-components";
import { Decision } from "./test-access";

const names: Record<string, string> = {
  profiles: "Access profiles",
  launch: "Launch agent",
  targets: "Targets",
  launches: "Launches",
  tokens: "API tokens",
  identities: "Identity & SSO",
  "policy-builder": "Policy builder",
  audit: "Audit log",
};
const display = (value: string) => value.replaceAll("_", " ");
const summaryKeys = [
  "name",
  "username",
  "number",
  "state",
  "action",
  "result",
  "resource",
  "target",
  "requested_by",
  "actor",
  "description",
  "reason",
  "roles",
  "latest_version",
  "require_approval",
  "created_at",
  "id",
];
function Fields({ data }: { data: Record<string, any> }) {
  const values = Object.entries(data).filter(
    ([, v]) => ["number", "boolean", "string"].includes(typeof v) && v !== "" && String(v).length <= 240,
  );
  if (!values.length) return null;
  return (
    <dl className="ai-fields">
      {values.slice(0, 12).map(([key, value]) => (
        <div key={key}>
          <dt>{display(key)}</dt>
          <dd>{typeof value === "boolean" ? (value ? "Yes" : "No") : String(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

function Items({ items, tool }: { items: any[]; tool: string }) {
  if (!items.length)
    return (
      <p className="ai-empty">
        {{
          targets: "No execution targets are registered. A launcher needs an active, enrolled host.",
          profiles: "No profiles yet. Ask me to create one from a preset.",
          workloads:
            "No templates are configured. A launcher can also provide an image digest and command, or reuse a launch ID.",
        }[tool] || "No matching records."}
      </p>
    );
  return (
    <ul className="ai-items">
      {items.slice(0, 10).map((item, j) => {
        if (typeof item !== "object" || !item) return <li key={j}>{String(item)}</li>;
        const label =
          item.name ||
          item.action ||
          item.username ||
          item.text ||
          item.subject ||
          (item.number ? "Version " + item.number : item.id || item.state || "Record " + (j + 1));
        const info = summaryKeys
          .filter((k) => item[k] !== undefined && item[k] !== label && item[k] !== "" && item[k] !== null)
          .map((k) =>
            k === "latest_version"
              ? "v" + item[k]
              : k === "require_approval"
                ? item[k]
                  ? "Approval required"
                  : "Automatic approval"
                : String(item[k]),
          );
        if (tool === "targets" && item.state === "active") info.unshift(item.online ? "Online" : "Offline");
        return (
          <li key={j}>
            <strong>{label}</strong>
            <small>{info.slice(0, 4).join(" · ")}</small>
          </li>
        );
      })}
      {items.length > 10 && (
        <li>
          <small>{items.length - 10} more in the full response</small>
        </li>
      )}
    </ul>
  );
}

export function AssistantResult({
  reply,
  navigate,
  send,
  busy,
  canDemo,
}: {
  reply: Reply;
  navigate: (path: string) => void;
  send: (message: string) => void;
  busy: boolean;
  canDemo: boolean;
}) {
  const { request, link, tool, kind, result: data } = reply;
  if (tool === "live_demo" && data?.launch_id)
    return <LiveDemo id={data.launch_id} planner={data.planner} navigate={navigate} />;
  if (canDemo && tool === "launch_options")
    return (
      <div className="live-offer">
        <p>
          The demo agent runs a test suite on demo-sandbox under demo-locked v1. You'll see real file and network
          decisions here. To run a different workload, give its name and profile.
        </p>
        <button disabled={busy} onClick={() => send("Launch a demo agent")}>
          Launch a demo agent
        </button>
      </div>
    );
  const evaluation = data?.evaluation;
  const attempt = data?.attempt;
  const doc = data?.document?.version?.startsWith?.("agentgate.") ? data.document : undefined;
  const plan = data?.plan || data?.launch?.plan;
  const route = link?.split("/")[0];
  const small = !!(data?.demo || data?.changes || data?.items || evaluation || doc || plan);
  const detail = kind === "secure" || kind === "review";
  return (
    <>
      {reply.message && <p className="ai-message">{reply.message}</p>}
      {data?.demo && <DemoCard data={data as DemoData} busy={busy} send={send} />}
      {attempt && (
        <code className="ai-attempt">
          {[attempt.operation, attempt.protocol?.toUpperCase(), attempt.target, attempt.port]
            .filter(Boolean)
            .join("  ")}
        </code>
      )}
      {evaluation && (
        <div className="access-outcomes">
          <Decision label={"Saved v" + evaluation.version} value={evaluation.current} />
          {evaluation.preview && <Decision label="Dry run" value={evaluation.preview} />}
        </div>
      )}
      {!data?.demo && Array.isArray(data?.items) && <Items items={data.items} tool={tool} />}
      {!data?.demo && data?.changes && <DiffTable rows={data.changes} />}
      {data?.messages?.length > 0 && !data?.changes?.length && (
        <ServerMessages title="Policy engine" items={data?.messages} />
      )}
      {data?.notices?.length > 0 && <ServerMessages title="Review notes" tone="warn" items={data?.notices} />}
      {doc &&
        (tool === "profile" || tool === "export_profile" ? (
          <AccessSummary doc={doc} title="Effective access" />
        ) : (
          <details className="ai-raw">
            <summary>Inspect proposed access</summary>
            <AccessSummary doc={doc} />
          </details>
        ))}
      {tool === "export_profile" && data && (
        <button className="secondary" onClick={() => downloadPolicy(data.profile.name, data.version)}>
          <Download size={15} />
          Download profile JSON
        </button>
      )}
      {plan && <PlanView plan={plan} policy={data?.policy || data?.launch?.policy} />}
      {!small && data && !detail && <Fields data={data} />}
      {tool === "summary" && data && <Fields data={data.counts} />}
      {request && (
        <details className="ai-raw" open={!["edit_profile", "launch", "create_profile"].includes(tool)}>
          <summary>
            Exact request · {request.method} /{request.path}
          </summary>
          <pre>{JSON.stringify(request, null, 2)}</pre>
        </details>
      )}
      {data && kind !== "secure" && (
        <details className="ai-raw">
          <summary>{kind === "review" ? "Full preview" : "Full response"}</summary>
          <pre>{JSON.stringify(data, null, 2)}</pre>
        </details>
      )}
      {link && route && (
        <button type="button" className="text-button ai-link" onClick={() => navigate(link)}>
          Open {names[route] || display(route)} <ArrowUpRight size={13} />
        </button>
      )}
    </>
  );
}
