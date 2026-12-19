// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React from "react";
import { Actor, api, Version } from "./api";
import { ErrorBox, Loading, Modal } from "./components";
import { SSODraft, Settings } from "./identities";
import { PlanView, usePlanPolicyCheck } from "./launch-form";
import { DecisionForm, PolicyForm, RequestDecision } from "./pages";
import { PolicyWorkspace, TargetPreview, usePolicyDocument } from "./policy-workspace";
import { CreateProfile, DocumentVersion } from "./profiles";
import { Launch, Target, useResource } from "./prov-api";
import { ConfirmDialog } from "./prov-components";
import { NewSecret } from "./secrets";
import { AddTarget, ApproveKey, Reenroll } from "./targets";
import { CreateToken } from "./tokens";
import { Users } from "./users";

export type Proposal = {
  path: string;
  method: "POST" | "PATCH" | "DELETE";
  body: Record<string, unknown>;
  match?: number;
};
export type Reply = {
  tool: string;
  engine: "model" | "shortcut" | "local";
  kind: "input" | "result" | "answer" | "blocked" | "review" | "secure";
  title: string;
  message?: string;
  link?: string;
  result?: Record<string, any>;
  request?: Proposal;
};

type Props = {
  reply: Reply;
  actor: Actor;
  close: () => void;
  done: () => void;
  navigate: (path: string) => void;
  refresh: () => void;
  commit: (reason: string) => Promise<void>;
};
function SingleSignOn({ close }: { close: () => void }) {
  const settings = useResource<Settings>("identity-settings");
  if (settings.data) return <SSODraft settings={settings.data} close={close} />;
  return (
    <Modal title="Sign-in settings" onClose={close}>
      {settings.error ? <ErrorBox error={settings.error} /> : <Loading />}
    </Modal>
  );
}
function PolicyEditor({ reply, close, done }: Props) {
  const id = reply.result?.id;
  const parent = useResource<Version>(id ? "versions/" + id : null);
  if (id && !parent.data)
    return (
      <Modal title="Policy version" onClose={close}>
        {parent.error ? <ErrorBox error={parent.error} /> : <Loading />}
      </Modal>
    );
  return (
    <PolicyForm
      initialName={reply.result?.name}
      parent={parent.data}
      policyID={parent.data?.policy_id}
      onClose={close}
      onDone={done}
    />
  );
}
function PolicyDecision({ reply, close, commit }: Props) {
  const version = reply.result as Version;
  const doc = usePolicyDocument(version.id);
  if (doc.loading)
    return (
      <Modal title={reply.title} onClose={close}>
        <Loading />
      </Modal>
    );
  if (doc.error)
    return (
      <Modal title={reply.title} onClose={close}>
        <ErrorBox error={doc.error} />
      </Modal>
    );
  return (
    <DecisionForm
      title={reply.title}
      rights={version.rights}
      document={doc.document?.document}
      onClose={close}
      onCommit={commit}
    />
  );
}
function DecideLaunch({ reply, close, done }: Props) {
  const launch = reply.result as Launch;
  const check = usePlanPolicyCheck(launch.plan);
  const approve = reply.tool === "approve";
  return (
    <ConfirmDialog
      title={reply.title}
      onClose={close}
      danger={!approve}
      confirmLabel={approve ? "Approve this exact plan" : "Reject launch"}
      disabled={approve && (!launch.plan || !check.checked || check.bad.length > 0)}
      onConfirm={async (reason) => {
        await api("launches/" + launch.id + "/" + (approve ? "approve" : "reject"), "POST", { reason });
        done();
      }}
    >
      <p>{approve ? "Approval queues this exact plan and starts its lifetime." : "Rejection ends this launch."}</p>
      {launch.plan && <PlanView plan={launch.plan} />}
    </ConfirmDialog>
  );
}

// Secret values, account changes, host fingerprints and approvals stay in
// their original protected flows. None of the form fields return to chat.
export function ProtectedAction(props: Props) {
  const { reply, actor, close, done, navigate, refresh, commit } = props;
  const data = reply.result || {};
  const callbacks = { onClose: close, onDone: done };
  const go = (path: string) => {
    close();
    navigate(path);
  };
  switch (reply.tool) {
    case "add_target":
      return <AddTarget initialName={data.name} {...callbacks} />;
    case "approve_key":
      return <ApproveKey target={data as Target} {...callbacks} />;
    case "enroll":
      return <Reenroll target={data as Target} {...callbacks} />;
    case "issue_token":
      return <CreateToken actor={actor} initialRoles={data.values} initialName={data.name} {...callbacks} />;
    case "seal_secret":
      return <NewSecret actor={actor} initialName={data.name} initialTarget={data.target} {...callbacks} />;
    case "plan_sso":
      return <SingleSignOn close={close} />;
    case "manage_user":
      return (
        <Modal title="Account administration" onClose={close}>
          <Users epoch={0} subject={actor.subject} refresh={done} draft={data} />
        </Modal>
      );
    case "import_profile":
      return data.profile ? (
        <DocumentVersion profile={data.profile} latest={data.version} {...callbacks} />
      ) : (
        <CreateProfile actor={actor} start="import" initialName={data.name} {...callbacks} />
      );
    case "submit_policy":
    case "transition_policy":
      return <PolicyDecision {...props} />;
    case "policy_form":
      return <PolicyEditor {...props} />;
    case "build_policy":
      return (
        <Modal title="Review contract draft" onClose={close}>
          <PolicyWorkspace
            actor={actor}
            parentID={data.id || undefined}
            seed={data}
            navigate={go}
            refresh={refresh}
          />
        </Modal>
      );
    case "preview_target":
      return (
        <Modal title={reply.title} onClose={close}>
          <TargetPreview versionID={data.id} />
        </Modal>
      );
    case "decide_request":
      return <RequestDecision request={data.request} state={data.state} epoch={0} {...callbacks} />;
    case "approve":
    case "reject":
      return <DecideLaunch {...props} />;
    default:
      return (
        <ConfirmDialog
          title={reply.title}
          confirmLabel="Confirm change"
          danger={reply.request?.method === "DELETE"}
          typeToConfirm={reply.request?.method === "DELETE" ? reply.request.path.split("/").at(-1) : undefined}
          onClose={close}
          onConfirm={commit}
        >
          <p>Verify the resource and the complete change before continuing.</p>
          <pre>{JSON.stringify(reply.request, null, 2)}</pre>
        </ConfirmDialog>
      );
  }
}
