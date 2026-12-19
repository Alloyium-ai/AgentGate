// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useState } from "react";
import { Fingerprint, Link2, Plus, RefreshCw, Trash2, Unlink2 } from "lucide-react";
import { Actor, api, when } from "./api";
import { Empty, ErrorBox, Loading, Modal, SectionTitle } from "./components";
import { IdentityLink, Items, ROLES, permissions, roleText, useResource } from "./prov-api";
import { ConfirmDialog, CopyButton } from "./prov-components";

export type Settings = {
  local: boolean;
  oidc: boolean;
  issuer: string;
  callback_url: string;
  session_seconds: number;
  group_roles: Record<string, string[]> | null;
};
type Mapping = { group: string; roles: string[] };

function validIssuer(value: string) {
  try {
    const u = new URL(value);
    return value.startsWith("https://") && !u.username && !u.password && !u.search && !u.hash && !/\s/.test(value);
  } catch {
    return false;
  }
}

// A deployment administrator publishes the signed file. No identity provider
// secret, live assignment or sign-in attempt passes through the draft.
export function SSODraft({ settings, close }: { settings: Settings; close: () => void }) {
  const [issuer, setIssuer] = useState(settings.issuer);
  const [client, setClient] = useState("");
  const [rows, setRows] = useState<Mapping[]>(() => {
    const mapped = Object.entries(settings.group_roles || {}).map(([group, roles]) => ({ group, roles }));
    return mapped.length ? mapped : [{ group: "", roles: ["viewer"] }];
  });
  const [groups, setGroups] = useState("");
  const names = rows.map((r) => r.group);
  const ready =
    validIssuer(issuer) &&
    client.trim().length &&
    names.length &&
    new Set(names).size === names.length &&
    rows.every((r) => r.roles.length && r.group.trim() && new TextEncoder().encode(r.group).length <= 128);
  const selected = groups.split("\n").filter(Boolean);
  const grants = [...new Set(rows.filter((r) => r.group && selected.includes(r.group)).flatMap((r) => r.roles))];
  const fragment = JSON.stringify(
    {
      auth_mode: settings.local ? "both" : "oidc",
      oidc_issuer: issuer,
      oidc_client_id: client.trim(),
      group_roles: Object.fromEntries(rows.map((r) => [r.group, r.roles])),
    },
    null,
    2,
  );
  const admin = rows.some((r) => r.roles.includes("admin"));
  function change(i: number, row: Mapping) {
    setRows(rows.map((r, n) => (n === i ? row : r)));
  }
  return (
    <Modal title="Plan single sign-on" onClose={close}>
      <p>
        Build a settings fragment and check which roles your provider groups would receive. This draft stays in
        this tab.
      </p>
      <div className="policy-note">
        <span>
          Register this callback URL with your provider
          <br />
          <code>{settings.callback_url}</code>
        </span>
        <CopyButton text={settings.callback_url} label="Copy URL" />
      </div>
      <label>
        OIDC issuer
        <input
          type="url"
          value={issuer}
          placeholder="https://id.example.com"
          onChange={(e) => setIssuer(e.target.value)}
          aria-invalid={!!issuer && !validIssuer(issuer)}
        />
      </label>
      {issuer && !validIssuer(issuer) && (
        <small className="field-issue">
          Use the exact HTTPS issuer URL without credentials, query or fragment.
        </small>
      )}
      <label>
        Public client ID
        <input
          value={client}
          maxLength={200}
          placeholder="agentgate"
          autoComplete="off"
          onChange={(e) => setClient(e.target.value)}
        />
      </label>
      <p className="form-note">Keep the client secret in the service's protected file. Never enter it here.</p>
      {rows.map((row, i) => (
        <fieldset className="mapping" key={i}>
          <legend>Mapping {i + 1}</legend>
          <div className="inline-add">
            <label>
              Provider group
              <input
                value={row.group}
                placeholder="platform-team"
                onChange={(e) => change(i, { ...row, group: e.target.value })}
              />
            </label>
            <button
              type="button"
              aria-label={"Remove mapping " + (i + 1)}
              className="icon-button"
              onClick={() => setRows(rows.filter((_, n) => n !== i))}
            >
              <Trash2 size={17} />
            </button>
          </div>
          <div className="role-checks">
            {ROLES.map((role) => (
              <label className="check-row" key={role}>
                <input
                  type="checkbox"
                  checked={row.roles.includes(role)}
                  onChange={(e) =>
                    change(i, {
                      ...row,
                      roles: e.target.checked ? [...row.roles, role] : row.roles.filter((x) => x !== role),
                    })
                  }
                />
                {role}
              </label>
            ))}
          </div>
          {(!row.roles.length ||
            !row.group.trim() ||
            new TextEncoder().encode(row.group).length > 128 ||
            names.indexOf(row.group) !== i) && (
            <small className="field-issue">
              Use a unique group name up to 128 bytes and select at least one role.
            </small>
          )}
        </fieldset>
      ))}
      <button
        type="button"
        className="secondary"
        disabled={rows.length >= 64}
        onClick={() => setRows([...rows, { group: "", roles: ["viewer"] }])}
      >
        <Plus size={15} />
        Add mapping
      </button>
      <label>
        Test group membership
        <textarea
          value={groups}
          onChange={(e) => setGroups(e.target.value)}
          placeholder="One exact group per line"
        />
      </label>
      <p role="status" className="review-status">
        {!selected.length
          ? "Enter groups to preview access."
          : grants.length
            ? "Matched roles · " + grants.join(", ")
            : "Sign-in denied. No roles match these groups."}
      </p>
      {grants.includes("admin") && <p className="field-issue">Admin gives full control of this workspace.</p>}
      {!admin && (
        <p className="field-issue">
          No group grants administrator access.{" "}
          {settings.local ? "Keep a local administrator available." : "Map an admin group before using SSO alone."}
        </p>
      )}
      {Boolean(ready) && (admin || settings.local) && (
        <>
          <h3>Deployment settings</h3>
          <pre className="policy-json">{fragment}</pre>
          <p className="form-note">
            Merge these fields into settings.json. A deployment administrator must publish the signed revision,
            configure OIDC_CLIENT_SECRET_FILE and restart the service. Verify sign-in before removing local access.
          </p>
          <CopyButton label="Copy settings fragment" text={fragment} />
        </>
      )}
      <div className="modal-actions">
        <button className="secondary" onClick={close}>
          Close draft
        </button>
      </div>
    </Modal>
  );
}

function SignInPolicy({ epoch }: { epoch: number }) {
  const { data, error, loading, reload } = useResource<Settings>("identity-settings", epoch);
  const [draft, setDraft] = useState(false);
  if (error) return <ErrorBox error={error} />;
  if (loading || !data) return <Loading />;
  const groups = Object.entries(data.group_roles || {});
  return (
    <section className="panel identity-policy">
      <div className="panel-title">
        <h2>
          <Fingerprint size={18} />
          Sign-in methods
        </h2>
        <div className="actions-row">
          <button className="icon-button" aria-label="Refresh sign-in settings" onClick={reload}>
            <RefreshCw size={15} />
          </button>
          <button className="secondary" onClick={() => setDraft(true)}>
            Plan single sign-on
          </button>
        </div>
      </div>
      <div className="identity-facts">
        <div>
          Local accounts<strong>{data.local ? "Enabled" : "Disabled"}</strong>
        </div>
        <div>
          OpenID Connect<strong>{data.oidc ? "Enabled" : "Disabled"}</strong>
        </div>
        <div>
          Session limit
          <strong>
            {Math.floor(data.session_seconds / 60)} min{" "}
            {data.session_seconds % 60 ? (data.session_seconds % 60) + " sec" : ""}
          </strong>
        </div>
      </div>
      {data.oidc && (
        <>
          <p>
            Issuer <code>{data.issuer}</code>
          </p>
          <h3>Provider group roles</h3>
          {groups.length ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>Roles</th>
                  </tr>
                </thead>
                <tbody>
                  {groups.map(([group, roles]) => (
                    <tr key={group}>
                      <td>{group}</td>
                      <td>{roles.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p role="alert">No groups mapped. SSO users cannot sign in.</p>
          )}
        </>
      )}
      {draft && <SSODraft settings={data} close={() => setDraft(false)} />}
    </section>
  );
}

function LinkAccounts({ links, close, done }: { links: IdentityLink[]; close: () => void; done: () => void }) {
  const [text, setText] = useState("");
  const subjects = text
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);
  const merged = links.filter((g) => g.subjects.some((x) => subjects.includes(x)));
  const result = [...new Set([...subjects, ...merged.flatMap((g) => g.subjects)])];
  const valid =
    subjects.length >= 2 &&
    result.length <= 8 &&
    subjects.length === new Set(subjects).size &&
    subjects.every((x) => /^(local|oidc):[!-~]{1,255}$/.test(x));
  return (
    <ConfirmDialog
      title="Link accounts"
      confirmLabel="Link identities"
      disabled={!valid}
      onClose={close}
      onConfirm={async (reason) => {
        await api("identity-links", "POST", { subjects, reason });
        done();
      }}
    >
      <p>Enter the exact subjects of one person. They will be unable to approve each other's launches.</p>
      <label>
        Account subjects
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={4}
          spellCheck={false}
          placeholder={"local:alex\noidc:00u123"}
        />
      </label>
      <small>Use 2 to 8 distinct local: or oidc: subjects, one per line.</small>
      {text && !valid && (
        <p className="field-issue">Check subject formats, duplicates and the eight-account limit after merging.</p>
      )}
      {valid && (
        <p className="review-status">
          Accounts after linking · {result.join(", ")}
          {merged.length > 0 && ". Existing groups will merge in full."}
        </p>
      )}
    </ConfirmDialog>
  );
}

export function Identities({ actor, epoch }: { actor: Actor; epoch: number }) {
  const p = permissions(actor);
  const { data, error, loading, reload } = useResource<Items<IdentityLink>>(
    p.admin ? "identity-links" : null,
    epoch,
  );
  const [dialog, setDialog] = useState<{ subject?: string }>();
  const [message, setMessage] = useState("");
  const items = data?.items || [];
  const close = () => setDialog(undefined);
  function done() {
    setMessage(dialog?.subject ? "Account unlinked." : "Accounts linked.");
    close();
    reload();
  }
  if (!p.admin)
    return (
      <>
        <h1>Identity &amp; SSO</h1>
        <ErrorBox
          error={new Error(`Only an administrator sees linked identities. Your roles: ${roleText(actor)}.`)}
        />
      </>
    );
  return (
    <>
      <SectionTitle
        eyebrow="Administration"
        title="Identity & SSO"
        text="Review sign-in settings and prevent one person from deciding their own launch across multiple accounts."
      />
      <SignInPolicy epoch={epoch} />
      <div className="panel-title">
        <h2>Linked identities</h2>
        <button
          onClick={() => {
            setMessage("");
            setDialog({});
          }}
          disabled={!data || Boolean(error)}
        >
          <Link2 size={16} /> Link accounts
        </button>
      </div>
      <p>
        Linking accounts grants no roles. A different administrator must unlink a group that includes your account.
      </p>
      {message && <p role="status">{message}</p>}
      {error ? (
        <ErrorBox error={error} />
      ) : loading ? (
        <Loading />
      ) : !items.length ? (
        <Empty
          title="No linked identities"
          text="Each account currently counts as a separate person when launches are approved."
        />
      ) : (
        <div className="table-wrap">
          <table>
            <caption className="sr-only">Linked identities</caption>
            <thead>
              <tr>
                <th>Subjects</th>
                <th>Last linked</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((link) => (
                <tr key={link.person}>
                  <td>{link.subjects.join(", ")}</td>
                  <td>
                    {when(link.linked_at)}
                    <small>by {link.linked_by}</small>
                  </td>
                  <td>
                    {link.subjects.includes(actor.subject) ? (
                      <small>Another administrator required</small>
                    ) : (
                      link.subjects.map((x) => (
                        <button
                          key={x}
                          className="row-link"
                          onClick={() => {
                            setMessage("");
                            setDialog({ subject: x });
                          }}
                        >
                          <Unlink2 size={14} /> Unlink {x}
                        </button>
                      ))
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="form-note">
        CLI commands · <code>agentgate identity link SUBJECT SUBJECT…</code> and{" "}
        <code>agentgate identity unlink SUBJECT</code>
      </p>
      {dialog &&
        (dialog.subject ? (
          <ConfirmDialog
            title="Unlink account"
            danger
            confirmLabel="Unlink account"
            typeToConfirm={dialog.subject}
            onClose={close}
            onConfirm={async (reason) => {
              await api("identity-links", "DELETE", { subject: dialog.subject, reason });
              done();
            }}
          >
            <p>
              This will allow {dialog.subject} to decide launches requested by the other accounts if it has the
              approver role. A group of two will be dissolved.
            </p>
          </ConfirmDialog>
        ) : (
          <LinkAccounts links={items} close={close} done={done} />
        ))}
    </>
  );
}
