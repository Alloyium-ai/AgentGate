// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf

import React, { useState } from "react";
import { api } from "./api";
import { useData } from "./pages";
import { Plus } from "lucide-react";
import { ROLES } from "./prov-api";
import { ErrorBox, Loading, Modal, SectionTitle } from "./components";
type User = { username: string; name: string; roles: string[]; enabled: boolean; revision: number };
const descriptions: Record<string, string> = {
  viewer: "Inspect workspace records",
  auditor: "Inspect records and export audit history",
  editor: "Create and revise policies and access profiles",
  launcher: "Plan and request agent launches",
  approver: "Decide other people's launch requests",
  admin: "Manage the entire workspace",
};
export function Users({ epoch, refresh, subject, draft }: { draft?: { name?: string; state?: string; values?: string[] }; subject: string; epoch: number; refresh: () => void }) {
  const { data, error } = useData<{ items: User[] }>("users", epoch);
  const [selected, setSelected] = useState<User>();
  const [open, setOpen] = useState(false);
  const self = selected && subject === "local:" + selected.username;
  const edit = (user?: User) => {
    setSelected(user);
    setOpen(true);
    setFailure(undefined);
  };
  const started = React.useRef(false);
  React.useEffect(() => {
    if (!draft || !data || started.current) return;
    started.current = true;
    const match = data.items.find(user => user.username === draft.name);
    if (draft.state === "create" && !match) edit();
    else if (match && draft.state !== "create") edit(match);
  }, [data,draft]);
  const [failure, setFailure] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setFailure(undefined);
    const form = event.currentTarget;
    const fields = new FormData(form);
    if (!fields.getAll("roles").length) {
      setFailure(new Error("Choose at least one role."));
      setBusy(false);
      return;
    }
    try {
      await api("users", "POST", {
        username: selected?.username || fields.get("username"),
        name: fields.get("name"),
        roles: fields.getAll("roles"),
        enabled: self || fields.get("enabled") === "on",
        parent_revision: selected?.revision || 0,
        reason: fields.get("reason"),
        ...(fields.get("password") ? { password: fields.get("password") } : {}),
      });
      form.reset();
      setOpen(false);
      setSelected(undefined);
      refresh();
    } catch (cause) {
      setFailure(cause);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section>
      <SectionTitle
        eyebrow="Administration"
        title="Local users"
        text="Assign local roles and manage access. Password resets and disabling an account revoke its sessions and API tokens."
        action={
          <button onClick={() => edit()}>
            <Plus size={16} />
            New user
          </button>
        }
      />
      {Boolean(error) && <ErrorBox error={error} />}
      {!data && !error && <Loading />}
      {data && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>User</th>
                <th>Roles</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((user) => (
                <tr key={user.username}>
                  <td>
                    {user.name}
                    <small>{user.username}</small>
                  </td>
                  <td>{user.roles.join(" · ")}</td>
                  <td>
                    <span className={user.enabled ? "badge allowed" : "badge"}>
                      {user.enabled ? "Enabled" : "Disabled"}
                    </span>
                  </td>
                  <td>
                    <button className="secondary" onClick={() => edit(user)}>
                      Edit
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open && (
        <Modal
          title={selected ? "Edit " + selected.username : "Create a local user"}
          onClose={() => setOpen(false)}
        >
          <form key={selected?.username + ":" + selected?.revision} onSubmit={save}>
            {!selected && (
              <label>
                Username
                <input name="username" defaultValue={draft?.name} pattern="[a-z][a-z0-9_.\-]{2,63}" required maxLength={64} />
              </label>
            )}
            <label>
              Display name
              <input name="name" defaultValue={selected?.name} required maxLength={128} />
            </label>
            <fieldset>
              <legend>Workspace roles</legend>
              {ROLES.map((role) => (
                <label className="check-row" key={role}>
                  <input
                    type="checkbox"
                    name="roles"
                    value={role}
                    defaultChecked={draft?.values?.length && (selected?.username === draft.name || !selected) && (draft.state === "create" || draft.state === "update") ? draft.values.includes(role) : selected?.roles.includes(role) || (!selected && role === "viewer")}
                  />
                  <span>
                    {role}
                    <small>{descriptions[role]}</small>
                  </span>
                </label>
              ))}
            </fieldset>
            {self ? (
              <p>Another administrator must change your password or status.</p>
            ) : (
              <>
                <label className="check-row">
                  <input type="checkbox" name="enabled" defaultChecked={draft?.state === "disable" && selected?.username === draft.name ? false : draft?.state === "enable" && selected?.username === draft.name ? true : selected?.enabled ?? true} />
                  Enabled
                </label>
                <label>
                  {selected ? "New password (optional)" : "Password"}
                  <input
                    type="password"
                    name="password"
                    autoComplete="new-password"
                    required={!selected}
                    minLength={16}
                    maxLength={256}
                  />
                  <small>16 to 256 bytes</small>
                </label>
              </>
            )}
            <label>
              Reason
              <textarea name="reason" required minLength={3} maxLength={512} />
            </label>
            {Boolean(failure) && <ErrorBox error={failure} />}
            <div className="modal-actions">
              <button type="button" className="secondary" onClick={() => setOpen(false)}>
                Cancel
              </button>
              <button disabled={busy}>{busy ? "Saving…" : "Save user"}</button>
            </div>
          </form>
        </Modal>
      )}
    </section>
  );
}
