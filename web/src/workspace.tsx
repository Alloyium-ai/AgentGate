// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  Box,
  ChevronRight,
  CircleUserRound,
  FileLock2,
  Fingerprint,
  History,
  Inbox,
  KeyRound,
  Layers,
  LayoutDashboard,
  ListChecks,
  LockKeyhole,
  Rocket,
  Search,
  Sparkles,
  Server,
  ShieldCheck,
  ShieldHalf,
  TerminalSquare,
  UsersRound,
} from "lucide-react";
import { Session } from "./api";
import { LocalLogin } from "./local-login";
import { Modal } from "./components";
import { permissions } from "./prov-api";

export const navigation = [
  { group: "Workspace", id: "overview", label: "Overview", icon: LayoutDashboard },
  { group: "Workspace", id: "assistant", label: "Assistant", icon: Sparkles },
  { group: "Workspace", id: "targets", label: "Targets", icon: Server },
  { group: "Workspace", id: "launches", label: "Launches", icon: ListChecks },
  { group: "Workspace", id: "launch", label: "Launch agent", icon: Rocket },
  { group: "Policy control", id: "profiles", label: "Access profiles", icon: ShieldHalf },
  { group: "Policy control", id: "policies", label: "Policies", icon: Layers },
  { group: "Policy control", id: "policy-builder", label: "Policy builder", icon: FileLock2 },
  { group: "Policy control", id: "requests", label: "Requests", icon: Inbox },
  { group: "Evidence", id: "runs", label: "Runs", icon: Activity },
  { group: "Evidence", id: "audit", label: "Audit log", icon: History },
  { group: "Administration", id: "secrets", label: "Secrets", icon: KeyRound },
  { group: "Administration", id: "tokens", label: "API tokens", icon: TerminalSquare },
  { group: "Administration", id: "users", label: "Local users", icon: UsersRound },
  { group: "Administration", id: "identities", label: "Identity & SSO", icon: Fingerprint },
];

export function visiblePages(session: Session) {
  const p = permissions(session.actor);
  const allowed: Record<string, boolean> = {
    users: Boolean(session.local_identity && p.admin),
    identities: p.admin,
    "policy-builder": Boolean(session.customer_policy),
    launch: p.launch,
    secrets: p.secretsAdmin,
    tokens: p.tokens,
  };
  return navigation.filter(({ id }) => allowed[id] !== false);
}

export function Brand() {
  return (
    <span className="brand">
      <svg width="31" height="34" viewBox="0 0 32 36" fill="currentColor" aria-hidden="true">
        <path d="M16 0 31 6v12c0 8-8 14-15 18l-4-2.5 4-2.7c5-3.3 10.6-7.6 10.6-13V9L16 4.8 5.4 9v9c0 1.8.6 3.5 1.7 5l-2.8 3.6C2.1 24 1 21.2 1 18V6Z" />
        <path d="m7 29 8-19h3l5.4 13-3.7 2.8-3.3-9.2-5.8 15.2Z" />
      </svg>
      AgentGate
    </span>
  );
}

export function PageSearch({
  pages,
  go,
  close,
}: {
  pages: typeof navigation;
  go: (p: string) => void;
  close: () => void;
}) {
  const [query, setQuery] = useState("");
  const results = pages.filter((x) =>
    (x.group + " " + x.label + " " + x.id).toLowerCase().includes(query.trim().toLowerCase()),
  );
  return (
    <Modal title="Go to page" onClose={close}>
      <form
        className="page-search"
        onSubmit={(e) => {
          e.preventDefault();
          if (results.length) go(results[0].id);
        }}
      >
        <label className="search">
          <Search size={17} />
          <input
            autoFocus
            aria-label="Find a page"
            placeholder="Search pages"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
        {!results.length && <p role="status">No matching pages.</p>}
        {results.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" onClick={() => go(id)}>
            <Icon size={17} />
            {label}
            <ChevronRight size={14} />
          </button>
        ))}
      </form>
    </Modal>
  );
}

// The sign-in illustration is a static diagram, with no account or host data.
function GateDiagram() {
  return (
    <svg className="gate-diagram" viewBox="0 0 560 314" aria-hidden="true" fill="none">
      <defs>
        <linearGradient id="plate" x2="0.6" y2="1">
          <stop stopColor="#81acff" />
          <stop offset="1" stopColor="#3258df" />
        </linearGradient>
        <pattern id="isogrid" width="80" height="40" patternUnits="userSpaceOnUse">
          <path d="m0 20 40-20 40 20-40 20z" stroke="#668dde" strokeOpacity=".25" />
        </pattern>
      </defs>
      <path fill="url(#isogrid)" d="M0 0h560v314H0z" />
      <g stroke="#8aadff" strokeWidth="1.5" strokeDasharray="4 5">
        <path d="m68 82 422 211M68 238 481 32M74 163l200-100 209 105-200 100z" />
      </g>
      {[44, 22, 0].map((d) => (
        <g key={d} transform={"translate(0 " + d + ")"}>
          <path d="M149 149v12l131 66 131-66v-12" fill="#2545ad" stroke="#97bdff" />
          <path
            d="m149 149 131-66 131 66-131 66z"
            fill={d ? "#1a3694" : "url(#plate)"}
            stroke="#adcaff"
            strokeWidth="1.5"
          />
        </g>
      ))}
      <path d="m280 17 60 24v58q0 49-60 84-60-35-60-84V41z" fill="#102576" stroke="#bcd8ff" strokeWidth="2" />
      <path d="m280 25 53 21v52q0 43-53 76-53-33-53-76V46z" stroke="#507fff" fill="url(#plate)" />
      <path d="m254 95 18 19 35-39" stroke="white" strokeWidth="8" strokeLinejoin="round" strokeLinecap="round" />
      {[
        [68, 82],
        [68, 238],
        [481, 76],
        [481, 238],
      ].map(([x, y], i) => {
        const Icon = [Box, TerminalSquare, Server, KeyRound][i];
        return (
          <g key={i} transform={"translate(" + x + " " + y + ")"}>
            <rect x="-24" y="-24" width="48" height="48" rx="12" fill="#173482" stroke="#80a9f8" />
            <Icon x="-12" y="-12" stroke="#d7e8ff" strokeWidth={1.6} />
          </g>
        );
      })}
    </svg>
  );
}

export function Login() {
  const code = new URLSearchParams(location.search).get("signin_error");
  const [options, setOptions] = useState<{ local: boolean; oidc: boolean }>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    fetch("/auth/options")
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then(setOptions)
      .catch(() => setFailed(true));
  }, []);
  return (
    <main className="signin">
      <section className="signin-visual">
        <Brand />
        <div>
          <GateDiagram />
          <h1>
            Control what agents
            <br />
            can access.
          </h1>
          <p>Define permissions, review launches and trace each decision back to the policy that authorized it.</p>
        </div>
        <small>
          <LockKeyhole size={15} /> Private operator workspace
        </small>
      </section>
      <section className="signin-panel">
        <Brand />
        <div className="signin-form">
          <span className="tile">
            <CircleUserRound size={24} />
          </span>
          <h2>Sign in to policy control</h2>
          <p>Use your workspace account to continue.</p>
          {code && (
            <div className="error-box" role="alert">
              {code === "untrusted_groups"
                ? "Your identity provider groups do not grant access. Contact your administrator."
                : "Sign-in did not complete. Please try again."}
            </div>
          )}
          {options?.oidc && (
            <a className="button" href="/auth/login">
              <Fingerprint size={18} />
              Continue with single sign-on <ArrowRight size={16} />
            </a>
          )}
          {options?.local && options.oidc && <div className="or">or use a local account</div>}
          {options?.local && <LocalLogin />}
          {!options && !failed && <p role="status">Checking sign-in options…</p>}
          {(failed || (options && !options.local && !options.oidc)) && (
            <div className="error-box" role="alert">
              Sign-in is unavailable.{" "}
              <button className="text-button" onClick={() => location.reload()}>
                Retry
              </button>
            </div>
          )}
          <small>
            <ShieldCheck size={16} /> Your administrator manages roles and session limits.
          </small>
        </div>
      </section>
    </main>
  );
}
