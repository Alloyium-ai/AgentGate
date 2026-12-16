// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronRight,
  Clock3,
  FileCheck2,
  ListChecks,
  Plus,
  Rocket,
  Server,
  ShieldHalf,
  UsersRound,
} from "lucide-react";
import { Actor, isCustomerPolicy } from "./api";
import { ErrorBox, Loading, SectionTitle } from "./components";
import {
  Items,
  LAUNCH_STATES,
  LaunchSummary,
  Profile,
  Target,
  permissions,
  targetName,
  useResource,
} from "./prov-api";
import { KernelNotice, StateBadge } from "./prov-components";
import { lifetimeText } from "./launch-spec";

export const EXPIRING_WINDOW_MS = 30 * 60 * 1000;
const colors = ["#375ddb", "#e59831", "#17a585", "#7c63cb", "#7599e7", "#da6070", "#535e77"];

export function ProvisioningOverview({
  actor,
  epoch,
  navigate,
}: {
  actor: Actor;
  epoch: number;
  navigate: (p: string) => void;
}) {
  const p = permissions(actor);
  const targets = useResource<Items<Target>>("targets", epoch);
  const launches = useResource<LaunchSummary>("launches/summary", epoch);
  const profiles = useResource<Items<Profile>>("profiles", epoch);
  const overview = useResource<Record<string, number>>("overview", epoch);
  const t = (targets.data?.items || []).filter((x) => x.state !== "retired");
  const sum = launches.data;
  const online = t.filter((x) => x.state === "active" && x.online).length;
  const active = t.filter((x) => x.state === "active").length;
  const byState = LAUNCH_STATES.map((state) => ({ state, count: sum?.counts[state] || 0 })).filter(
    (x) => x.count > 0,
  );
  const mine = p.approve ? sum?.awaiting_your_decision.items || [] : [];
  const expiring = sum?.expiring_soon.items || [];
  const attention = t.filter(
    (x) =>
      x.state === "awaiting_key_approval" || x.state === "rekey_required" || (x.state === "active" && !x.online),
  );
  const records = profiles.data?.items;
  const metrics = [
    { title: "Targets online", icon: Server, count: targets.data ? online + "/" + active : "—", path: "targets" },
    {
      title: "Launches running",
      icon: Rocket,
      count: sum ? sum.counts.running || 0 : "—",
      path: "launches?running",
    },
    {
      title: p.approve ? "Waiting for your approval" : "Awaiting approval",
      icon: UsersRound,
      count: sum ? (p.approve ? sum.awaiting_your_decision.count : sum.counts.approval_pending || 0) : "—",
      path: "launches?approval_pending",
    },
    {
      title: "Expiring within 30 minutes",
      icon: Clock3,
      count: sum?.expiring_soon.count ?? "—",
      path: "launches?active",
    },
  ];
  const steps = [
    {
      label: "Create an access profile",
      hint: "Start with a preset or import your SSH policy.",
      done: Boolean(records?.length),
      path: "profiles",
      role: p.editProfiles ? "" : "Editor required",
    },
    {
      label: "Connect a target",
      hint: "Enroll a host and verify its key.",
      done: online > 0,
      path: "targets",
      role: p.admin ? "" : "Admin required",
    },
    {
      label: "Plan a launch",
      hint: "Review access and approval requirements.",
      done: false,
      path: p.launch ? "launch" : "launches",
      role: p.launch ? "" : "Launcher required",
    },
  ];
  const error = targets.error || launches.error || profiles.error || overview.error;
  return (
    <section className="prov-overview" aria-label="Agent sandbox">
      <SectionTitle
        eyebrow="Workspace"
        title="Overview"
        text="Monitor agent access, launch activity and decisions across your targets."
        action={
          p.launch && (
            <button onClick={() => navigate("launch")}>
              <Plus size={17} /> New launch
            </button>
          )
        }
      />
      {Boolean(error) && <ErrorBox error={error} />}
      <div className="stats">
        {metrics.map(({ title, icon: Icon, count, path }) => (
          <button className="stat" key={title} onClick={() => navigate(path)}>
            <div>
              <span className="tile">
                <Icon size={18} />
              </span>
              <ArrowUpRight size={16} />
            </div>
            <strong>{count}</strong>
            <span>{title}</span>
          </button>
        ))}
      </div>
      <div className="overview-grid">
        <section className="panel">
          {!sum ? (
            launches.loading && <Loading />
          ) : sum.total === 0 ? (
            <>
              <div className="panel-title">
                <h2>Set up your first launch</h2>
                <small>{steps.filter((s) => s.done).length} of 3</small>
              </div>
              <div className="setup-progress">
                {steps.map((s) => (
                  <span key={s.label} className={s.done ? "done" : ""} />
                ))}
              </div>
              {steps.map(({ label, hint, done, path, role }, i) => (
                <button key={label} className="setup-step" onClick={() => navigate(path)}>
                  <span className={done ? "done" : ""}>
                    {done ? <Check size={16} aria-label="Complete" /> : i + 1}
                  </span>
                  <span>
                    {label}
                    <small>
                      {role && !done ? role + " · " : ""}
                      {hint}
                    </small>
                  </span>
                  <ChevronRight size={16} />
                </button>
              ))}
            </>
          ) : (
            <>
              <div className="panel-title">
                <h2>Launches by state</h2>
                <a href="#/launches">
                  All launches <ArrowRight size={14} />
                </a>
              </div>
              <div className="launch-distribution">
                <svg viewBox="0 0 120 120" aria-label={sum.total + " launches"} role="img">
                  {byState.map(({ state, count }, i) => {
                    const start = (byState.slice(0, i).reduce((n, x) => n + x.count, 0) / sum.total) * 100;
                    return (
                      <circle
                        key={state}
                        cx="60"
                        cy="60"
                        r="49"
                        fill="none"
                        stroke={colors[i % colors.length]}
                        strokeWidth="13"
                        transform="rotate(-90 60 60)"
                        pathLength="100"
                        strokeDasharray={(count / sum.total) * 100 + " 100"}
                        strokeDashoffset={-start}
                      />
                    );
                  })}
                  <text x="60" y="61" textAnchor="middle">
                    {sum.total}
                  </text>
                  <text x="60" y="76" textAnchor="middle" className="chart-label">
                    Total
                  </text>
                </svg>
                <ul className="state-counts">
                  {byState.map(({ state, count }, i) => (
                    <li key={state}>
                      <button onClick={() => navigate("launches?" + state)}>
                        <svg width="10" height="10" aria-hidden="true">
                          <circle cx="5" cy="5" r="4.5" fill={colors[i % colors.length]} />
                        </svg>
                        <StateBadge state={state} />
                        <strong>{count}</strong>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
              <p className="form-note">
                Counts cover all {sum.total} launches ({sum.active} not ended).
              </p>
            </>
          )}
        </section>
        <section className="panel queue">
          <div className="panel-title">
            <h2>Needs attention</h2>
            <ListChecks size={18} />
          </div>
          {launches.loading || targets.loading ? (
            <Loading />
          ) : (
            !mine.length &&
            !expiring.length &&
            !attention.length &&
            !launches.error &&
            !targets.error && (
              <div className="caught-up">
                <span className="tile">
                  <Check size={23} />
                </span>
                <h3>You're all caught up</h3>
                <p>No pending decisions, expiring launches or target alerts.</p>
              </div>
            )
          )}
          <ul className="plain-list">
            {mine.map((x) => (
              <li key={x.id}>
                <button className="row-link" onClick={() => navigate("launches/" + x.id)}>
                  Approve or reject {x.name}
                </button>
                <small>
                  Requested by {x.requested_by} on {targetName(t, x.target_id)}
                </small>
              </li>
            ))}
            {attention.slice(0, 5).map((x) => (
              <li key={x.id}>
                <button className="row-link" onClick={() => navigate("targets/" + x.id)}>
                  {x.name}
                </button>{" "}
                {x.state === "active" ? "Offline" : <StateBadge state={x.state} />}
              </li>
            ))}
            {expiring.map((x) => (
              <li key={x.id}>
                <button className="row-link" onClick={() => navigate("launches/" + x.id)}>
                  {x.name}
                </button>{" "}
                <small>
                  <StateBadge state={x.state} /> ends in{" "}
                  {lifetimeText(Math.max(0, Math.round((Date.parse(x.expires_at!) - Date.now()) / 1000)))}
                </small>
              </li>
            ))}
          </ul>
          {attention.length > 5 && <a href="#/targets">View all targets</a>}
          {sum &&
            (sum.awaiting_your_decision.count > mine.length || sum.expiring_soon.count > expiring.length) && (
              <a href="#/launches">View all launches</a>
            )}
        </section>
      </div>
      <div className="panel overview-policies">
        <div className="panel-title">
          <h2>Policy control</h2>
          <a href="#/audit">
            Audit log <ArrowRight size={14} />
          </a>
        </div>
        <div className="quick-links">
          <a href="#/profiles">
            <ShieldHalf />
            <span>
              Access profiles<small>SSH and Docker launch policies</small>
            </span>
            <strong>{records?.length ?? "—"}</strong>
            <ChevronRight />
          </a>
          <a href="#/policies">
            <FileCheck2 />
            <span>
              Full policies<small>{isCustomerPolicy() ? "Draft and review only" : "Policy library"}</small>
            </span>
            <strong>{overview.data?.policies ?? "—"}</strong>
            <ChevronRight />
          </a>
          <a href="#/requests">
            <UsersRound />
            <span>
              Requests<small>Awaiting a decision</small>
            </span>
            <strong>{overview.data?.pending_requests ?? "—"}</strong>
            <ChevronRight />
          </a>
          <a href="#/runs">
            <ListChecks />
            <span>
              Recorded runs<small>{overview.data?.incomplete_runs ?? "—"} with incomplete evidence</small>
            </span>
            <strong>{overview.data?.runs ?? "—"}</strong>
            <ChevronRight />
          </a>
        </div>
      </div>
      <KernelNotice compact />
    </section>
  );
}
