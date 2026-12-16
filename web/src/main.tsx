// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf

import packageInfo from "../package.json";
import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { LogOut, Menu, Search, ChevronRight, PanelsTopLeft, X, Sparkles } from "lucide-react";
import { Brand, Login, PageSearch, navigation as nav, visiblePages } from "./workspace";
import { ApiError, SESSION_ENDED, Session, api, useCSRF, setCustomerPolicy } from "./api";
import { Loading, ErrorBox } from "./components";
import { Policies, PolicyDetail, Requests, Runs, RunDetail, AuditExplorer } from "./pages";
import "./style.css";

import { Users } from "./users";
import { PolicyWorkspace } from "./policy-workspace";
import { TargetDetail, Targets } from "./targets";
import { ProfileDetail, Profiles } from "./profiles";
import { LaunchPage } from "./launch-form";
import { LaunchDetail, Launches } from "./launches";
import { Secrets } from "./secrets";
import { Tokens } from "./tokens";
import { Identities } from "./identities";
import { ProvisioningOverview } from "./prov-overview";
import { pacedReload, parseChange, publishChange } from "./prov-api";
import "./provisioning.css";
import "./workspace.css";
import "./assistant.css";
const Assistant = React.lazy(() => import("./assistant").then(({ Assistant }) => ({ default: Assistant })));
function App() {
  const [session, setSession] = useState<Session | null>();
  const [error, setError] = useState<unknown>();
  const [path, setPath] = useState(
    location.hash.startsWith("#/") ? location.hash.slice(2) || "overview" : "overview",
  );
  const [epoch, setEpoch] = useState(0);
  // Views outside provisioning read their records without useResource:
  // otherEpoch reloads them when the change stream names "other" records,
  // auditEpoch the audit explorer when it names "audit".
  const [otherEpoch, setOtherEpoch] = useState(0);
  const [auditEpoch, setAuditEpoch] = useState(0);
  const [mobile, setMobile] = useState(false);
  const [ask, setAsk] = useState(false);
  const [search, setSearch] = useState(false);
  const menu = React.useRef<HTMLButtonElement>(null);
  const closeMenu = React.useRef<HTMLButtonElement>(null);
  const workspace = React.useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!mobile || !session || !workspace.current) return;
    const panel = workspace.current;
    const trigger = menu.current;
    const desktop = matchMedia("(min-width: 761px)");
    const collapse = () => setMobile(false);
    desktop.addEventListener("change", collapse);
    closeMenu.current?.focus();
    panel.inert = true;
    return () => {
      desktop.removeEventListener("change", collapse);
      panel.inert = false;
      trigger?.focus({ preventScroll: true });
    };
  }, [mobile, session?.actor.subject]);
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key === "." && session && !document.querySelector("dialog[open]")) {
        e.preventDefault();
        setMobile(false);
        if (location.hash === "#/assistant") document.getElementById("ask-input")?.focus();
        else setAsk(true);
      }
      if (
        (e.ctrlKey || e.metaKey) &&
        e.key.toLowerCase() === "k" &&
        session &&
        !document.querySelector("dialog[open]")
      ) {
        e.preventDefault();
        setSearch(true);
        setMobile(false);
      }
      if (e.key === "Escape") setMobile(false);
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [session]);
  const refresh = () => setEpoch((x) => x + 1);
  const navigate = (p: string) => {
    setAsk(false);
    setSearch(false);
    location.hash = "/" + p;
    setMobile(false);
  };
  useEffect(() => {
    api<Session>("session")
      .then((s) => {
        useCSRF(s.csrf_token);
        setCustomerPolicy(Boolean(s.customer_policy));
        setSession(s);
      })
      .catch((e) => {
        if (
          e instanceof ApiError &&
          (e.status === 401 || e.code === "untrusted_groups" || e.code === "account_disabled")
        )
          setSession(null);
        else setError(e);
      });
  }, []);
  useEffect(() => {
    const listener = () => {
      setAsk(false);
      setPath(location.hash.startsWith("#/") ? location.hash.slice(2) || "overview" : "overview");
      setMobile(false);
      window.scrollTo(0, 0);
      document.getElementById("main-content")?.focus({ preventScroll: true });
    };
    addEventListener("hashchange", listener);
    return () => removeEventListener("hashchange", listener);
  }, []);
  useEffect(() => {
    const ended = () => { setAsk(false); setSession(null); };
    addEventListener(SESSION_ENDED, ended);
    return () => removeEventListener(SESSION_ENDED, ended);
  }, []);
  const [clock, setClock] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setClock(Date.now()), 30000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => {
    if (session && session.expires && session.expires * 1000 <= clock) setSession(null);
  }, [clock, session?.expires]);
  useEffect(() => {
    if (!session) return;
    let live = true;
    const stream = new EventSource("/api/v1/events");
    // The session is read again only when this account changed (its roles
    // may differ) or the event names nothing in particular.
    const sessionReload = pacedReload(() => {
      api<Session>("session")
        .then((current) => {
          if (!live) return;
          useCSRF(current.csrf_token);
          setCustomerPolicy(Boolean(current.customer_policy));
          setSession(current);
        })
        .catch((error) => {
          if (!live) return;
          if (error.status === 401) setSession(null);
          else setError(error);
        });
    });
    const everything = pacedReload(refresh);
    const other = pacedReload(() => setOtherEpoch((x) => x + 1));
    const audit = pacedReload(() => setAuditEpoch((x) => x + 1));
    stream.addEventListener("changed", (event) => {
      const notice = parseChange((event as MessageEvent<string>).data);
      // Provisioning views (useResource) reload only what the event names.
      publishChange(notice);
      const resources = notice.resources;
      if (!resources) {
        everything.hit();
        sessionReload.hit();
        return;
      }
      if (resources.includes("self")) sessionReload.hit();
      if (resources.includes("other") || resources.includes("self")) other.hit();
      if (resources.includes("audit")) audit.hit();
    });
    stream.onerror = () => {
      api<Session>("session").catch((e) => {
        if (e.status === 401) {
          stream.close();
          setSession(null);
        }
      });
    };
    return () => {
      live = false;
      for (const paced of [sessionReload, everything, other, audit]) paced.cancel();
      stream.close();
    };
  }, [session?.actor.subject, session?.expires]);
  useEffect(() => {
    document.title = `${nav.find((x) => x.id === path.split(/[/?]/)[0])?.label || "Policy control"} · AgentGate`;
  }, [path]);
  if (session === null) return <Login />;
  if (!session) return <main className="boot">{error ? <ErrorBox error={error} /> : <Loading />}</main>;
  const actor = session.actor;
  const visibleNav = visiblePages(session);
  const section = path.split(/[/?]/)[0];
  const parts = path.split("/");
  const expiresSoon = session.expires && session.expires * 1000 - clock < 5 * 60 * 1000;
  let content: React.ReactNode;
  switch (section) {
    case "assistant":
      content = null;
      break;
    case "targets":
      content = parts[1] ? (
        <TargetDetail key={parts[1]} id={parts[1]} actor={actor} epoch={epoch} navigate={navigate} />
      ) : (
        <Targets actor={actor} epoch={epoch} navigate={navigate} />
      );
      break;
    case "profiles":
      content = parts[1] ? (
        <ProfileDetail
          key={parts[1]}
          id={parts[1]}
          selected={parts[2] ? Number(parts[2]) : undefined}
          actor={actor}
          epoch={epoch}
          navigate={navigate}
        />
      ) : (
        <Profiles actor={actor} epoch={epoch} navigate={navigate} />
      );
      break;
    case "launch":
      content = (
        <LaunchPage
          key={path}
          actor={actor}
          from={parts[1] === "from" ? parts[2] : undefined}
          startProfile={
            parts[1] === "profile" && /^[a-z0-9][a-z0-9-]{0,39}$/.test(parts[2]) && /^[1-9]\d{0,8}$/.test(parts[3])
              ? { profile: parts[2], version: Number(parts[3]) }
              : undefined
          }
          navigate={navigate}
        />
      );
      break;
    case "launches":
      content = parts[1] ? (
        <LaunchDetail key={parts[1]} id={parts[1]} actor={actor} epoch={epoch} navigate={navigate} />
      ) : (
        <Launches key={path} initialState={path.split("?")[1]} actor={actor} epoch={epoch} navigate={navigate} />
      );
      break;
    case "secrets":
      content = <Secrets actor={actor} epoch={epoch} />;
      break;
    case "tokens":
      content = <Tokens actor={actor} epoch={epoch} />;
      break;
    case "identities":
      content = <Identities actor={actor} epoch={epoch} />;
      break;
    case "users":
      content =
        session.local_identity && actor.roles.includes("admin") ? (
          <Users subject={actor.subject} epoch={epoch + otherEpoch} refresh={refresh} />
        ) : (
          <ErrorBox error={new Error("Local user administration requires an administrator.")} />
        );
      break;
    case "policy-builder":
      content = session.customer_policy ? (
        <PolicyWorkspace
          key={path}
          actor={actor}
          parentID={path.split("/")[1]}
          navigate={navigate}
          refresh={refresh}
        />
      ) : (
        <ErrorBox error={new Error("The full policy builder requires the Community contract.")} />
      );
      break;
    case "policies":
      content = path.includes("/") ? (
        <PolicyDetail
          key={path}
          id={path.split("/")[1]}
          actor={actor}
          epoch={epoch + otherEpoch}
          navigate={navigate}
          refresh={refresh}
        />
      ) : (
        <Policies actor={actor} epoch={epoch + otherEpoch} navigate={navigate} refresh={refresh} />
      );
      break;
    case "requests":
      content = (
        <Requests
          key={path}
          actor={actor}
          epoch={epoch + otherEpoch}
          refresh={refresh}
          versionID={path.split("/")[1]}
        />
      );
      break;
    case "runs":
      content = path.includes("/") ? (
        <RunDetail id={path.split("/")[1]} epoch={epoch + otherEpoch} navigate={navigate} />
      ) : (
        <Runs epoch={epoch + otherEpoch} navigate={navigate} />
      );
      break;
    case "audit":
      content = (
        <AuditExplorer key={path} epoch={epoch + auditEpoch} actor={actor} versionID={path.split("/")[1]} />
      );
      break;
    default:
      content = <ProvisioningOverview actor={actor} epoch={epoch} navigate={navigate} />;
  }
  return (
    <div className="app-shell">
      <a
        className="skip-link"
        href="#main-content"
        onClick={(event) => {
          event.preventDefault();
          document.getElementById("main-content")?.focus();
        }}
      >
        Skip to content
      </a>
      {mobile && <button className="nav-overlay" aria-label="Close navigation" onClick={() => setMobile(false)} />}
      <aside className={`sidebar ${mobile ? "open" : ""}`}>
        <div className="brand-row">
          <a href="#/overview" onClick={() => setMobile(false)}>
            <Brand />
          </a>
          <button
            ref={closeMenu}
            className="icon-button mobile-menu"
            aria-label="Close menu"
            onClick={() => setMobile(false)}
          >
            <X size={18} />
          </button>
        </div>
        <nav aria-label="Main navigation">
          {visibleNav.map(({ id, label, icon: Icon, group }, i) => (
            <React.Fragment key={id}>
              {visibleNav[i - 1]?.group !== group && <span className="nav-group">{group}</span>}
              <a
                href={`#/${id}`}
                className={section === id ? "active" : ""}
                aria-current={section === id ? "page" : undefined}
                onClick={() => setMobile(false)}
              >
                <Icon size={17} aria-hidden="true" />
                {label}
              </a>
            </React.Fragment>
          ))}
        </nav>
        <div className="sidebar-foot">
          Community <span>v{packageInfo.version}</span>
        </div>
      </aside>
      {search && <PageSearch pages={visibleNav} go={navigate} close={() => setSearch(false)} />}
      <div className="workspace" ref={workspace}>
        <header className="topbar">
          <div>
            <button
              className="mobile-menu icon-button"
              ref={menu}
              aria-expanded={mobile}
              aria-label="Open navigation"
              onClick={() => setMobile(!mobile)}
            >
              {mobile ? <X /> : <Menu />}
            </button>
            {session.fixture_label && <span className="badge pending">Synthetic acceptance</span>}
            <span className="crumb">
              <PanelsTopLeft size={16} /> Control plane <ChevronRight size={14} />
            </span>
            <strong>{nav.find((n) => n.id === section)?.label || "Overview"}</strong>
          </div>
          <div className="account">
            {section !== "assistant" && <button className="jump ask-jump" aria-label="Ask AgentGate" aria-keyshortcuts="Control+. Meta+." onClick={() => setAsk(true)}>
              <Sparkles size={16} /><span>Ask</span><kbd>Ctrl .</kbd>
            </button>}
            <button className="jump" aria-label="Go to page" onClick={() => setSearch(true)}>
              <Search size={16} />
              <span>Go to page</span>
              <kbd>Ctrl K</kbd>
            </button>
            <span className="avatar" title={actor.subject}>
              {(actor.name || actor.subject.split(":").at(-1) || "?")
                .split(/\s+/)
                .map((x) => x[0])
                .join("")
                .slice(0, 2)
                .toUpperCase()}
            </span>
            <div>
              <strong>{actor.name || actor.subject}</strong>
              <small>{actor.roles.join(" · ")}</small>
            </div>
            <button
              className="icon-button"
              aria-label="Sign out"
              onClick={async () => {
                try {
                  await api("/auth/logout", "POST", {});
                  setSession(null);
                } catch (e) {
                  setError(e);
                }
              }}
            >
              <LogOut size={18} />
            </button>
          </div>
        </header>
        <main id="main-content" tabIndex={-1}>
          {expiresSoon && (
            <div className="session-warning" role="status">
              Your session ends at {new Date(session.expires * 1000).toLocaleTimeString()}. Unsaved form input is
              lost when it does; sign in again to continue.
            </div>
          )}
          {Boolean(error) && <ErrorBox error={error} />} {content}
          <React.Suspense fallback={section === "assistant" ? <Loading /> : null}>
            <Assistant key={JSON.stringify([session.actor.subject,session.actor.roles,session.expires])}
              session={session} page={section==="assistant"} popup={ask} close={() => setAsk(false)}
              focus={path.split("?")[0]} navigate={navigate} refresh={refresh} />
          </React.Suspense>
        </main>
      </div>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
