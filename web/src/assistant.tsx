// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React, { useEffect, useRef, useState } from "react";
import {
  ArrowUp,
  ArrowUpRight,
  Check,
  CircleStop,
  CornerDownLeft,
  FileCheck2,
  FlaskConical,
  History,
  Keyboard,
  LoaderCircle,
  LockKeyhole,
  MessageSquarePlus,
  Rocket,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { ApiError, Session, api } from "./api";
import { Modal } from "./components";
import { Items, Profile, useResource } from "./prov-api";
import { ProtectedAction, Reply } from "./assistant-actions";
import { AssistantResult } from "./assistant-results";
import { usePlanPolicyCheck } from "./launch-form";

type Turn = {
  id: string;
  prompt: string;
  reply?: Reply;
  status?: "cancelled" | "applied" | "expired";
  receipt?: string;
  error?: string;
  created: number;
};
type Props = {
  session: Session;
  page: boolean;
  popup: boolean;
  close: () => void;
  focus: string;
  navigate: (path: string) => void;
  refresh: () => void;
};
const bytes = (s: string) => new TextEncoder().encode(s).length;
const liveCommand =
  /^(?:(?:please|i want to|can you|i would like to) +)?(?:launch|start|run) +(?:a +|the +)?(?:live +)?demo(?: +agent)?(?: +for me)?[.!?]?$|^\/live-demo$/i;
const ciCommand =
  /^(?:(?:please|can you) +)?(?:(?:check|show|run) +(?:the +)?(?:(?:demo|pinned) +)?(?:pr +)?ci(?: +(?:status|checks?))?|check +(?:the +)?(?:pinned +)?pr +checks|launch +(?:a +)?ci +agent|\/ci)[.!?]?$/i;
// Send the whole request for server-side validation, including any unexpected
// arguments. Never turn a rejected One-Shot shortcut into a planner prompt.
const oneShotRequest =
  /^(?:(?:please|can you|i want to) +)?(?:(?:launch|start|run) +(?:(?:a|the) +)?(?:fleet +)?one[ -]?shot|\/one-?shot)\b/i;
const liveRequest = (text: string) =>
  liveCommand.test(text) || ciCommand.test(text) || oneShotRequest.test(text);
const credential =
  /-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:sk-[a-z0-9_-]{10,}|agt(?:enr|api|tok)?_[a-z0-9_-]{8,}|gh[pousr]_[a-z0-9]{10,}|github_pat_[a-z0-9_]{12,}|eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{6,}\.|bearer\s+\S{5,})|(?:passw(?:or)?d|api[-_ ]?key|access[-_ ]?token|client[-_ ]?secret|authorization|private[-_ ]?key|cookie|token|secret)["']?\s*(?:[:=]|\bis\s)\s*\S|https?:\/\/[^\s/]+:[^\s/]+@/i;
const readableError = (e: unknown) =>
  e instanceof ApiError ? e.message : "Connection interrupted. Check your connection and try again.";
const review = (reply?: Reply) => reply?.kind === "review" || reply?.kind === "secure";
const direct = new Set([
  "edit_profile",
  "create_profile",
  "restore_profile",
  "launch",
  "stop",
  "rename_target",
  "require_approval",
]);
const defaultFocus = (path: string) => (/^[a-z-]+(\/[a-zA-Z0-9_-]{1,100}){0,3}$/.test(path) ? path : "");
function receipt(data: Record<string, any>) {
  const launch = data?.launch;
  if (launch)
    return "Launch " + launch.name + " · " + String(launch.state).replaceAll("_", " ") + " · " + launch.id;
  const number = data?.version?.number || data?.number;
  if (number) return "Version " + number + " saved.";
  return "Change committed.";
}

export function Assistant({ session, page, popup, close, focus, navigate, refresh }: Props) {
  const active = page || popup;
  const config = useResource<{
    ai: boolean;
    tools: string[];
    live_demo?: boolean;
    ci_check?: boolean;
    oneshot_report?: boolean;
  }>(active ? "assistant" : null);
  const canDemo = !!config.data?.live_demo;
  const profiles = useResource<Items<Profile>>(active ? "profiles" : null);
  const name =
    profiles.data?.items?.find((x) => focus.split("/")[1] === x.id || focus.split("/")[1] === x.name)?.name ||
    profiles.data?.items?.[0]?.name;
  const [turns, setTurns] = useState<Turn[]>([]);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"send" | "commit" | null>(null);
  const [form, setForm] = useState(false);
  const [help, setHelp] = useState(false);
  const input = useRef<HTMLTextAreaElement>(null);
  const scroll = useRef<HTMLDivElement>(null);
  const inFlight = useRef<AbortController>();
  const locked = useRef(false);
  const last = turns.at(-1);
  const pending = last && !last.status && review(last.reply) ? last : undefined;
  const checks = usePlanPolicyCheck(
    pending?.reply?.tool === "launch" ? pending.reply.result?.plan : undefined,
  );
  const canApply = pending?.reply?.tool !== "launch" || (checks.checked && !checks.bad.length);
  const ai = !!config.data?.ai;
  const tools = config.data?.tools || [];
  const allowed = (tool: string) => tools.includes(tool);
  function change(id: string, patch: Partial<Turn>) {
    setTurns((prev) => prev.map((turn) => (turn.id === id ? { ...turn, ...patch } : turn)));
  }
  function focusInput() {
    requestAnimationFrame(() => input.current?.focus({ preventScroll: true }));
  }
  useEffect(() => () => inFlight.current?.abort(), []);
  useEffect(() => {
    if (active) focusInput();
    else setForm(false);
  }, [page, popup]);
  useEffect(() => {
    if (!active || !scroll.current || !last) return;
    const container = scroll.current;
    const turn = container.querySelector<HTMLElement>(".ai-turn:last-child");
    if (turn) container.scrollTop = turn.offsetTop - 8;
  }, [last, active, busy, page]);
  useEffect(() => {
    if (!pending || busy === "commit") return;
    const id = setTimeout(
      () => {
        change(pending.id, { status: "expired" });
        setForm(false);
      },
      Math.max(0, pending.created + 600000 - Date.now()),
    );
    return () => clearTimeout(id);
  }, [pending, busy]);
  function cancel() {
    if (pending) change(pending.id, { status: "cancelled" });
    setDraft("");
    setError("");
    setForm(false);
    focusInput();
  }
  function reset() {
    if (locked.current) return;
    setTurns([]);
    setDraft("");
    setForm(false);
    setError("");
    setHelp(false);
    focusInput();
  }
  function success(text: string, link?: string) {
    if (!pending?.reply) return;
    change(pending.id, {
      status: "applied",
      receipt: text,
      reply: { ...pending.reply, link: link || pending.reply.link },
    });
    setForm(false);
    setError("");
    setDraft("");
    refresh();
    profiles.reload();
    focusInput();
  }
  async function commit(reason?: string) {
    const reply = pending?.reply;
    const req = reply?.request;
    if (!pending || !req || !canApply || locked.current) return;
    if (Date.now() >= pending.created + 600000) {
      change(pending.id, { status: "expired" });
      setForm(false);
      return;
    }
    locked.current = true;
    setBusy("commit");
    setError("");
    try {
      const body = reason ? { ...req.body, reason } : req.body;
      const data = await api<Record<string, any>>(req.path, req.method, body, req.match, pending.id);
      success(
        receipt(data),
        data?.launch?.id
          ? "launches/" + data.launch.id
          : data?.profile?.name
            ? "profiles/" + data.profile.name
            : undefined,
      );
    } catch (e) {
      if (e instanceof ApiError && [403, 404, 409, 412, 422].includes(e.status)) {
        change(pending.id, { status: "expired" });
        setForm(false);
      }
      setError(
        e instanceof ApiError
          ? e.message
          : "The response was interrupted. Check the resource or retry this exact proposal with the same request ID.",
      );
      if (reason) throw e;
    } finally {
      locked.current = false;
      setBusy(null);
      focusInput();
    }
  }
  function confirm() {
    if (!pending?.reply || locked.current || !canApply) return;
    setDraft("");
    setError("");
    const reply = pending.reply;
    if (reply.tool === "export_audit") {
      const link = document.createElement("a");
      link.href = "/api/v1/audit/export";
      link.download = "agentgate-audit.jsonl";
      link.click();
      change(pending.id, { status: "applied", receipt: "Requested an audit page download." });
    } else if (reply.request && direct.has(reply.tool)) void commit();
    else setForm(true);
  }
  async function send(prompt: string) {
    const text = prompt.trim();
    if (!text || locked.current) return;
    if (/^(apply|confirm|open|cancel)$/i.test(text)) {
      if (!pending) {
        setError("There is no pending action. Ask for a new plan first.");
        return;
      }
      if (text.toLowerCase() === "cancel") cancel();
      else confirm();
      return;
    }
    if (credential.test(text)) {
      setDraft("");
      setError(
        "That looked like a credential. It was removed without sending. Use a protected form for private values.",
      );
      return;
    }
    if (bytes(text) > 4096) {
      setError("Keep your message under 4096 bytes.");
      return;
    }
    if (pending) change(pending.id, { status: "cancelled" });
    const id = crypto.randomUUID();
    const controller = new AbortController();
    inFlight.current = controller;
    locked.current = true;
    setBusy("send");
    setError("");
    setHelp(false);
    setDraft("");
    const history = turns
      .filter((t) => t.reply && !t.prompt.startsWith("/") && !liveRequest(t.prompt))
      .slice(-6)
      .map((t) => t.prompt);
    const resource = page && last?.reply?.link?.includes("/") ? last.reply.link : focus;
    const body = { message: text, history, focus: defaultFocus(resource) };
    while (history.length && bytes(JSON.stringify(body)) > 24000) history.shift();
    setTurns((prev) => [...prev.slice(-23), { id, prompt: text, created: Date.now() }]);
    try {
      const live = liveRequest(text);
      const reply = await api<Reply>(
        live ? "assistant/live-demo" : "assistant",
        "POST",
        live ? { message: text } : body,
        undefined,
        id,
        controller.signal,
      );
      if (!controller.signal.aborted) change(id, { reply, created: Date.now() });
    } catch (e) {
      if (e instanceof ApiError && e.code === "assistant_private") {
        setTurns((prev) => prev.filter((t) => t.id !== id));
        setError(e.message);
      } else
        change(id, {
          error: controller.signal.aborted
            ? liveRequest(text)
              ? "Stopped waiting. Check Launches before retrying."
              : "Stopped. No changes were submitted."
            : readableError(e),
        });
    } finally {
      inFlight.current = undefined;
      locked.current = false;
      setBusy(null);
      focusInput();
    }
  }
  if (!active) return null;
  const examples: { icon: typeof Rocket; label: string; text: string; prompt?: string }[] = [
    {
      icon: FlaskConical,
      label: "Test access",
      text: name
        ? ai
          ? `Can ${name} read /etc/shadow?`
          : `/test ${name} read /etc/shadow`
        : ai
          ? "List the access profile presets"
          : "/presets",
    },
    allowed("edit_profile") && name
      ? {
          icon: FileCheck2,
          label: "Preview a change",
          text: ai
            ? `Block HTTP on ${name} and compare access to 1.1.1.1 on TCP port 80`
            : `/grant ${name} deny-web http`,
        }
      : { icon: ShieldCheck, label: "Review profiles", text: ai ? "Show my access profiles" : "/profiles" },
    canDemo
      ? {
          icon: Rocket,
          label: "Launch a demo agent",
          text: "Start a real sandbox and follow the policy decisions",
          prompt: "Launch a demo agent",
        }
      : {
          icon: Rocket,
          label: "Simulate a demo",
          text: "Evaluate a sample workload in memory",
          prompt: "/demo",
        },
    config.data?.ci_check
      ? {
          icon: FileCheck2,
          label: "Check PR CI status",
          text: "Read checks for the pinned commit in a guarded run",
          prompt: "Check PR CI status",
        }
      : {
          icon: History,
          label: "Review activity",
          text: ai ? "Show the five most recent audit events" : "/audit",
        },
  ];
  const pendingLabel =
    pending?.reply?.kind === "secure"
      ? "Open form"
      : pending?.reply?.tool === "launch"
        ? "Submit launch"
        : pending?.reply && direct.has(pending.reply.tool)
          ? "Apply change"
          : "Review & confirm";
  const panel = (
    <section
      className={"ai-shell" + (!turns.length ? " ai-start" : "") + (page ? "" : " ai-overlay")}
      aria-label="AgentGate assistant"
    >
      <div className="ai-toolbar">
        <div className="ai-mode" title={session.actor.roles.join(", ")}>
          <span className={ai ? "ai-dot connected" : "ai-dot"} />
          {config.loading
            ? "Connecting"
            : config.error
              ? "Connection error"
              : ai
                ? "AI connected"
                : "Shortcuts only"}
          <span className="ai-roles">{session.actor.roles.join(" · ")}</span>
        </div>
        <div className="ai-actions">
          <button
            type="button"
            className="icon-button"
            aria-label="Keyboard shortcuts"
            aria-expanded={help}
            title="Keyboard shortcuts"
            onClick={() => setHelp(!help)}
          >
            <Keyboard size={17} />
          </button>
          <button
            type="button"
            className="secondary"
            onClick={reset}
            disabled={!!busy || (!turns.length && !draft)}
          >
            <MessageSquarePlus size={15} />
            New chat
          </button>
          {!page && (
            <button
              type="button"
              className="icon-button"
              aria-label="Expand assistant"
              onClick={() => navigate("assistant")}
            >
              <ArrowUpRight size={18} />
            </button>
          )}
        </div>
      </div>
      {help && (
        <div className="ai-help">
          <strong>Keyboard shortcuts</strong>
          <span>
            <kbd>Ctrl .</kbd> Ask anywhere
          </span>
          <span>
            <kbd>Enter</kbd> Send
          </span>
          <span>
            <kbd>Shift Enter</kbd> New line
          </span>
          <span>
            <kbd>↑</kbd> Recall last prompt
          </span>
          <span>
            <kbd>/help</kbd> Local commands
          </span>
          <span>
            <kbd>apply</kbd> Confirm preview
          </span>
          <span>
            <kbd>cancel</kbd> Discard
          </span>
        </div>
      )}
      <div className="ai-scroll" ref={scroll}>
        {!turns.length ? (
          <div className="ai-intro">
            <span className="ai-star">
              <Sparkles size={28} strokeWidth={1.7} />
            </span>
            <h1>What would you like to do?</h1>
            <p>
              {config.data?.oneshot_report
                ? "Start a guarded agent or test a policy. Reports, checks and demos run immediately. Other deployments start with a review."
                : config.data?.ci_check
                  ? "Check the pinned PR commit or launch a demo agent. Both start immediately with the locked policy. Other deployments start with a review."
                  : canDemo
                    ? "Launch a demo agent to watch the host enforce its policy. The demo submits immediately. Other deployments start with a review."
                    : ai
                      ? "Ask about access, change a policy or plan a deployment. You review changes before they take effect."
                      : config.loading
                        ? "Checking your workspace…"
                        : "Use a local command below. Natural language requires a configured model gateway."}
            </p>
            <div className="ai-examples">
              {config.data?.oneshot_report && (
                <button className="ai-oneshot" onClick={() => send("Run One-Shot report")}>
                  <Sparkles size={19} />
                  <span>
                    <strong>Run One-Shot report</strong>
                    <small>
                      Ask the fleet agent for a next step based on live CI status. Read-only · 2 min limit
                    </small>
                  </span>
                  <ArrowUpRight size={15} />
                </button>
              )}
              {examples.map(({ icon: Icon, label, text, prompt }) => (
                <button key={label} disabled={!config.data} onClick={() => send(prompt || text)}>
                  <Icon size={19} />
                  <span>
                    <strong>{label}</strong>
                    <small>{text}</small>
                  </span>
                  <ArrowUpRight size={15} />
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div className="ai-history" role="log" aria-label="Conversation" aria-live="polite">
            {turns.map(({ id, prompt, reply, status, error: failure, receipt: result }) => (
              <article key={id} className="ai-turn">
                <div className="ai-question">{prompt}</div>
                <div className="ai-reply">
                  <span className="ai-spark">
                    <Sparkles size={16} />
                  </span>
                  <div className="ai-answer">
                    {failure ? (
                      <>
                        <p role="alert">{failure}</p>
                        <button
                          className="text-button"
                          disabled={!!busy}
                          onClick={() => {
                            setDraft(prompt);
                            focusInput();
                          }}
                        >
                          Edit message
                        </button>
                      </>
                    ) : !reply ? (
                      <span className="ai-wait">
                        <LoaderCircle size={16} />
                        {oneShotRequest.test(prompt)
                          ? "Checking the VM and preparing the One-Shot report…"
                          : ciCommand.test(prompt)
                            ? "Checking the VM and preparing the CI agent…"
                            : liveCommand.test(prompt)
                              ? "Preparing a guarded test run…"
                              : /^(?:\/demo|run (?:a )?demo)|\bdemo\b/i.test(prompt)
                                ? "Checking the policy and drafting sample release notes…"
                                : "Checking your request…"}
                      </span>
                    ) : (
                      <>
                        <div className="ai-meta">
                          {status
                            ? status === "applied"
                              ? "Completed"
                              : "Closed preview"
                            : reply.tool === "live_demo"
                              ? "Host launch"
                              : reply.tool === "demo"
                                ? "In-app demo"
                                : reply.kind === "answer" && reply.engine === "model"
                                  ? "AI guidance"
                                  : reply.kind === "review"
                                    ? "Review required"
                                    : reply.kind === "secure"
                                      ? "Protected action"
                                      : reply.kind === "result"
                                        ? "Workspace result"
                                        : reply.kind === "blocked"
                                          ? "Permission check"
                                          : "AgentGate"}
                        </div>
                        <h2>{reply.title}</h2>
                        <AssistantResult
                          reply={reply}
                          navigate={navigate}
                          send={send}
                          busy={!!busy}
                          canDemo={canDemo}
                        />
                        {status && (
                          <div className={"ai-status " + status}>
                            {status === "applied" ? <Check size={16} /> : <X size={15} />}
                            {result ||
                              (status === "expired"
                                ? "Review expired. Request a fresh preview."
                                : "Discarded. No change submitted.")}
                          </div>
                        )}
                        {pending?.id === id && (
                          <div className="ai-review">
                            {!canApply && (
                              <p role="alert">
                                {checks.checked
                                  ? "The secret policy check failed. Request a new plan."
                                  : "Verifying the secret policy…"}
                              </p>
                            )}
                            <div>
                              <button disabled={!!busy || !canApply} onClick={confirm}>
                                <Check size={15} />
                                {busy === "commit" ? "Submitting…" : pendingLabel}
                              </button>
                              <button className="secondary" onClick={cancel} disabled={!!busy}>
                                Cancel
                              </button>
                            </div>
                            <small>
                              Type <kbd>apply</kbd> or <kbd>cancel</kbd>. A new question replaces this
                              proposal.
                            </small>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>
              </article>
            ))}
          </div>
        )}
      </div>
      <div className="ai-bottom">
        {error && (
          <p role="alert" className="ai-error">
            {error}
          </p>
        )}
        <form
          className="ai-composer"
          onSubmit={(e) => {
            e.preventDefault();
            void send(draft);
          }}
        >
          <textarea
            id="ask-input"
            aria-label="Message AgentGate"
            rows={2}
            autoComplete="off"
            spellCheck={false}
            placeholder={
              pending
                ? "Type apply, cancel, or refine your request…"
                : ai
                  ? "Ask AgentGate to do something…"
                  : "Try /profiles or /help…"
            }
            value={draft}
            onChange={(e) => {
              setDraft(e.target.value);
              setError("");
            }}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing) return;
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                void send(draft);
              }
              if (e.key === "ArrowUp" && !draft && last) {
                e.preventDefault();
                setDraft(last.prompt);
              }
            }}
          />
          <div className="ai-compose-row">
            <span>
              <LockKeyhole size={13} /> {page ? "Your permissions" : "From " + focus.split("/")[0]} ·{" "}
              {ai ? "No credentials in chat" : "Local commands"}
            </span>
            <div>
              {busy === "send" ? (
                <button type="button" className="secondary" onClick={() => inFlight.current?.abort()}>
                  <CircleStop size={15} />
                  Stop
                </button>
              ) : (
                <>
                  <span className="ai-enter">
                    <CornerDownLeft size={13} /> Send
                  </span>
                  <button type="submit" aria-label="Send message" disabled={!draft.trim() || !!busy}>
                    <ArrowUp size={19} />
                  </button>
                </>
              )}
            </div>
          </div>
        </form>
        <small className="ai-privacy">
          {ai ? "The model receives your message, recent prompts, roles and workspace names. " : ""}History
          clears on reload.
        </small>
      </div>
    </section>
  );
  return (
    <>
      {page ? (
        panel
      ) : (
        <Modal title="Ask AgentGate" onClose={close}>
          {panel}
        </Modal>
      )}
      {form && pending?.reply && (
        <ProtectedAction
          actor={session.actor}
          reply={pending.reply}
          close={() => {
            setForm(false);
            focusInput();
          }}
          done={() => success("Action completed.")}
          navigate={navigate}
          refresh={refresh}
          commit={commit}
        />
      )}
    </>
  );
}
