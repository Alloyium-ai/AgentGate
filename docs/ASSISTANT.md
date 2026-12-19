# AgentGate assistant

Open **Assistant** at `/#/assistant` or press **Ctrl .** (Mac **⌘ .**) to ask from the current page. Closing the panel preserves the underlying form. Enter sends, Shift Enter inserts a line break and ↑ recalls the last message when the composer is empty.

## Run a demo agent

Type **`launch a demo agent`** in a signed-in browser or choose **Launch a demo agent**. This submits one real job immediately if an operator has enabled the shortcut for you. The card follows the signed host events while the job runs. **Open launch and evidence** links to its timeline, output, plan, effective policy and final receipt. Refreshing the browser clears the conversation. You can still find the job under **Launches**.

The control plane asks the configured model to choose between two built-in ways to normalize usernames. It sends only the fixed sample task. The Python agent in the container tries that choice, checks three test cases and switches to Unicode case folding if needed. **Local plan** means the agent started with the simpler strategy because model selection was unavailable. Both paths execute the same digest-pinned workload on the enrolled host.

Watch for six decisions. The agent writes and reads test cases in its workspace, tries to read a harmless, world-readable fixture beneath a denied directory, tries a TCP connection to a reserved documentation address, then saves and verifies its results. Expand a row to inspect its path or address, hook family, ring sequence and rule index. Index zero can indicate a default decision. The timestamps show when the service recorded each event. Only guard events reported by this launch's host enter the table. Agent output stays separate. The table filters out unrelated activity and repeated operations. The receipt contains aggregate counters, evidence completeness and teardown status. Protocol v1 has no independent kernel attestation and keeps `kernel_verified` false.

## Check a PR’s CI status

In an authorized browser, choose **Check PR CI status** or type **check PR CI status**. This starts a read-only agent for one operator-pinned commit. It reads the live CI API through a private relay, checks for stale or incomplete results, tests the private file and network boundaries, and saves and reads back the projected status. A successful agent run can report failing or pending CI. It cannot approve, comment on or merge a PR. The agent uses fixed decision rules. No CI data or job choice goes to a model.

Expand the connection to **10.10.10.10:8080** to see the observed network decision. The kernel controls access to that endpoint. The relay controls which GET it can serve. The agent reports the result as output. A successful connection alone cannot establish a successful GET. The separate [VM report](HOST-ATTESTATION.md) describes the boot measurements.

## Run a One-Shot CI report

Choose **Run One-Shot report**, type **run a one-shot report** or send `/oneshot`. This starts one two-minute launch if the operator enabled the integration and preapproved the locked profile. The ordinary CI shortcut still works without a model. The report requires a real model response.

The pinned report image runs a dedicated copy of the fleet's Pi runtime in the guarded container. It receives five fields derived from the live CI API and asks for a next step. The control plane sends a fixed code-review task with those fields to its configured gateway. The agent checks the returned decision against the CI facts before it displays advice. Incomplete or stale checks cannot turn into a recommendation to review. The final words come from a fixed list. If inference fails or the answer disagrees with the facts, the job fails without a fallback.

**Scope.** AgentGate schedules this report directly. The integration uses a separate report adapter, without the shared One-Shot dispatcher, role credentials or its general coding tools. It does not move queued jobs, fetch source, read tickets, post reviews or execute builds. The [queue integration proposal](ONESHOT-QUEUE.md) describes a separate opt-in path for dispatchers. The operator selects the model gateway. Confirm data handling and retention there before using private CI data.

**Read the evidence.** The launch timeline records the control service's one-use request, separately from the target's signed progress events. **Start the Node runtime** means the host reported the execution decision for the Node binary. Repeated private connections appear once. The host guard covers the workload's connection to the guest service. Its receipt cannot witness the service's outbound HTTPS request or the model gateway. Verify the image, result, guard decisions, loss counters and teardown alongside the [boot report](HOST-ATTESTATION.md).

### Enable the live demo

1. Use a dedicated [execution host](PROVISIONING.md#host-job-protocol) with BPF LSM, cgroup v2 and rootful Docker. Build the guard, scripts, host daemon and `coding-target` from the same revision. Use a local repository digest. Enroll this target as `demo-sandbox`, compare its host key with the guest console before accepting it and leave host mount roots empty.
2. Create the `demo-locked` access profile from [the demo policy](../internal/control/demo-policy.json) as version 1. It allows workspace writes, denies `/opt/agentgate` and grants no public web, mounts, taskboard bridge or credentials. The base POC network schema still includes DNS and a private taskboard endpoint. Keep the profile's approval requirement enabled for individual reviews. An administrator who wants immediate runs can review and preapprove this specific version and digest. Using this profile through the general launch API still requires independent approval.
3. Set `AGENTGATE_LIVE_DEMO_FILE` on the Community server to a private, read-only JSON file with mode 0400 or 0600. Supply `target_id`, `host_key_id` and `image` from the verified host and coding target. Optionally supply `subject` with the exact AgentGate `oidc:` subject of one editor authorized to use the shortcut. Never place this file in the web build or source tree. Restart Community. Remove the setting and restart to disable the shortcut.
4. Verify `GET /api/v1/assistant` returns `live_demo: true` for the intended session. Check the model selection, guard decisions, exit code and receipt on a real run. A busy or offline target, changed host key or different policy digest blocks a new run.

The shortcut is a browser-only `POST /api/v1/assistant/live-demo` with the single field `{"message":"launch a demo agent"}`, same-origin CSRF protection and an idempotency key. It accepts a launcher, administrator or the configured editor with current editor permissions. It accepts no image, profile, program, mounts, environment or other user-supplied inputs. The run has a 120-second limit and the service allows only one active job on that target when submitting the demo. The ordinary chat planner cannot submit the job, and API tokens cannot call the shortcut. The normal approval and delivery checks still apply.

### Enable the CI shortcut on the dedicated guest

1. Complete the live demo and [independent verifier](HOST-ATTESTATION.md) setup. Build the guard, daemon, scripts and coding target from this revision. Keep the pinned image, host, subject and `demo-locked` v1 binding. CI is available to the bound human and administrators. General launches using that profile still require review.
2. Configure the isolated guest’s existing service at `10.10.10.10:8080`. Install [ci_status.py](../poc/ssh-diagnostic/ci_status.py) alongside its trusted handler and in the launcher (the normal configuration step installs the launcher copy). Dispatch `GET /ci/status` to `ci_status.serve(self)` before the existing taskboard handler. Leave the original taskboard credential check in place. Use a dedicated service account without access to Docker. Keep the listener private to the guest.
3. Place a root-owned, service-readable `/etc/agentgate/ci-status.json` outside all workload mounts. Set `image` to the exact repository digest in the live binding and `url` to the fixed private IPv4 CI origin plus `/ci/OWNER/REPO/commit/40_LOWERCASE_HEX`. Prefer HTTPS. Plain HTTP needs explicit `allow_private_http: true` on a trusted private network and cannot authenticate the CI response. The adapter refuses redirects, proxies, URL credentials, other endpoints and oversized bodies.
4. Add `ci_commit_sha256` to the control plane’s live demo binding. Use the lowercase SHA-256 of the exact 40 ASCII commit characters without a newline. Restart the service. Verify `ci_check` on the assistant API under the authorized account. A different URL, repository, commit, image, source IP or launch ID fails closed. Removing the field disables the shortcut.
5. The launcher opens a root-owned locked file in the guest for at most 30 seconds, after attaching the guard. The relay checks it before and after the upstream read. The agent gets only a commit fingerprint, a state, the job and pending counts and flags for completeness and staleness. The HTTP request carries no upstream credential. No ticket content, repository name, job name or CI URL is in the projected result. A ticket reader needs separate authorization.

### Install the optional One-Shot report

Use a separate `oneshot-locked` v1 access profile created from [the report policy](../internal/control/oneshot-policy.json). Review its digest separately. It adds only `process.job_eventfd` to the demo rules. An administrator can preapprove this exact version for the server-built report. An ordinary launch with either locked profile still requires a second approver. Keep `demo-locked` unchanged.

Install `runtime_anonymous.bpf.o` beside `fs_access.bpf.o`. The diagnostic attaches four extra LSM hooks only for policies requesting local event counters. Each use needs a live grant from a native eventfd2 allocation in the same domain and policy generation, with the same file cookie. Receiving anonymous descriptors is denied. File enforcement delegates these checks only after the guard verifies the attached hooks, shared map identities and single audit reader. The report shows the first observed event counter write. The receipt also records the guard object digest and counts. Boot verification is separate from these host observations.

1. Start with the CI shortcut and an approved model gateway. Use a separate private image derived from the same revision of `coding-target`. Include [the restricted transport](../ssh/report-fetch.mjs) at `/usr/local/share/agentgate/report-fetch.mjs`, a real Node 24 executable at `/usr/local/bin/node`, and the reviewed Pi distribution including its dependencies under `/usr/local/lib/oneshot/pi`. Verify that its bundled entry point is `dist/bundle/cli.js`. The report adapter targets Pi 1.8.0. Pin the source distribution, record supplier licenses and verify the local repository digest. The Community source does not distribute this operator-supplied runtime. Exclude prompts, credentials, extensions, role directories and session state.
2. Test the exact [agent invocation](../ssh/demo_agent.py) with a local synthetic response before enabling inference. Keep the existing UID, mounts, resource limits, network restrictions and prohibition on anonymous executable memory. Node runs with `--jitless` and `UV_USE_IO_URING=0`. Output from the model must match the CI facts. The adapter uses the built-in HTTP module for one request to the private relay. It drops every caller-supplied header. The launch uses a fresh temporary home and no session. Only projected results are intentionally written to the persistent demo results file. Clear residual workspace state after interrupted jobs.
3. Install [oneshot.py](../poc/ssh-diagnostic/oneshot.py) alongside [ci_status.py](../poc/ssh-diagnostic/ci_status.py) in the guest service. Use a single server process. Route only `GET /oneshot/status` and `POST /oneshot/<32 lowercase hex launch ID>/v1/chat/completions` to `oneshot.serve(self)`. Keep existing routes and their checks intact. Disable request logging. The service needs only its private listener, the approved CI API and the control HTTPS origin.
4. Generate a fresh random 32-byte key for this relay. Keep it separate from all workload, host identity and verifier keys. Load a private `oneshot.json` via systemd `LoadCredential` on the guest service, or supply a path restricted to that service. Include the CI configuration fields, using the **report** image for `image`. Add `control` (the fixed private HTTPS IPv4 origin), `ca_file` (the pinned CA used by the host daemon) and `relay_key` (64 lowercase hex digits). Verify the server certificate including the IP address. Never mount this file into the target.
5. In the private live binding add `oneshot_image` and `oneshot_relay_key` with the same report digest and key. Keep the original `image`, commit fingerprint, subject, target and host key. Restart Community and check `oneshot_report` in the authorized session. An operator can disable it by removing both fields and restarting. Disable the guest routes and withdraw the relay credential when retiring the integration.
6. Confirm each launch makes a single request. The guest checks its locked launch window, target IP, image, commit and deadline. It retains one projected response in memory and accepts only a matching task. It signs the launch ID, commit fingerprint and CI facts for the dedicated `POST /api/v1/oneshot/report` endpoint. Control checks the request, signed dispatch evidence and exact live specification. It consumes the single inference opportunity in the launch history and audit transaction **before** calling the model. A replay, expired or stopped launch, stale binding or unsigned request gets no answer. The model sees neither the fingerprint nor the launch ID.

### Simulate a policy in memory

Type **`/demo`** or choose **Simulate a demo** when no live host is configured. The release notes sample turns three changes into a downloadable `release-notes.txt`. Expand each check to see the simulated action, decision, reason and matched rule. The two workspace checks must both allow access before the agent can draft the file.

An access profile such as `build-agent` defines the rules. A workload defines what runs. The live demo always uses its own host and profile. To try a specific version of a different profile in memory, type `/demo build-agent 1`.

Anyone with profile read access can try this in memory. The demo uses the policy evaluator and sample paths. It never opens those paths, probes the network, submits a launch or changes a profile. If no profile is selected, it prefers `build-agent`, then a sole saved profile, then the built-in example.

The `/demo` shortcut sends only the fixed sample changes and writing instructions to the configured model. If generation is unavailable, the card labels the locally formatted sample. The audit event `profile.demo.evaluated` records the outcome and policy digest without the prompt or generated text. API clients can check `result.state` for `completed` or `blocked` and `result.source` for `model` or `local`. The top-level `engine` describes how the request was routed.

## Try a task

| Say | What to expect |
| --- | --- |
| Can build-agent read /etc/shadow? | The saved version, decision, matched rule and reason from the policy evaluator. |
| Block HTTP on build-agent and compare TCP to 1.1.1.1 port 80 | A dry run with the saved and proposed decisions, the exact rule changes and the request to create a version. |
| Copy build-agent to build-restricted and disable HTTP | A new profile proposal. The original stays unchanged. New profiles require launch approval. |
| Deploy repo-fixer with build-agent rules on build-host | A pinned launch plan if you have launch rights and the inputs exist. Supply a template, an earlier launch or an explicit image digest and command. |
| Deploy repo-fixer with build-agent rules and disable HTTP for this run | A one-time inline policy. It requires approval and leaves the base profile unchanged. |
| Show my active launches | The signed-in person's launches with their current states. |
| Show the five most recent audit events | A bounded snapshot, newest first. |

Examples use illustrative resource names. The assistant handles one action per turn. A single action can include multiple ordered rule edits, an evaluation or launch-specific rules. If the assistant needs more information, include the missing details in a follow-up. The model can misunderstand a request. Check the resource, version, command, arguments, mounts, secret references and effect before confirming. Use the **Exact request** and **Full preview** disclosures for the complete records.

**Type `apply` or `cancel`** to act on the current proposal. The browser handles these words locally. A new question discards an outstanding proposal. Reviews expire after ten minutes. A version conflict needs a fresh preview. An interrupted submission can be retried using the same idempotency key. A committed launch may be waiting for approval or host pickup. Check its state and evidence before treating it as running or complete.

**Open form** (or type `open`) continues actions that need a file, a secret, an explicit attestation, an administrator decision or structured input. These flows reuse the workspace's forms. Use them for enrollment, host key verification, imports, account and token changes, sealing secrets, full contract drafts, linked identity administration and launch or policy decisions. Contract drafts remain subject to [qualification limits](QUALIFICATION.md). The SSO planner prepares a configuration for the signed deployment process.

## Who can do what

Sign in with the existing local or OIDC account. The assistant uses that identity and its current roles.

* Editors can create, compare, simulate, revise and restore access profiles. Viewers can inspect and test saved profiles.
* Launchers can plan and submit jobs. The backend resolves the target, pins the policy and checks the normal approval rules. An approver cannot approve their own or a linked person's launch.
* Administrators manage targets and access. The assistant does not install host software, issue shell commands on the control server, grant itself roles or change signed configuration.
* A usable deployment needs an enrolled active target running the host agent, the required capabilities, a digest-pinned image and a valid v2 policy. The host can still refuse a plan if it cannot enforce it. See [provisioning](PROVISIONING.md).

## Connect a model

Configure the environment of the **Community server** process and restart it. Keep these settings out of browser builds. The default installation and the disposable policy lab support local shortcuts without contacting a model.

| Variable | Meaning |
| --- | --- |
| `AGENTGATE_AI_BASE_URL` | Operator-approved OpenAI-compatible base URL such as `https://models.example.org/v1`. The server appends `/chat/completions`. |
| `AGENTGATE_AI_MODEL` | Model identifier accepted by the gateway. Set it together with the base URL. |
| `AGENTGATE_AI_KEY_FILE` | Optional private regular file containing only the gateway bearer key, readable by the service, mode 0600 or 0400. Use a dedicated model-scoped key. |
| `AGENTGATE_AI_WORKLOADS_FILE` | Optional JSON object mapping up to 64 names to complete, validated [launch specs](PROVISIONING.md#launch-spec-agentgatelaunchv1). Each key must match the spec's name. Templates use stored, versioned access profiles. |
| `AGENTGATE_AI_ALLOW_PRIVATE_HTTP` | Set to `1` only for an isolated private IP gateway when transport encryption is unavailable. HTTP exposes the model key and prompt to the network. Prefer HTTPS. Loopback IPs accept HTTP for development. |

The gateway must accept non-streaming chat completions with system and user messages, temperature 0 and a 2048-token output budget. AgentGate parses one JSON intent, validates it, and may retry once within a 50-second budget. Redirects are disabled. There are three concurrent inference slots and a per-person limit of 20 messages per minute. **AI connected** indicates configured credentials and endpoint settings. Verify actual inference after a configuration change with a read-only question and check for `engine: model` in the API response.

To create a template, start from a reviewed launch specification. The structure below uses an illustrative digest. Use the actual digest and program from your registry.

```json
{
  "repo-fixer": {
    "version": "agentgate.launch.v1",
    "name": "repo-fixer",
    "target": "build-host",
    "mode": "oneshot",
    "lifetime_seconds": 600,
    "agent": {
      "image": "registry.example.org/team/worker@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "command": ["agent", "--check"],
      "env": {},
      "workdir": "/var/lib/agentgate/workspace"
    },
    "access": {"profile": "build-agent", "version": 1},
    "mounts": [],
    "secrets": [],
    "approval": "required"
  }
}
```

An explicitly named profile resolves to its latest version unless a version is specified. A template used without an override keeps its pinned version. If no template matches, the service can reuse your most recent launch with the exact same name. It shows the source launch ID in the proposal. An explicit previous launch ID also works. Never put credentials in commands, plain environment variables, templates or chat.

## Local commands and privacy

`/help`, `/profiles`, `/profile NAME`, `/versions NAME`, `/targets`, `/workloads`, `/launches`, `/audit`, `/test NAME read /etc/shadow`, `/test NAME tcp 1.1.1.1 443`, `/grant NAME deny-web http` and `/deploy WORKLOAD PROFILE [TARGET]` run without inference. This works even during gateway downtime.

For messages that need model routing, AgentGate sends the current message, up to six preceding natural-language prompts, page or resource context, roles, allowed action descriptions, profile names and version numbers, target names and states, preset names and template names to the configured gateway. The browser keeps the last 24 turns in memory. New chat, sign-out and reload clear the conversation. AgentGate does not persist a chat transcript. Gateway retention is governed by the gateway operator. Common credential patterns are rejected as a precaution. Avoid entering sensitive material. The model never receives session cookies, AgentGate bearer credentials, tool responses, audit rows, launch logs or stored specifications automatically. Standard evaluation, planning, denial and mutation audit records still apply.

## Other agents

Use a separate short-lived **API token** carrying only the roles needed for that client. It acts as its holder, subject to the holder's current permissions. Do not share a browser cookie. Signed host and evidence identities have separate protocols.

1. Call `GET /api/v1/assistant` with the bearer token. The response lists available tools and whether a model is configured.
2. Call `POST /api/v1/assistant` with the same token, `Content-Type: application/json` and a body such as `{"message":"Deploy repo-fixer with build-agent rules on build-host"}`. Optional `history` contains up to six recent user prompts. Optional `focus` is a workspace path like `profiles/build-agent`.
3. Inspect `kind`. A `result` is live data. An `answer` is guidance. An `input` needs clarification, `blocked` explains a prerequisite and `secure` needs the protected UI. A `review` contains a proposed `request` and may include a dry-run `result`. No proposal has been submitted.
4. Independently check the resource, expected method, allowed relative path and exact body against your client's authorization policy. Require explicit operator approval for side effects. Submit the reviewed request to the **same origin** under `/api/v1/` using the returned `method`, `path`, JSON `body`, and a fresh stable `Idempotency-Key`. When `match` is present, send `If-Match: "revision-N"` using that number. Retry only an identical submission with the same key. A second chat message cannot commit a request.

The ordinary API rechecks authorization, version, identity, launch and approval constraints. Token clients cannot use the assistant to access browser-only endpoints. See the server's `/api/v1/openapi.json` for the resource contracts.
