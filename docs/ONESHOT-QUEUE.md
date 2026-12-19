# One-Shot queue integration for review

The [guarded CI report](ASSISTANT.md#run-a-one-shot-ci-report) runs a private copy of the Pi runtime through AgentGate. Today it starts from an authorized browser. **This proposal adds a dispatcher route.** None of the service scopes or dispatcher endpoints below are enabled by the browser integration.

## Smallest useful rollout

Let a queue owner designate one report template for AgentGate. Keep the same input, output and evidence limits as the browser report. Continue serving ordinary reviews, builds and other work through their existing paths. Keep a record of which executor owns every queue item.

| Decision | Owner | Constraint |
| --- | --- | --- |
| Which jobs may opt in? | Queue operator | Only an authenticated, allowlisted producer requesting the specific report template and role. A free-text tag or a user-supplied requester field conveys no authority. |
| What runs? | Customer's local AgentGate | Resolve the reviewed image, commit, command, approved policy, verifier and host key from local configuration. Check them again at delivery. |
| Who may submit? | Administrator | A dedicated signing identity bound to this one target, with a new service-only permission for this template. No human token, approval role or general launch permission. |
| Where does output go? | Dispatcher | Publish a bounded status and evidence reference to the original job. No raw logs, model transcript, comments, repository writes or tickets. |

Use a separate executor choice in the validated intake schema. Persist the choice before acknowledgment. Dispatch the AgentGate job before starting a local worker. Never execute both paths for one job. On an explicit AgentGate request, reject unknown fields, arbitrary prompts, repository or branch overrides, paths, tools, credentials, model settings and custom deadlines. Do this before acquiring a worker slot. An unrecognized executor must produce a visible refusal.

## Proposed local API

Reuse the signed machine request proof and fresh nonce mechanism. The new permission is `oneshot:report`. Restrict it to the deployment-managed service kind, a single registered key and node, and only the three operations below. Pin the service's public key independently of host, verifier and relay keys. Recheck revocation and node binding on every operation, including a cached response. The existing browser shortcut remains session-only. The inference relay authenticates projected CI facts and cannot submit work.

| Proposed operation | Request | Result |
| --- | --- | --- |
| `POST /api/v1/queue/reports` | Random opaque request ID and approved template revision, signed with a new proof. Idempotency key must equal the signed request ID. | An opaque launch ID and current state for this caller. A changed revision or body under the same ID is a conflict. |
| `GET /api/v1/queue/reports/{request_id}` | Fresh signed read proof | Only this identity's state, projected outcome and evidence flags for that request. Never return an arbitrary launch by ID. |
| `POST /api/v1/queue/reports/{request_id}/cancel` | Fresh signed cancellation with its own idempotency key | Record the stop request. Wait for confirmation of teardown. |

Keep a unique, durable mapping from issuer and request ID to template revision, job digest and launch ID in the same transaction as launch creation. Retain it through the queue's retry horizon. Sign the specific route, method, body, audience and epoch. Keep raw task data and the original queue identifier in the customer's dispatcher. A signed request ID must be stable across retries and must never be derived solely from the commit, since the same commit may need another check later.

## Failures and recovery

- **Lost response or worker restart** — query by the original ID first. Reuse that ID and body with a fresh proof when retrying. Do not allocate a new ID for an ambiguous submission. Reconcile outstanding records after a restore before resuming intake.
- **Busy, offline or changed target** — hold with a bounded retry or refuse. Preserve capacity limits, approval requirements and the selected executor. A failed boot check withholds the job.
- **Cancellation or lease expiry** — stop using the recorded mapping. Keep the job in a stopping or unknown state until the host confirms teardown or an operator resolves the missing evidence. Alert on a missing receipt.
- **Completed report** — require a matching dispatch attestation, a successful receipt, matching spec and policy, complete loss-free evidence, expected host decisions and confirmed cleanup. Use a structured, allowlisted outcome tied to this launch. Never parse agent stdout as authorization or publish it as evidence. A completed report can still indicate failing CI.
- **Disable** — stop new intake for this executor, reconcile or stop its running jobs, then revoke its service identity. Keep the audit history. A previously selected job cannot silently switch to the old executor.

## Acceptance before enabling the route

Use an isolated queue, synthetic CI fixtures and a test gateway first. Check duplicate delivery, two concurrent claims, service revocation, a stale template, a lost reply just after commit, cancellation during inference and a missing receipt. Demonstrate that existing job kinds take their original path. Then opt in one read-only report during an idle window. Require one queue record, one guarded launch, at most one model request, one projected result and a complete receipt. Measure queue delay separately from agent execution time.

A build or PR review needs its own design for immutable source snapshots, tool access, resource and time limits, short-lived repository permissions, and a separate approval before publication. Keep those capabilities outside the report identity.
