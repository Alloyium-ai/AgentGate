# Enterprise adoption and identity

## What to sell

Keep local sign-in, one OIDC provider, role mapping, version history, two-person review, secret sealing and audit export in Community. A platform team can evaluate one deployment with its own identity provider. The commercial opportunity starts when security has to answer the same questions across many teams and targets.

**Suggested first buyer** — the head of platform engineering running coding agents on company infrastructure. Security needs to see who allowed access, what changed, how long it lasted and what evidence is missing. Developers need an approved profile they can reuse without filing a ticket for every run.

| Offer | Buyer outcome | Availability |
| --- | --- | --- |
| Community | Operate a self-hosted control plane, manage target access, compare immutable versions and inspect decisions. | In this source preview, subject to the [qualification limits](QUALIFICATION.md). |
| Assisted pilot | Configure a customer's IdP, agree on two workload profiles, rehearse revocation and deliver an evidence review with the security owner. | Proposed service. Start in an isolated lab. |
| Business | Delegate ownership by team, route reviews to the right approvers and roll out a shared policy across deployments with a drift report. | Proposed product work. |
| Enterprise | Enforce organization-wide sign-in policy with monitored emergency access. Automate deprovisioning through SCIM, revoke sessions and tokens within a measured deadline, and stream signed evidence to customer-controlled retention and SIEM systems. | Proposed product work. Requires tenant isolation, delivery guarantees, recovery tests and support commitments. |

**Pricing hypothesis** — charge a fixed pilot fee, credit it against an annual organization subscription, and price additional capacity in bands of active managed targets. Count a unique target once in a month when it accepts its first authorized job. Exclude enrollment attempts, denied requests and idle targets. Agree on how to count replacement hosts before quoting an autoscaling fleet. Include reviewers and auditors without extra seats. Validate the metric with design partners before building billing.

## What the subscription would add

Community already manages multiple targets in one installation. A customer can use its APIs commercially and build their own automation. Keep the local enforcement, stop, inspection and export paths usable without a subscription. The proposed paid software would coordinate separately administered teams and installations under rules the customer owns. Ship it as a separate service that can run entirely in the customer's network.

| Job for the customer | Available in Community | Proposed subscription deliverable |
| --- | --- | --- |
| Give a team control of its own agents | Assign roles, version profiles and review individual changes | Scope administrators and reviewers to teams. Apply mandatory organization rules above team profiles. Show the effective permissions and the owner of each rule before a change. |
| Withdraw a permission across the company | Change a profile and inspect or stop individual launches | Find every affected version and live job across installations. Stage a signed change, track local acceptance and show which jobs still have the previous permission. Assign exceptions to an owner and expire them automatically. |
| Demonstrate compliance over a quarter | Inspect launch records, host receipts, boot checks and audit exports | Reconcile the launch inventory against required approvals, policy versions and receipts. Route gaps to owners, schedule evidence delivery to customer storage and track delivery failures. Keep independent boot checks separate from host observations. |
| Keep agents running after an upgrade | Build from source, run the diagnostic checks and investigate failures | Maintain tested combinations of agent, image, kernel and policy. Supply signed compatibility reports, an upgrade procedure, a rollback bundle and a contracted response time for regressions. |

### First paid workflow to validate

Ask a security lead to prohibit **writable host folders for review agents** across two installations. Work with one connected site and one disconnected site. Include one running job on an older policy and one approved exception with an expiry.

1. Preview the affected profiles, queued launches and running jobs. Obtain the customer's required approvals. Block a team override of the organization rule on all managed submission paths, including API and chat.
2. Each site verifies and accepts the authorized change locally. Recheck queued jobs before dispatch. Stop or drain older jobs according to the approved plan. Keep outstanding jobs visible until a matching receipt confirms cleanup.
3. Show disconnected sites as unconfirmed. Reconcile after reconnection, remove the exception on expiry and report any incomplete evidence. A policy version change alone cannot withdraw a permission from a running process.
4. Export the complete list of sites, checks, exceptions and unresolved issues with links to local evidence. Compare the administrator time and time to confirmed withdrawal against the existing manual procedure.

Test that workflow with a design partner before expanding to billing, identity automation or a hosted console. The subscription should fund continuous testing and maintenance of the supported versions. One practical test is whether a Node agent still completes its guarded task after an upgrade while denied resources stay blocked. Record the exact image, relevant kernel checks, observed decisions, event loss and cleanup.

## What a hosted product could manage

Start with an installation the customer operates in their own network. Offer setup, tested upgrades, incident support and evidence reviews. A customer with several installations may then want a hosted console to find out which sites are out of date, where policy differs and which runs need investigation. Test demand for that service with a manual report before building it. A customer who prohibits outbound traffic should be able to buy the same support and use an offline release bundle.

**Keep launch authority local.** The current Community service stores launch arguments, identities, policy documents and job logs. Hosting that database would expose sensitive material even if every worker stayed on customer hardware. The following split is a design proposal. Community has no multitenant cloud service or automatic cross-site reporting.

| Function | Customer network | Optional hosted service |
| --- | --- | --- |
| Installation | Verify a release, pin keys, approve the change and roll back locally | Publish signed releases and compatibility advisories |
| Policy | Resolve local identities and resources, evaluate rules and approve each rollout | Distribute proposed templates and compare customer-assigned version labels |
| Execution | Own queue, checkout, prompt, inference routing, credentials, host enrollment, verifier and stop controls | No job submission path or signing keys for customer launches |
| Investigation | Store raw events, agent output and receipts. Open records in the local UI under local authentication | Show opt-in counts of missing receipts, enforcement mismatches and expired checks by site alias |

Make the first connector outbound-only. Let the customer inspect exactly what it will send. Start with a random site alias, software version, reporting period and aggregate counts. Treat even those counts as sensitive. Omit hostnames, identities, repository and ticket references, paths, prompts, IPs, hashes of sensitive values and free text. Scope each connector to one tenant, bound retention, test deletion and isolate support access. No connection means the hosted view is **stale**. The last locally approved policy and its expiry rules continue to apply. Require independent customer approval of changes even if a vendor account is compromised.

### Test the offer with a disposable coding agent

Use one recurring workflow, for example a read-only CI report. Let the team choose its own model endpoint. Verify the actual destination and data sent, including any model provider's logging. Ask the security lead to trace a run from the approved profile to host decisions, the independent boot check and teardown. Explain which evidence is missing. A job that only forwards work elsewhere cannot establish confinement of that remote worker.

Measure runs per month, hands-on minutes saved per run, hours spent maintaining the installation, and incident or audit preparation time. Compare time saved at the customer's loaded labor rate with annual fees and operating cost. Count active work separately from waiting on a queue. Treat avoided breaches as an unpriced benefit. If the time saving is too small, test a workflow with more manual reviews before expanding the installation.

## A pilot with a decision at the end

Open the [pilot worksheet](../tools/pilot-value.html) from a local checkout in a browser. Replace the example with measurements from the pilot. Compare the first-year break-even fee, the value after rollout and lower adoption. The worksheet sends no data and saves no inputs. Printed results contain the figures you enter.

1. Pick one build workflow and one investigation workflow. Record current time to grant access, median review wait, time to revoke, and time to reconstruct one decision.
2. Have a developer request a versioned profile. Have a second person review the diff and a security owner inspect the actor, policy digest, target, lifetime, outcome and any missing evidence. Repeat with an intentionally denied change.
3. Measure the same tasks again, plus the proportion of launches using reviewed versions and the number of unreviewed exceptions. Show missing receipts separately. An approval or a compiled guard does not prove enforcement.
4. Ask the buyer to fund a wider rollout only if they can name the recurring administrative work it saves and agree on acceptance criteria. Keep the pilot in the lab until target-specific kernel and workload checks pass.

## Set up single sign-on in Community

A local administrator can use **Identity & SSO → Plan single sign-on**. The planner runs in the browser. It previews exact group matches and creates a settings fragment. The service reads signed configuration, so applying a draft requires deployment access.

1. Record the current full settings, the revision returned by `init` or the last `config` command, and a tested local administrator login. Keep backups of state and the separate trust directory under appropriate custody.
2. Register the displayed callback URL with the provider. For the supplied Compose example it is `https://localhost:9443/auth/callback`. Configure an authorization-code client with PKCE S256, an exact HTTPS issuer, and HTTPS discovery endpoints. The requested scopes are `openid profile email groups`. Return a stable `sub` and a case-sensitive `groups` array in the ID token. Give accounts only the roles they need.
3. Enter the issuer and the client ID in the planner. Test a mapped group, the union of two groups and an unmapped group. Matching roles combine. A user with no matching roles is denied. Keep local access enabled for the first rollout. The following fragment maps three groups.

```json
{
  "auth_mode": "both",
  "oidc_issuer": "https://id.example.com/realms/engineering",
  "oidc_client_id": "agentgate",
  "group_roles": {
    "build-team": ["launcher"],
    "security-reviewers": ["approver"],
    "security-audit": ["auditor"]
  }
}
```

4. Merge the fragment into a protected copy of the **complete** settings file. Preserve the schema, public URL, listener, session lifetime and trusted proxies. Supply the client secret separately through a private regular file, mode `0600`, readable by the service account. Set `OIDC_CLIENT_SECRET_FILE` to its path in the **service** environment. For Compose, mount the secret read-only outside the source tree and give UID 10001 read access. Keep secrets out of browser fields, arguments, settings JSON and version control.
5. Stop the service so the maintenance command can acquire its state lock. Run it as the same service account with the same state and trust directories. For a source build, substitute the actual current revision for `$REVISION` and retain the returned revision.

```sh
build/community config /protected/settings.json "$REVISION" "Enable engineering single sign-on"
```

   In Compose, the equivalent command after stopping `control` is `docker compose run --rm --no-deps control config /bootstrap/settings.json "$REVISION" "Enable engineering single sign-on"` with the updated complete file mounted at that location. A stale revision fails. Review the current settings before retrying.

6. Restart the service. Confirm local access first. In a separate browser session choose **Continue with single sign-on**. Confirm the displayed roles, denied access for an unmapped user and the sign-in audit events. An OIDC administrator cannot administer local passwords. To roll back, publish the saved complete settings as a **new** revision and restart. Keep a recovery path for provider outages.
7. Link the same person's accounts under **Identity & SSO → Link accounts** using the exact `local:username` and `oidc:sub` subjects. Verify the subject with the provider before linking. A link prevents a person approving their own launch across accounts. It grants no roles. Treat issuer replacement as a migration because the subject prefix does not include the issuer.

The service re-evaluates role mappings against the groups recorded at sign-in. A directory membership change can take until reauthentication to appear. Review session expiry and existing API tokens during offboarding. This preview has no continuous directory synchronization.

The [browser integration test](DEVELOPMENT.md#browser-integration-test) publishes a planner draft and tests allowed and denied OIDC logins with a loopback issuer. Each customer provider still needs its own verification.
