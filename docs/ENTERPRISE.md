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

## A pilot with a decision at the end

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
