// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

func assistantResult(title, link string, data any) assistantReply {
	return assistantReply{Kind: "result", Title: title, Link: link, Result: data}
}
func assistantAsk(text, link string) (assistantReply, error) {
	return assistantReply{Kind: "input", Title: "One more detail", Message: text, Link: link}, nil
}
func assistantReview(title, link, method, path string, body, data any) assistantReply {
	return assistantReply{Kind: "review", Title: title, Link: link, Result: data, Request: &assistantRequest{Method: method, Path: path, Body: body}}
}
func assistantSecure(title, link string, data any) (assistantReply, error) {
	return assistantReply{Kind: "secure", Title: title, Link: link, Result: data, Message: "Continue in the protected form. Credentials, verification and final decisions stay outside the model."}, nil
}

// The model may select a known read. It cannot select its URL, headers,
// transport, authentication, response format, or any streaming endpoint.
func (s *Server) assistantRead(w http.ResponseWriter, r *http.Request, c call, i assistantIntent, path, title, link string) (assistantReply, error) {
	q := r.Clone(r.Context())
	q.Method, q.Body, q.Header = "GET", nil, make(http.Header)
	q.URL.Path = "/api/v1/" + path
	q.URL.RawPath = ""
	if apiArea(q.URL.Path) != assistantTools[i.Tool].area {
		return assistantReply{}, fail(403, "assistant_area", "Invalid action area.")
	}
	f := url.Values{}
	for k, v := range i.Filter {
		if !slices.Contains([]string{"state", "target", "name", "requester", "mine", "actor", "action", "resource", "version", "result", "limit", "before", "agent", "verifier", "cursor", "run", "after"}, k) || len(v) > 512 {
			return assistantAsk("Use a supported filter such as state or limit.", link)
		}
		f.Set(k, v)
	}
	if i.Tool == "target_secrets" && i.Profile != "" {
		f.Set("profile", i.Profile)
	}
	q.URL.RawQuery = f.Encode()
	var v any
	var err error
	if i.Tool == "audit" {
		parsed, e := ParseFilter(f)
		if e != nil {
			return assistantReply{}, e
		}
		v, err = s.Store.auditPage(parsed, true)
	} else if provisioningAreas[apiArea(q.URL.Path)] {
		v, err = s.provisioningRead(w, q, c.Actor, apiTail(q.URL.Path))
	} else {
		v, _, err = s.read(w, q, c.Actor)
	}
	return assistantResult(title, link, v), err
}

func (s *Server) assistantPlan(w http.ResponseWriter, r *http.Request, c call, in AssistantInput, i assistantIntent) (assistantReply, error) {
	t, ok := assistantTools[i.Tool]
	if !ok {
		return assistantReply{}, fail(422, "assistant_tool", "That action is unavailable. Try /help.")
	}
	if !assistantAllowed(c, t) {
		if i.Tool == "launch" {
			return assistantReply{Kind: "blocked", Title: "Launcher access required", Message: "Only a launcher or administrator can plan and submit a deployment. You can still inspect the profile and test its rules. A deployment also needs a registered workload or pinned image and command, and an active target.", Link: "profiles"}, nil
		}
		return assistantReply{}, fail(403, "assistant_scope", "Your current role or token does not allow this action.")
	}
	if area, id, ok := strings.Cut(in.Focus, "/"); ok {
		id, _, _ = strings.Cut(id, "/")
		switch area {
		case "profiles":
			if i.Profile == "" && !slices.Contains([]string{"create_profile", "demo", "launch_options"}, i.Tool) && t.area == "profiles" {
				i.Profile = id
			}
		case "targets":
			if i.Target == "" && t.area == "targets" {
				i.Target = id
			}
		case "runs", "launches", "policies":
			if i.ID == "" && t.area == area && i.Tool != "launch" {
				i.ID = id
			}
		}
	}
	for _, ref := range []string{i.ID, i.Target, i.Profile, i.Workload} {
		if ref != "" && !assistantRef.MatchString(ref) {
			return assistantAsk("Use an exact name or record ID.", "")
		}
	}
	if i.Version < 0 || i.From < 0 || len(i.Edits) > maxProfileEdits {
		return assistantAsk("Use positive version numbers and at most 16 rule edits.", "profiles")
	}
	// The preview is a separate operation from any later commit. Never cache a
	// chat transcript, or let its idempotency key alias an eventual mutation.
	op := c.Operation
	op.Idempotency = ""
	reason := "Assistant review of " + strings.ReplaceAll(i.Tool, "_", " ")
	read := func(path, title, link string) (assistantReply, error) {
		return s.assistantRead(w, r, c, i, path, title, link)
	}
	review := func(title, link, method, path string, body any) (assistantReply, error) {
		return assistantReview(title, link, method, path, body, nil), nil
	}
	switch i.Tool {
	case "demo":
		return s.runDemo(r, c, in, i)
	case "launch_options":
		return s.demoOffer(c, in, i, assistantReply{})
	case "ask":
		return assistantAsk(i.Text, "")
	case "answer":
		return assistantReply{Kind: "answer", Title: "AgentGate guide", Message: i.Text}, nil
	case "overview":
		return read("overview", "Workspace overview", "overview")
	case "profiles":
		return read("profiles", "Access profiles", "profiles")
	case "presets":
		return read("access-presets", "Profile presets", "profiles")
	case "versions":
		if i.Profile == "" {
			return assistantAsk("Which access profile should I look up?", "profiles")
		}
		return read("profiles/"+i.Profile+"/versions", "Version history · "+i.Profile, "profiles/"+i.Profile)
	case "profile", "export_profile", "compare", "evaluate", "edit_profile", "create_profile", "restore_profile", "require_approval", "auto_approval":
		return s.assistantProfile(op, i, reason)
	case "targets":
		return read("targets", "Execution targets", "targets")
	case "target", "target_secrets", "rename_target", "retire_target", "mount_roots", "enroll", "approve_key":
		if i.Target == "" {
			return assistantAsk("Which target should I use?", "targets")
		}
		host, err := s.Store.TargetDetail(i.Target)
		if err != nil {
			return assistantReply{}, err
		}
		link := "targets/" + host.ID
		switch i.Tool {
		case "target":
			return assistantResult("Target · "+host.Name, link, host), nil
		case "target_secrets":
			return read(link+"/secrets", "Available secret references · "+host.Name, link)
		case "rename_target":
			if i.Name == "" {
				return assistantAsk("What is the new target name?", link)
			}
			return review("Rename "+host.Name+" to "+i.Name, link, "PATCH", link, TargetInput{Name: i.Name, Reason: reason})
		case "retire_target":
			return review("Retire "+host.Name, link, "DELETE", link, TargetRetireInput{Reason: reason})
		case "mount_roots":
			if i.Values == nil {
				return assistantAsk("Which folders should remain available?", link)
			}
			return review("Replace all mount roots on "+host.Name, link, "POST", link+"/mount-roots", TargetMountRootsInput{MountRoots: i.Values, Reason: reason})
		default:
			return assistantSecure("Verify target · "+host.Name, link, host)
		}
	case "launch":
		return s.assistantLaunch(op, in, i)
	case "workloads":
		return s.demoOffer(c, in, i, assistantResult("Deployment templates", "launches", nil))
	case "launches":
		return read("launches", "Launches", "launches")
	case "summary":
		return read("launches/summary", "Launch activity", "launches")
	case "launch_detail", "logs", "events", "stop", "approve", "reject":
		if i.ID == "" {
			return assistantAsk("Which launch ID should I use?", "launches")
		}
		link := "launches/" + i.ID
		switch i.Tool {
		case "logs", "events":
			return read(link+"/"+i.Tool, "Launch "+i.Tool, link)
		case "stop", "approve", "reject":
			l, err := s.Store.LaunchDetail(i.ID)
			if err != nil {
				return assistantReply{}, err
			}
			if i.Tool == "stop" {
				return assistantReview("Stop "+l.Name, link, "POST", link+"/stop", DecisionInput{Reason: reason}, l), nil
			}
			if l.State != StateApprovalPending || l.RequestedBy == c.Actor.Subject {
				return assistantReply{Kind: "blocked", Title: "Decision unavailable", Message: "Only a different approver may decide a launch waiting for approval.", Link: link}, nil
			}
			return assistantSecure("Review "+l.Name+" before deciding", link, l)
		default:
			return read(link, "Launch details", link)
		}
	case "secrets":
		return read("secrets", "Sealed secrets", "secrets")
	case "tokens":
		return read("api-tokens", "API tokens", "tokens")
	case "identities":
		return read("identity-links", "Linked accounts", "identities")
	case "sso":
		return read("identity-settings", "Sign-in settings", "identities")
	case "users":
		return read("users", "Local accounts", "users")
	case "preview_target":
		if i.ID == "" {
			return assistantAsk("Which full policy version ID should I preview?", "policies")
		}
		return assistantSecure("Verify a signed target report", "policies", map[string]any{"id": i.ID})
	case "import_profile":
		if i.Profile == "" {
			return assistantSecure("Import an access profile", "profiles", map[string]any{"name": i.Name})
		}
		p, v, e := s.assistantVersion(i.Profile, 0)
		if e != nil {
			return assistantReply{}, e
		}
		return assistantSecure("Upload a new version of "+p.Name, "profiles/"+p.ID, map[string]any{"profile": p, "version": v})
	case "add_target", "seal_secret", "issue_token", "manage_user", "plan_sso", "build_policy", "policy_form":
		link := map[string]string{"add_target": "targets", "seal_secret": "secrets", "issue_token": "tokens", "manage_user": "users", "plan_sso": "identities", "build_policy": "policy-builder", "policy_form": "policies"}[i.Tool]
		if i.Tool == "build_policy" && !s.Store.CustomerPolicy {
			return assistantAsk("The full policy builder is disabled. I can draft an access profile instead.", "profiles")
		}
		if i.Tool == "seal_secret" && i.Target != "" {
			host, e := s.Store.TargetDetail(i.Target)
			if e != nil {
				return assistantReply{}, e
			}
			i.Target = host.ID
		}
		title := map[string]string{"add_target": "Register an execution target", "seal_secret": "Seal a secret", "issue_token": "Create a scoped API token", "manage_user": "Manage a local account", "plan_sso": "Draft an SSO configuration", "build_policy": "Draft a full policy", "policy_form": "Draft a policy"}[i.Tool]
		return assistantSecure(title, link, map[string]any{"name": i.Name, "id": i.ID, "values": i.Values, "state": i.State, "target": i.Target, "edits": i.Edits, "baseline": i.Text})
	case "delete_secret", "revoke_token":
		link := "secrets"
		if i.Tool == "revoke_token" {
			link = "tokens"
		}
		if i.ID == "" {
			return assistantAsk("What is the exact record ID?", link)
		}
		return review(strings.ReplaceAll(i.Tool, "_", " ")+" · "+i.ID, link, "DELETE", t.area+"/"+i.ID, ReasonInput{Reason: reason})
	case "link":
		if len(i.Values) < 2 {
			return assistantAsk("Which two or more exact subjects represent the same person?", "identities")
		}
		return review("Link accounts as one person", "identities", "POST", "identity-links", IdentityLinkInput{Subjects: i.Values, Reason: reason})
	case "unlink":
		if i.Subject == "" {
			return assistantAsk("Which exact subject should I unlink?", "identities")
		}
		return review("Unlink "+i.Subject, "identities", "DELETE", "identity-links", IdentityUnlinkInput{Subject: i.Subject, Reason: reason})
	case "policies":
		return read("policies", "Policies", "policies")
	case "policy_versions", "document":
		if i.ID == "" {
			return assistantAsk("What is the policy or version ID?", "policies")
		}
		if i.Tool == "document" {
			return read("policy-documents/"+i.ID, "Immutable policy document", "policies")
		}
		return read("policies/"+i.ID+"/versions", "Policy versions", "policies/"+i.ID)
	case "submit_policy", "transition_policy":
		if i.ID == "" {
			return assistantAsk("What is the policy version ID?", "policies")
		}
		v, e := versionFrom(s.Store.DB, i.ID)
		if e != nil {
			return assistantReply{}, e
		}
		if i.Tool == "submit_policy" {
			i.State = "proposed"
		} else if !slices.Contains([]string{"approved", "published", "retired"}, i.State) {
			return assistantAsk("Should this version be approved, published or retired?", "policies")
		}
		reply := assistantReview("Set policy version "+i.ID+" to "+i.State, "policies/"+v.PolicyID, "POST", "versions/"+v.ID+"/transition", Decision{Reason: reason, State: i.State}, v)
		reply.Request.Match = v.Revision
		return reply, nil
	case "requests":
		return read("requests", "Policy requests", "requests")
	case "decide_request":
		if i.ID == "" || !slices.Contains([]string{"approved", "rejected"}, i.State) {
			return assistantAsk("Which request should be approved or rejected?", "requests")
		}
		req, e := scanRequest(s.Store.DB.QueryRow("SELECT * FROM requests WHERE id=?", i.ID))
		if e != nil {
			return assistantReply{}, e
		}
		if i.Subject != "" && i.Subject != req.RequestedVersion {
			return assistantAsk("You can only decide the exact requested version.", "requests")
		}
		return assistantSecure("Review request "+i.ID, "requests", map[string]any{"request": req, "state": i.State})
	case "runs":
		return read("runs", "Recorded runs", "runs")
	case "run", "verify_run":
		if i.ID == "" {
			return assistantAsk("Which run ID should I inspect?", "runs")
		}
		link := "runs/" + i.ID
		if i.Tool == "verify_run" {
			return read(link+"/verification", "Evidence verification", link)
		}
		return read(link, "Run details", link)
	case "audit":
		return read("audit", "Recent audit activity", "audit")
	case "export_audit":
		return assistantSecure("Export the audit trail", "audit", nil)
	}
	return assistantReply{}, fail(422, "assistant_tool", "That action is unavailable.")
}
