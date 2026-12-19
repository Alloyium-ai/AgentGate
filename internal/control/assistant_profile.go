// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"alloyium.local/kernel-poc/internal/access"
	"alloyium.local/kernel-poc/internal/hostproto"
	"alloyium.local/kernel-poc/internal/pocpolicy"
)

func (s *Server) assistantVersion(name string, n int) (Profile, ProfileVersion, error) {
	p, err := s.Store.ProfileDetail(name)
	if err != nil {
		return p, ProfileVersion{}, err
	}
	if n == 0 {
		n = p.LatestVersion
	}
	v, err := s.Store.ProfileVersionDetail(p.ID, strconv.Itoa(n))
	return p, v, err
}

func (s *Server) assistantProfile(op Operation, i assistantIntent, reason string) (assistantReply, error) {
	var empty assistantReply
	if i.Tool == "create_profile" {
		if !hostproto.NamePattern.MatchString(i.Name) {
			return assistantAsk("What should I name the new profile? Use lowercase letters, numbers or hyphens.", "profiles")
		}
		var d pocpolicy.Document
		var err error
		base := i.Preset
		if i.Profile != "" {
			p, v, e := s.assistantVersion(i.Profile, i.Version)
			if e != nil {
				return empty, e
			}
			base = fmt.Sprintf("%s v%d", p.Name, v.Number)
			d, err = v.document()
		} else {
			if base == "" {
				base = "locked-down"
			}
			d, err = access.NewFromPreset(base)
		}
		if err != nil {
			return assistantAsk("Choose a saved profile or one of these presets: "+strings.Join(access.PresetNames(), ", "), "profiles")
		}
		before := d
		d, messages, notices, err := editProfile(d, i.Edits)
		if err != nil {
			return empty, err
		}
		reply := assistantReview("Create "+i.Name+" from "+base, "profiles", "POST", "profiles", map[string]any{"name": i.Name, "document": d, "reason": reason, "require_approval": true}, map[string]any{"document": d, "changes": PolicyChanges(&before, d), "messages": messages, "notices": notices})
		reply.Message = "New launches will require approval. Review the full starting policy and any rule changes below."
		return reply, nil
	}
	if i.Profile == "" {
		return assistantAsk("Which access profile should I use?", "profiles")
	}
	p, v, err := s.assistantVersion(i.Profile, i.Version)
	if err != nil {
		return empty, err
	}
	link := "profiles/" + p.ID
	n := strconv.Itoa(v.Number)
	title := p.Name + " · v" + n
	switch i.Tool {
	case "profile", "export_profile":
		return assistantResult(title, link, map[string]any{"profile": p, "version": v, "document": v.Document}), nil
	case "require_approval", "auto_approval":
		body := ProfileSettingsInput{RequireApproval: i.Tool == "require_approval", Reason: reason}
		desc := "Require launch approval for " + p.Name
		if !body.RequireApproval {
			if i.Version == 0 {
				return assistantAsk("Which exact version have you reviewed for automatic approval?", link)
			}
			body.Version, body.Digest = v.Number, v.Digest
			desc = "Enable automatic approval for " + title
		}
		return assistantReview(desc, link, "PATCH", link, body, v), nil
	case "compare", "restore_profile":
		from := i.From
		if i.Tool == "restore_profile" {
			if i.Version == 0 || i.Version == p.LatestVersion {
				return assistantAsk("Which earlier version should I restore as a new version?", link)
			}
			from = p.LatestVersion
		} else if from == 0 {
			if v.Number < 2 {
				return assistantResult("Only one version to compare", link, v), nil
			}
			from = v.Number - 1
		}
		parent, e := s.Store.ProfileVersionDetail(p.ID, strconv.Itoa(from))
		if e != nil {
			return empty, e
		}
		before, e := parent.document()
		if e != nil {
			return empty, e
		}
		after, e := v.document()
		if e != nil {
			return empty, e
		}
		diff := map[string]any{"changes": PolicyChanges(&before, after), "from_version": from, "digest": v.Digest}
		if i.Tool == "compare" {
			return assistantResult(fmt.Sprintf("%s · v%d → v%d", p.Name, from, v.Number), link, diff), nil
		}
		return assistantReview(fmt.Sprintf("Restore %s as v%d", title, from+1), link, "POST", link+"/versions", ProfileVersionInput{ParentVersion: from, Document: v.Document, Reason: reason}, diff), nil
	}
	if i.Tool == "edit_profile" && len(i.Edits) == 0 {
		return assistantAsk("Which rules should I add, change or revoke?", link)
	}
	if i.Tool == "evaluate" && i.Attempt == nil {
		return assistantAsk("What action should I test? Give a file operation and path, or an IP address, protocol and port.", link)
	}
	data := map[string]any{}
	evaluation := EvaluationInput{Edits: i.Edits}
	if len(i.Edits) > 0 {
		preview, e := s.Store.ApplyGrants(op, p.ID, n, GrantInput{Edits: i.Edits, Reason: reason, DryRun: true})
		if e != nil {
			return empty, e
		}
		data = preview.(map[string]any)
		evaluation.PreviewDigest = data["digest"].(string)
	}
	if i.Attempt != nil {
		evaluation.Attempt = *i.Attempt
		result, e := s.Store.EvaluateProfile(op, p.ID, n, evaluation)
		if e != nil {
			return empty, e
		}
		data["evaluation"], data["attempt"] = result, i.Attempt
	}
	if i.Tool == "evaluate" {
		return assistantResult("Policy test · "+title, link, data), nil
	}
	if data["changed"] == false {
		return assistantResult("No change needed · "+title, link, data), nil
	}
	return assistantReview(fmt.Sprintf("Update %s · v%d → v%d", p.Name, v.Number, v.Number+1), link, "POST", link+"/versions/"+n+"/grants", GrantInput{Edits: i.Edits, Reason: reason}, data), nil
}

// Resolve a named template, the exact prior spec, or an explicitly supplied
// image and command. Never accept executable code from the model alone.
func (s *Server) assistantLaunch(op Operation, in AssistantInput, i assistantIntent) (assistantReply, error) {
	var spec hostproto.LaunchSpec
	var empty assistantReply
	if s.Assistant != nil {
		spec = s.Assistant.workloads[i.Workload]
	}
	// A previous launch can supply the workload without teaching the
	// model its command or environment. Only reuse the caller's own exact
	// name, and show the source ID in the review.
	if i.ID == "" && spec.Version == "" && i.Agent == nil && i.Workload != "" {
		err := s.Store.DB.QueryRow("SELECT id FROM launches WHERE name=? AND requested_by=? ORDER BY created DESC,id DESC LIMIT 1", i.Workload, op.Actor.Subject).Scan(&i.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return empty, err
		}
	}
	if i.ID != "" {
		l, err := s.Store.LaunchDetail(i.ID)
		if err != nil {
			return empty, err
		}
		spec = hostproto.LaunchSpec{}
		if hostproto.DecodeStrict(l.Spec, &spec) != nil {
			return assistantAsk("That launch has no reusable specification. Supply a workload template or image digest and command.", "launches")
		}
	} else if i.Agent != nil {
		userText := strings.Join(append(in.History, in.Message), "\n")
		explicit := func(value string) bool { return value != "" && strings.Contains(userText, value) }
		if !explicit(i.Agent.Image) || len(i.Agent.Command) == 0 {
			return assistantAsk("Supply the full image with its sha256 digest and the exact command, or choose a registered workload.", "launch")
		}
		for _, arg := range i.Agent.Command {
			if !explicit(arg) {
				return assistantAsk("Include every command argument in your request, exactly as it should run.", "launch")
			}
		}
		for k, v := range i.Agent.Env {
			if !explicit(k) || !explicit(v) {
				return assistantAsk("Include any non-secret environment variables explicitly. Use references for secrets.", "launch")
			}
		}
		spec = hostproto.LaunchSpec{Version: hostproto.LaunchSpecVersion, Agent: *i.Agent, Name: i.Workload, Mode: "oneshot", LifetimeSeconds: 600, Approval: "required"}
	} else if spec.Version == "" {
		return assistantAsk("I need a registered workload, a previous launch ID, or the image digest and command. Use /workloads to list templates and /targets to find an active host.", "launch")
	}
	if i.Name != "" {
		spec.Name = i.Name
	}
	if i.Target != "" {
		spec.Target = i.Target
	}
	if i.Mode != "" {
		spec.Mode = i.Mode
	}
	if i.Lifetime != 0 {
		spec.LifetimeSeconds = i.Lifetime
	}
	if i.Approval != "" {
		spec.Approval = i.Approval
	}
	if i.Mounts != nil {
		spec.Mounts = i.Mounts
	}
	if i.Secrets != nil {
		spec.Secrets = i.Secrets
	}
	if spec.Name == "" {
		return assistantAsk("What should I call this launch?", "launch")
	}
	if spec.Target == "" {
		return assistantAsk("Which active target should run "+spec.Name+"?", "targets")
	}
	if i.Profile != "" || i.Version != 0 || len(i.Edits) > 0 {
		if i.Profile == "" {
			i.Profile = spec.Access.Profile
			if i.Version == 0 {
				i.Version = spec.Access.Version
			}
		}
		if i.Profile == "" {
			return assistantAsk("Which saved access profile should I use?", "profiles")
		}
		p, v, e := s.assistantVersion(i.Profile, i.Version)
		if e != nil {
			return empty, e
		}
		spec.Access = hostproto.LaunchAccess{Profile: p.Name, Version: v.Number}
		if len(i.Edits) > 0 {
			doc, e := v.document()
			if e != nil {
				return empty, e
			}
			d, _, _, e := editProfile(doc, i.Edits)
			if e != nil {
				return empty, e
			}
			raw, e := json.Marshal(d)
			if e != nil {
				return empty, e
			}
			spec.Access = hostproto.LaunchAccess{Inline: raw}
			spec.Approval = "required"
		}
	}
	if spec.Access.Profile == "" && len(spec.Access.Inline) == 0 {
		return assistantAsk("Which access profile should govern this launch?", "profiles")
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return empty, err
	}
	preview, err := s.Store.PlanLaunch(op, raw)
	if err != nil {
		return empty, err
	}
	data := preview.(map[string]any)
	reply := assistantReview("Deploy "+spec.Name+" on "+spec.Target, "launches", "POST", "launches", data["spec"], data)
	if i.ID != "" {
		reply.Message = "Using the specification from launch " + i.ID + " as the starting point. Check its command, mounts and secret references. "
	}
	if len(i.Edits) > 0 {
		reply.Message += "These rules apply only to this launch. The saved profile stays unchanged and a separate approver is required."
	}
	return reply, nil
}
