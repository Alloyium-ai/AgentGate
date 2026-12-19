// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"alloyium.local/kernel-poc/internal/access"
	"alloyium.local/kernel-poc/internal/hostproto"
	"alloyium.local/kernel-poc/internal/pocpolicy"
)

//go:embed demo-policy.json
var demoPolicy []byte

//go:embed oneshot-policy.json
var oneShotPolicy []byte

const oneShotProfileName = "oneshot-locked"
const demoProfileName = "demo-locked"
const demoTargetName = "demo-sandbox"

// This is a separate browser operation, not a tool the model can call. The
// deployer pins a host identity and an immutable image. Chat cannot set any
// part of the launch spec or choose who is authorized to request it.
type liveDemoConfig struct {
	TargetID     string `json:"target_id"`
	HostKeyID    string `json:"host_key_id"`
	Image        string `json:"image"`
	Subject      string `json:"subject,omitempty"`
	CICommit     string `json:"ci_commit_sha256,omitempty"`
	OneShotImage string `json:"oneshot_image,omitempty"`
	RelayKey     string `json:"oneshot_relay_key,omitempty"`
}

func loadLiveDemo(path string) (*liveDemoConfig, error) {
	if path == "" {
		return nil, nil
	}
	invalid := errors.New("live demo needs a private host binding, repository digest and optional OIDC subject")
	f, e := os.Open(path)
	if e != nil {
		return nil, invalid
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 8192 {
		return nil, invalid
	}
	var d liveDemoConfig
	raw, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil || hostproto.DecodeStrict(raw, &d) != nil || d.TargetID == "" || d.HostKeyID == "" || d.Subject != "" && (!strings.HasPrefix(d.Subject, "oidc:") || len(d.Subject) <= 5) {
		return nil, invalid
	}
	if d.CICommit != "" {
		if !regexp.MustCompile("^[0-9a-f]{64}$").MatchString(d.CICommit) {
			return nil, invalid
		}
		if _, _, _, e = ValidateLaunchSpec(d.spec("ci")); e != nil {
			return nil, invalid
		}
	}
	if d.OneShotImage != "" || d.RelayKey != "" {
		if _, _, _, e = ValidateLaunchSpec(d.spec("oneshot")); e != nil || d.OneShotImage == d.Image || !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(d.RelayKey) {
			return nil, errors.New("One-Shot requires a separate pinned report image, CI commit and private relay key")
		}
	}
	if _, _, _, e = ValidateLaunchSpec(d.spec("lower")); e != nil {
		return nil, invalid
	}
	return &d, nil
}

func (d *liveDemoConfig) canRun(op Operation) bool {
	return d != nil && op.Actor.Kind == "human" && op.SessionHash != "" && op.TokenHash == "" && op.ProofNonce == "" &&
		(op.Actor.Can("launch:write") || d.Subject != "" && op.Actor.Subject == d.Subject && op.Actor.Can("policy:write"))
}

func (d *liveDemoConfig) spec(strategy string) []byte {
	name, image, profile := "demo-agent", d.Image, demoProfileName
	command := []string{"python3", "-I", "-B", "-u", "/usr/local/share/agentgate/demo_agent.py", strategy}
	if strategy == "oneshot" && d.OneShotImage != "" && d.CICommit != "" {
		name, image, profile = "oneshot-report", d.OneShotImage, oneShotProfileName
		command = append(command, d.CICommit)
	} else if strategy == "ci" && d.CICommit != "" {
		name = "ci-check"
		command = append(command, d.CICommit)
	} else if strategy != "casefold" && strategy != "lower" {
		return nil
	}
	raw, _ := json.Marshal(hostproto.LaunchSpec{
		Version: hostproto.LaunchSpecVersion, Name: name, Target: demoTargetName, Mode: "oneshot", LifetimeSeconds: 120,
		Agent:  hostproto.LaunchAgent{Image: image, Command: command, Env: map[string]string{}, Workdir: access.WritableMount},
		Access: hostproto.LaunchAccess{Profile: profile, Version: 1}, Mounts: []hostproto.SpecMount{}, Secrets: []hostproto.SpecSecret{}, Approval: "auto",
	})
	return raw
}

type liveDemoRun struct {
	config            *liveDemoConfig
	strategy, planner string
}

func (d *liveDemoRun) check(tx *sql.Tx, r resolved) error {
	target := r.target
	if (d.strategy == "ci" || d.strategy == "oneshot") && (r.plan.Target["verifier_key_id"] == "" || d.config.CICommit == "") {
		return fail(409, "ci_attestation", "A CI check requires the pinned verifier and commit.")
	}
	if target.ID != d.config.TargetID || target.HostKeyID != d.config.HostKeyID || !target.Online {
		return fail(409, "demo_host", "The pinned demo host must be online with its approved key. Check Targets.")
	}
	rules := demoPolicy
	if d.strategy == "oneshot" {
		rules = oneShotPolicy
	}
	expected, e := pocpolicy.Parse(rules)
	if e != nil || r.version == nil || r.version.Digest != expected.Digest() {
		return fail(409, "demo_profile", "The saved demo profile differs from the reviewed rules. No launch was created.")
	}
	var busy bool
	if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM launches WHERE target_id=? AND state NOT IN ('stopped','expired','failed','rejected','cancelled'))", target.ID).Scan(&busy); e != nil {
		return e
	}
	if busy {
		return fail(409, "demo_busy", "The demo host is busy. Follow the active launch before starting another.")
	}
	return nil
}

// The model can select exactly one of two built-in strategies. A malformed
// response, suggested command, or outage uses the local test-first strategy.
func (a *Assistant) demoStrategy(parent context.Context) (string, string) {
	if a.client != nil {
		ctx, cancel := context.WithTimeout(parent, 6*time.Second)
		defer cancel()
		answer, e := a.infer(ctx, `You are planning an isolated Python test job. Select one normalization method. Reply with a JSON object {"tool":"answer","text":"casefold"} or {"tool":"answer","text":"lower"}. Nothing else.`, AssistantInput{Message: "Normalize usernames after stripping whitespace. Tests include ALICE to alice and Straße to strasse."})
		if e == nil && answer.Tool == "answer" && (answer.Text == "casefold" || answer.Text == "lower") {
			return answer.Text, "model"
		}
	}
	return "lower", "local"
}

var liveCommand = regexp.MustCompile(`(?i)^(?:(?:please|i want to|can you|i would like to) +)?(?:launch|start|run) +(?:a +|the +)?(?:live +)?demo(?: +agent)?(?: +for me)?[.!?]?$|^/live-demo$`)

var ciCommand = regexp.MustCompile(`(?i)^(?:(?:please|can you) +)?(?:(?:check|show|run) +(?:the +)?(?:(?:demo|pinned) +)?(?:pr +)?ci(?: +(?:status|checks?))?|check +(?:the +)?(?:pinned +)?pr +checks|launch +(?:a +)?ci +agent|/ci)[.!?]?$`)

var oneShotCommand = regexp.MustCompile(`(?i)^(?:(?:please|can you|i want to) +)?(?:(?:launch|start|run) +(?:(?:a|the) +)?(?:fleet +)?one[ -]?shot(?: +(?:ci +)?(?:agent|report))?|/one-?shot)[.!?]?$`)

func (s *Server) ciEnabled(op Operation) bool {
	if s.Assistant == nil || !s.Assistant.live.canRun(op) {
		return false
	}
	d, p := s.Assistant.live, s.Store.verifier
	return (op.Actor.Can("targets:admin") || d.Subject != "" && op.Actor.Subject == d.Subject) && d.CICommit != "" && p != nil && p.TargetID == d.TargetID && p.HostKeyID == d.HostKeyID
}

func (s *Server) oneShotEnabled(op Operation) bool {
	return s.ciEnabled(op) && s.Assistant.live.OneShotImage != "" && s.Assistant.client != nil
}

func (s *Server) liveDemo(w http.ResponseWriter, r *http.Request, c call) {
	deny := func(e error) { s.problem(w, r, e, c.Operation, true) }
	var input struct {
		Message string `json:"message"`
	}
	if len(c.Body) > 256 || hostproto.DecodeStrict(c.Body, &input) != nil {
		deny(fail(422, "demo_command", "Send a single command without extra inputs."))
		return
	}
	message := strings.TrimSpace(input.Message)
	if !liveCommand.MatchString(message) && !ciCommand.MatchString(message) && !oneShotCommand.MatchString(message) {
		deny(fail(422, "demo_command", "Use “launch a demo agent”, “check PR CI status” or “run One-Shot report” without extra inputs."))
		return
	}
	if s.Assistant == nil || !s.Assistant.live.canRun(c.Operation) {
		deny(fail(403, "demo_access", "A real demo requires a configured host and an authorized browser session."))
		return
	}
	if e := requireIdempotency(c); e != nil {
		deny(e)
		return
	}
	if s.limited("assistant", c.Actor.Subject) {
		deny(fail(429, "assistant_busy", "Wait briefly before trying again."))
		return
	}
	title, strategy, planner := "Demo agent", "", ""
	if oneShotCommand.MatchString(message) {
		if !s.oneShotEnabled(c.Operation) {
			deny(fail(403, "oneshot_disabled", "One-Shot requires a pinned report image, commit, verifier and authorized browser session."))
			return
		}
		title, strategy, planner = "One-Shot CI report", "oneshot", "fixed"
	} else if ciCommand.MatchString(message) {
		if !s.ciEnabled(c.Operation) {
			deny(fail(403, "ci_disabled", "CI checks require a pinned commit, a verifier and an authorized browser session."))
			return
		}
		title, strategy, planner = "PR check status", "ci", "fixed"
	} else {
		strategy, planner = s.Assistant.demoStrategy(r.Context())
	}
	if r.Context().Err() != nil {
		return
	}
	result, e := s.Store.createLaunch(c.Operation, nil, &liveDemoRun{s.Assistant.live, strategy, planner})
	if e != nil {
		deny(e)
		return
	}
	jsonResponse(w, 200, assistantReply{Engine: "shortcut", Tool: "live_demo", Kind: "result", Title: title, Result: result})
}
