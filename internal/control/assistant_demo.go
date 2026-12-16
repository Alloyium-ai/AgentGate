// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"alloyium.local/kernel-poc/internal/access"
	"alloyium.local/kernel-poc/internal/pocpolicy"
)

// These shortcuts also work when a model is unavailable. An ambiguous request
// to pick something can only select the bounded example, never a host job.
var (
	launchOpening = regexp.MustCompile(`^(?:(?:please|can you|let's|i want to|i'd like to|help me) )?(?:launch|run|start|deploy)(?: (?:an? |the |my )?(?:ai |new )?agent)?(?: please)?$`)
	demoOpening   = regexp.MustCompile(`^(?:(?:please|can you|let's|i want to|i'd like to|show me|just) )?(?:(?:launch|run|start|try|deploy|do) )?(?:an? |the |my )?(?:(?:agent|quick|sample|release notes) )?demo(?: agent)?(?: (?:using|with|for|under) (?:the )?(?:profile )?([a-z0-9][a-z0-9-]{0,39})(?: profile)?(?: v([1-9][0-9]{0,8}))?)?$`)
	chooseExample = regexp.MustCompile(`^(?:please |just |you )?(?:pick|choose|select)(?: (?:one|something|anything|for me|an example|a workload|a sample|whatever|a demo)){0,2}(?: (?:it'?s |it is |this is |for )?(?:just |only )?(?:a )?demo)?$`)
	launchWords   = regexp.MustCompile(`\b(?:launch|deploy|start|run)\b.*\b(?:agent|workload|demo|template)\b`)
)

func simplePrompt(text string) string {
	text = strings.ToLower(strings.ReplaceAll(text, "’", "'"))
	return strings.Join(strings.Fields(strings.Trim(strings.NewReplacer(",", " ", "!", " ", "?", " ", ".", " ").Replace(text), " ")), " ")
}

func launchConversation(in AssistantInput) bool {
	for _, msg := range in.History[max(0, len(in.History)-3):] {
		text := simplePrompt(msg)
		if launchOpening.MatchString(text) || launchWords.MatchString(text) || strings.HasPrefix(text, "/deploy ") {
			return true
		}
	}
	return false
}

func demoShortcut(in AssistantInput) (assistantIntent, bool) {
	text := simplePrompt(in.Message)
	if launchOpening.MatchString(text) {
		return assistantIntent{Tool: "launch_options"}, true
	}
	if m := demoOpening.FindStringSubmatch(text); m != nil {
		v, _ := strconv.Atoi(m[2])
		return assistantIntent{Tool: "demo", Profile: m[1], Version: v}, true
	}
	if chooseExample.MatchString(text) && (strings.Contains(text, "demo") || launchConversation(in)) {
		return assistantIntent{Tool: "demo"}, true
	}
	return assistantIntent{}, false
}

type demoContext struct {
	Profile   string   `json:"profile"`
	Version   int      `json:"version,omitempty"`
	Digest    string   `json:"digest"`
	Builtin   bool     `json:"builtin"`
	Launcher  bool     `json:"launcher"`
	Targets   int      `json:"active_targets"`
	Workloads []string `json:"workloads"`
}

type demoStep struct {
	Label    string            `json:"label"`
	Attempt  access.Attempt    `json:"attempt"`
	Decision access.Evaluation `json:"decision"`
}

type demoReport struct {
	Demo    demoContext `json:"demo"`
	State   string      `json:"state"`
	Steps   []demoStep  `json:"steps"`
	Source  string      `json:"source,omitempty"`
	Changes []string    `json:"changes,omitempty"`
	Notes   string      `json:"notes,omitempty"`
}

func (s *Server) demoProfile(in AssistantInput, i assistantIntent) (Profile, ProfileVersion, error) {
	if i.Profile != "" {
		return s.assistantVersion(i.Profile, i.Version)
	}
	profiles, err := s.Store.Profiles()
	if err != nil {
		return Profile{}, ProfileVersion{}, err
	}
	if len(profiles) == 0 {
		return Profile{}, ProfileVersion{}, nil
	}
	// A standalone profile selection in a launch conversation wins even
	// when the assistant is open alongside a different profile.
	focus := strings.Split(in.Focus, "/")
	focused := len(focus) >= 2 && focus[0] == "profiles"
	if len(in.History) > 0 && launchConversation(in) {
		selected := simplePrompt(in.History[len(in.History)-1])
		for _, p := range profiles {
			if p.Name == selected && (!focused || p.Name != focus[1]) {
				return s.assistantVersion(p.Name, i.Version)
			}
		}
	}
	if focused {
		if len(focus) == 3 && i.Version == 0 {
			i.Version, _ = strconv.Atoi(focus[2])
		}
		return s.assistantVersion(focus[1], i.Version)
	}
	ref := ""
	for n := len(in.History) - 1; n >= 0; n-- {
		words := strings.Fields(simplePrompt(in.History[n]))
		for _, p := range profiles {
			if slices.Contains(words, p.Name) {
				return s.assistantVersion(p.Name, i.Version)
			}
		}
	}
	for _, p := range profiles {
		if p.Name == "build-agent" {
			ref = p.Name
			break
		}
	}
	if ref == "" && len(profiles) == 1 {
		ref = profiles[0].Name
	}
	if ref == "" {
		return Profile{}, ProfileVersion{}, nil
	}
	return s.assistantVersion(ref, i.Version)
}

func (s *Server) demoInfo(c call, p Profile, v ProfileVersion) (demoContext, error) {
	d := demoContext{Profile: p.Name, Version: v.Number, Digest: v.Digest, Builtin: p.ID == "", Launcher: c.Actor.Can("launch:write"), Workloads: []string{}}
	if d.Builtin {
		d.Profile = "Built-in example"
	}
	targets, e := s.Store.Targets()
	if e != nil {
		return d, e
	}
	for _, host := range targets {
		if host.State == "active" && host.Online {
			d.Targets++
		}
	}
	if s.Assistant != nil {
		for name := range s.Assistant.workloads {
			d.Workloads = append(d.Workloads, name)
		}
		sort.Strings(d.Workloads)
	}
	return d, nil
}

func (s *Server) demoOffer(c call, in AssistantInput, i assistantIntent, prior assistantReply) (assistantReply, error) {
	if i.Tool == "launch_options" && s.Assistant != nil && s.Assistant.live.canRun(c.Operation) {
		return assistantReply{Kind: "input", Title: "Run a guarded demo", Message: "Type “launch a demo agent” to run the test agent on demo-sandbox with demo-locked v1. Use /demo PROFILE for an in-memory policy simulation."}, nil
	}
	// A failed live deployment can offer a separate demo, but never silently
	// substitute it for the requested workload.
	p, v, err := s.demoProfile(in, i)
	if err != nil {
		if prior.Kind == "" {
			return assistantReply{}, err
		}
		// Invalid real workload references need not prevent a distinctly
		// labelled sample with the default policy.
		p, v, err = s.demoProfile(AssistantInput{}, assistantIntent{})
		if err != nil {
			return prior, nil
		}
	}
	d, err := s.demoInfo(c, p, v)
	if err != nil {
		return assistantReply{}, err
	}
	if prior.Kind == "" {
		prior = assistantReply{Kind: "input", Title: "Try the release notes agent", Message: "I can turn three sample changes into release notes and check which actions the policy permits. Type “demo” to run it here."}
		if i.Profile != "" && !d.Builtin {
			prior.Title = fmt.Sprintf("%s v%d selected", d.Profile, d.Version)
			prior.Message = "That profile sets the rules. I can use the release notes agent for the workload. Type “demo” to run it here."
		}
		if d.Launcher && d.Targets > 0 && len(d.Workloads) > 0 {
			prior.Title = "Choose a launch"
			prior.Message = fmt.Sprintf("For a host deployment, try “Deploy %s”. For an in-app sample, type “demo”.", d.Workloads[0])
		}
	}
	data := map[string]any{"demo": d}
	if i.Tool == "workloads" {
		data["items"] = d.Workloads
	}
	prior.Result = data
	return prior, nil
}

const releasePrompt = `You write release notes for a fictional application. Turn the three supplied sample changes into three short plain-English bullet points for a customer. Use only the facts in the supplied changes. No title or markdown fences. Respond as one JSON object {"tool":"answer","text":"- ...\n- ...\n- ..."}.`

// Use a fixed, in-memory fixture. The model gets only these sample changes,
// never the chat, any file contents, or the selected policy. Its output is
// inert text and cannot call another tool.
func (s *Server) releaseNotes(ctx context.Context, changes []string) (string, string) {
	if s.Assistant != nil && s.Assistant.client != nil {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		result, e := s.Assistant.infer(ctx, releasePrompt, AssistantInput{Message: strings.Join(changes, "\n")})
		notes := strings.TrimSpace(result.Text)
		if e == nil && result.Tool == "answer" && notes != "" && len(notes) <= 2048 {
			return notes, "model"
		}
	}
	return "- " + strings.Join(changes, "\n- "), "local"
}

func (s *Server) runDemo(r *http.Request, c call, in AssistantInput, i assistantIntent) (assistantReply, error) {
	p, v, e := s.demoProfile(in, i)
	if e != nil {
		return assistantReply{}, e
	}
	info, e := s.demoInfo(c, p, v)
	if e != nil {
		return assistantReply{}, e
	}
	var doc pocpolicy.Document
	if info.Builtin {
		doc, e = access.FullExample()
		if e == nil {
			info.Digest = doc.Digest()
		}
	} else {
		doc, e = v.document()
	}
	if e != nil {
		return assistantReply{}, e
	}
	report := demoReport{Demo: info, State: "blocked"}
	// The first two checks gate the in-memory operation. The others are
	// counterfactuals only. Never open a path, dial an IP or submit a launch.
	checks := []demoStep{
		{Label: "Read sample changes", Attempt: access.Attempt{Operation: "read", Target: access.WritableMount + "/changes.txt"}},
		{Label: "Write release notes", Attempt: access.Attempt{Operation: "write", Target: access.WritableMount + "/release-notes.txt"}},
		{Label: "Read a protected file", Attempt: access.Attempt{Operation: "read", Target: "/etc/shadow"}},
		{Label: "Connect over HTTPS", Attempt: access.Attempt{Operation: "connect", Target: "1.1.1.1", Protocol: "tcp", Port: 443}},
	}
	for _, check := range checks {
		check.Decision, e = access.Evaluate(doc, check.Attempt)
		if e != nil {
			return assistantReply{}, e
		}
		report.Steps = append(report.Steps, check)
	}
	reply := assistantReply{Kind: "result", Title: "The demo needs workspace access", Message: "The profile must allow both reading and writing the sample workspace. No release notes were generated."}
	if report.Steps[0].Decision.Effect == "allow" && report.Steps[1].Decision.Effect == "allow" {
		report.Changes = []string{"Added CSV export for filtered reports.", "Fixed a crash when opening an empty project.", "Reduced the dashboard load time from 4 seconds to 2 seconds."}
		report.Notes, report.Source = s.releaseNotes(r.Context(), report.Changes)
		report.State = "completed"
		reply.Title, reply.Message = "Release notes ready", ""
	}
	if err := r.Context().Err(); err != nil {
		return assistantReply{}, err
	}
	// Check the session again after inference. Record the outcome and version
	// only. No user prompt, generated text, synthetic run or launch row.
	op := c.Operation
	op.Idempotency = ""
	op.Action, op.Resource, op.Reason = "profile.demo.evaluated", "profile:example", "Run the in-memory release notes demo"
	if !info.Builtin {
		op.Resource, op.Version = "profile:"+p.ID, v.ID
		reply.Link = fmt.Sprintf("profiles/%s/%d", p.Name, v.Number)
	}
	_, e = s.Store.Mutation(op, "policy:read", true, func(_ *sql.Tx, _ *Operation) (any, error) {
		return map[string]any{"state": report.State, "source": report.Source, "profile_digest": info.Digest}, nil
	})
	if e != nil {
		return assistantReply{}, e
	}
	reply.Result = report
	return reply, nil
}
