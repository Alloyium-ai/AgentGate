// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"encoding/json"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func demoTurn(t *testing.T, f *provFixture, tok, msg string, history ...string) map[string]any {
	t.Helper()
	resp, out := f.apiRequest("POST", assistantPath, tok, must(json.Marshal(AssistantInput{Message: msg, History: history})))
	if resp.StatusCode != 200 || out["request"] != nil {
		t.Fatalf("unexpected demo response %d %v", resp.StatusCode, out)
	}
	return out
}

func TestAssistantDemoConversation(t *testing.T) {
	f := newProv(t)
	p := f.profileFrom("build-agent", "python-dev", true)
	f.profile("alternate", true)
	editor := f.token(f.editor(), "editor")
	var calls atomic.Int32
	connectAssistant(t, f, func(raw string) string {
		calls.Add(1)
		if !strings.Contains(raw, "CSV export") || strings.Contains(raw, "build-agent") || strings.Contains(raw, "just pick") {
			t.Error("only sample data should reach generation")
		}
		return `{"tool":"answer","text":"Generated sample release notes"}`
	})
	first := "i want to launch agent"
	one := demoTurn(t, f, editor, first)
	if one["tool"] != "launch_options" || one["kind"] != "input" {
		t.Fatal(one)
	}
	two := demoTurn(t, f, editor, "build-agent", first)
	if two["title"] != "build-agent v1 selected" || calls.Load() != 0 {
		t.Fatal(two)
	}
	three := demoTurn(t, f, editor, "just pick something, its a demo", first, "build-agent")
	result := three["result"].(map[string]any)
	info := result["demo"].(map[string]any)
	if three["tool"] != "demo" || three["kind"] != "result" || info["profile"] != "build-agent" || info["version"] != float64(1) || info["active_targets"] != float64(0) || info["launcher"] != false || result["source"] != "model" || result["notes"] != "Generated sample release notes" || calls.Load() != 1 {
		t.Fatal(three)
	}
	steps := result["steps"].([]any)
	if len(steps) != 4 || steps[2].(map[string]any)["decision"].(map[string]any)["effect"] != "deny" {
		t.Fatal(steps)
	}
	if auditCount(f, "profile.demo.evaluated") != 1 || auditCount(f, "launch.created") != 0 || auditCount(f, "launch.planned") != 0 || versionCount(f, p.ID) != 1 {
		t.Fatal("unexpected state change")
	}
	var after string
	if err := f.s.DB.QueryRow("SELECT after_json FROM audit WHERE action='profile.demo.evaluated'").Scan(&after); err != nil || strings.Contains(after, "Generated") || !strings.Contains(after, "profile_digest") {
		t.Fatal(after, err)
	}
}

func TestAssistantDemoNoHostEvenForLauncher(t *testing.T) {
	f := newProv(t)
	f.enrolledTarget()
	f.profile("dev", true)
	f.profile("build-agent", true)
	launcher := f.token(f.launcher(), "launcher")
	selected, _, err := f.srv.demoProfile(AssistantInput{Focus: "profiles/build-agent/1", History: []string{"launch an agent", "dev"}}, assistantIntent{})
	if err != nil || selected.Name != "dev" {
		t.Fatal("the profile in the side panel overrode the conversation", selected.Name, err)
	}
	connectAssistant(t, f, func(string) string { return `{"tool":"launch","workload":"unexpected","profile":"dev"}` })
	for _, message := range []string{"just pick something, it's a demo", "just pick something", "you choose", "run demo", "/demo dev 1", "launch a demo agent with dev"} {
		res := demoTurn(t, f, launcher, message, "launch an agent", "dev")
		data := res["result"].(map[string]any)
		if res["tool"] != "demo" || data["state"] != "completed" || data["source"] != "local" || data["demo"].(map[string]any)["profile"] != "dev" {
			t.Fatalf("%s %v", message, res)
		}
	}
	if auditCount(f, "launch.created") != 0 || auditCount(f, "launch.planned") != 0 {
		t.Fatal("demo called host launch")
	}
	if _, ok := assistantShortcut(AssistantInput{Message: "deploy demo-service with dev policy rules"}); ok {
		t.Fatal("hijacked a named workload")
	}
	if _, ok := assistantShortcut(AssistantInput{Message: "just pick something", History: []string{"Which profile should I use?"}}); ok {
		t.Fatal("unrelated request started demo")
	}
}

func TestAssistantDemoBuiltinAndNetworkProfile(t *testing.T) {
	f := newProv(t)
	viewer := f.token(f.viewer(), "viewer")
	built := demoTurn(t, f, viewer, "demo")["result"].(map[string]any)
	if built["demo"].(map[string]any)["builtin"] != true || built["state"] != "completed" || built["source"] != "local" {
		t.Fatal(built)
	}
	if len(must(f.s.Profiles())) != 0 {
		t.Fatal("demo created a profile")
	}
	askAssistant(t, f, viewer, "/demo missing", 404)
	askAssistant(t, f, "", "/demo", 401)
	if _, err := f.s.CreateProfile(f.editor(), ProfileInput{Name: "minimal", Document: must(os.ReadFile("../../poc/ssh-diagnostic/policy.example.json")), Reason: "Network-only sample profile"}); err != nil {
		t.Fatal(err)
	}
	connectAssistant(t, f, func(string) string { t.Error("missing filesystem controls must stop generation"); return "" })
	out := demoTurn(t, f, viewer, "run demo with minimal")["result"].(map[string]any)
	if out["state"] != "blocked" || out["notes"] != nil {
		t.Fatal(out)
	}
}
