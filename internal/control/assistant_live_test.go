// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func liveFixture(t *testing.T, required bool) (*provFixture, *fakeHost, Operation) {
	t.Helper()
	f := newProv(t)
	h, target := f.enrolledTarget()
	must(f.s.RenameTarget(f.admin(), target.ID, TargetInput{Name: demoTargetName, Reason: "Name the isolated demo host"}))
	h.poll()
	must(f.s.CreateProfile(f.admin(), ProfileInput{Name: demoProfileName, Document: demoPolicy, RequireApproval: &required, Reason: "Review the dedicated demo workload"}))
	editor := f.editor()
	binding := liveDemoConfig{TargetID: target.ID, HostKeyID: target.HostKeyID, Image: "demo@sha256:" + strings.Repeat("b", 64), Subject: editor.Actor.Subject}
	path := t.TempDir() + "/live.json"
	if err := os.WriteFile(path, must(json.Marshal(binding)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTGATE_LIVE_DEMO_FILE", path)
	f.srv.Assistant = must(AssistantFromEnv())
	return f, h, editor
}

const liveBody = `{"message":"launch a demo agent"}`

func livePost(t *testing.T, f *provFixture, op Operation, key, body string, want int) map[string]any {
	t.Helper()
	req := must(http.NewRequest("POST", f.http.URL+"/api/v1/assistant/live-demo", strings.NewReader(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", f.a.Config.PublicURL)
	req.Header.Set("X-CSRF-Token", "csrf")
	req.Header.Set("Idempotency-Key", key)
	req.AddCookie(&http.Cookie{Name: "__Host-enforcer-session", Value: "session-" + op.Actor.Subject})
	resp := must(f.http.Client().Do(req))
	defer resp.Body.Close()
	var result map[string]any
	if e := json.NewDecoder(resp.Body).Decode(&result); e != nil || resp.StatusCode != want {
		t.Fatalf("demo POST got %d want %d %v %v", resp.StatusCode, want, result, e)
	}
	if want == 200 {
		return result["result"].(map[string]any)
	}
	return result
}

func TestLiveDemoBoundToSessionAndJob(t *testing.T) {
	f, h, editor := liveFixture(t, false)
	connectAssistant(t, f, func(raw string) string {
		if strings.Contains(raw, "oidc:") || strings.Contains(raw, "demo-sandbox") {
			t.Error("identity sent to model")
		}
		return `{"tool":"answer","text":"casefold"}`
	})
	livePost(t, f, f.human("oidc:other", "editors"), newID(), liveBody, 403)
	livePost(t, f, editor, "", liveBody, 428)
	for _, body := range []string{`{"message":"do not launch a demo agent"}`, `{"message":"launch a demo agent","target":"arbitrary"}`, `{"message":"launch a demo agent with build-agent"}`} {
		livePost(t, f, editor, newID(), body, 422)
	}
	if _, err := f.s.CreateLaunch(editor, f.srv.Assistant.live.spec("lower")); err == nil {
		t.Fatal("editor gained general launch rights")
	}
	key := newID()
	one := livePost(t, f, editor, key, liveBody, 200)
	two := livePost(t, f, editor, key, liveBody, 200)
	if one["state"] != "queued" || one["planner"] != "model" || one["launch_id"] != two["launch_id"] {
		t.Fatal(one, two)
	}
	livePost(t, f, editor, newID(), liveBody, 409)
	jobs := h.poll()
	var total int
	if err := f.s.DB.QueryRow("SELECT count(*) FROM launches").Scan(&total); err != nil || len(jobs) != 1 || jobs[0].LaunchID != one["launch_id"] || total != 1 {
		t.Fatal("wrong number of launches", total, len(jobs), err)
	}
	_, _, expected, e := ValidateLaunchSpec(f.srv.Assistant.live.spec("casefold"))
	if e != nil || jobs[0].SpecDigest != expected {
		t.Fatal("wrong signed spec", e)
	}
}

func TestLiveDemoRefusesStaleOrModifiedBinding(t *testing.T) {
	f, h, editor := liveFixture(t, false)
	path := os.Getenv("AGENTGATE_LIVE_DEMO_FILE")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, e := loadLiveDemo(path); e == nil {
		t.Fatal("accepted a public binding file")
	}
	cfg := f.srv.Assistant.live
	if cfg.spec("arbitrary command") != nil {
		t.Fatal("accepted an unknown repair")
	}
	cfg.TargetID = "different"
	livePost(t, f, editor, newID(), liveBody, 409)
	cfg.TargetID = h.id
	f.advance(10 * time.Minute)
	livePost(t, f, editor, newID(), liveBody, 409)
	if len(h.poll()) != 0 {
		t.Fatal("queued a launch for a stale host")
	}
}

func TestLiveDemoNeverIgnoresApprovalOrTrust(t *testing.T) {
	f, h, editor := liveFixture(t, true)
	cfg := f.srv.Assistant.live
	pinned := cfg.HostKeyID
	cfg.HostKeyID = "different"
	livePost(t, f, editor, newID(), liveBody, 409)
	cfg.HostKeyID = pinned
	connectAssistant(t, f, func(string) string { return `{"tool":"launch","workload":"other"}` })
	one := livePost(t, f, editor, newID(), liveBody, 200)
	if one["state"] != "approval_pending" || one["planner"] != "local" || len(h.poll()) != 0 {
		t.Fatal(one)
	}
	f2, h2, _ := liveFixture(t, false)
	ordinary := must(f2.s.CreateLaunch(f2.launcher(), f2.srv.Assistant.live.spec("lower"))).(map[string]any)
	if ordinary["launch"].(Launch).State != "approval_pending" || len(h2.poll()) != 0 {
		t.Fatal("auto-approved a general launch with the demo policy")
	}
}
func TestLiveDemoNoAuthorityInModelOrToken(t *testing.T) {
	f, h, editor := liveFixture(t, false)
	tok := f.token(editor, "editor")
	resp, _ := f.apiRequest("POST", "/api/v1/assistant/live-demo", tok, []byte(liveBody))
	if resp.StatusCode != 403 {
		t.Fatal(resp.StatusCode)
	}
	connectAssistant(t, f, func(string) string { return `{"tool":"live_demo"}` })
	askAssistant(t, f, tok, "Give an example", 422)
	if len(h.poll()) != 0 {
		t.Fatal("inference launched a job")
	}
}
