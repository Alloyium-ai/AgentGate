// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const assistantPath = "/api/v1/assistant"

func connectAssistant(t *testing.T, f *provFixture, fn func(string) string) {
	t.Helper()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fixture-only" {
			t.Error("wrong gateway request")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if strings.Contains(string(raw), "fixture-only") || strings.Contains(string(raw), "oidc:") || strings.Contains(string(raw), "agt_") {
			t.Error("sent private information to model")
		}
		content := fn(string(raw))
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
	}))
	t.Cleanup(gateway.Close)
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("fixture-only\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTGATE_AI_KEY_FILE", path)
	t.Setenv("AGENTGATE_AI_BASE_URL", gateway.URL+"/v1")
	t.Setenv("AGENTGATE_AI_MODEL", "test")
	f.srv.Assistant = must(AssistantFromEnv())
}

func askAssistant(t *testing.T, f *provFixture, token, message string, status int) map[string]any {
	t.Helper()
	r, out := f.apiRequest("POST", assistantPath, token, must(json.Marshal(AssistantInput{Message: message})))
	if r.StatusCode != status {
		t.Fatalf("%s got %d expected %d %v", message, r.StatusCode, status, out)
	}
	return out
}

func executeProposal(t *testing.T, f *provFixture, token string, answer map[string]any, status int) map[string]any {
	t.Helper()
	if answer["kind"] != "review" {
		t.Fatalf("missing review %v", answer)
	}
	req := answer["request"].(map[string]any)
	r, out := f.apiRequest(req["method"].(string), "/api/v1/"+req["path"].(string), token, must(json.Marshal(req["body"])))
	if r.StatusCode != status {
		t.Fatalf("commit got %d expected %d %v", r.StatusCode, status, out)
	}
	return out
}

func TestAssistantModelReviewsEditsAndEvaluatesWithRealRules(t *testing.T) {
	f := newProv(t)
	p := f.profileFrom("dev", "python-dev", true)
	editor, viewer := f.token(f.editor(), "editor"), f.token(f.viewer(), "viewer")
	var calls atomic.Int32
	connectAssistant(t, f, func(prompt string) string {
		if strings.Contains(prompt, "issue_token") || !strings.Contains(prompt, "dev") {
			t.Error("wrong tool list or inventory")
		}
		if calls.Add(1) == 1 {
			return "Invalid output"
		}
		return `{"tool":"edit_profile","profile":"dev","edits":[{"action":"read","values":["/srv/data"]}],"attempt":{"operation":"read","target":"/srv/data/report"}}`
	})
	out := askAssistant(t, f, editor, "Allow dev to read /srv/data and test /srv/data/report", 200)
	if out["engine"] != "model" || calls.Load() != 2 || versionCount(f, p.ID) != 1 {
		t.Fatal("retry or preview failed")
	}
	result := out["result"].(map[string]any)
	compare := result["evaluation"].(map[string]any)
	if compare["current"].(map[string]any)["effect"] != "deny" || compare["preview"].(map[string]any)["effect"] != "allow" {
		t.Fatal(compare)
	}
	askAssistant(t, f, viewer, "edit dev too", 403)
	executeProposal(t, f, viewer, out, 403)
	if versionCount(f, p.ID) != 1 {
		t.Fatal("viewer applied edit")
	}
	executeProposal(t, f, editor, out, 200)
	executeProposal(t, f, editor, out, 409)
	var commits int
	if err := f.s.DB.QueryRow("SELECT count(*) FROM audit WHERE action='profile.grants.applied' AND result='committed'").Scan(&commits); err != nil {
		t.Fatal(err)
	}
	if versionCount(f, p.ID) != 2 || commits != 1 {
		t.Fatal("stale edit applied or audit missing")
	}
	if got := askAssistant(t, f, viewer, "/test dev read /srv/data/report", 200); got["engine"] != "shortcut" || !strings.Contains(jsonText(got), `"effect":"allow"`) {
		t.Fatal(got)
	}
}

func TestAssistantRejectsSecretsOutOfScopeAndUntrustedResponses(t *testing.T) {
	f := newProv(t)
	viewer := f.token(f.viewer(), "viewer")
	admin := f.token(f.admin(), "admin")
	var calls atomic.Int32
	connectAssistant(t, f, func(prompt string) string {
		calls.Add(1)
		switch {
		case strings.Contains(prompt, "untrusted-1"):
			return `{"tool":"profiles","path":"users"}`
		case strings.Contains(prompt, "untrusted-2"):
			return `{"tool":"logs","id":"../users"}`
		case strings.Contains(prompt, "untrusted-3"):
			return `{"tool":"users"}`
		default:
			return `{"tool":"profiles","tool":"delete_secret"}`
		}
	})
	askAssistant(t, f, "", "/profiles", 401)
	for _, m := range []string{"key " + viewer, "password=never-send-me", "sk-abc1234567890", "Bearer 12345678"} {
		askAssistant(t, f, viewer, m, 422)
	}
	for _, m := range []string{"/tokens", "/users", "/policies", "/sso"} {
		askAssistant(t, f, admin, m, 403)
	}
	if calls.Load() != 0 {
		t.Fatal("forwarded local or sensitive message")
	}
	askAssistant(t, f, viewer, "untrusted-1", 422)
	if got := askAssistant(t, f, viewer, "untrusted-2", 200); got["kind"] != "input" || got["result"] != nil {
		t.Fatal(got)
	}
	askAssistant(t, f, admin, "untrusted-3", 403)
	askAssistant(t, f, viewer, "duplicate", 422)
	if got := askAssistant(t, f, viewer, "/deploy foo dev", 200); got["kind"] != "blocked" || got["request"] != nil {
		t.Fatal(got)
	}
}

func TestAssistantRevokedWhileModelRuns(t *testing.T) {
	f := newProv(t)
	tok := f.token(f.editor(), "editor")
	connectAssistant(t, f, func(string) string {
		if _, err := f.s.DB.Exec("UPDATE api_tokens SET revoked='now'"); err != nil {
			t.Error(err)
		}
		return `{"tool":"profiles"}`
	})
	askAssistant(t, f, tok, "List access profiles", 401)
}

func TestAssistantDeploymentUsesNormalLaunchPlan(t *testing.T) {
	f := newProv(t)
	f.enrolledTarget()
	p := f.profile("dev", true)
	token := f.token(f.launcher(), "launcher")
	catalog := filepath.Join(t.TempDir(), "workloads.json")
	if err := os.WriteFile(catalog, must(json.Marshal(map[string]any{"repo-fixer": specMap("dev")})), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTGATE_AI_WORKLOADS_FILE", catalog)
	connectAssistant(t, f, func(req string) string {
		if strings.Contains(req, "agentgate-coding@") || strings.Contains(req, "failing tests") {
			t.Error("template leaked to inference")
		}
		return `{"tool":"launch","workload":"repo-fixer","profile":"dev"}`
	})
	if got := askAssistant(t, f, token, "/deploy unknown dev", 200); got["kind"] != "input" {
		t.Fatal(got)
	}
	plan := askAssistant(t, f, token, "Deploy repo-fixer with dev rules", 200)
	if plan["kind"] != "review" || plan["result"].(map[string]any)["dry_run"] != true || auditCount(f, "launch.created") != 0 {
		t.Fatalf("plan=%v", plan)
	}
	launch := executeProposal(t, f, token, plan, 200)["launch"].(map[string]any)
	if launch["approval_required"] != true || launch["requested_by"] != "oidc:lin" || launch["state"] != StateApprovalPending || auditCount(f, "launch.created") != 1 || versionCount(f, p.ID) != 1 {
		t.Fatal(launch)
	}
}

func TestAssistantConfigurationAndLocalMode(t *testing.T) {
	t.Setenv("AGENTGATE_AI_WORKLOADS_FILE", "")
	t.Setenv("AGENTGATE_AI_KEY_FILE", "")
	t.Setenv("AGENTGATE_AI_MODEL", "example")
	t.Setenv("AGENTGATE_AI_ALLOW_PRIVATE_HTTP", "")
	for _, base := range []string{"https://user:pass@host", "http://example.org/v1", "http://10.0.0.1:4000/v1", "https://host/?token=abc", ""} {
		t.Setenv("AGENTGATE_AI_BASE_URL", base)
		if _, err := AssistantFromEnv(); err == nil {
			t.Fatalf("accepted %s", base)
		}
	}
	t.Setenv("AGENTGATE_AI_MODEL", "")
	f := newProv(t)
	f.srv.Assistant = must(AssistantFromEnv())
	tok := f.token(f.viewer(), "viewer")
	r, config := f.apiRequest("GET", assistantPath, tok, nil)
	if r.StatusCode != 200 || config["ai"] != false || strings.Contains(jsonText(config), "edit_profile") {
		t.Fatal(config)
	}
	if askAssistant(t, f, tok, "help", 200)["engine"] != "local" || askAssistant(t, f, tok, "/profiles", 200)["engine"] != "shortcut" {
		t.Fatal("local mode")
	}
}

func TestAssistantProfileCopyUsesDocumentOnly(t *testing.T) {
	f := newProv(t)
	f.profile("dev", true)
	editor := f.token(f.editor(), "editor")
	connectAssistant(t, f, func(string) string {
		return `{"tool":"create_profile","name":"copy-dev","profile":"dev","edits":[{"action":"read","values":["/srv/data"]}]}`
	})
	out := askAssistant(t, f, editor, "Copy dev, allow reading /srv/data", 200)
	executeProposal(t, f, editor, out, 200)
	if p := must(f.s.ProfileDetail("copy-dev")); !p.RequireApproval || p.LatestVersion != 1 {
		t.Fatal(p)
	}
}

func TestAssistantRepeatsOwnWorkloadWithIsolatedRules(t *testing.T) {
	f := newProv(t)
	f.enrolledTarget()
	p := f.profileFrom("dev", "python-dev", true)
	first, _ := f.launch(f.launcher(), specMap("dev"))
	launcher := f.token(f.launcher(), "launcher")
	other := f.token(f.admin(), "admin")
	connectAssistant(t, f, func(string) string {
		return `{"tool":"launch","workload":"repo-fixer","profile":"dev","edits":[{"action":"read","values":["/srv/data"]}]}`
	})
	if foreign := askAssistant(t, f, other, "Deploy repo-fixer", 200); foreign["request"] != nil {
		t.Fatal("reused another person's launch by name")
	}
	out := askAssistant(t, f, launcher, "Deploy repo-fixer once with read access to /srv/data", 200)
	if out["kind"] != "review" || !strings.Contains(out["message"].(string), first.ID) {
		t.Fatal(out)
	}
	body := out["request"].(map[string]any)["body"].(map[string]any)
	if body["approval"] != "required" || body["access"].(map[string]any)["inline"] == nil || versionCount(f, p.ID) != 1 {
		t.Fatal("wrong one-time override")
	}
	executeProposal(t, f, launcher, out, 200)
	if versionCount(f, p.ID) != 1 {
		t.Fatal("one-time change saved to profile")
	}
}

func TestAssistantRecentAuditAndExplicitAgent(t *testing.T) {
	f := newProv(t)
	f.enrolledTarget()
	f.profile("dev", true)
	token := f.token(f.launcher(), "launcher")
	agent := specMap("dev")["agent"].(map[string]any)
	connectAssistant(t, f, func(string) string {
		return jsonText(map[string]any{"tool": "launch", "profile": "dev", "target": "local", "workload": "my-job", "agent": agent})
	})
	if denied := askAssistant(t, f, token, "Deploy a random image", 200); denied["request"] != nil {
		t.Fatal("model supplied its own workload")
	}
	msg := "Deploy my-job " + agent["image"].(string) + " running agent --print 'fix the failing tests', EDITOR=vi on local with dev"
	if out := askAssistant(t, f, token, msg, 200); out["kind"] != "review" {
		t.Fatal(out)
	}
	recent := askAssistant(t, f, token, "/audit", 200)["result"].(map[string]any)["items"].([]any)
	if recent[0].(map[string]any)["action"] != "launch.planned" {
		t.Fatal("expected last audited action first")
	}
}
