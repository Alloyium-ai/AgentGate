// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"alloyium.local/kernel-poc/internal/access"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEvaluateProfileOverHTTP(t *testing.T) {
	f := newProv(t)
	p := f.profileFrom("dev", "python-dev", true)
	v := must(f.s.ProfileVersionDetail(p.ID, "1"))
	viewer, editor := f.token(f.viewer(), "viewer"), f.token(f.editor(), "editor")
	route := "/api/v1/profiles/" + p.ID + "/versions/1/evaluate"
	in := EvaluationInput{Attempt: access.Attempt{Operation: "read", Target: "/srv/data/private-file"}}
	raw := must(json.Marshal(in))
	resp, out := f.apiRequest("POST", route, viewer, raw)
	if resp.StatusCode != 200 || out["digest"] != v.Digest || out["current"].(map[string]any)["effect"] != "deny" || out["preview"] != nil {
		t.Fatalf("saved version %d %v", resp.StatusCode, out)
	}
	in.Edits = []access.Edit{{Action: "read", Values: []string{"/srv/data"}}}
	dry := must(f.s.ApplyGrants(f.editor(), p.Name, "1", GrantInput{Edits: in.Edits, Reason: "Propose read access", DryRun: true})).(map[string]any)
	in.PreviewDigest = dry["digest"].(string)
	compare := must(json.Marshal(in))
	resp, out = f.apiRequest("POST", route, editor, compare)
	if resp.StatusCode != 200 || out["preview_digest"] != dry["digest"] || out["current"].(map[string]any)["effect"] != "deny" || out["preview"].(map[string]any)["effect"] != "allow" || bytes.Contains(must(json.Marshal(out)), []byte("private-file")) {
		t.Fatalf("comparison %d %v", resp.StatusCode, out)
	}
	if versionCount(f, p.ID) != 1 || auditCount(f, "profile.evaluated") != 2 || auditCount(f, "profile.grants.applied") != 0 {
		t.Fatal("evaluation must be audited and cannot store a version")
	}
	for _, c := range []struct {
		name, who string
		body      []byte
		status    int
	}{
		{"no credential", "", raw, 401},
		{"viewer edits", viewer, compare, 403},
		{"mismatched dry run", editor, bytes.ReplaceAll(compare, []byte(in.PreviewDigest), []byte(strings.Repeat("0", 64))), 409},
		{"invalid path", editor, bytes.ReplaceAll(raw, []byte("/srv/data"), []byte("/srv/..")), 422},
		{"unknown field", editor, []byte(`{"attempt":{"operation":"read","target":"/tmp","apply":true}}`), 422},
		{"missing address", editor, []byte(`{"attempt":{"operation":"connect","port":80,"protocol":"tcp"}}`), 422},
		{"missing port", viewer, []byte(`{"attempt":{"operation":"connect","target":"1.1.1.1","protocol":"udp"}}`), 422},
		{"malformed", editor, []byte(`{"attempt":`), 422},
	} {
		resp, out = f.apiRequest("POST", route, c.who, c.body)
		if resp.StatusCode != c.status {
			t.Errorf("%s: %d %v", c.name, resp.StatusCode, out)
		}
	}
	resp, _ = f.apiRequest("POST", strings.Replace(route, p.ID, strings.Repeat("0", 32), 1), editor, raw)
	if resp.StatusCode != 404 {
		t.Fatal("unknown profile")
	}
	must(f.s.ApplyGrants(f.editor(), p.Name, "1", GrantInput{Edits: in.Edits, Reason: "Commit read access"}))
	resp, _ = f.apiRequest("POST", route, editor, compare)
	if resp.StatusCode != 409 {
		t.Fatal("stale comparison")
	}
	resp, out = f.apiRequest("POST", route, viewer, raw)
	if resp.StatusCode != 200 || out["digest"] != v.Digest || out["current"].(map[string]any)["effect"] != "deny" {
		t.Fatal("historical evaluation changed")
	}
}
