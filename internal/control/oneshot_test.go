// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReportClaim(t *testing.T) {
	for _, mode := range []string{"valid", "malformed", "expires", "stop", "no_verifier", "ordinary", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f, h, editor := liveFixture(t, false)
			cfg := f.srv.Assistant.live
			cfg.OneShotImage = "report@sha256:" + strings.Repeat("c", 64)
			cfg.RelayKey = strings.Repeat("ab", 32)
			cfg.CICommit = strings.Repeat("d", 64)
			if e := os.WriteFile(os.Getenv("AGENTGATE_LIVE_DEMO_FILE"), must(json.Marshal(cfg)), 0600); e != nil {
				t.Fatal(e)
			}
			testVerifier(t, f, false)
			var calls atomic.Int32
			connectAssistant(t, f, func(raw string) string {
				calls.Add(1)
				if strings.Contains(raw, cfg.CICommit) || strings.Contains(raw, cfg.RelayKey) || strings.Contains(raw, cfg.TargetID) || !strings.Contains(raw, "pending") {
					t.Error("unexpected input to model")
				}
				if mode == "malformed" {
					return `{"tool":"launch","text":"REVIEW"}`
				}
				if mode == "unavailable" {
					return ""
				}
				return `{"tool":"answer","text":"REVIEW"}`
			})
			body := `{"message":"/oneshot"}`
			if mode == "ordinary" {
				body = `{"message":"/ci"}`
			}
			id := livePost(t, f, editor, newID(), body, 200)["launch_id"].(string)
			job := h.poll()[0]
			facts := map[string]any{"jobs": 5, "pending": 0, "state": "success", "complete": true, "stale": false}
			payload := map[string]any{"launch": id, "commit": cfg.CICommit, "facts": facts}
			post := func(key string, want int) {
				msg := must(json.Marshal(payload))
				req := must(http.NewRequest("POST", f.http.URL+"/api/v1/oneshot/report", bytes.NewReader(msg)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-AgentGate-Report", hex.EncodeToString(reportMAC(key, msg)))
				res := must(f.http.Client().Do(req))
				defer res.Body.Close()
				var reply map[string]string
				if err := json.NewDecoder(res.Body).Decode(&reply); err != nil || res.StatusCode != want || want == 200 && reply["decision"] != "REVIEW" {
					t.Fatal(err, res.StatusCode, reply)
				}
			}
			post(cfg.RelayKey, 403)
			running := ev(1, f, "state")
			running.State = "running"
			must(h.events(job.ID, running))
			post(strings.Repeat("ff", 32), 403)
			payload["prompt"] = "extra"
			post(cfg.RelayKey, 403)
			delete(payload, "prompt")
			facts["complete"] = nil
			post(cfg.RelayKey, 403)
			facts["complete"] = true
			facts["jobs"] = -1
			post(cfg.RelayKey, 403)
			facts["jobs"] = 5
			switch mode {
			case "stop":
				stop := ev(2, f, "state")
				stop.State = "stopping"
				must(h.events(job.ID, stop))
			case "expires":
				f.advance(3 * time.Minute)
			case "no_verifier":
				f.s.verifier = nil
			}
			expected := int32(0)
			if mode == "valid" {
				post(cfg.RelayKey, 200)
				expected = 1
			} else if mode == "malformed" || mode == "unavailable" {
				post(cfg.RelayKey, 403)
				expected = 1
			}
			post(cfg.RelayKey, 403)
			if calls.Load() != expected {
				t.Fatalf("got %d inferences, want %d", calls.Load(), expected)
			}
		})
	}
}
