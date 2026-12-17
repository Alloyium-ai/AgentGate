// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"

	"alloyium.local/kernel-poc/internal/hostproto"
)

// The relay authenticates facts, never instructions. There is no browser,
// bearer-token or general chat access to this protocol.
const reportDomain = "agentgate.oneshot.report.v1\n"
const reportActor = "service:oneshot"
const reportPrompt = `You are the code reviewer for one read-only CI report. Suggest the next step from the supplied CI facts. Reply with only a JSON object {"tool":"answer","text":"REVIEW"}. Set text to exactly one of REFRESH (stale), INSPECT (failed, error or cancelled), WAIT (pending, running or incomplete), REVIEW (fresh complete success with at least one job), or INVESTIGATE (inconclusive). Apply the first matching rule. You cannot approve a change or take actions.`

type reportFacts struct {
	State    string `json:"state"`
	Jobs     *int   `json:"jobs"`
	Pending  *int   `json:"pending"`
	Complete *bool  `json:"complete"`
	Stale    *bool  `json:"stale"`
}
type reportRequest struct {
	Launch string      `json:"launch"`
	Commit string      `json:"commit"`
	Facts  reportFacts `json:"facts"`
}

var reportID = regexp.MustCompile("^[0-9a-f]{32}$")

func (q reportRequest) valid(d *liveDemoConfig) bool {
	f := q.Facts
	switch f.State {
	case "success", "failure", "failed", "pending", "error", "cancelled", "running", "skipped":
	default:
		return false
	}
	return reportID.MatchString(q.Launch) && q.Commit == d.CICommit && f.Stale != nil && f.Complete != nil &&
		f.Jobs != nil && *f.Jobs >= 0 && *f.Jobs <= 10000 && f.Pending != nil && *f.Pending >= 0 && *f.Pending <= 10000
}

func reportMAC(key string, body []byte) []byte {
	k, _ := hex.DecodeString(key) // binding is validated at startup
	m := hmac.New(sha256.New, k)
	m.Write([]byte(reportDomain))
	m.Write(body)
	return m.Sum(nil)
}

// Under the same write lock as state transitions, consume the capability
// before inference. A timeout or crash never permits re-spending it. No DB
// transaction or lock survives the network call.
func (s *Store) claimReport(d *liveDemoConfig, id string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _, expected, err := ValidateLaunchSpec(d.spec("oneshot"))
	if err != nil {
		return time.Time{}, false
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return time.Time{}, false
	}
	defer tx.Rollback()
	l, err := launchFrom(tx, id)
	var plan LaunchPlan
	if err != nil || l.State != StateRunning || l.TargetID != d.TargetID || l.SpecDigest != expected ||
		l.expiresMS <= s.now().UnixMilli() || json.Unmarshal(l.Plan, &plan) != nil ||
		plan.Target["demo_host_key_id"] != d.HostKeyID || plan.Target["verifier_key_id"] == "" {
		return time.Time{}, false
	}
	a, err := s.dispatchEvidence(tx, l.Launch)
	if err != nil || a == nil || a.Status != "verified" {
		return time.Time{}, false
	}
	var claimed bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM launch_events WHERE launch_id=? AND actor=?)", id, reportActor).Scan(&claimed); err != nil || claimed {
		return time.Time{}, false
	}
	before := l.eventSeq
	const reason = "One-Shot requested a single model decision on projected CI status"
	if appendLaunchEvent(tx, &l, "progress", reportActor, reason, nil) != nil || l.eventSeq == before {
		return time.Time{}, false
	}
	op := Operation{Actor: Actor{Kind: "service", Subject: reportActor}, Action: "launch.report.requested",
		Reason: reason, Resource: "launch:" + l.ID, Run: l.ID, RequestID: "oneshot-" + newID()}
	if _, err = appendAudit(tx, op, "committed"); err != nil || tx.Commit() != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(l.expiresMS), true
}

func (s *Server) oneShotReport(w http.ResponseWriter, r *http.Request) {
	deny := func() { jsonResponse(w, http.StatusForbidden, map[string]string{"error": "report_unavailable"}) }
	ip, err := s.clientIP(r)
	if err != nil || s.limited("ip", ip) || s.Assistant == nil || s.Assistant.client == nil ||
		r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" ||
		r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Origin") != "" ||
		len(r.Header.Values("X-AgentGate-Report")) != 1 {
		deny()
		return
	}
	d := s.Assistant.live
	mac, err := hex.DecodeString(r.Header.Get("X-AgentGate-Report"))
	if err != nil || len(mac) != sha256.Size || d == nil || d.OneShotImage == "" || len(d.RelayKey) != 64 {
		deny()
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1025))
	var q reportRequest
	if err != nil || len(raw) > 1024 || !hmac.Equal(mac, reportMAC(d.RelayKey, raw)) ||
		hostproto.DecodeStrict(raw, &q) != nil || !q.valid(d) {
		deny()
		return
	}
	deadline, ok := s.Store.claimReport(d, q.Launch)
	if !ok {
		deny()
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(40 * time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), deadline.Sub(s.Store.now()))
	defer cancel()
	facts, _ := json.Marshal(q.Facts)
	decision, err := s.Assistant.inferAttempts(ctx, reportPrompt, AssistantInput{Message: string(facts)}, 1)
	if err != nil || decision.Tool != "answer" || ctx.Err() != nil {
		deny()
		return
	}
	switch decision.Text {
	case "REVIEW", "REFRESH", "INSPECT", "WAIT", "INVESTIGATE":
	default:
		deny()
		return
	}
	l, err := launchFrom(s.Store.DB, q.Launch)
	if err != nil || l.State != StateRunning || !s.Store.now().Before(deadline) {
		deny()
		return
	}
	jsonResponse(w, 200, map[string]string{"decision": decision.Text})
}
