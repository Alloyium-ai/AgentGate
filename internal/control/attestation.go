// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"alloyium.local/kernel-poc/internal/hostproto"
)

// Trust comes exclusively from the operator. A target, profile or launch
// request cannot select the authority, the transport, or the baseline.
type verifierPin struct {
	TargetID  string `json:"target_id"`
	HostKeyID string `json:"host_key_id"`
	PublicKey string `json:"public_key"`
	Baseline  string `json:"baseline_sha256"`
	Socket    string `json:"socket"`
	Listen    bool   `json:"listen,omitempty"`
	listener  *net.UnixListener
	key       ed25519.PublicKey
}

func (s *Store) loadVerifier(path string) error {
	if path == "" {
		return nil
	}
	var p verifierPin
	invalid := errors.New("invalid AGENTGATE_VERIFIER_FILE or verifier key shared with a service or host")
	raw, e := os.ReadFile(path)
	if e != nil || len(raw) > 8192 || hostproto.DecodeStrict(raw, &p) != nil || !filepath.IsAbs(p.Socket) ||
		!hostproto.NewChallenge(p.TargetID, p.HostKeyID).Valid() || !regexp.MustCompile("^[0-9a-f]{64}$").MatchString(p.Baseline) {
		return invalid
	}
	if p.key, e = hostproto.DecodeKey(p.PublicKey); e != nil {
		return invalid
	}
	id := hostproto.KeyID(p.key)
	var shared bool
	if e = s.DB.QueryRow("SELECT EXISTS(SELECT 1 FROM hostd_keys WHERE key_id=? UNION ALL SELECT 1 FROM job_keys WHERE key_id=?)", id, id).Scan(&shared); e != nil || shared ||
		id == s.JobKeyID() || id == p.HostKeyID || bytes.Equal(p.key, s.Authority.Public().(ed25519.PublicKey)) {
		return invalid
	}
	s.verifier = &p
	return nil
}

// ListenVerifier creates only the dedicated reverse-connection endpoint.
// CLI and backup invocations that also open a Store never own the socket.
func (s *Store) ListenVerifier() (func(), error) {
	p := s.verifier
	if p == nil || !p.Listen {
		return func() {}, nil
	}
	if st, e := os.Lstat(p.Socket); e == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("verifier socket occupied")
		}
		if active, e := net.DialTimeout("unix", p.Socket, time.Second); e == nil {
			active.Close()
			return nil, errors.New("verifier already listening")
		}
		if e = os.Remove(p.Socket); e != nil {
			return nil, e
		}
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: p.Socket, Net: "unix"})
	if e != nil {
		return nil, e
	}
	// Two separate, operator-controlled mount namespaces. Privately traverse
	// this directory only as the service and hypervisor accounts.
	if e = os.Chmod(p.Socket, 0666); e != nil {
		l.Close()
		return nil, e
	}
	p.listener = l
	return func() { l.Close() }, nil
}

func (p *verifierPin) stream(deadline time.Time) (net.Conn, error) {
	if !p.Listen {
		return net.DialTimeout("unix", p.Socket, 300*time.Millisecond)
	}
	if p.listener == nil {
		return nil, errors.New("verifier listener unavailable")
	}
	if e := p.listener.SetDeadline(deadline); e != nil {
		return nil, e
	}
	return p.listener.AcceptUnix()
}

// The status describes this challenge only. A successful response never
// promotes target-originated events or the receipt's kernel_verified bit.
type Attestation struct {
	Status    string                `json:"status"`
	CheckedMS int64                 `json:"checked_ms,omitempty"`
	Envelope  *hostproto.Envelope   `json:"envelope,omitempty"`
	Report    *hostproto.HostReport `json:"report,omitempty"`
}

func (s *Store) challenge(c hostproto.Challenge) *Attestation {
	p := s.verifier
	if p == nil || p.TargetID != c.TargetID {
		return nil
	}
	if p.HostKeyID != c.HostKeyID || !c.Valid() {
		return &Attestation{Status: "mismatch"}
	}
	// Private Unix stream, one line in each direction. Bound the total
	// deadline as this decision is on the dispatch path.
	deadline := time.Now().Add(1500 * time.Millisecond)
	conn, e := p.stream(time.Now().Add(400 * time.Millisecond))
	unavailable := &Attestation{Status: "unavailable"}
	if e != nil {
		return unavailable
	}
	defer conn.Close()
	if conn.SetDeadline(deadline) != nil || json.NewEncoder(conn).Encode(c) != nil {
		return unavailable
	}
	raw, e := bufio.NewReaderSize(conn, 8192).ReadSlice('\n')
	if e != nil {
		return unavailable
	}
	env, e := hostproto.DecodeEnvelope(raw)
	at := s.now()
	report, verifyErr := hostproto.VerifyReport(env, p.key, p.Baseline, c, at)
	if e != nil || verifyErr != nil {
		return &Attestation{Status: "rejected"}
	}
	return &Attestation{Status: "verified", CheckedMS: at.UnixMilli(), Envelope: &env, Report: &report}
}

func (s *Store) checkTarget(t *Target) {
	if s.verifier == nil || s.verifier.TargetID != t.ID {
		return
	}
	if !t.Online || t.State != "active" {
		t.Attestation = &Attestation{Status: "offline"}
		return
	}
	t.Attestation = s.challenge(hostproto.NewChallenge(t.ID, t.HostKeyID))
}

const verifierActor = "service:host-verifier"

// Immediately before releasing a signed launch, including any redelivery,
// check the *current* VM. Other jobs (especially stop) never depend on this.
func (s *Store) checkDispatch(tx *sql.Tx, target Target, job hostproto.Job, first bool) (bool, error) {
	if job.Type != hostproto.JobLaunch {
		return true, nil
	}
	l, err := launchFrom(tx, job.LaunchID)
	if err != nil {
		return false, err
	}
	var plan LaunchPlan
	if err = json.Unmarshal(l.Plan, &plan); err != nil {
		return false, err
	}
	configured := s.verifier != nil && s.verifier.TargetID == target.ID
	if !configured && plan.Target["verifier_key_id"] == "" {
		return true, nil
	}
	c := hostproto.NewChallenge(target.ID, target.HostKeyID)
	c.LaunchID, c.JobID, c.PolicyDigest, c.SpecDigest = l.ID, job.ID, l.PolicyDigest, l.SpecDigest
	a := &Attestation{Status: "mismatch"}
	if configured && job.TargetID == l.TargetID && l.TargetID == target.ID && job.PolicyDigest == l.PolicyDigest && job.SpecDigest == l.SpecDigest &&
		(plan.Target["verifier_key_id"] == "" || (plan.Target["verifier_key_id"] == hostproto.KeyID(s.verifier.key) && plan.Target["verifier_baseline"] == s.verifier.Baseline)) {
		a = s.challenge(c)
	}
	if a.Status != "verified" {
		// A prior delivery could already be executing. Never describe it as
		// "not started" or prevent the normal stop/expiry machinery.
		if !first {
			return false, nil
		}
		return false, s.cancelJobs(tx, "id=?", []any{job.ID}, Actor{Kind: "service", Subject: verifierActor}, "attestation_failed", "Independent host attestation failed ("+a.Status+"). The job was withheld.")
	}
	err = appendLaunchEvent(tx, &l, "attestation", verifierActor, "Independent host check passed before dispatch", map[string]any{"checked_ms": a.CheckedMS, "envelope": a.Envelope})
	return err == nil, err
}

// Replay the cryptographic verification at the original acceptance time,
// using the immutable event and current trust pin. Never fetch a fresh
// attestation for a historical run or render a stored boolean as proof.
func (s *Store) dispatchEvidence(q queryer, l Launch) (*Attestation, error) {
	var raw, jobID string
	err := q.QueryRow("SELECT e.data,j.id FROM launch_events e JOIN jobs j ON j.launch_id=e.launch_id AND j.type='launch' WHERE e.launch_id=? AND e.kind='attestation' AND e.actor=? ORDER BY e.seq DESC LIMIT 1", l.ID, verifierActor).Scan(&raw, &jobID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p := s.verifier
	if p == nil || l.TargetID != p.TargetID {
		return &Attestation{Status: "untrusted"}, nil
	}
	var a Attestation
	rejected := &Attestation{Status: "rejected"}
	if hostproto.DecodeStrict([]byte(raw), &a) != nil || a.Envelope == nil || a.CheckedMS <= 0 {
		return rejected, nil
	}
	var original hostproto.HostReport
	if hostproto.Open(*a.Envelope, hostproto.DomainAttestation, p.key, &original) != nil {
		return rejected, nil
	}
	c := hostproto.Challenge{TargetID: l.TargetID, HostKeyID: p.HostKeyID, Nonce: original.Challenge.Nonce, LaunchID: l.ID, JobID: jobID, PolicyDigest: l.PolicyDigest, SpecDigest: l.SpecDigest}
	report, err := hostproto.VerifyReport(*a.Envelope, p.key, p.Baseline, c, time.UnixMilli(a.CheckedMS))
	if err != nil {
		return rejected, nil
	}
	a.Status, a.Report = "verified", &report
	return &a, nil
}
