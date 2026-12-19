// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package hostproto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// A target check has no launch fields. A dispatch check is bound to the
// exact signed job. Neither kind can stand in for the other.
type Challenge struct {
	TargetID     string `json:"target_id"`
	HostKeyID    string `json:"host_key_id"`
	Nonce        string `json:"nonce"`
	LaunchID     string `json:"launch_id,omitempty"`
	JobID        string `json:"job_id,omitempty"`
	PolicyDigest string `json:"policy_digest,omitempty"`
	SpecDigest   string `json:"spec_digest,omitempty"`
}

func NewChallenge(target, key string) Challenge {
	var n [32]byte
	rand.Read(n[:])
	return Challenge{TargetID: target, HostKeyID: key, Nonce: hex.EncodeToString(n[:])}
}

func (c Challenge) Valid() bool {
	if !validID(c.TargetID) || !strings.HasPrefix(c.HostKeyID, "ed25519:") || !validID(strings.TrimPrefix(c.HostKeyID, "ed25519:")) || !validDigest(c.Nonce) {
		return false
	}
	if c.LaunchID == "" {
		return c.JobID == "" && c.SpecDigest == "" && c.PolicyDigest == ""
	}
	return validID(c.LaunchID) && validID(c.JobID) && validDigest(c.PolicyDigest) && validDigest(c.SpecDigest)
}

// BootInputs is the full set of host-observed measurements. It makes
// no claim about runtime events, guest software or the writable disk.
type BootInputs struct {
	QEMU    string `json:"qemu_sha256"`
	Kernel  string `json:"kernel_sha256"`
	Initrd  string `json:"initrd_sha256"`
	Command string `json:"argv_sha256"`
}

func (b BootInputs) Digest() string {
	if !validDigest(b.QEMU) || !validDigest(b.Kernel) || !validDigest(b.Initrd) || !validDigest(b.Command) {
		return ""
	}
	raw, _ := json.Marshal(b)
	return SHA256Hex(raw)
}

type HostReport struct {
	Inputs     BootInputs `json:"inputs"`
	Challenge  Challenge  `json:"challenge"`
	MeasuredMS int64      `json:"measured_ms"`
	ExpiresMS  int64      `json:"expires_ms"`
	Instance   string     `json:"instance"`
	Baseline   string     `json:"baseline_sha256"`
}

func VerifyReport(env Envelope, key ed25519.PublicKey, baseline string, want Challenge, at time.Time) (HostReport, error) {
	var r HostReport
	if !want.Valid() || env.KeyID == want.HostKeyID || !validDigest(baseline) ||
		Open(env, DomainAttestation, key, &r) != nil || r.Challenge != want || r.Baseline != baseline || r.Inputs.Digest() != baseline || !validDigest(r.Instance) ||
		r.MeasuredMS <= 0 || r.MeasuredMS > at.UnixMilli()+1000 || r.ExpiresMS <= at.UnixMilli() ||
		r.ExpiresMS <= r.MeasuredMS || r.ExpiresMS-r.MeasuredMS > 30000 {
		return HostReport{}, errors.New("invalid, mismatched or expired independent host report")
	}
	return r, nil
}
