// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package hostproto

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestVerifierRejectsSubstitution(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	id, d := strings.Repeat("a", 32), strings.Repeat("b", 64)
	c := NewChallenge(id, KeyID(host))
	c.LaunchID, c.JobID, c.SpecDigest, c.PolicyDigest = id, id, d, d
	now := time.Now()
	inputs := BootInputs{QEMU: d, Kernel: d, Initrd: d, Command: d}
	good := HostReport{Inputs: inputs, Challenge: c, MeasuredMS: now.UnixMilli(), ExpiresMS: now.Add(30 * time.Second).UnixMilli(), Baseline: inputs.Digest(), Instance: d}
	check := func(r HostReport, secret ed25519.PrivateKey, public ed25519.PublicKey, want bool) {
		t.Helper()
		env, e := Seal(DomainAttestation, secret, r)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = VerifyReport(env, public, good.Baseline, c, now); (e == nil) != want {
			t.Fatalf("wrong verification decision: %v", e)
		}
	}
	check(good, priv, pub, true)
	check(good, hostPriv, host, false)
	check(good, hostPriv, pub, false)
	for _, modify := range []func(*HostReport){
		func(r *HostReport) { r.Challenge.Nonce = d },
		func(r *HostReport) { r.Challenge.HostKeyID = KeyID(pub) },
		func(r *HostReport) { r.Challenge.SpecDigest = good.Baseline },
		func(r *HostReport) { r.Challenge.PolicyDigest = good.Baseline },
		func(r *HostReport) { r.Challenge.LaunchID = d[:32] },
		func(r *HostReport) { r.Challenge.JobID = d[:32] },
		func(r *HostReport) { r.Challenge.TargetID = d[:32] },
		func(r *HostReport) { r.Inputs.Initrd = good.Baseline },
		func(r *HostReport) { r.Baseline = d },
		func(r *HostReport) { r.Instance = "" },
		func(r *HostReport) { r.MeasuredMS += 5000 },
		func(r *HostReport) { r.ExpiresMS++ },
		func(r *HostReport) { r.MeasuredMS -= 30000; r.ExpiresMS -= 30000 },
	} {
		r := good
		modify(&r)
		check(r, priv, pub, false)
	}
}
