// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"alloyium.local/kernel-poc/internal/hostproto"
)

// Use a real Unix stream and a separate key, including for tests where a
// stale or new key is deliberately substituted after a launch is queued.
func testVerifier(t *testing.T, f *provFixture, bad bool) {
	t.Helper()
	live := f.srv.Assistant.live
	dir := t.TempDir()
	socket := filepath.Join(dir, "v")
	listener := must(net.Listen("unix", socket))
	pub, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	m := hostproto.BootInputs{QEMU: d, Kernel: d, Initrd: d, Command: d}
	pin := verifierPin{TargetID: live.TargetID, HostKeyID: live.HostKeyID, Baseline: m.Digest(), PublicKey: hostproto.EncodeKey(pub), Socket: socket}
	file := filepath.Join(dir, "pin")
	set := func(p verifierPin) error {
		if e := os.WriteFile(file, must(json.Marshal(p)), 0600); e != nil {
			t.Fatal(e)
		}
		return f.s.loadVerifier(file)
	}
	other, _ := f.enrolledTarget()
	for _, key := range []string{f.s.JobPublicKey(), hostproto.EncodeKey(f.s.Authority.Public().(ed25519.PublicKey)), must(f.s.TargetDetail(other.id)).HostPublicKey} {
		x := pin
		x.PublicKey = key
		if set(x) == nil {
			t.Fatal("accepted shared authority")
		}
	}
	if e = set(pin); e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	t.Cleanup(func() { listener.Close(); <-done })
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var c hostproto.Challenge
			if json.NewDecoder(conn).Decode(&c) == nil {
				now := f.now()
				if bad {
					c.Nonce = strings.Repeat("b", 64)
				}
				r := hostproto.HostReport{Challenge: c, MeasuredMS: now.UnixMilli(), ExpiresMS: now.Add(30 * time.Second).UnixMilli(), Instance: d, Inputs: m, Baseline: m.Digest()}
				_ = json.NewEncoder(conn).Encode(must(hostproto.Seal(hostproto.DomainAttestation, private, r)))
			}
			conn.Close()
		}
	}()
}

func TestVerifierAtDispatch(t *testing.T) {
	f, h, editor := liveFixture(t, false)
	testVerifier(t, f, false)
	target := must(f.s.TargetDetail(h.id))
	if target.KernelVerified || target.Attestation.Status != "verified" || target.Attestation.Report.Challenge.JobID != "" {
		t.Fatal(target.Attestation)
	}
	id := livePost(t, f, editor, newID(), liveBody, 200)["launch_id"].(string)
	if must(f.s.LaunchDetail(id)).Attestation != nil {
		t.Fatal("target check copied to undelivered launch")
	}
	jobs := h.poll()
	if len(jobs) != 1 {
		t.Fatal(jobs)
	}
	launch := must(f.s.LaunchDetail(id))
	a := launch.Attestation
	if launch.KernelVerified || a == nil || a.Status != "verified" || a.Report.Challenge.JobID != jobs[0].ID || a.Report.Challenge.PolicyDigest != launch.PolicyDigest || a.Report.Challenge.Nonce == target.Attestation.Report.Challenge.Nonce {
		t.Fatal(a)
	}
	f.advance(time.Hour)
	if must(f.s.TargetDetail(h.id)).Attestation.Status != "offline" || must(f.s.LaunchDetail(id)).Attestation.Status != "verified" {
		t.Fatal("confused current with historical evidence")
	}
	f.s.verifier.Baseline = strings.Repeat("f", 64)
	if must(f.s.LaunchDetail(id)).Attestation.Status != "rejected" {
		t.Fatal("accepted changed pin")
	}
	f.s.verifier = nil
	if must(f.s.LaunchDetail(id)).Attestation.Status != "untrusted" {
		t.Fatal("trusted missing pin")
	}
}

func TestDispatchWithholdsUnverifiedLaunch(t *testing.T) {
	for _, mode := range []string{"replay", "removed", "changed", "down"} {
		t.Run(mode, func(t *testing.T) {
			f, h, editor := liveFixture(t, false)
			testVerifier(t, f, true)
			id := livePost(t, f, editor, newID(), liveBody, 200)["launch_id"].(string)
			switch mode {
			case "removed":
				f.s.verifier = nil
			case "changed":
				f.s.verifier.HostKeyID = "other"
			case "down":
				f.s.verifier.Socket += "-missing"
			}
			if len(h.poll()) != 0 {
				t.Fatal("unverified launch escaped")
			}
			l := must(f.s.LaunchDetail(id))
			if l.State != StateFailed || !strings.Contains(l.TerminalReason, "attestation") || l.Receipt != nil || l.Attestation != nil {
				t.Fatal(l.State, l.TerminalReason)
			}
		})
	}
}

func TestCICommandNeedsPinnedVerifier(t *testing.T) {
	f, h, editor := liveFixture(t, false)
	cfg := f.srv.Assistant.live
	const msg = `{"message":"Check PR CI status"}`
	livePost(t, f, editor, newID(), msg, 403)
	cfg.CICommit = strings.Repeat("e", 64)
	livePost(t, f, editor, newID(), msg, 403)
	testVerifier(t, f, false)
	livePost(t, f, f.human("oidc:viewer", "viewers"), newID(), msg, 403)
	livePost(t, f, f.launcher(), newID(), msg, 403)
	livePost(t, f, editor, newID(), `{"message":"check PR CI status on a different repo"}`, 422)
	livePost(t, f, editor, newID(), `{"message":"check CI","sha":"abc"}`, 422)
	one := livePost(t, f, editor, newID(), msg, 200)
	if one["planner"] != "fixed" || one["strategy"] != "ci" {
		t.Fatal(one)
	}
	jobs := h.poll()
	if len(jobs) != 1 {
		t.Fatal(jobs)
	}
	l := must(f.s.LaunchDetail(jobs[0].LaunchID))
	spec, _, _, e := ValidateLaunchSpec(l.Spec)
	if e != nil || l.Name != "ci-check" || spec.Agent.Command[6] != cfg.CICommit || spec.Agent.Command[5] != "ci" || spec.Agent.Image != cfg.Image || len(spec.Mounts)+len(spec.Secrets)+len(spec.Agent.Env) != 0 || l.Attestation == nil || l.Attestation.Status != "verified" {
		t.Fatal("CI binding", e)
	}
}

func TestReverseVerifier(t *testing.T) {
	f, h, _ := liveFixture(t, false)
	cfg := f.srv.Assistant.live
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("b", 64)
	m := hostproto.BootInputs{Kernel: d, QEMU: d, Initrd: d, Command: d}
	p := &verifierPin{TargetID: h.id, HostKeyID: cfg.HostKeyID, Socket: filepath.Join(t.TempDir(), "control"), Listen: true, Baseline: m.Digest(), key: pub}
	f.s.verifier = p
	defer must(f.s.ListenVerifier())()
	c := must(net.Dial("unix", p.Socket))
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		var req hostproto.Challenge
		if err := json.NewDecoder(c).Decode(&req); err != nil {
			done <- err
			return
		}
		at := f.now()
		r := hostproto.HostReport{Challenge: req, MeasuredMS: at.UnixMilli(), ExpiresMS: at.Add(30 * time.Second).UnixMilli(), Instance: d, Inputs: m, Baseline: m.Digest()}
		env := must(hostproto.Seal(hostproto.DomainAttestation, key, r))
		done <- json.NewEncoder(c).Encode(env)
	}()
	a := must(f.s.TargetDetail(h.id)).Attestation
	if e = <-done; e != nil || a == nil || a.Status != "verified" {
		t.Fatal("reverse check", a, e)
	}
}
