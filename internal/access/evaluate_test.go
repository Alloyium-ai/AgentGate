// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package access

import (
	"strings"
	"testing"
)

func TestEvaluateCompiledNetwork(t *testing.T) {
	d := full(t)
	for _, c := range []struct {
		address, protocol string
		port              int
		effect, rule      string
	}{
		{"1.1.1.1", "tcp", 80, "allow", "public-tcp-80"},
		{"1.1.1.1", "udp", 443, "allow", "public-udp-443"},
		{"1.1.1.1", "udp", 53, "allow", "dns-1-udp"},
		{"8.8.8.8", "udp", 53, "deny", "default-deny"},
		{"1.1.1.1", "tcp", 8080, "deny", "default-deny"},
		{"192.168.1.9", "tcp", 443, "deny", "pilot-lan-boundary"},
		{"203.0.113.1", "tcp", 443, "deny", "reserved-tcp-443-2"},
		{"2606:4700:4700::1111", "tcp", 443, "deny", "ipv6-deny"},
		{"10.10.10.10", "tcp", 8080, "allow", "taskboard-exact"},
		{"10.10.10.10", "udp", 8080, "deny", "pilot-lan-boundary"},
	} {
		got, err := Evaluate(d, Attempt{"connect", c.address, c.protocol, c.port})
		if err != nil || got.Effect != c.effect || got.Rule != c.rule || got.Reason == "" {
			t.Errorf("%+v: got %+v (%v)", c, got, err)
		}
	}
}

func TestEvaluateFileUsesWinningRule(t *testing.T) {
	d := full(t)
	for _, c := range []struct{ operation, target, effect, selector string }{
		{"read", "/", "allow", "/"},
		{"read", "/etc/config", "allow", "/etc"},
		{"read", "/etc/shadow", "deny", "/etc/shadow"},
		{"read", "/etc/shadow.d/config", "allow", "/etc"},
		{"read", "/proc/sys/net", "deny", "/proc/sys"},
		{"write", "/etc/config", "deny", ""},
		{"write", "/tmp/build.log", "allow", "/tmp"},
		{"write", "/tmp-other/job", "deny", ""},
		{"write", "/dev/null", "allow", "/dev/null"},
		{"write", "/dev/null/file", "deny", ""},
		{"execute", "/usr/bin/python3", "allow", "/usr"},
		{"execute", "/tmp/program", "deny", ""},
		{"execute", "/etc/shadow", "deny", "/etc/shadow"},
	} {
		got, err := Evaluate(d, Attempt{Operation: c.operation, Target: c.target})
		if err != nil || got.Effect != c.effect || got.Selector != c.selector || got.Rule == "" || got.Reason == "" {
			t.Errorf("%+v: got %+v (%v)", c, got, err)
		}
	}
	got, err := Evaluate(v1(t), Attempt{Operation: "read", Target: "/tmp/file"})
	if err != nil || got.Effect != "uncontrolled" {
		t.Fatalf("network only %+v %v", got, err)
	}
}

func TestEvaluateRejectsAmbiguousInputs(t *testing.T) {
	d := full(t)
	for _, a := range []Attempt{
		{"connect", "example.com", "tcp", 443}, {"connect", "::ffff:1.1.1.1", "tcp", 443},
		{"connect", "::1%eth0", "tcp", 80}, {"connect", "1.1.1.1", "icmp", 1},
		{"connect", "1.1.1.1", "tcp", 0}, {"connect", "1.1.1.1", "tcp", 65536},
		{"read", "/tmp/../etc", "", 0}, {"write", "relative", "", 0},
		{"execute", "/usr/bin", "tcp", 80}, {"read", "/tmp/" + strings.Repeat("a", 256), "", 0},
		{"grant", "/usr/bin", "", 0}, {"read", "/tmp/file\x00", "", 0},
	} {
		if _, err := Evaluate(d, a); err == nil {
			t.Errorf("accepted %+v", a)
		}
	}
}
