// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package main

import (
	"fmt"
	"io"
	"sync"
)

// demoFeed copies a small, fixed set of real ring decisions to the launcher's
// private guard log. Never relay arbitrary filenames, peer addresses or bytes.
// Raw evidence collection is independent and never waits for the UI.
type demoFeed struct {
	lines chan string
	done  chan struct{}
	mu    sync.Mutex
	seen  map[string]bool
}

func newDemoFeed(w io.Writer) *demoFeed {
	f := &demoFeed{lines: make(chan string, 16), done: make(chan struct{}), seen: map[string]bool{}}
	go func() {
		defer close(f.done)
		for line := range f.lines {
			_, _ = io.WriteString(w, line)
		}
	}()
	return f
}

func (f *demoFeed) close() { close(f.lines); <-f.done }

const demoRoot = "/var/lib/agentgate/workspace/"

func (f *demoFeed) file(d denial, allowed bool) {
	if f == nil || d.Sequence == 0 {
		return
	}
	if d.Operation == "eventfd_write" {
		f.record(d.Operation, "job-local", d.Sequence, d.Rule, allowed)
		return
	}
	if d.Operation == "execute" && d.Path == "/usr/local/bin/node" {
		f.record(d.Operation, d.Path, d.Sequence, d.Rule, allowed)
		return
	}
	if d.Operation != "read" && d.Operation != "write" {
		return
	}
	switch d.Path {
	case demoRoot + "demo-cases.json", demoRoot + "demo-results.json", "/opt/agentgate/denied.txt":
		f.record(d.Operation, d.Path, d.Sequence, d.Rule, allowed)
	}
}

func (f *demoFeed) network(e event) {
	if f != nil && e.Hook == 1 && e.Protocol == 6 && e.Port == 8080 && e.Address == [16]byte{10, 10, 10, 10} {
		f.record("connect", "10.10.10.10:8080", e.Sequence, e.RuleIndex, e.Allowed == 1)
	}
	if f != nil && e.Hook == 1 && e.Protocol == 6 && e.Port == 443 && e.Address == [16]byte{192, 0, 2, 1} {
		f.record("connect", "192.0.2.1:443", e.Sequence, e.RuleIndex, e.Allowed == 1)
	}
}

func (f *demoFeed) record(op, target string, seq uint64, rule uint32, allowed bool) {
	effect := "deny"
	if allowed {
		effect = "allow"
	}
	key := op + " " + effect + " " + target
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen[key] {
		return
	}
	select {
	case f.lines <- fmt.Sprintf("agentgate.guard.v1 %s %d %d\n", key, seq, rule):
		f.seen[key] = true
	default:
	}
}
