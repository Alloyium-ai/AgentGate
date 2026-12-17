// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package main

import (
	"bytes"
	"testing"
)

func TestDemoFeedIsBoundedAndFiltersUnrelatedEvents(t *testing.T) {
	var b bytes.Buffer
	f := newDemoFeed(&b)
	for i := uint64(1); i < 2000; i++ {
		f.file(denial{Sequence: i, Operation: "read", Path: "/opt/agentgate/denied.txt"}, false)
		f.file(denial{Sequence: i, Operation: "read", Path: "/private/file"}, true)
		f.file(denial{Sequence: i, Operation: "write", Path: demoRoot + "demo-results.json", Rule: 4}, true)
		f.network(event{Sequence: i, Hook: 1, Protocol: 6, Address: [16]byte{192, 0, 2, 1}, Port: 443})
		f.network(event{Sequence: i, Hook: 1, Protocol: 6, Address: [16]byte{192, 0, 2, 2}, Port: 443})
	}
	f.close()
	if b.String() != "agentgate.guard.v1 read deny /opt/agentgate/denied.txt 1 0\nagentgate.guard.v1 write allow /var/lib/agentgate/workspace/demo-results.json 1 4\nagentgate.guard.v1 connect deny 192.0.2.1:443 1 0\n" {
		t.Fatal(b.String())
	}
}

func TestStatusRelayOnlyAtReviewedPort(t *testing.T) {
	var b bytes.Buffer
	f := newDemoFeed(&b)
	for i, port := range []uint32{8081, 8080, 8080} {
		f.network(event{Sequence: uint64(i + 1), Hook: 1, Protocol: 6, Address: [16]byte{10, 10, 10, 10}, Port: port, Allowed: 1})
	}
	f.close()
	if b.String() != "agentgate.guard.v1 connect allow 10.10.10.10:8080 2 0\n" {
		t.Fatal(b.String())
	}
}

func TestReportRuntimeDecision(t *testing.T) {
	var b bytes.Buffer
	f := newDemoFeed(&b)
	for i, path := range []string{"/usr/local/bin/other", "/usr/local/bin/node", "/usr/local/bin/node"} {
		f.file(denial{Sequence: uint64(i + 1), Operation: "execute", Path: path, Rule: 4}, true)
	}
	f.close()
	if b.String() != "agentgate.guard.v1 execute allow /usr/local/bin/node 2 4\n" {
		t.Fatal(b.String())
	}
}

func TestReportCounterDecision(t *testing.T) {
	var b bytes.Buffer
	f := newDemoFeed(&b)
	for i := uint32(19); i <= 23; i++ {
		d := denial{Sequence: uint64(i), Operation: fsOperationName(i), Path: "irrelevant"}
		f.file(d, true)
		f.file(d, true)
		f.file(d, false)
	}
	f.close()
	if b.String() != "agentgate.guard.v1 eventfd_write allow job-local 21 0\nagentgate.guard.v1 eventfd_write deny job-local 21 0\n" {
		t.Fatal(b.String())
	}
}
