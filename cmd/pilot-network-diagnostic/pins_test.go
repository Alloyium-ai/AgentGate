// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package main

import (
	"strings"
	"testing"
)

func TestDiagnosticMapNamesPreserveStdioAndEncodeGlobalData(t *testing.T) {
	for _, prefix := range []string{"map-", "map-0-", "map-1-"} {
		names, err := diagnosticMapNames(prefix, []string{"owned", "stdio", ".rodata", ".data", ".bss", "_rodata"})
		if err != nil {
			t.Fatal(err)
		}
		if names["owned"] != prefix+"owned" || names["stdio"] != prefix+"stdio" || names[".rodata"] != prefix+"map-2e726f64617461" {
			t.Fatalf("unexpected map names: %v", names)
		}
		seen := map[string]bool{}
		for _, path := range names {
			if seen[path] || strings.ContainsAny(path, "./") || !strings.HasPrefix(path, prefix) {
				t.Fatalf("invalid or ambiguous bpffs path %q", path)
			}
			seen[path] = true
		}
		for _, invalid := range [][]string{{""}, {"a/b"}, {"..\\other"}, {".rodata", "map-2e726f64617461"}, {strings.Repeat("x", 255)}} {
			if _, err := diagnosticMapNames(prefix, invalid); err == nil {
				t.Fatalf("accepted invalid map names %v", invalid)
			}
		}
	}
}

func TestParsePopulationFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name, events string
		empty, valid bool
	}{
		{"empty", "populated 0\nfrozen 0\n", true, true},
		{"active", "populated 1\nfrozen 0\n", false, true},
		{"missing", "frozen 0\n", false, false},
		{"ambiguous", "populated 00\n", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			empty, err := parsePopulation([]byte(test.events))
			if empty != test.empty || (err == nil) != test.valid {
				t.Fatalf("empty=%v error=%v", empty, err)
			}
		})
	}
}
