// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package access

import (
	"errors"
	"net/netip"
	"path"
	"strings"
	"unicode"

	"alloyium.local/kernel-poc/internal/fsrules"
	"alloyium.local/kernel-poc/internal/netrules"
	"alloyium.local/kernel-poc/internal/openrules"
	"alloyium.local/kernel-poc/internal/pocpolicy"
)

// Attempt describes one outbound endpoint or resolved path inside the target.
// It is data for a compiler lookup. It never becomes a dial or filesystem call.
type Attempt struct {
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Protocol  string `json:"protocol,omitempty"`
	Port      int    `json:"port,omitempty"`
}

type Evaluation struct {
	Effect   string `json:"effect"`
	Rule     string `json:"rule"`
	Selector string `json:"selector,omitempty"`
	Reason   string `json:"reason"`
}

// Evaluate uses a single instant inside a synthetic validity interval. This
// answers a base-policy question without creating a domain or issuing a grant.
func Evaluate(doc pocpolicy.Document, a Attempt) (Evaluation, error) {
	if err := doc.Validate(); err != nil {
		return Evaluation{}, err
	}
	switch a.Operation {
	case "connect":
		return evaluateEndpoint(doc, a)
	case "read", "write", "execute":
		return evaluateFile(doc, a)
	default:
		return Evaluation{}, errors.New("Choose connect, read, write or execute.")
	}
}

func evaluateEndpoint(doc pocpolicy.Document, a Attempt) (Evaluation, error) {
	ip, err := netip.ParseAddr(a.Target)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return Evaluation{}, errors.New("Enter a literal IPv4 or IPv6 address without a port or zone.")
	}
	if a.Port < 1 || a.Port > 65535 || (a.Protocol != "tcp" && a.Protocol != "udp") {
		return Evaluation{}, errors.New("Choose TCP or UDP and a port from 1 to 65535.")
	}
	proto := uint8(netrules.TCP)
	if a.Protocol == "udp" {
		proto = netrules.UDP
	}
	compiled, err := doc.Compile(1, 2)
	if err != nil {
		return Evaluation{}, err
	}
	result := netrules.Evaluate(compiled.Policy, netrules.Endpoint{Address: ip, Protocol: proto, Port: uint16(a.Port)}, 1)
	out := Evaluation{Effect: "deny", Rule: "default-deny", Reason: "No rule permits this address, protocol and port."}
	if result.RuleIndex > 0 {
		out.Rule = compiled.RuleIDs[result.RuleIndex-1]
		if result.Allowed {
			out.Effect = "allow"
		}
		switch {
		case strings.HasPrefix(out.Rule, "public-"):
			out.Reason = "This protocol and port are open to public IPv4 addresses."
		case strings.HasPrefix(out.Rule, "dns-"):
			out.Reason = "The address matches an approved DNS resolver on port 53."
		case strings.HasPrefix(out.Rule, "reserved-"):
			out.Reason = "The public web rule excludes addresses reserved for documentation."
		default:
			out.Reason = "The address and port match the exact " + doc.Endpoint().Kind + " endpoint."
		}
	} else if ip.Is6() {
		out.Rule, out.Reason = "ipv6-deny", "This profile denies IPv6 traffic."
	} else if result.Reason == "pilot-lan-boundary" {
		out.Rule, out.Reason = result.Reason, "The network boundary blocks this address. Only the exact private endpoint is exempt."
	} else if result.Reason == "unsupported-endpoint" {
		out.Rule, out.Reason = result.Reason, "The network guard rejects this destination address."
	}
	return out, nil
}

func evaluateFile(doc pocpolicy.Document, a Attempt) (Evaluation, error) {
	if a.Protocol != "" || a.Port != 0 || !path.IsAbs(a.Target) || path.Clean(a.Target) != a.Target ||
		len(a.Target) >= openrules.MaxPath || strings.IndexFunc(a.Target, unicode.IsControl) >= 0 {
		return Evaluation{}, errors.New("Enter a canonical absolute path inside the container without a protocol or port.")
	}
	for _, part := range strings.Split(a.Target, "/") {
		if len(part) >= openrules.NameSize {
			return Evaluation{}, errors.New("Each path component must fit in 255 bytes.")
		}
	}
	if doc.Filesystem == nil {
		return Evaluation{Effect: "uncontrolled", Rule: "network-only", Reason: "This version has no filesystem controls."}, nil
	}
	files, programs, err := doc.Filesystem.Rules()
	if err != nil {
		return Evaluation{}, err
	}
	plan, err := fsrules.Compile(files, programs, 1, 1, 2)
	if err != nil {
		return Evaluation{}, err
	}
	effect, id := plan.Match(a.Target, a.Operation)
	if id == "" {
		return Evaluation{Effect: "deny", Rule: "default-deny", Reason: "No rule permits this operation at this path."}, nil
	}
	out := Evaluation{Effect: effect, Rule: id, Reason: "The matching file rule permits this operation."}
	if effect == "deny" {
		out.Reason = "An explicit deny protects this path and everything beneath it."
	} else if a.Operation == "execute" {
		out.Reason = "The program is inside an executable tree."
	}
	for _, r := range files.Rules {
		if r.ID == id {
			out.Selector = r.Selector.Path
			return out, nil
		}
	}
	for _, r := range programs.Rules {
		if r.ID == id {
			out.Selector = r.Selector.Path
			return out, nil
		}
	}
	return Evaluation{}, errors.New("The compiled file rule could not be identified.")
}
