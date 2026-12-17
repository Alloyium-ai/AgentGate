// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"alloyium.local/kernel-poc/internal/hostproto"
)

// The model translates text to an intent. It has no AgentGate credentials,
// HTTP tools, execution loop or authority to approve or run a change.
type Assistant struct {
	live                 *liveDemoConfig
	endpoint, model, key string
	client               *http.Client
	slots                chan struct{}
	workloads            map[string]hostproto.LaunchSpec
}

// AssistantFromEnv is deployment-only. Model destinations never come from
// a chat, a launch spec, the browser, or the agent using a bearer token.
func AssistantFromEnv() (*Assistant, error) {
	live, err := loadLiveDemo(os.Getenv("AGENTGATE_LIVE_DEMO_FILE"))
	if err != nil {
		return nil, err
	}
	a := &Assistant{model: strings.TrimSpace(os.Getenv("AGENTGATE_AI_MODEL")), slots: make(chan struct{}, 3), live: live}
	if path := os.Getenv("AGENTGATE_AI_WORKLOADS_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > 1<<20 || hostproto.DecodeStrict(raw, &a.workloads) != nil || len(a.workloads) > 64 {
			return nil, errors.New("invalid assistant workload catalog")
		}
		for name, spec := range a.workloads {
			if !hostproto.NamePattern.MatchString(name) || spec.Name != name || spec.Access.Profile == "" || checkSpec(&spec) != nil {
				return nil, errors.New("assistant workload needs a matching name, stored profile and valid launch spec")
			}
			a.workloads[name] = spec
		}
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("AGENTGATE_AI_BASE_URL")), "/")
	keyPath := os.Getenv("AGENTGATE_AI_KEY_FILE")
	if base == "" && a.model == "" && keyPath == "" {
		return a, nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || a.model == "" || len(a.model) > 128 {
		return nil, errors.New("set AGENTGATE_AI_MODEL and an AI base URL without credentials, query or fragment")
	}
	addr, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (addr.IsLoopback() || addr.IsPrivate() && os.Getenv("AGENTGATE_AI_ALLOW_PRIVATE_HTTP") == "1")) {
		return nil, errors.New("use HTTPS for the assistant or explicitly enable an isolated private HTTP gateway")
	}
	if keyPath != "" {
		info, e := os.Lstat(keyPath)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 8192 {
			return nil, errors.New("AGENTGATE_AI_KEY_FILE must be a private regular file")
		}
		data, e := os.ReadFile(keyPath)
		a.key = strings.TrimSpace(string(data))
		if e != nil || a.key == "" || strings.ContainsAny(a.key, " \r\n\t") {
			return nil, errors.New("invalid assistant key file")
		}
	}
	a.endpoint = base + "/chat/completions"
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.MaxResponseHeaderBytes = 32 << 10
	a.client = &http.Client{Transport: tr, Timeout: 35 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return a, nil
}

// Keep pasted credentials out of inference and out of stored audit reasons.
// This is defense in depth, not a substitute for using the protected dialogs.
var assistantSecret = regexp.MustCompile(`(?i)(-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:sk-[a-z0-9_-]{10,}|agt(?:enr|api|tok)?_[A-Za-z0-9_-]{8,}|gh[pousr]_[a-z0-9]{10,}|github_pat_[a-z0-9_]{12,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.|bearer\s+\S{5,})|(?:passw(?:or)?d|api[-_ ]?key|access[-_ ]?token|client[-_ ]?secret|authorization|private[-_ ]?key|cookie|token|secret)["']?\s*(?:[:=]|\bis\s)\s*\S|https?://[^\s/]+:[^\s/]+@)`)

func (a *Assistant) infer(ctx context.Context, system string, input AssistantInput) (assistantIntent, error) {
	return a.inferAttempts(ctx, system, input, 2)
}

func (a *Assistant) inferAttempts(ctx context.Context, system string, input AssistantInput, attempts int) (assistantIntent, error) {
	var out assistantIntent
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		return out, fail(429, "assistant_busy", "All assistant slots are busy. Try again shortly.")
	}
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	data, _ := json.Marshal(input)
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			break
		}
		body, _ := json.Marshal(map[string]any{"model": a.model, "temperature": 0, "max_tokens": 2048, "stream": false,
			"messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": string(data)}}})
		req, err := http.NewRequestWithContext(ctx, "POST", a.endpoint, bytes.NewReader(body))
		if err != nil {
			break
		}
		req.Header.Set("Content-Type", "application/json")
		if a.key != "" {
			req.Header.Set("Authorization", "Bearer "+a.key)
		}
		resp, err := a.client.Do(req)
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
		resp.Body.Close()
		if err != nil || resp.StatusCode >= 500 {
			continue
		}
		if resp.StatusCode == 429 {
			return out, fail(429, "assistant_busy", "The model is at capacity. Try again shortly.")
		}
		if resp.StatusCode != http.StatusOK {
			break
		}
		var answer struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
				Finish string `json:"finish_reason"`
			} `json:"choices"`
		}
		if json.Unmarshal(raw, &answer) == nil && len(answer.Choices) == 1 && answer.Choices[0].Finish != "length" {
			content := strings.TrimSpace(answer.Choices[0].Message.Content)
			if strings.HasPrefix(content, "<think>") {
				if _, v, ok := strings.Cut(content, "</think>"); ok {
					content = strings.TrimSpace(v)
				}
			}
			if strings.HasPrefix(content, "\x60\x60\x60json\n") && strings.HasSuffix(content, "\x60\x60\x60") {
				content = strings.TrimSpace(content[8 : len(content)-3])
			}
			out = assistantIntent{}
			if len(content) <= 16384 && !assistantSecret.MatchString(content) && hostproto.DecodeStrict([]byte(content), &out) == nil && out.Tool != "" {
				return out, nil
			}
		}
		system += "\nYour response could not be parsed. Return one JSON object and only documented fields. No markdown."
		if attempt == attempts-1 {
			return out, fail(422, "assistant_format", "The model returned an invalid action. Nothing was applied. Rephrase the request or use a shortcut.")
		}
	}
	return out, fail(503, "assistant_unavailable", "The model is unavailable. Nothing was applied. Try a shortcut like /profiles or /targets.")
}
