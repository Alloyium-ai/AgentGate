// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package control

import (
	"database/sql"
	"strconv"

	"alloyium.local/kernel-poc/internal/access"
)

// EvaluationInput binds the lookup to a stored version. A comparison also
// binds to an earlier grant preview, without accepting a client-built policy.
type EvaluationInput struct {
	Attempt       access.Attempt `json:"attempt"`
	Edits         []access.Edit  `json:"edits,omitempty"`
	PreviewDigest string         `json:"preview_digest,omitempty"`
}

func (s *Store) EvaluateProfile(op Operation, ref, number string, in EvaluationInput) (any, error) {
	op.Action, op.Resource = "profile.evaluated", "profile:"+ref
	scope := "policy:read"
	compare := len(in.Edits) > 0 || in.PreviewDigest != ""
	if compare {
		scope = "policy:write"
	}
	// Use the usual authorization and audit transaction. Return only the
	// outcome and matched policy fields, never the raw destination or path.
	return s.Mutation(op, scope, compare, func(tx *sql.Tx, operation *Operation) (any, error) {
		p, err := s.profileBy(tx, ref)
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(number)
		if err != nil || n < 1 {
			return nil, fail(404, "not_found", "The profile version does not exist.")
		}
		v, err := profileVersionFrom(tx, p.ID, n)
		if err != nil {
			return nil, err
		}
		operation.Resource, operation.Version = "profile:"+p.ID, v.ID
		d, err := v.document()
		if err != nil {
			return nil, err
		}
		current, err := access.Evaluate(d, in.Attempt)
		if err != nil {
			return nil, fail(422, "invalid_attempt", err.Error())
		}
		out := map[string]any{"version": n, "digest": v.Digest, "operation": in.Attempt.Operation, "current": current}
		if !compare {
			return out, nil
		}
		if n != p.LatestVersion {
			return nil, fail(409, "stale_parent", "A newer version is available. Preview the edits on that version first.")
		}
		if len(in.Edits) < 1 || len(in.Edits) > maxProfileEdits || len(in.PreviewDigest) != 64 {
			return nil, fail(422, "invalid_preview", "Supply the edits and the matching dry-run digest.")
		}
		proposed, _, _, err := editProfile(d, in.Edits)
		if err != nil {
			return nil, err
		}
		if proposed.Digest() != in.PreviewDigest {
			return nil, fail(409, "preview_mismatch", "The edits differ from the dry run. Preview them again.")
		}
		next, err := access.Evaluate(proposed, in.Attempt)
		if err != nil {
			return nil, fail(422, "invalid_attempt", err.Error())
		}
		out["preview"], out["preview_digest"] = next, in.PreviewDigest
		return out, nil
	})
}
