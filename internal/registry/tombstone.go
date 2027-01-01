// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// reasonCodes is the closed set of tombstone reason codes.
var reasonCodes = map[string]struct{}{
	"key_compromise":     {},
	"malicious_behavior": {},
	"vulnerability":      {},
	"policy_violation":   {},
}

const maxReasonLength = 500

// scopeRank orders tombstone scopes by how much they revoke. A later record
// may widen a scope; it may never narrow one.
func scopeRank(scope string) int {
	switch scope {
	case ScopeVersion:
		return 1
	case ScopeComponent:
		return 2
	case ScopePublisher:
		return 3
	default:
		return 0
	}
}

// Matches reports whether the tombstone revokes the given entry identity.
func (t Tombstone) Matches(publisher, componentID, version string) bool {
	if t.Publisher != publisher {
		return false
	}
	switch t.Scope {
	case ScopePublisher:
		return true
	case ScopeComponent:
		return t.ComponentID == componentID
	case ScopeVersion:
		return t.ComponentID == componentID && t.Version == version
	default:
		return false
	}
}

func validateTombstone(f TombstoneFile) []Issue {
	t := f.Tombstone
	var issues []Issue
	add := func(code, field, msg string) {
		issues = append(issues, Issue{Code: code, Path: f.Path, Field: field, Message: msg})
	}
	if scopeRank(t.Scope) == 0 {
		add("invalid_tombstone", "scope", "scope must be version, component, or publisher")
	}
	if strings.TrimSpace(t.Publisher) == "" {
		add("invalid_tombstone", "publisher", "publisher is required")
	} else if t.Publisher != f.PathPublisher {
		add("path_mismatch", "publisher", fmt.Sprintf("publisher %q does not match path publisher %q", t.Publisher, f.PathPublisher))
	}
	switch t.Scope {
	case ScopeVersion:
		requireField(add, "componentId", t.ComponentID)
		requireField(add, "version", t.Version)
		checkPathID(add, t.ComponentID, f.PathComponentID)
	case ScopeComponent:
		requireField(add, "componentId", t.ComponentID)
		if t.Version != "" {
			add("invalid_tombstone", "version", "version must be omitted for component scope")
		}
		checkPathID(add, t.ComponentID, f.PathComponentID)
	case ScopePublisher:
		if t.ComponentID != "" || t.Version != "" {
			add("invalid_tombstone", "componentId", "componentId and version must be omitted for publisher scope")
		}
		if f.PathComponentID != PublisherScopeDir {
			add("path_mismatch", "scope", fmt.Sprintf("publisher-scope tombstones live under tombstones/<publisher>/%s/", PublisherScopeDir))
		}
	}
	if _, ok := reasonCodes[t.ReasonCode]; !ok {
		add("invalid_tombstone", "reasonCode", "reasonCode must be key_compromise, malicious_behavior, vulnerability, or policy_violation")
	}
	reason := strings.TrimSpace(t.Reason)
	switch {
	case reason == "":
		add("invalid_tombstone", "reason", "reason is required")
	case reason != t.Reason || strings.ContainsAny(t.Reason, "\r\n"):
		add("invalid_tombstone", "reason", "reason must be a single trimmed line")
	case len(t.Reason) > maxReasonLength:
		add("invalid_tombstone", "reason", fmt.Sprintf("reason must be at most %d characters", maxReasonLength))
	}
	if _, err := time.Parse(time.RFC3339, t.RevokedAt); err != nil {
		add("invalid_tombstone", "revokedAt", "revokedAt must be an RFC 3339 time")
	}
	if strings.TrimSpace(t.Review.PR) == "" {
		add("invalid_tombstone", "review.pr", "review.pr is required")
	}
	return issues
}

func requireField(add func(code, field, msg string), field, value string) {
	if strings.TrimSpace(value) == "" {
		add("invalid_tombstone", field, field+" is required for this scope")
	}
}

func checkPathID(add func(code, field, msg string), id, pathID string) {
	if id != "" && id != pathID {
		add("path_mismatch", "componentId", fmt.Sprintf("componentId %q does not match path component %q", id, pathID))
	}
}

// matchingTombstones returns the tombstones that revoke an entry identity,
// ordered by effective time then path so the chosen reason is deterministic.
func matchingTombstones(tombstones []TombstoneFile, publisher, componentID, version string) []TombstoneFile {
	var out []TombstoneFile
	for _, t := range tombstones {
		if t.Tombstone.Matches(publisher, componentID, version) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ti, _ := time.Parse(time.RFC3339, out[i].Tombstone.RevokedAt)
		tj, _ := time.Parse(time.RFC3339, out[j].Tombstone.RevokedAt)
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// revocationFor applies the earliest matching tombstone. The reason carries
// the closed reason code because the index revocation block has no other
// field for it.
func revocationFor(matches []TombstoneFile) Revocation {
	if len(matches) == 0 {
		return Revocation{}
	}
	first := matches[0].Tombstone
	return Revocation{Revoked: true, Reason: first.ReasonCode + ": " + first.Reason}
}
