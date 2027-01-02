// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
)

// AnalyzedEntry is an entry with its applied revocation, derived badge, and
// compiled shape.
type AnalyzedEntry struct {
	File       EntryFile
	Revocation Revocation
	Badge      Badge
	Compiled   Entry
	// Issues are the findings that block this entry from compiling.
	Issues []Issue
}

// Analysis is the outcome of validating and deriving a whole registry.
type Analysis struct {
	// Entries holds every entry version ordered by publisher, component ID,
	// then ascending version.
	Entries []AnalyzedEntry
	// Issues holds every finding, including load, tombstone, and registry-wide
	// collision issues, in a stable order.
	Issues []Issue
}

// Analyze validates a registry with no CI verification evidence, so every
// published entry fails closed to missing_proof.
func Analyze(reg *Registry) Analysis {
	return AnalyzeWithVerification(reg, nil)
}

// AnalyzeWithVerification validates every file, applies tombstones, derives
// badges from the CI verification results, and runs the registry-wide
// collision checks. It never reads the clock, the environment, or file order,
// so the same content and results always yield the same Analysis.
func AnalyzeWithVerification(reg *Registry, results *VerificationResults) Analysis {
	tombstones := append([]TombstoneFile(nil), reg.Tombstones...)
	sort.Slice(tombstones, func(i, j int) bool { return tombstones[i].Path < tombstones[j].Path })
	files := append([]EntryFile(nil), reg.Entries...)
	sort.Slice(files, func(i, j int) bool { return entryLess(files[i], files[j]) })

	var issues []Issue
	issues = append(issues, reg.LoadIssues...)
	for _, t := range tombstones {
		issues = append(issues, validateTombstone(t)...)
	}

	collisions := checkCollisions(files)
	issues = append(issues, results.unmatchedIssues(files)...)
	analyzed := make([]AnalyzedEntry, 0, len(files))
	for _, f := range files {
		a := analyzeEntry(f, tombstones, collisions[f.Path], results)
		analyzed = append(analyzed, a)
		issues = append(issues, a.Issues...)
	}
	sortIssues(issues)
	return Analysis{Entries: analyzed, Issues: issues}
}

func entryLess(a, b EntryFile) bool {
	ea, eb := a.Submission.Entry, b.Submission.Entry
	if ea.Publisher != eb.Publisher {
		return ea.Publisher < eb.Publisher
	}
	if ea.ComponentID != eb.ComponentID {
		return ea.ComponentID < eb.ComponentID
	}
	if c := semver.Compare(normalizeSemver(ea.Version), normalizeSemver(eb.Version)); c != 0 {
		return c < 0
	}
	return a.Path < b.Path
}

func analyzeEntry(f EntryFile, tombstones []TombstoneFile, collisions []Issue, results *VerificationResults) AnalyzedEntry {
	e := f.Submission.Entry
	issues := append(validateEntry(f), collisions...)
	proof, proofIssues := results.proofFor(f)
	issues = append(issues, proofIssues...)
	revocation := revocationFor(matchingTombstones(tombstones, e.Publisher, e.ComponentID, e.Version))

	derivedInputs := func(blocked bool) BadgeInputs {
		fields := DerivedBadgeFields(e, "", proof)
		return BadgeInputs{
			Revoked:           revocation.Revoked,
			ComponentType:     e.ComponentType,
			RuntimeProtocol:   e.CompatibilityBadge.RuntimeProtocol,
			Adapter:           e.CompatibilityBadge.Adapter,
			CompatibleCore:    e.CompatibleCore,
			CoreTestMatrix:    f.Submission.RegistryChecks.CoreTestMatrix,
			Blocked:           blocked,
			PublicationStatus: e.Publication.Status,
			SignatureStatus:   fields.SignatureStatus,
			ProvenanceStatus:  fields.ProvenanceStatus,
			ConformanceStatus: fields.ConformanceStatus,
		}
	}
	// The badge is derived before override checks so a hand-authored value
	// can never influence its own verdict.
	badge := DeriveBadge(derivedInputs(len(issues) > 0))
	fields := DerivedBadgeFields(e, badge, proof)
	issues = append(issues, reconcileBadge(f.Path, e.CompatibilityBadge, fields)...)
	issues = append(issues, overrideIssues(f, badge)...)

	compiled := e
	compiled.Installable = badge == BadgeInstallable
	compiled.Revocation = revocation
	compiled.CompatibilityBadge = fields
	compiled.Conformance.Status = fields.ConformanceStatus
	return AnalyzedEntry{File: f, Revocation: revocation, Badge: badge, Compiled: compiled, Issues: issues}
}

// overrideIssues rejects compiled values a publisher tried to author.
func overrideIssues(f EntryFile, badge Badge) []Issue {
	var issues []Issue
	if f.AuthoredInstallable != nil && *f.AuthoredInstallable != (badge == BadgeInstallable) {
		issues = append(issues, Issue{
			Code:    "installable_override",
			Path:    f.Path,
			Field:   "installable",
			Message: fmt.Sprintf("authored installable=%t disagrees with derived badge %q; installable is derived by registry CI", *f.AuthoredInstallable, badge),
		})
	}
	if authored := f.AuthoredRevocation; authored != nil && (authored.Revoked || authored.Reason != "") {
		issues = append(issues, Issue{
			Code:    "revocation_override",
			Path:    f.Path,
			Field:   "revocation",
			Message: "revocation is set only by an append-only tombstone; it cannot be authored in an entry",
		})
	}
	return issues
}

const (
	legacyFirstPartyMetricsRoot = "eshu_dp_"
	legacyGitCollectorID        = "dev.eshu.collector.git"
)

type kindClaim struct {
	componentID string
	firstParty  bool
}

type prefixClaim struct {
	componentID string
	publisher   string
	firstParty  bool
}

// allowedFirstPartyRootPrefix reports whether two distinct eshu-hq entries
// share only the legacy first-party data-plane root prefix ("eshu_dp_", owned
// exclusively by first-party dev.eshu.collector.git) as a parent of another
// eshu-hq component's "eshu_dp_<component>_" prefix. Exact prefix matches and
// any cross-publisher, non-git root, or non-root overlaps remain collisions.
func allowedFirstPartyRootPrefix(prefix string, cur Entry, other string, owner prefixClaim) bool {
	if prefix == other || cur.Publisher != "eshu-hq" || owner.publisher != "eshu-hq" {
		return false
	}
	if other == legacyFirstPartyMetricsRoot && owner.firstParty && owner.componentID == legacyGitCollectorID && strings.HasPrefix(prefix, legacyFirstPartyMetricsRoot) {
		return true
	}
	if prefix == legacyFirstPartyMetricsRoot && isFirstParty(cur) && cur.ComponentID == legacyGitCollectorID && strings.HasPrefix(other, legacyFirstPartyMetricsRoot) {
		return true
	}
	return false
}

// checkCollisions runs the whole-registry checks that no single file can see:
// a component ID owned by two publishers, a fact kind claimed by two
// components, and overlapping telemetry prefixes. Files arrive sorted, so the
// later claimant is always the one reported. Results are keyed by file path.
func checkCollisions(files []EntryFile) map[string][]Issue {
	idOwner := map[string]string{}
	kindOwner := map[string]kindClaim{}
	prefixOwner := map[string]prefixClaim{}
	out := map[string][]Issue{}
	add := func(code, path, field, msg string) {
		out[path] = append(out[path], Issue{Code: code, Path: path, Field: field, Message: msg})
	}
	for _, f := range files {
		e := f.Submission.Entry
		fp := isFirstParty(e)
		if owner, ok := idOwner[e.ComponentID]; !ok {
			idOwner[e.ComponentID] = e.Publisher
		} else if owner != e.Publisher {
			add("duplicate_component_id", f.Path, "componentId", fmt.Sprintf("componentId is already published by %q", owner))
		}
		for j, fact := range e.EmittedFacts {
			if owner, ok := kindOwner[fact.Kind]; !ok {
				kindOwner[fact.Kind] = kindClaim{componentID: e.ComponentID, firstParty: fp}
			} else if owner.componentID != e.ComponentID && (!owner.firstParty || !fp) {
				add("duplicate_fact_kind", f.Path, fmt.Sprintf("emittedFacts[%d].kind", j), fmt.Sprintf("fact kind is already claimed by %q", owner.componentID))
			}
		}
		prefix := strings.TrimSpace(e.Telemetry.MetricsPrefix)
		if prefix == "" {
			continue
		}
		for other, owner := range prefixOwner {
			if owner.componentID != e.ComponentID && (strings.HasPrefix(prefix, other) || strings.HasPrefix(other, prefix)) {
				if !allowedFirstPartyRootPrefix(prefix, e, other, owner) {
					add("metrics_prefix_collision", f.Path, "telemetry.metricsPrefix", fmt.Sprintf("metrics prefix overlaps %q owned by %q", other, owner.componentID))
				}
			}
		}
		if _, ok := prefixOwner[prefix]; !ok {
			prefixOwner[prefix] = prefixClaim{componentID: e.ComponentID, publisher: e.Publisher, firstParty: fp}
		}
	}
	return out
}

// Latest returns the highest version of each component. The shipped index
// verifier accepts one entry per component ID, so the compiled index lists the
// latest version only; every older version stays in entries/ as history.
func (a Analysis) Latest() []AnalyzedEntry {
	var out []AnalyzedEntry
	for i, entry := range a.Entries {
		last := i+1 == len(a.Entries) ||
			a.Entries[i+1].File.Submission.Entry.ComponentID != entry.File.Submission.Entry.ComponentID ||
			a.Entries[i+1].File.Submission.Entry.Publisher != entry.File.Submission.Entry.Publisher
		if last {
			out = append(out, entry)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ei, ej := out[i].Compiled, out[j].Compiled
		if ei.ComponentID != ej.ComponentID {
			return ei.ComponentID < ej.ComponentID
		}
		return ei.Publisher < ej.Publisher
	})
	return out
}
