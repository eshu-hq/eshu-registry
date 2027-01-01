// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Conformance tools per extension type.
const (
	ToolCollector = "eshu-sdk/collector/conformance"
	ToolRulePack  = "eshu-conformance correlation-dsl -pack"
	ToolReducer   = "eshu-sdk/reducer/conformance"
)

// Conformance cell statuses.
const (
	CellRun   = "run"
	CellSkip  = "skip"
	CellGated = "gated"
)

// ConformanceCell is one cell of the PR conformance matrix.
type ConformanceCell struct {
	ID             string `json:"id"`
	Publisher      string `json:"publisher"`
	Version        string `json:"version"`
	ArtifactDigest string `json:"artifactDigest"`
	ComponentType  string `json:"componentType"`
	Tool           string `json:"tool"`
	CoreVersion    string `json:"coreVersion"`
	Status         string `json:"status"`
	Reason         string `json:"reason"`
	SourceRepo     string `json:"sourceRepo"`
	SourceRef      string `json:"sourceRef"`
	// SourceSubdir is the repository-relative module directory parsed from a
	// /tree/<ref>/<subdir> source.repository URL, or empty for the root.
	SourceSubdir string `json:"sourceSubdir"`
	// ResultFile is the unique file name this cell writes its conformance
	// record to, so records from different cells never overwrite each other
	// when CI merges the uploaded artifacts into one directory.
	ResultFile string `json:"resultFile"`
	Pack       string `json:"pack"`
	Fixtures   string `json:"fixtures"`
}

// ConformancePlan is the GitHub Actions matrix document (`include` form).
type ConformancePlan struct {
	Include []ConformanceCell `json:"include"`
}

// PlanConformance builds the conformance matrix for the compiled entries.
// Published entries get one run cell per declared core test version, so the
// proof runs against the compatibleCore range the publisher claims. Draft and
// revoked entries have nothing releasable to prove and skip with a reason. The
// reducer row is always present and always gated: reducer plugins stay
// reserved until ADR-007 Decision Gate 3 opens, so it can never run early.
func PlanConformance(a Analysis) ConformancePlan {
	var cells []ConformanceCell
	for _, entry := range a.Latest() {
		e := entry.Compiled
		checks := entry.File.Submission.RegistryChecks
		base := ConformanceCell{
			ID:             e.ComponentID,
			Publisher:      e.Publisher,
			Version:        e.Version,
			ArtifactDigest: firstArtifactDigest(e.Artifacts),
			ComponentType:  e.ComponentType,
			Tool:           toolFor(e.ComponentType),
			Pack:           checks.Conformance.Pack,
			Fixtures:       checks.Conformance.Fixtures,
		}
		switch {
		case e.Revocation.Revoked:
			base.Status, base.Reason = CellSkip, "revoked"
			cells = append(cells, base)
		case e.Publication.Status != PublicationPublished:
			base.Status, base.Reason = CellSkip, "draft_unreleased"
			cells = append(cells, base)
		default:
			slug, subdir, _ := sourceLocation(e.Source.Repository)
			base.SourceRepo = slug
			base.SourceSubdir = subdir
			base.SourceRef = "v" + e.Version
			base.Status = CellRun
			for _, core := range checks.CoreTestMatrix {
				cell := base
				cell.CoreVersion = core
				cell.ResultFile = resultFileName(e.Publisher, e.ComponentID, e.Version, core)
				cells = append(cells, cell)
			}
		}
	}
	cells = append(cells, ConformanceCell{
		ID:            "reducer",
		ComponentType: ComponentTypeReducer,
		Tool:          ToolReducer,
		Status:        CellGated,
		Reason:        "reserved_component_type: ADR-007 Decision Gate 3 has not opened",
	})
	return ConformancePlan{Include: cells}
}

// resultFileName returns the record file name for one conformance cell. The
// readable part is sanitized to [A-Za-z0-9._-]; the hash suffix covers the raw
// tuple, so two cells whose values sanitize alike still get different names.
func resultFileName(publisher, componentID, version, coreVersion string) string {
	readable := sanitizeFileToken(strings.Join([]string{publisher, componentID, version, "core" + coreVersion}, "-"))
	if len(readable) > maxResultFileReadable {
		readable = readable[:maxResultFileReadable]
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{publisher, componentID, version, coreVersion}, "\x00")))
	return "conformance-" + readable + "-" + hex.EncodeToString(sum[:])[:12] + ".json"
}

const maxResultFileReadable = 120

func sanitizeFileToken(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		}
		return '_'
	}, s)
}

func toolFor(componentType string) string {
	switch componentType {
	case ComponentTypeRulePack:
		return ToolRulePack
	case ComponentTypeReducer:
		return ToolReducer
	default:
		return ToolCollector
	}
}
