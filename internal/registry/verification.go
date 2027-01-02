// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// VerificationAPIVersion is the apiVersion of a verification results document.
const VerificationAPIVersion = "eshu.dev/registry-verification/v1alpha1"

// Verification checks recorded by CI jobs.
const (
	CheckProvenance  = "provenance"
	CheckConformance = "conformance"
)

// Outcome is the recorded result of one verification check.
type Outcome string

// Verification outcomes. OutcomeAbsent means CI recorded nothing, which is
// never treated as a pass.
const (
	OutcomeAbsent Outcome = ""
	OutcomePassed Outcome = "passed"
	OutcomeFailed Outcome = "failed"
)

// Proof is the verified evidence for one entry, read from CI results.
type Proof struct {
	// Provenance covers Cosign signature (exact release-tag identity for
	// eshu-hq first-party entries; repo identity plus eshu.component.*
	// annotations for community entries) and SLSA provenance for every
	// artifact.
	Provenance Outcome
	// Conformance covers every core version in registryChecks.coreTestMatrix.
	Conformance Outcome
}

// VerificationRecord is one check result produced by a CI job. It is bound to
// the exact artifact digest the job examined, so a result recorded for an
// older artifact never vouches for a newer one.
type VerificationRecord struct {
	Publisher      string `json:"publisher"`
	ComponentID    string `json:"componentId"`
	Version        string `json:"version"`
	ArtifactDigest string `json:"artifactDigest"`
	Check          string `json:"check"`
	// CoreVersion is the core release a conformance check ran against and is
	// empty for provenance checks.
	CoreVersion string `json:"coreVersion,omitempty"`
	Status      string `json:"status"`
}

// VerificationResults is the CI verification evidence document that badge
// derivation reads. Its absence is not an error: an entry with no evidence
// fails closed to missing_proof.
type VerificationResults struct {
	APIVersion string               `json:"apiVersion"`
	Records    []VerificationRecord `json:"records"`
}

type entryKey struct{ publisher, componentID, version string }

func (r VerificationRecord) key() entryKey {
	return entryKey{r.Publisher, r.ComponentID, r.Version}
}

// ParseVerificationResults decodes and validates one results document.
func ParseVerificationResults(data []byte) (*VerificationResults, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var results VerificationResults
	if err := dec.Decode(&results); err != nil {
		return nil, fmt.Errorf("decode verification results: %w", err)
	}
	if dec.More() {
		return nil, errors.New("verification results hold trailing content after the document")
	}
	if results.APIVersion != VerificationAPIVersion {
		return nil, fmt.Errorf("verification results apiVersion %q, want %q", results.APIVersion, VerificationAPIVersion)
	}
	for i, rec := range results.Records {
		if err := rec.validate(); err != nil {
			return nil, fmt.Errorf("verification results record %d: %w", i, err)
		}
	}
	return &results, nil
}

func (r VerificationRecord) validate() error {
	for field, value := range map[string]string{"publisher": r.Publisher, "componentId": r.ComponentID, "version": r.Version} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", field)
		}
	}
	if !digestPattern.MatchString(r.ArtifactDigest) {
		return errors.New("artifactDigest must use sha256 with 64 hex characters")
	}
	switch r.Status {
	case string(OutcomePassed), string(OutcomeFailed):
	default:
		return fmt.Errorf("status %q must be passed or failed", r.Status)
	}
	switch r.Check {
	case CheckProvenance:
		if r.CoreVersion != "" {
			return errors.New("provenance records carry no coreVersion")
		}
	case CheckConformance:
		if strings.TrimSpace(r.CoreVersion) == "" {
			return errors.New("conformance records require coreVersion")
		}
	default:
		return fmt.Errorf("check %q must be provenance or conformance", r.Check)
	}
	return nil
}

// LoadVerificationResults reads one results file, or every *.json file under a
// directory in lexical order, and merges them. A path that does not exist is an
// error: a caller that asks for results must not silently get none.
func LoadVerificationResults(path string) (*VerificationResults, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("verification results: %w", err)
	}
	if !info.IsDir() {
		data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied results path
		if err != nil {
			return nil, fmt.Errorf("read verification results: %w", err)
		}
		return ParseVerificationResults(data)
	}
	var files []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk verification results: %w", err)
	}
	sort.Strings(files)
	merged := &VerificationResults{APIVersion: VerificationAPIVersion}
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- file found under the operator-supplied results directory
		if err != nil {
			return nil, fmt.Errorf("read verification results: %w", err)
		}
		one, err := ParseVerificationResults(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		merged.Records = append(merged.Records, one.Records...)
	}
	return merged, nil
}

// MarshalVerificationResults renders records as an indented results document.
func MarshalVerificationResults(records []VerificationRecord) ([]byte, error) {
	if records == nil {
		records = []VerificationRecord{}
	}
	out, err := json.MarshalIndent(VerificationResults{APIVersion: VerificationAPIVersion, Records: records}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode verification results: %w", err)
	}
	return append(out, '\n'), nil
}

// proofFor reduces the records for one entry to its Proof. Any failed record
// fails its check, so one red cell can never be outvoted by a green one. A
// record bound to a different artifact digest or a core version the entry does
// not declare is reported rather than counted, because it proves nothing about
// this entry.
func (r *VerificationResults) proofFor(f EntryFile) (Proof, []Issue) {
	if r == nil {
		return Proof{}, nil
	}
	e := f.Submission.Entry
	key := entryKey{e.Publisher, e.ComponentID, e.Version}
	digest := firstArtifactDigest(e.Artifacts)
	declared := map[string]bool{}
	for _, core := range f.Submission.RegistryChecks.CoreTestMatrix {
		declared[core] = true
	}

	var issues []Issue
	add := func(code, field, msg string) {
		issues = append(issues, Issue{Code: code, Path: f.Path, Field: field, Message: msg})
	}
	provenance := OutcomeAbsent
	conformancePassed := map[string]bool{}
	conformanceFailed := false
	for _, rec := range r.Records {
		if rec.key() != key {
			continue
		}
		if rec.ArtifactDigest != digest {
			add("verification_stale", "verification", fmt.Sprintf("%s result is bound to artifact %s, not this entry's %s", rec.Check, rec.ArtifactDigest, digest))
			continue
		}
		passed := rec.Status == string(OutcomePassed)
		switch rec.Check {
		case CheckProvenance:
			switch {
			case !passed:
				provenance = OutcomeFailed
				add("verification_failed", "verification.provenance", "Cosign signature or SLSA provenance verification failed")
			case provenance != OutcomeFailed:
				provenance = OutcomePassed
			}
		case CheckConformance:
			switch {
			case !declared[rec.CoreVersion]:
				add("verification_stale", "verification.conformance", fmt.Sprintf("conformance result for core %s is not in registryChecks.coreTestMatrix", rec.CoreVersion))
			case !passed:
				conformanceFailed = true
				add("verification_failed", "verification.conformance", fmt.Sprintf("conformance failed against core %s", rec.CoreVersion))
			default:
				conformancePassed[rec.CoreVersion] = true
			}
		}
	}

	conformance := OutcomeAbsent
	switch {
	case conformanceFailed:
		conformance = OutcomeFailed
	case len(declared) > 0 && len(conformancePassed) == len(declared):
		conformance = OutcomePassed
	}
	return Proof{Provenance: provenance, Conformance: conformance}, issues
}

// unmatchedIssues reports records that name no entry in the registry. A result
// for an unknown component is evidence of a wiring mistake, so it fails closed.
func (r *VerificationResults) unmatchedIssues(files []EntryFile) []Issue {
	if r == nil {
		return nil
	}
	known := map[entryKey]bool{}
	for _, f := range files {
		e := f.Submission.Entry
		known[entryKey{e.Publisher, e.ComponentID, e.Version}] = true
	}
	var issues []Issue
	for _, rec := range r.Records {
		if !known[rec.key()] {
			issues = append(issues, Issue{
				Code:    "verification_unmatched",
				Path:    "verification-results",
				Message: fmt.Sprintf("%s result names %s/%s@%s, which is not an entry in this registry", rec.Check, rec.Publisher, rec.ComponentID, rec.Version),
			})
		}
	}
	return issues
}
