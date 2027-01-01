// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

const indexHeader = "# Compiled by registry-index from entries/ and tombstones/. Do not edit.\n"

// IssuesError reports every finding that stopped a compile or check.
type IssuesError struct {
	Issues []Issue
}

// Error lists one finding per line in stable order.
func (e *IssuesError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "registry has %d issue(s)", len(e.Issues))
	for _, issue := range e.Issues {
		field := ""
		if issue.Field != "" {
			field = " " + issue.Field
		}
		fmt.Fprintf(&b, "\n  %s\t%s%s\t%s", issue.Code, issue.Path, field, issue.Message)
	}
	return b.String()
}

// Index builds the compiled index document from an analysis with no issues.
func (a Analysis) Index() Index {
	latest := a.Latest()
	entries := make([]Entry, 0, len(latest))
	for _, entry := range latest {
		entries = append(entries, entry.Compiled)
	}
	return Index{APIVersion: IndexAPIVersion, Kind: IndexKind, Entries: entries}
}

// Compile loads nothing itself: it turns a loaded registry into the compiled
// index bytes. The output depends only on file content, so repeated runs and
// any file walk order produce identical bytes.
func Compile(reg *Registry) ([]byte, Analysis, error) {
	return CompileWithVerification(reg, nil)
}

// CompileWithVerification compiles a loaded registry, deriving each published
// entry's badge from the CI verification results. With nil results every
// published entry compiles as missing_proof.
func CompileWithVerification(reg *Registry, results *VerificationResults) ([]byte, Analysis, error) {
	analysis := AnalyzeWithVerification(reg, results)
	if len(analysis.Issues) > 0 {
		return nil, analysis, &IssuesError{Issues: analysis.Issues}
	}
	if len(analysis.Entries) == 0 {
		return nil, analysis, &IssuesError{Issues: []Issue{{
			Code:    "empty_registry",
			Path:    entriesDir,
			Message: "the registry has no entries to compile",
		}}}
	}
	out, err := MarshalIndex(analysis.Index())
	if err != nil {
		return nil, analysis, err
	}
	return out, analysis, nil
}

// MarshalIndex renders an index as two-space-indented YAML with a fixed
// header and no timestamps.
func MarshalIndex(index Index) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(indexHeader)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(index); err != nil {
		return nil, fmt.Errorf("encode index: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close index encoder: %w", err)
	}
	return buf.Bytes(), nil
}

// CheckDrift reports whether committed matches the freshly compiled bytes.
func CheckDrift(compiled, committed []byte) error {
	if bytes.Equal(compiled, committed) {
		return nil
	}
	return fmt.Errorf("committed community-extension-index.yaml differs from the compiled output (%d bytes committed, %d bytes compiled); regenerate it with registry-index compile", len(committed), len(compiled))
}
