// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"fmt"
	"strings"

	"golang.org/x/mod/semver"
)

type comparator struct {
	operator string
	version  string
}

// parseCoreRange parses the compatibleCore syntax core enforces: whitespace
// separated comparators that must all hold. Supported operators are >=, <=,
// >, <, and = (or a bare version).
func parseCoreRange(expr string) ([]comparator, error) {
	fields := strings.Fields(expr)
	if len(fields) == 0 {
		return nil, fmt.Errorf("range is required")
	}
	out := make([]comparator, 0, len(fields))
	for _, field := range fields {
		op := "="
		version := field
		for _, candidate := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(field, candidate) {
				op = candidate
				version = strings.TrimPrefix(field, candidate)
				break
			}
		}
		normalized := normalizeSemver(version)
		if !semver.IsValid(normalized) {
			return nil, fmt.Errorf("version %q is not semantic version", version)
		}
		out = append(out, comparator{operator: op, version: normalized})
	}
	return out, nil
}

func (c comparator) matches(cmp int) bool {
	switch c.operator {
	case ">=":
		return cmp >= 0
	case ">":
		return cmp > 0
	case "<=":
		return cmp <= 0
	case "<":
		return cmp < 0
	default:
		return cmp == 0
	}
}

// CoreRangeSatisfied reports whether core version satisfies every comparator
// in expr. It returns an error when expr or version is not valid.
func CoreRangeSatisfied(expr, coreVersion string) (bool, error) {
	comparators, err := parseCoreRange(expr)
	if err != nil {
		return false, err
	}
	normalized := normalizeSemver(coreVersion)
	if !semver.IsValid(normalized) {
		return false, fmt.Errorf("core version %q is not semantic version", coreVersion)
	}
	for _, c := range comparators {
		if !c.matches(semver.Compare(normalized, c.version)) {
			return false, nil
		}
	}
	return true, nil
}

func normalizeSemver(version string) string {
	trimmed := strings.TrimSpace(version)
	if strings.HasPrefix(trimmed, "v") {
		return trimmed
	}
	return "v" + trimmed
}
