// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"regexp"
	"strings"
	"testing"
)

func TestSourceLocationResolvesRootAndTreeURLs(t *testing.T) {
	tests := []struct {
		repository string
		slug       string
		subdir     string
	}{
		{"https://github.com/eshu-hq/alpha", "eshu-hq/alpha", ""},
		{"https://github.com/eshu-hq/alpha/", "eshu-hq/alpha", ""},
		{"https://github.com/eshu-hq/alpha.git", "eshu-hq/alpha", ""},
		{"https://github.com/eshu-hq/alpha/tree/main", "eshu-hq/alpha", ""},
		{"https://github.com/eshu-hq/alpha/tree/main/", "eshu-hq/alpha", ""},
		{"https://github.com/eshu-hq/eshu/tree/main/examples/collector-extensions/pagerduty", "eshu-hq/eshu", "examples/collector-extensions/pagerduty"},
		{"https://github.com/eshu-hq/eshu/tree/v1.2.3/collectors/pd/", "eshu-hq/eshu", "collectors/pd"},
	}
	for _, tc := range tests {
		slug, subdir, err := sourceLocation(tc.repository)
		if err != nil || slug != tc.slug || subdir != tc.subdir {
			t.Errorf("sourceLocation(%q) = %q, %q, %v; want %q, %q", tc.repository, slug, subdir, err, tc.slug, tc.subdir)
		}
	}
}

func TestSourceLocationRejectsTraversalAndUnsupportedShapes(t *testing.T) {
	for _, repository := range []string{
		"https://github.com/eshu-hq/eshu/tree/main/../secrets",
		"https://github.com/eshu-hq/eshu/tree/main/a/../../b",
		"https://github.com/eshu-hq/eshu/tree/main/%2e%2e/x",
		"https://github.com/eshu-hq/eshu/tree/main/a/./b",
		"https://github.com/eshu-hq/eshu/tree/main/a//b",
		"https://github.com/eshu-hq/eshu/tree/main/a;rm",
		"https://github.com/eshu-hq/eshu/tree/main/$HOME",
		"https://github.com/eshu-hq/eshu/tree/main/a%5Cb",
		"https://github.com/eshu-hq/eshu/tree",
		"https://github.com/eshu-hq/eshu/blob/main/README.md",
		"https://github.com/eshu-hq/eshu/issues/1",
		"https://gitlab.com/eshu-hq/eshu",
		"https://github.com/eshu-hq",
	} {
		if slug, subdir, err := sourceLocation(repository); err == nil {
			t.Errorf("sourceLocation(%q) = %q, %q; want an error", repository, slug, subdir)
		}
	}
}

func TestPublishedEntryRejectsTraversingSourceSubdir(t *testing.T) {
	entry := strings.Replace(publishedCollector(), "https://github.com/eshu-hq/alpha", "https://github.com/eshu-hq/alpha/tree/main/../escape", 1)
	a := analyzeFiles(t, map[string]string{alphaPath: entry})
	if !hasCode(a, "invalid_source") {
		t.Fatalf("issues %v do not include invalid_source", issueCodes(a))
	}
}

func TestPlanConformanceCarriesSourceSubdir(t *testing.T) {
	root := analyzeFiles(t, map[string]string{alphaPath: publishedCollector()})
	cells := PlanConformance(root).Include
	if cells[0].SourceRepo != "eshu-hq/alpha" || cells[0].SourceSubdir != "" {
		t.Fatalf("root repository cell = %+v, want empty sourceSubdir", cells[0])
	}

	nested := strings.Replace(publishedCollector(), "https://github.com/eshu-hq/alpha", "https://github.com/eshu-hq/mono/tree/main/collectors/alpha", 1)
	cells = PlanConformance(analyzeFiles(t, map[string]string{alphaPath: nested})).Include
	if cells[0].SourceRepo != "eshu-hq/mono" || cells[0].SourceSubdir != "collectors/alpha" || cells[0].SourceRef != "v1.0.0" {
		t.Fatalf("tree URL cell = %+v, want eshu-hq/mono at collectors/alpha", cells[0])
	}
}

var resultFilePattern = regexp.MustCompile(`^conformance-[A-Za-z0-9._-]+\.json$`)

func TestPlanConformanceGivesEveryCellAUniqueSafeResultFile(t *testing.T) {
	published := strings.Replace(publishedCollector(), "[0.1.0]", "[0.0.9, 0.1.0]", 1)
	beta := strings.ReplaceAll(published, "dev.eshu.examples.alpha", "dev.eshu.examples.beta")
	cells := PlanConformance(analyzeFiles(t, map[string]string{
		alphaPath: published,
		"entries/eshu-hq/dev.eshu.examples.beta/1.0.0.yaml": beta,
	})).Include
	seen := map[string]bool{}
	runs := 0
	for _, cell := range cells {
		if cell.Status != CellRun {
			if cell.ResultFile != "" {
				t.Errorf("non-run cell %s/%s has resultFile %q", cell.ID, cell.Status, cell.ResultFile)
			}
			continue
		}
		runs++
		if !resultFilePattern.MatchString(cell.ResultFile) {
			t.Errorf("resultFile %q is not a plain filename", cell.ResultFile)
		}
		if seen[cell.ResultFile] {
			t.Errorf("resultFile %q is shared by more than one cell", cell.ResultFile)
		}
		seen[cell.ResultFile] = true
	}
	if runs != 4 {
		t.Fatalf("run cells = %d, want 4 (two components x two core versions)", runs)
	}
}

func TestResultFileNameNeverCollidesAfterSanitizing(t *testing.T) {
	a := resultFileName("eshu-hq", "a/b", "1.0.0", "0.1.0")
	b := resultFileName("eshu-hq", "a_b", "1.0.0", "0.1.0")
	if a == b {
		t.Fatalf("names that sanitize alike must still differ, both %q", a)
	}
	if long := resultFileName("p", strings.Repeat("x", 400), "1.0.0", "0.1.0"); len(long) > 200 || !resultFilePattern.MatchString(long) {
		t.Fatalf("long key produced %q (%d bytes)", long, len(long))
	}
}
