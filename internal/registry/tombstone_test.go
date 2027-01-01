// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"strings"
	"testing"
)

func TestTombstoneScopesApplyAtCompile(t *testing.T) {
	second := strings.NewReplacer(
		"dev.eshu.examples.alpha", "dev.eshu.examples.other",
		"eshu_dp_alpha_", "eshu_dp_other_",
		"[alpha]", "[other]",
	).Replace(collectorTemplate)
	otherPublisher := strings.NewReplacer(
		"publisher: eshu-hq", "publisher: acme",
		"dev.eshu.examples.alpha", "dev.acme.alpha",
		"eshu_dp_alpha_", "eshu_dp_acme_alpha_",
		"[alpha]", "[acmealpha]",
	).Replace(collectorTemplate)
	base := map[string]string{
		alphaPath: collectorTemplate,
		"entries/eshu-hq/dev.eshu.examples.other/1.0.0.yaml": second,
		"entries/acme/dev.acme.alpha/1.0.0.yaml":             otherPublisher,
	}
	tests := []struct {
		name      string
		tombstone string
		path      string
		revoked   map[string]bool
	}{
		{
			name:      "version scope revokes only that version",
			tombstone: tombstoneTemplate,
			path:      tombstonePath,
			revoked:   map[string]bool{alphaPath: true},
		},
		{
			name:      "component scope revokes the component",
			tombstone: strings.Replace(strings.Replace(tombstoneTemplate, "scope: version", "scope: component", 1), "version: 1.0.0\n", "", 1),
			path:      "tombstones/eshu-hq/dev.eshu.examples.alpha/all-vuln.yaml",
			revoked:   map[string]bool{alphaPath: true},
		},
		{
			name:      "publisher scope revokes every component of the publisher",
			tombstone: "scope: publisher\npublisher: eshu-hq\nreasonCode: key_compromise\nreason: Signing identity compromised.\nrevokedAt: \"2027-02-01T00:00:00Z\"\nreview:\n  pr: https://github.com/eshu-hq/eshu/issues/2\n",
			path:      "tombstones/eshu-hq/_publisher/key-compromise.yaml",
			revoked: map[string]bool{
				alphaPath: true,
				"entries/eshu-hq/dev.eshu.examples.other/1.0.0.yaml": true,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{tc.path: tc.tombstone}
			for k, v := range base {
				files[k] = v
			}
			a := analyzeFiles(t, files)
			if len(a.Issues) != 0 {
				t.Fatalf("unexpected issues: %v", a.Issues)
			}
			for _, e := range a.Entries {
				want := tc.revoked[e.File.Path]
				if e.Revocation.Revoked != want {
					t.Fatalf("%s revoked = %t, want %t", e.File.Path, e.Revocation.Revoked, want)
				}
				if want {
					if e.Compiled.Installable || e.Badge != BadgeRevoked || e.Compiled.CompatibilityBadge.PolicyResult != "revoked" || e.Compiled.Revocation.Reason == "" {
						t.Fatalf("%s not fully revoked: installable=%t badge=%q reason=%q", e.File.Path, e.Compiled.Installable, e.Badge, e.Compiled.Revocation.Reason)
					}
				} else if e.Badge == BadgeRevoked {
					t.Fatalf("%s must not be revoked", e.File.Path)
				}
			}
		})
	}
}

func TestVersionTombstoneRevokesPublishedEntryAndForcesNotInstallable(t *testing.T) {
	a := analyzeFiles(t, map[string]string{alphaPath: publishedCollector(), tombstonePath: tombstoneTemplate})
	if len(a.Issues) != 0 {
		t.Fatalf("unexpected issues: %v", a.Issues)
	}
	e := a.Entries[0]
	if e.Compiled.Installable || !e.Compiled.Revocation.Revoked || e.Badge != BadgeRevoked {
		t.Fatalf("published entry with a tombstone must be revoked and not installable: %+v", e.Compiled.Revocation)
	}
}

func TestTombstoneValidation(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
		code string
	}{
		{"unknown reason code", tombstonePath, strings.Replace(tombstoneTemplate, "vulnerability", "because", 1), "invalid_tombstone"},
		{"unknown scope", tombstonePath, strings.Replace(tombstoneTemplate, "scope: version", "scope: galaxy", 1), "invalid_tombstone"},
		{"version scope without a version", tombstonePath, strings.Replace(tombstoneTemplate, "version: 1.0.0\n", "", 1), "invalid_tombstone"},
		{"publisher scope must not name a component", "tombstones/eshu-hq/_publisher/x.yaml", strings.Replace(tombstoneTemplate, "scope: version", "scope: publisher", 1), ""},
		{"component path mismatch", "tombstones/eshu-hq/dev.eshu.examples.zzz/x.yaml", tombstoneTemplate, "path_mismatch"},
		{"unknown field is rejected", tombstonePath, tombstoneTemplate + "note: hi\n", "invalid_tombstone_file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzeFiles(t, map[string]string{tc.path: tc.body})
			if len(a.Issues) == 0 {
				t.Fatal("expected a tombstone issue")
			}
			if tc.code != "" && !hasCode(a, tc.code) {
				t.Fatalf("issues %v do not include %s", issueCodes(a), tc.code)
			}
		})
	}
}

func TestCollisionsAreRejected(t *testing.T) {
	duplicateKind := strings.NewReplacer(
		"dev.eshu.examples.alpha\n", "dev.eshu.examples.twin\n",
		"eshu_dp_alpha_", "eshu_dp_twin_",
		"[alpha]", "[twin]",
	).Replace(collectorTemplate)
	sharedID := strings.NewReplacer(
		"publisher: eshu-hq", "publisher: acme",
		"eshu_dp_alpha_", "eshu_dp_acme_",
		"[alpha]", "[acme]",
		"dev.eshu.examples.alpha.record", "dev.eshu.examples.acme.record",
	).Replace(collectorTemplate)
	overlap := strings.NewReplacer(
		"dev.eshu.examples.alpha", "dev.eshu.examples.wide",
		"eshu_dp_alpha_", "eshu_dp_",
		"[alpha]", "[wide]",
	).Replace(collectorTemplate)
	outsideNamespace := strings.Replace(collectorTemplate, "componentId: dev.eshu.examples.alpha", "componentId: someone.elses.thing", 1)
	tests := []struct {
		name  string
		files map[string]string
		code  string
	}{
		{"duplicate fact kind across components", map[string]string{alphaPath: collectorTemplate, "entries/eshu-hq/dev.eshu.examples.twin/1.0.0.yaml": strings.Replace(duplicateKind, "dev.eshu.examples.twin.record", "dev.eshu.examples.alpha.record", 1)}, "duplicate_fact_kind"},
		{"duplicate component id across publishers", map[string]string{alphaPath: collectorTemplate, "entries/acme/dev.eshu.examples.alpha/1.0.0.yaml": sharedID}, "duplicate_component_id"},
		{"metrics prefix overlap", map[string]string{alphaPath: collectorTemplate, "entries/eshu-hq/dev.eshu.examples.wide/1.0.0.yaml": overlap}, "metrics_prefix_collision"},
		{"component outside the publisher namespace", map[string]string{"entries/eshu-hq/someone.elses.thing/1.0.0.yaml": outsideNamespace}, "component_namespace"},
		{"entry at the wrong path", map[string]string{"entries/eshu-hq/dev.eshu.examples.alpha/2.0.0.yaml": collectorTemplate}, "path_mismatch"},
		{"reducer is reserved", map[string]string{alphaPath: strings.Replace(collectorTemplate, "componentType: collector", "componentType: reducer", 1)}, "reserved_component_type"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzeFiles(t, tc.files)
			if !hasCode(a, tc.code) {
				t.Fatalf("issues %v do not include %s", issueCodes(a), tc.code)
			}
			reg, err := Load(mapFS(tc.files))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := Compile(reg); err == nil {
				t.Fatal("Compile must fail")
			}
		})
	}
}

func TestPublishedEntryRules(t *testing.T) {
	tests := []struct {
		name string
		edit func(string) string
		code string
	}{
		{"placeholder artifact digest", func(s string) string {
			return strings.Replace(s, publishedDigest, "sha256:1111111111111111111111111111111111111111111111111111111111111111", 1)
		}, "placeholder_publication_metadata"},
		{"pending signature", func(s string) string { return strings.Replace(s, "sigstore:bundle", "sigstore:pending", 1) }, "missing_provenance_signature"},
		{"missing core test matrix", func(s string) string {
			return strings.Replace(s, "registryChecks:\n  coreTestMatrix: [0.1.0]\n", "", 1)
		}, "missing_test_matrix"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzeFiles(t, map[string]string{alphaPath: tc.edit(publishedCollector())})
			if !hasCode(a, tc.code) {
				t.Fatalf("issues %v do not include %s", issueCodes(a), tc.code)
			}
		})
	}
}

func TestCoreRange(t *testing.T) {
	tests := []struct {
		expr, version string
		want          bool
		wantErr       bool
	}{
		{">=0.0.5 <0.2.0", "0.1.0", true, false},
		{">=0.0.5 <0.2.0", "0.2.0", false, false},
		{">=0.0.5 <0.2.0", "0.0.4", false, false},
		{"=1.0.0", "1.0.0", true, false},
		{">1.0.0", "1.0.0", false, false},
		{"", "1.0.0", false, true},
		{"~1.0", "1.0.0", false, true},
	}
	for _, tc := range tests {
		got, err := CoreRangeSatisfied(tc.expr, tc.version)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("CoreRangeSatisfied(%q, %q) = %t, %v; want %t, err=%t", tc.expr, tc.version, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestConformanceInputPathsMustStayInsideTheSourceRepository(t *testing.T) {
	for _, p := range []string{"../escape.yaml", "/etc/passwd", "a/../../b", "pack; rm -rf x", "pack with space.yaml", "$HOME/x"} {
		entry := strings.Replace(rulePackTemplate, "provenance:", "registryChecks:\n  conformance:\n    pack: \""+p+"\"\n    fixtures: corpus.yaml\nprovenance:", 1)
		a := analyzeFiles(t, map[string]string{betaPath: entry})
		if !hasCode(a, "invalid_conformance_input") {
			t.Errorf("path %q accepted; issues %v", p, issueCodes(a))
		}
	}
}
