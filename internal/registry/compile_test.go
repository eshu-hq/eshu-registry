// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

func TestDeriveBadgePrecedence(t *testing.T) {
	supported := BadgeInputs{
		ComponentType:     ComponentTypeCollector,
		RuntimeProtocol:   "collector-sdk/v1alpha1",
		Adapter:           "process",
		CompatibleCore:    ">=0.0.5 <0.2.0",
		CoreTestMatrix:    []string{"0.1.0"},
		PublicationStatus: PublicationPublished,
		SignatureStatus:   SignatureSigned,
		ProvenanceStatus:  ProvenanceVerified,
		ConformanceStatus: ConformancePassed,
	}
	tests := []struct {
		name   string
		mutate func(*BadgeInputs)
		want   Badge
	}{
		{"installable", func(*BadgeInputs) {}, BadgeInstallable},
		{"missing proof when draft", func(in *BadgeInputs) { in.PublicationStatus = PublicationDraft }, BadgeMissingProof},
		{"missing proof when conformance not passed", func(in *BadgeInputs) { in.ConformanceStatus = "failed" }, BadgeMissingProof},
		{"blocked beats missing proof", func(in *BadgeInputs) { in.Blocked = true; in.PublicationStatus = PublicationDraft }, BadgeBlocked},
		{"incompatible beats blocked", func(in *BadgeInputs) { in.Blocked = true; in.CoreTestMatrix = []string{"0.3.0"} }, BadgeIncompatible},
		{"unsupported runtime beats incompatible", func(in *BadgeInputs) { in.Adapter = "wasm"; in.CoreTestMatrix = []string{"0.3.0"} }, BadgeUnsupportedRuntime},
		{"revoked beats everything", func(in *BadgeInputs) { in.Revoked = true; in.Adapter = "wasm"; in.Blocked = true }, BadgeRevoked},
		{"reducer is reserved", func(in *BadgeInputs) { in.ComponentType = ComponentTypeReducer }, BadgeUnsupportedRuntime},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := supported
			tc.mutate(&in)
			if got := DeriveBadge(in); got != tc.want {
				t.Fatalf("DeriveBadge = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAnalyzeDerivesEveryBadgeFromEntryFiles(t *testing.T) {
	published := publishedCollector()
	files := map[string]string{
		alphaPath: published,
		betaPath:  rulePackTemplate,
		"entries/eshu-hq/dev.eshu.examples.gamma/1.0.0.yaml": strings.NewReplacer(
			"dev.eshu.examples.alpha", "dev.eshu.examples.gamma",
			"eshu_dp_alpha_", "eshu_dp_gamma_",
			"[alpha]", "[gamma]",
			"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		).Replace(strings.Replace(published, "[0.1.0]", "[0.3.0]", 1)),
		"entries/eshu-hq/dev.eshu.examples.delta/1.0.0.yaml": strings.NewReplacer(
			"dev.eshu.examples.alpha", "dev.eshu.examples.delta",
			"eshu_dp_alpha_", "eshu_dp_delta_",
			"[alpha]", "[delta]",
			"adapter: process", "adapter: wasm",
		).Replace(collectorTemplate),
		"entries/eshu-hq/dev.eshu.examples.eps/1.0.0.yaml": strings.NewReplacer(
			"dev.eshu.examples.alpha", "dev.eshu.examples.eps",
			"eshu_dp_alpha_", "eshu_dp_eps_",
			"[alpha]", "[eps]",
		).Replace(collectorTemplate),
	}
	gammaDigest := "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	a := analyzeVerified(t, files, &VerificationResults{APIVersion: VerificationAPIVersion, Records: append(
		passingRecords("dev.eshu.examples.alpha", publishedDigest, "0.1.0"),
		passingRecords("dev.eshu.examples.gamma", gammaDigest, "0.3.0")...,
	)})
	// delta's wasm adapter is unsupported_runtime; gamma tests outside its range.
	want := map[string]Badge{
		alphaPath: BadgeInstallable,
		betaPath:  BadgeMissingProof,
		"entries/eshu-hq/dev.eshu.examples.gamma/1.0.0.yaml": BadgeIncompatible,
		"entries/eshu-hq/dev.eshu.examples.delta/1.0.0.yaml": BadgeUnsupportedRuntime,
		"entries/eshu-hq/dev.eshu.examples.eps/1.0.0.yaml":   BadgeMissingProof,
	}
	for path, badge := range want {
		if got := badgeOf(t, a, path); got != badge {
			t.Errorf("%s badge = %q, want %q (issues: %v)", path, got, badge, a.Issues)
		}
	}
}

func TestAnalyzeBlocksInvalidEntry(t *testing.T) {
	bad := strings.Replace(collectorTemplate, "compatibleCore: \">=0.0.5 <0.2.0\"", "compatibleCore: \"not-a-range\"", 1)
	a := analyzeFiles(t, map[string]string{alphaPath: bad})
	if len(a.Issues) == 0 {
		t.Fatal("expected issues for an invalid compatibleCore")
	}
	if got := badgeOf(t, a, alphaPath); got != BadgeBlocked {
		t.Fatalf("badge = %q, want blocked", got)
	}
	if _, _, err := Compile(&Registry{Entries: []EntryFile{a.Entries[0].File}}); err == nil {
		t.Fatal("Compile must fail when an entry is blocked")
	}
}

func TestHandAuthoredOverridesAreRejected(t *testing.T) {
	tests := []struct {
		name, edit, code string
	}{
		{"policyResult installable on a draft", "compatibilityBadge:\n  policyResult: installable\n", "badge_override"},
		{"signatureStatus signed on a pending signature", "compatibilityBadge:\n  signatureStatus: signed\n", "badge_override"},
		{"artifactDigest disagrees with the artifact", "compatibilityBadge:\n  artifactDigest: sha256:9999999999999999999999999999999999999999999999999999999999999999\n", "badge_override"},
		{"installable true on a draft", "installable: true\n", "installable_override"},
		{"authored revocation", "revocation:\n  revoked: true\n  reason: manual\n", "revocation_override"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			entry := collectorTemplate + tc.edit
			if strings.HasPrefix(tc.edit, "compatibilityBadge:") {
				entry = strings.Replace(collectorTemplate, "compatibilityBadge:\n", tc.edit, 1)
			}
			a := analyzeFiles(t, map[string]string{alphaPath: entry})
			if !hasCode(a, tc.code) {
				t.Fatalf("issues %v do not include %s", issueCodes(a), tc.code)
			}
			if _, _, err := Compile(&Registry{Entries: []EntryFile{a.Entries[0].File}}); err == nil {
				t.Fatal("Compile must reject a hand-authored override")
			}
		})
	}
}

func TestAgreeingAuthoredBadgeValuesAreAccepted(t *testing.T) {
	entry := strings.Replace(collectorTemplate, "compatibilityBadge:\n", "installable: false\ncompatibilityBadge:\n  policyResult: missing_proof\n  signatureStatus: pending\n", 1)
	a := analyzeFiles(t, map[string]string{alphaPath: entry})
	if len(a.Issues) != 0 {
		t.Fatalf("unexpected issues: %v", a.Issues)
	}
}

func TestCompileIsDeterministic(t *testing.T) {
	files := map[string]string{
		alphaPath:     collectorTemplate,
		betaPath:      rulePackTemplate,
		tombstonePath: tombstoneTemplate,
	}
	reg, err := Load(mapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := Compile(reg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 25; i++ {
		shuffled := &Registry{
			Entries:    append([]EntryFile(nil), reg.Entries...),
			Tombstones: append([]TombstoneFile(nil), reg.Tombstones...),
		}
		rng.Shuffle(len(shuffled.Entries), func(a, b int) { shuffled.Entries[a], shuffled.Entries[b] = shuffled.Entries[b], shuffled.Entries[a] })
		rng.Shuffle(len(shuffled.Tombstones), func(a, b int) {
			shuffled.Tombstones[a], shuffled.Tombstones[b] = shuffled.Tombstones[b], shuffled.Tombstones[a]
		})
		next, _, err := Compile(shuffled)
		if err != nil {
			t.Fatalf("Compile run %d: %v", i, err)
		}
		if !bytes.Equal(first, next) {
			t.Fatalf("run %d produced different bytes", i)
		}
	}
	if bytes.Contains(first, []byte("registryChecks")) {
		t.Fatal("registry-only checks must not leak into the compiled index")
	}
}

func TestCompiledIndexListsLatestVersionOnly(t *testing.T) {
	older := strings.Replace(collectorTemplate, "version: 1.0.0", "version: 0.9.0", 1)
	files := map[string]string{
		alphaPath: collectorTemplate,
		"entries/eshu-hq/dev.eshu.examples.alpha/0.9.0.yaml": older,
	}
	reg, err := Load(mapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	_, analysis, err := Compile(reg)
	if err != nil {
		t.Fatal(err)
	}
	entries := analysis.Index().Entries
	if len(analysis.Entries) != 2 || len(entries) != 1 || entries[0].Version != "1.0.0" {
		t.Fatalf("compiled %d of %d versions, first %q; want only 1.0.0", len(entries), len(analysis.Entries), entries[0].Version)
	}
}

func TestCompileRejectsEmptyRegistry(t *testing.T) {
	if _, _, err := Compile(&Registry{}); err == nil {
		t.Fatal("an empty registry must not compile")
	}
}

func TestCheckDrift(t *testing.T) {
	if err := CheckDrift([]byte("a"), []byte("a")); err != nil {
		t.Fatalf("identical bytes reported drift: %v", err)
	}
	if err := CheckDrift([]byte("a"), []byte("b")); err == nil {
		t.Fatal("different bytes must report drift")
	}
}
