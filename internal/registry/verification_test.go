// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func passingRecords(componentID, digest string, cores ...string) []VerificationRecord {
	base := VerificationRecord{Publisher: "eshu-hq", ComponentID: componentID, Version: "1.0.0", ArtifactDigest: digest, Status: "passed"}
	provenance := base
	provenance.Check = CheckProvenance
	records := []VerificationRecord{provenance}
	for _, core := range cores {
		conformance := base
		conformance.Check, conformance.CoreVersion = CheckConformance, core
		records = append(records, conformance)
	}
	return records
}

func results(records ...VerificationRecord) *VerificationResults {
	return &VerificationResults{APIVersion: VerificationAPIVersion, Records: records}
}

func withStatus(r VerificationRecord, status string) VerificationRecord {
	r.Status = status
	return r
}

// publishedCollector claims sigstore:bundle, non-placeholder digests, and a
// passed conformance status: everything a publisher can author. None of it may
// reach installable without CI verification results.
func TestPublishedEntryNeverInstallableWithoutVerifiedProof(t *testing.T) {
	files := map[string]string{alphaPath: publishedCollector()}
	provenance, conformance := passingRecords("dev.eshu.examples.alpha", publishedDigest, "0.1.0")[0], passingRecords("dev.eshu.examples.alpha", publishedDigest, "0.1.0")[1]
	tests := []struct {
		name    string
		results *VerificationResults
		want    Badge
		issue   string
	}{
		{"no results at all", nil, BadgeMissingProof, ""},
		{"empty results", results(), BadgeMissingProof, ""},
		{"provenance only", results(provenance), BadgeMissingProof, ""},
		{"conformance only", results(conformance), BadgeMissingProof, ""},
		{"provenance failed", results(withStatus(provenance, "failed"), conformance), BadgeBlocked, "verification_failed"},
		{"conformance failed", results(provenance, withStatus(conformance, "failed")), BadgeBlocked, "verification_failed"},
		{"a failure is never outvoted by a pass", results(provenance, conformance, withStatus(conformance, "failed")), BadgeBlocked, "verification_failed"},
		{"provenance for a different artifact", results(func() VerificationRecord {
			p := provenance
			p.ArtifactDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
			return p
		}(), conformance), BadgeBlocked, "verification_stale"},
		{"conformance for an undeclared core", results(provenance, func() VerificationRecord {
			c := conformance
			c.CoreVersion = "0.0.9"
			return c
		}()), BadgeBlocked, "verification_stale"},
		{"both verified", results(provenance, conformance), BadgeInstallable, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzeVerified(t, files, tc.results)
			if got := badgeOf(t, a, alphaPath); got != tc.want {
				t.Fatalf("badge = %q, want %q (issues %v)", got, tc.want, issueCodes(a))
			}
			if tc.issue != "" && !hasCode(a, tc.issue) {
				t.Fatalf("issues %v do not include %s", issueCodes(a), tc.issue)
			}
			compiled := a.Entries[0].Compiled
			installable := tc.want == BadgeInstallable
			if compiled.Installable != installable {
				t.Fatalf("installable = %t, want %t", compiled.Installable, installable)
			}
			badge := compiled.CompatibilityBadge
			if installable {
				if badge.SignatureStatus != SignatureSigned || badge.ProvenanceStatus != ProvenanceVerified || badge.ConformanceStatus != ConformancePassed || compiled.Conformance.Status != ConformancePassed {
					t.Fatalf("verified entry badge = %+v, conformance %q", badge, compiled.Conformance.Status)
				}
				return
			}
			if tc.results == nil || len(tc.results.Records) == 0 {
				if badge.SignatureStatus != SignaturePending || badge.ProvenanceStatus != ProvenancePending || badge.ConformanceStatus != ConformancePending || compiled.Conformance.Status != ConformancePending {
					t.Fatalf("an entry with no verification must read pending, not signed/verified/passed: %+v, conformance %q", badge, compiled.Conformance.Status)
				}
			}
		})
	}
}

func TestEveryDeclaredCoreVersionNeedsPassingConformance(t *testing.T) {
	files := map[string]string{alphaPath: strings.Replace(publishedCollector(), "[0.1.0]", "[0.0.9, 0.1.0]", 1)}
	provenance := passingRecords("dev.eshu.examples.alpha", publishedDigest)
	half := results(append(provenance, passingRecords("dev.eshu.examples.alpha", publishedDigest, "0.1.0")[1])...)
	if got := badgeOf(t, analyzeVerified(t, files, half), alphaPath); got != BadgeMissingProof {
		t.Fatalf("one of two core versions verified: badge = %q, want missing_proof", got)
	}
	full := results(append(provenance, passingRecords("dev.eshu.examples.alpha", publishedDigest, "0.0.9", "0.1.0")[1:]...)...)
	if got := badgeOf(t, analyzeVerified(t, files, full), alphaPath); got != BadgeInstallable {
		t.Fatalf("both core versions verified: badge = %q, want installable", got)
	}
}

func TestDraftEntryStaysMissingProofDespitePassingResults(t *testing.T) {
	a := analyzeVerified(t, map[string]string{alphaPath: collectorTemplate},
		results(passingRecords("dev.eshu.examples.alpha", "sha256:1111111111111111111111111111111111111111111111111111111111111111")...))
	if got := badgeOf(t, a, alphaPath); got != BadgeMissingProof {
		t.Fatalf("draft badge = %q, want missing_proof", got)
	}
	if a.Entries[0].Compiled.Installable {
		t.Fatal("a draft entry is never installable")
	}
}

func TestRevokedPublishedEntryStaysRevokedDespitePassingResults(t *testing.T) {
	a := analyzeVerified(t, map[string]string{alphaPath: publishedCollector(), tombstonePath: tombstoneTemplate},
		results(passingRecords("dev.eshu.examples.alpha", publishedDigest, "0.1.0")...))
	if got := badgeOf(t, a, alphaPath); got != BadgeRevoked {
		t.Fatalf("badge = %q, want revoked", got)
	}
}

func TestUnmatchedVerificationRecordFailsClosed(t *testing.T) {
	a := analyzeVerified(t, map[string]string{alphaPath: publishedCollector()},
		results(passingRecords("dev.eshu.examples.ghost", publishedDigest, "0.1.0")...))
	if !hasCode(a, "verification_unmatched") {
		t.Fatalf("issues %v do not include verification_unmatched", issueCodes(a))
	}
}

func TestParseVerificationResultsIsStrict(t *testing.T) {
	good := `{"apiVersion":"` + VerificationAPIVersion + `","records":[{"publisher":"eshu-hq","componentId":"a.b","version":"1.0.0","artifactDigest":"` + publishedDigest + `","check":"conformance","coreVersion":"0.1.0","status":"passed"}]}`
	if _, err := ParseVerificationResults([]byte(good)); err != nil {
		t.Fatalf("valid results rejected: %v", err)
	}
	bad := map[string]string{
		"wrong apiVersion":             strings.Replace(good, VerificationAPIVersion, "other/v1", 1),
		"unknown field":                strings.Replace(good, `"status":"passed"`, `"status":"passed","extra":1`, 1),
		"unknown status":               strings.Replace(good, `"passed"`, `"green"`, 1),
		"unknown check":                strings.Replace(good, `"conformance"`, `"lint"`, 1),
		"conformance without core":     strings.Replace(good, `"coreVersion":"0.1.0",`, "", 1),
		"malformed artifact digest":    strings.Replace(good, publishedDigest, "sha256:short", 1),
		"trailing content":             good + good,
		"provenance with a core field": strings.Replace(good, `"conformance"`, `"provenance"`, 1),
	}
	for name, doc := range bad {
		if _, err := ParseVerificationResults([]byte(doc)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestLoadVerificationResultsMergesDirectoryAndRejectsMissingPath(t *testing.T) {
	dir := t.TempDir()
	record := func(core string) string {
		return `{"apiVersion":"` + VerificationAPIVersion + `","records":[{"publisher":"eshu-hq","componentId":"a.b","version":"1.0.0","artifactDigest":"` + publishedDigest + `","check":"conformance","coreVersion":"` + core + `","status":"passed"}]}`
	}
	if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"b.json": record("0.2.0"), "nested/a.json": record("0.1.0"), "ignored.txt": "not json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := LoadVerificationResults(dir)
	if err != nil || len(got.Records) != 2 {
		t.Fatalf("LoadVerificationResults = %+v, %v; want 2 merged records", got, err)
	}
	if _, err := LoadVerificationResults(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("a requested results path that does not exist must be an error")
	}
}

func TestCoreOwnedFactNamespacesAreRejected(t *testing.T) {
	for _, kind := range []string{"ci.job", "code.file", "aws.ec2", "k8s.pod", "kubernetes.node", "git.commit", "vulnerability.cve", "supplychain.edge", "observability.metric", "iac.module"} {
		entry := strings.Replace(collectorTemplate, "dev.eshu.examples.alpha.record", kind, 1)
		a := analyzeFiles(t, map[string]string{alphaPath: entry})
		if !hasCode(a, "unsupported_fact_kind") {
			t.Errorf("%s: issues %v do not include unsupported_fact_kind", kind, issueCodes(a))
		}
		if _, _, err := Compile(&Registry{Entries: []EntryFile{a.Entries[0].File}}); err == nil {
			t.Errorf("%s: Compile must reject a core-owned fact kind", kind)
		}
	}
	for _, kind := range []string{"dev.eshu.examples.alpha.record", "com.acme.pagerduty.incident", "ci_acme.job"} {
		entry := strings.Replace(collectorTemplate, "dev.eshu.examples.alpha.record", kind, 1)
		if a := analyzeFiles(t, map[string]string{alphaPath: entry}); hasCode(a, "unsupported_fact_kind") {
			t.Errorf("%s: vendor-prefixed kind rejected: %v", kind, a.Issues)
		}
	}
}

// Each conformance cell uploads its own uniquely named record and the verdict
// job downloads them with merge-multiple, so every record must survive in one
// directory. Nested directories (per-artifact folders) must load too.
func TestVerificationDirectoryKeepsEveryCellRecordAndDerivesInstallable(t *testing.T) {
	const component = "dev.eshu.examples.alpha"
	files := map[string]string{alphaPath: strings.Replace(publishedCollector(), "[0.1.0]", "[0.0.9, 0.1.0]", 1)}

	write := func(dir, name string, records []VerificationRecord) {
		t.Helper()
		data, err := MarshalVerificationResults(records)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	provenance := passingRecords(component, publishedDigest)
	oldCore := passingRecords(component, publishedDigest, "0.0.9")[1:]
	newCore := passingRecords(component, publishedDigest, "0.1.0")[1:]

	layouts := map[string]func(dir string){
		"flat unique filenames": func(dir string) {
			write(dir, "provenance.json", provenance)
			write(dir, resultFileName("eshu-hq", component, "1.0.0", "0.0.9"), oldCore)
			write(dir, resultFileName("eshu-hq", component, "1.0.0", "0.1.0"), newCore)
		},
		"nested directories": func(dir string) {
			write(filepath.Join(dir, "verification-provenance"), "provenance.json", provenance)
			write(filepath.Join(dir, "verification-conformance-0"), "conformance.json", oldCore)
			write(filepath.Join(dir, "verification-conformance-1"), "conformance.json", newCore)
		},
	}
	for name, layout := range layouts {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			layout(dir)
			loaded, err := LoadVerificationResults(dir)
			if err != nil || len(loaded.Records) != 3 {
				t.Fatalf("LoadVerificationResults = %+v, %v; want provenance plus both core conformance records", loaded, err)
			}
			a := analyzeVerified(t, files, loaded)
			compiled := a.Entries[0].Compiled
			if got := badgeOf(t, a, alphaPath); got != BadgeInstallable || !compiled.Installable || compiled.CompatibilityBadge.PolicyResult != "installable" {
				t.Fatalf("badge = %q, installable = %t, policyResult = %q; issues %v", got, compiled.Installable, compiled.CompatibilityBadge.PolicyResult, issueCodes(a))
			}
		})
	}
}
