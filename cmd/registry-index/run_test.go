// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// seedRoot is the repository root, which holds the real seed entries.
const seedRoot = "../.."

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCompileSeedRegistryIsByteIdentical(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	for _, out := range []string{a, b} {
		if code, _, stderr := runCLI(t, "compile", "-root", seedRoot, "-out", out); code != 0 {
			t.Fatalf("compile exit %d: %s", code, stderr)
		}
	}
	first, _ := os.ReadFile(a)
	second, _ := os.ReadFile(b)
	if !bytes.Equal(first, second) || len(first) == 0 {
		t.Fatal("repeated compiles must be byte-identical and non-empty")
	}
	if !strings.Contains(string(first), "kind: CommunityExtensionIndex") {
		t.Fatal("compiled index is missing its kind")
	}
}

func TestCheckReportsSeedBadges(t *testing.T) {
	code, stdout, stderr := runCLI(t, "check", "-root", seedRoot)
	if code != 0 {
		t.Fatalf("check exit %d: %s", code, stderr)
	}
	for _, want := range []string{"missing_proof\tdev.eshu.examples.pagerduty@0.1.0", "revoked\tdev.eshu.examples.revoked-sample@0.0.1"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("check output missing %q:\n%s", want, stdout)
		}
	}
}

func TestSeedRevokedEntryIsNotInstallable(t *testing.T) {
	code, stdout, stderr := runCLI(t, "compile", "-root", seedRoot, "-out", "-")
	if code != 0 {
		t.Fatalf("compile exit %d: %s", code, stderr)
	}
	i := strings.Index(stdout, "componentId: dev.eshu.examples.revoked-sample")
	j := strings.Index(stdout[i:], "componentId: dev.eshu.rulepack")
	section := stdout[i : i+j]
	for _, want := range []string{"installable: false", "policyResult: revoked", "revoked: true"} {
		if !strings.Contains(section, want) {
			t.Errorf("revoked entry missing %q", want)
		}
	}
}

func TestCheckDriftProvesReproducibilityAndRequiresRequestedIndex(t *testing.T) {
	if code, stdout, stderr := runCLI(t, "check-drift", "-root", seedRoot); code != 0 || !strings.Contains(stdout, "reproducible") {
		t.Fatalf("determinism-only drift check exit %d: %s %s", code, stdout, stderr)
	}
	dir := t.TempDir()
	committed := filepath.Join(dir, "community-extension-index.yaml")
	if code, _, stderr := runCLI(t, "check-drift", "-root", seedRoot, "-committed-index", committed); code != 1 || !strings.Contains(stderr, "read committed index") {
		t.Fatalf("a requested committed index that is missing must fail, got exit %d: %s", code, stderr)
	}
	if code, _, stderr := runCLI(t, "compile", "-root", seedRoot, "-out", committed); code != 0 {
		t.Fatal(stderr)
	}
	if code, _, stderr := runCLI(t, "check-drift", "-root", seedRoot, "-committed-index", committed); code != 0 {
		t.Fatalf("fresh index reported drift: %s", stderr)
	}
	if err := os.WriteFile(committed, []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "check-drift", "-root", seedRoot, "-committed-index", committed); code != 1 {
		t.Fatal("a stale committed index must fail")
	}
}

func TestCheckFailsOnCoreOwnedFactKind(t *testing.T) {
	root := writeEntry(t, strings.Replace(publishedEntry, "dev.eshu.examples.alpha.record", "ci.job", 1))
	code, _, stderr := runCLI(t, "check", "-root", root)
	if code != 1 || !strings.Contains(stderr, "unsupported_fact_kind") {
		t.Fatalf("exit %d, stderr %q; want unsupported_fact_kind for ci.job", code, stderr)
	}
}

// A published entry reaches installable only through the CI records:
// verify-provenance writes the provenance record (against a fake cosign), the
// conformance job writes its own, and compile merges both directories.
func TestPublishedEntryBecomesInstallableOnlyFromVerificationRecords(t *testing.T) {
	root := writeEntry(t, publishedEntry)
	results := t.TempDir()

	code, stdout, stderr := runCLI(t, "compile", "-root", root, "-out", "-")
	if code != 0 || !strings.Contains(stdout, "policyResult: missing_proof") || strings.Contains(stdout, "policyResult: installable") {
		t.Fatalf("published entry without records: exit %d, stderr %s, stdout:\n%s", code, stderr, stdout)
	}

	failing := writeFakeCosign(t, 1)
	code, _, _ = runCLI(t, "verify-provenance", "-root", root, "-cosign", failing, "-results-out", filepath.Join(results, "provenance.json"))
	if code != 1 {
		t.Fatalf("failing cosign must fail verify-provenance, got exit %d", code)
	}
	if code, _, stderr := runCLI(t, "compile", "-root", root, "-out", "-", "-verification-results", results); code != 1 || !strings.Contains(stderr, "verification_failed") {
		t.Fatalf("a failed provenance record must block compilation, got exit %d: %s", code, stderr)
	}

	passing := writeFakeCosign(t, 0)
	if code, stdout, stderr := runCLI(t, "verify-provenance", "-root", root, "-cosign", passing, "-results-out", filepath.Join(results, "provenance.json")); code != 0 {
		t.Fatalf("verify-provenance exit %d: %s", code, stderr)
	} else if !strings.Contains(stdout, "verified signatures, annotations, and SLSA provenance for 1 published entr(ies)") {
		t.Fatalf("annotated verify-provenance stdout = %q", stdout)
	}
	if code, stdout, _ := runCLI(t, "compile", "-root", root, "-out", "-", "-verification-results", results); code != 0 || strings.Contains(stdout, "policyResult: installable") {
		t.Fatalf("provenance alone must not be installable, got exit %d:\n%s", code, stdout)
	}

	// The shape the conformance workflow job writes with jq.
	conformance := `{"apiVersion":"eshu.dev/registry-verification/v1alpha1","records":[{"publisher":"eshu-hq","componentId":"dev.eshu.examples.alpha","version":"1.0.0","artifactDigest":"` + publishedArtifactDigest + `","check":"conformance","coreVersion":"0.1.0","status":"passed"}]}`
	if err := os.WriteFile(filepath.Join(results, "conformance-alpha-0.1.0.json"), []byte(conformance), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI(t, "compile", "-root", root, "-out", "-", "-verification-results", results)
	if code != 0 || !strings.Contains(stdout, "policyResult: installable") || !strings.Contains(stdout, "provenanceStatus: verified") {
		t.Fatalf("both records must yield installable, got exit %d: %s\n%s", code, stderr, stdout)
	}
	if code, _, stderr := runCLI(t, "check-drift", "-root", root, "-verification-results", results); code != 0 {
		t.Fatalf("drift check with results: %s", stderr)
	}
	if code, _, _ := runCLI(t, "compile", "-root", root, "-out", "-", "-verification-results", filepath.Join(results, "absent")); code != 1 {
		t.Fatal("a requested results path that does not exist must fail")
	}
}

const publishedArtifactDigest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

const publishedEntry = `componentId: dev.eshu.examples.alpha
publisher: eshu-hq
version: 1.0.0
lifecycleChannel: experimental
manifestDigest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
artifacts:
  - image: ghcr.io/eshu-hq/alpha@` + publishedArtifactDigest + `
compatibleCore: ">=0.0.5 <0.2.0"
componentType: collector
collectorKinds: [alpha]
emittedFacts:
  - kind: dev.eshu.examples.alpha.record
    schemaVersions: [1.0.0]
    sourceConfidence: [reported]
consumerContracts:
  reducer:
    phases: [source_evidence_only:no_graph_truth]
telemetry:
  metricsPrefix: eshu_dp_alpha_
source:
  repository: https://github.com/eshu-hq/alpha
review:
  pr: https://github.com/eshu-hq/eshu/issues/1
provenance:
  required: true
  mode: sigstore
  signature: sigstore:bundle
conformance:
  schemaVersion: eshu.extension.conformance.v1
  status: passed
  proofUri: local://alpha/proof.json
publication:
  status: published
compatibilityBadge:
  manifestApiVersion: eshu.dev/v1alpha1
  runtimeProtocol: collector-sdk/v1alpha1
  adapter: process
registryChecks:
  coreTestMatrix: [0.1.0]
`

func writeEntry(t *testing.T, content string) string {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "entries", "eshu-hq", "dev.eshu.examples.alpha", "1.0.0.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func writeFakeCosign(t *testing.T, exit int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cosign")
	if err := os.WriteFile(path, []byte(fmt.Sprintf("#!/bin/sh\nexit %d\n", exit)), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	return path
}

func TestCheckFailsOnInvalidRegistry(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "entries", "eshu-hq", "dev.eshu.bad", "1.0.0.yaml")
	if err := os.MkdirAll(filepath.Dir(bad), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("componentId: dev.eshu.bad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(t, "check", "-root", dir); code != 1 || stderr == "" {
		t.Fatalf("exit %d, stderr %q; want exit 1 with findings", code, stderr)
	}
}

func TestAppendOnlyFlagAlias(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"commit", "-q", "--allow-empty", "-m", "base"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if code, _, stderr := runCLI(t, "--check-append-only", "-root", dir, "--base", "main"); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if code, stdout, stderr := runCLI(t, "check-append-only", "-root", dir, "--first-parent"); code != 0 || !strings.Contains(stdout, "first-parent history of HEAD") {
		t.Fatalf("--first-parent exit %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, _, stderr := runCLI(t, "check-append-only", "-root", dir, "--base", "main", "--first-parent"); code != 1 || !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("--base + --first-parent exit %d stderr=%q, want exit 1 mutually exclusive", code, stderr)
	}
	if code, _, stderr := runCLI(t, "check-append-only", "-root", dir); code != 1 || !strings.Contains(stderr, "--first-parent is required") {
		t.Fatalf("missing flags exit %d stderr=%q, want exit 1", code, stderr)
	}
}

func TestPlanAndUnknownMode(t *testing.T) {
	code, stdout, stderr := runCLI(t, "conformance-plan", "-root", seedRoot)
	if code != 0 || !strings.Contains(stdout, `"status": "gated"`) || !strings.Contains(stdout, "draft_unreleased") || !strings.Contains(stdout, `"status": "run"`) {
		t.Fatalf("plan exit %d, stdout %s, stderr %s", code, stdout, stderr)
	}
	if code, _, _ := runCLI(t, "bogus"); code != 2 {
		t.Fatalf("unknown mode exit %d, want 2", code)
	}
	draftRoot := writeEntry(t, strings.Replace(publishedEntry, "status: published", "status: draft", 1))
	if code, stdout, _ := runCLI(t, "verify-provenance", "-root", draftRoot); code != 0 || !strings.Contains(stdout, "no published entries") {
		t.Fatalf("draft-only registry must pass provenance cleanly, got %d %s", code, stdout)
	}
}

func TestVerifyProvenanceSummaryBranches(t *testing.T) {
	passing := writeFakeCosign(t, 0)

	// First-party-only summary branch (using seedRoot's 23 published first-party collectors).
	if code, stdout, stderr := runCLI(t, "verify-provenance", "-root", seedRoot, "-cosign", passing); code != 0 {
		t.Fatalf("first-party verify-provenance exit %d: %s", code, stderr)
	} else if !strings.Contains(stdout, "verified release-tag signatures and SLSA provenance for 23 first-party published entr(ies)") {
		t.Fatalf("first-party summary stdout = %q", stdout)
	}

	// Mixed first-party + experimental summary branch.
	mixedRoot := writeEntry(t, publishedEntry)
	fpPath := filepath.Join(mixedRoot, "entries/eshu-hq/dev.eshu.collector.aws-cloud/1.0.0.yaml")
	if err := os.MkdirAll(filepath.Dir(fpPath), 0o755); err != nil {
		t.Fatal(err)
	}
	fpYAML := strings.NewReplacer(
		"componentId: dev.eshu.examples.alpha", "componentId: dev.eshu.collector.aws-cloud",
		"lifecycleChannel: experimental", "lifecycleChannel: first-party",
		"collectorKinds: [alpha]", "collectorKinds: [aws-cloud]",
		"dev.eshu.examples.alpha.record", "aws_resource",
		"eshu_dp_alpha_", "eshu_dp_aws_cloud_",
		"https://github.com/eshu-hq/alpha", "https://github.com/eshu-hq/eshu-collector-aws-cloud",
		"ghcr.io/eshu-hq/alpha@", "ghcr.io/eshu-hq/eshu-collector-aws-cloud@",
	).Replace(publishedEntry)
	if err := os.WriteFile(fpPath, []byte(fpYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runCLI(t, "verify-provenance", "-root", mixedRoot, "-cosign", passing); code != 0 {
		t.Fatalf("mixed verify-provenance exit %d: %s", code, stderr)
	} else if !strings.Contains(stdout, "verified 2 published entr(ies) (1 release-tag first-party signature+SLSA; 1 annotated signature+SLSA)") {
		t.Fatalf("mixed summary stdout = %q", stdout)
	}
}
