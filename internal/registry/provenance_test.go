// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type recorded struct {
	name string
	args []string
}

func TestVerifyPublishedRunsSignatureAndProvenance(t *testing.T) {
	a := analyzeFiles(t, map[string]string{alphaPath: publishedCollector()})
	var calls []recorded
	run := func(_ context.Context, name string, args ...string) error {
		calls = append(calls, recorded{name, args})
		return nil
	}
	if err := VerifyPublished(context.Background(), run, "cosign", a.Index().Entries); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0].args[0] != "verify" || calls[1].args[0] != "verify-attestation" {
		t.Fatalf("calls = %+v, want verify then verify-attestation", calls)
	}
	joined := strings.Join(calls[0].args, " ")
	for _, want := range []string{
		"-a eshu.component.id=dev.eshu.examples.alpha",
		"-a eshu.component.publisher=eshu-hq",
		"-a eshu.component.sdk-protocol=collector-sdk/v1alpha1",
		"-a eshu.component.fact-kinds=dev.eshu.examples.alpha.record",
		"--certificate-oidc-issuer " + GitHubOIDCIssuer,
		"ghcr.io/eshu-hq/alpha@" + publishedDigest,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("verify args missing %q:\n%s", want, joined)
		}
	}
	if !slices.Contains(calls[1].args, SLSAPredicateType) {
		t.Errorf("attestation args missing %s: %v", SLSAPredicateType, calls[1].args)
	}
	if !strings.Contains(joined, `github\.com/eshu-hq/alpha/`) {
		t.Errorf("identity regexp is not bound to the source repository:\n%s", joined)
	}
}

func TestVerifyPublishedSkipsDraftAndRevoked(t *testing.T) {
	a := analyzeFiles(t, map[string]string{
		alphaPath:     publishedCollector(),
		tombstonePath: tombstoneTemplate,
		betaPath:      rulePackTemplate,
	})
	run := func(context.Context, string, ...string) error {
		t.Fatal("no cosign call is expected for draft or revoked entries")
		return nil
	}
	if err := VerifyPublished(context.Background(), run, "cosign", a.Index().Entries); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyPublishedReportsEveryFailure(t *testing.T) {
	a := analyzeFiles(t, map[string]string{alphaPath: publishedCollector()})
	boom := errors.New("no matching signatures")
	err := VerifyPublished(context.Background(), func(context.Context, string, ...string) error { return boom }, "cosign", a.Index().Entries)
	if err == nil || !errors.Is(err, boom) {
		t.Fatalf("err = %v, want it to wrap the cosign failure", err)
	}
}

func TestRulePackAnnotations(t *testing.T) {
	a := analyzeFiles(t, map[string]string{betaPath: rulePackTemplate})
	got := strings.Join(ExpectedAnnotations(a.Index().Entries[0]), "\n")
	for _, want := range []string{
		"eshu.component.type=rule-pack",
		"eshu.component.consumed-facts=aws_ec2_instance:1.0.0",
		"eshu.component.emitted-graph=nodes=;edges=USES_PROFILE;findings=",
		"eshu.component.conformance-schema=correlation-dsl",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("annotations missing %q:\n%s", want, got)
		}
	}
}

func TestPlanConformance(t *testing.T) {
	published := publishedCollector()
	a := analyzeFiles(t, map[string]string{
		alphaPath: strings.Replace(published, "[0.1.0]", "[0.0.9, 0.1.0]", 1),
		betaPath:  rulePackTemplate,
	})
	plan := PlanConformance(a)
	byID := map[string][]ConformanceCell{}
	for _, cell := range plan.Include {
		byID[cell.ID] = append(byID[cell.ID], cell)
	}
	if cells := byID["dev.eshu.rulepack.beta"]; len(cells) != 1 || cells[0].Status != CellSkip || cells[0].Reason != "draft_unreleased" || cells[0].Tool != ToolRulePack {
		t.Fatalf("draft rule pack cell = %+v", cells)
	}
	reducer := byID["reducer"]
	if len(reducer) != 1 || reducer[0].Status != CellGated || !strings.Contains(reducer[0].Reason, "Decision Gate 3") {
		t.Fatalf("reducer must always be a gated row, got %+v", reducer)
	}
	alpha := byID["dev.eshu.examples.alpha"]
	if len(alpha) != 2 || alpha[0].CoreVersion != "0.0.9" || alpha[1].CoreVersion != "0.1.0" {
		t.Fatalf("published collector needs one run cell per core test version, got %+v", alpha)
	}
	if alpha[0].Status != CellRun || alpha[0].Tool != ToolCollector || alpha[0].SourceRepo != "eshu-hq/alpha" || alpha[0].SourceRef != "v1.0.0" {
		t.Fatalf("collector cell = %+v", alpha[0])
	}
}

func TestVerifyPublishedRecordsReportsPerEntryOutcome(t *testing.T) {
	a := analyzeFiles(t, map[string]string{alphaPath: publishedCollector(), betaPath: rulePackTemplate})
	entries := a.Index().Entries

	records, err := VerifyPublishedRecords(context.Background(), func(context.Context, string, ...string) error { return nil }, "cosign", entries)
	if err != nil || len(records) != 1 {
		t.Fatalf("records = %+v, err = %v; want one passed record for the published entry", records, err)
	}
	want := VerificationRecord{Publisher: "eshu-hq", ComponentID: "dev.eshu.examples.alpha", Version: "1.0.0", ArtifactDigest: publishedDigest, Check: CheckProvenance, Status: "passed"}
	if records[0] != want {
		t.Fatalf("record = %+v, want %+v", records[0], want)
	}

	attestationFails := func(_ context.Context, _ string, args ...string) error {
		if args[0] == "verify-attestation" {
			return errors.New("no SLSA provenance")
		}
		return nil
	}
	records, err = VerifyPublishedRecords(context.Background(), attestationFails, "cosign", entries)
	if err == nil || len(records) != 1 || records[0].Status != "failed" {
		t.Fatalf("records = %+v, err = %v; want a failed record and an error", records, err)
	}
}

func TestVerifyPublishedFirstPartyVerifiesKeylessSignatureAndSLSAWithoutAnnotations(t *testing.T) {
	entry := firstPartyEntryYAML(
		"dev.eshu.collector.aws-cloud",
		"aws-cloud",
		"eshu_dp_aws_cloud_",
		"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
	)
	a := analyzeFiles(t, map[string]string{
		"entries/eshu-hq/dev.eshu.collector.aws-cloud/1.0.0.yaml": entry,
	})
	var calls []recorded
	run := func(_ context.Context, name string, args ...string) error {
		calls = append(calls, recorded{name, args})
		return nil
	}
	if err := VerifyPublished(context.Background(), run, "cosign", a.Index().Entries); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0].args[0] != "verify" || calls[1].args[0] != "verify-attestation" {
		t.Fatalf("calls = %+v, want verify then verify-attestation", calls)
	}
	if slices.Contains(calls[0].args, "-a") {
		t.Fatalf("first-party verify must not require legacy -a annotations: %v", calls[0].args)
	}
	joined := strings.Join(calls[0].args, " ")
	if !strings.Contains(joined, `github\.com/eshu-hq/eshu-collector-aws-cloud/\.github/workflows/[^@]+@refs/tags/v1\.0\.0$`) {
		t.Fatalf("first-party identity regexp not pinned to exact release tag v1.0.0: %s", joined)
	}
	if !slices.Contains(calls[1].args, SLSAPredicateType) {
		t.Fatalf("attestation args missing %s: %v", SLSAPredicateType, calls[1].args)
	}
	attestJoined := strings.Join(calls[1].args, " ")
	if !strings.Contains(attestJoined, `@refs/tags/v1\.0\.0$`) {
		t.Fatalf("attestation identity regexp not pinned to exact release tag v1.0.0: %s", attestJoined)
	}
}
