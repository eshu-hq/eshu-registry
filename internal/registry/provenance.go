// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	// GitHubOIDCIssuer is the OIDC issuer for GitHub Actions keyless signing.
	GitHubOIDCIssuer = "https://token.actions.githubusercontent.com"
	// SLSAPredicateType is the attestation type every published artifact needs.
	SLSAPredicateType = "slsaprovenance1"
)

// CommandRunner runs one external command and returns its failure, if any.
type CommandRunner func(ctx context.Context, name string, args ...string) error

// CertificateIdentityRegexp binds the accepted Sigstore certificate identity
// to a workflow in the entry's declared GitHub source repository, so an
// artifact signed from any other repository fails verification.
func CertificateIdentityRegexp(sourceRepository string) (string, error) {
	slug, err := repoSlug(sourceRepository)
	if err != nil {
		return "", err
	}
	return "^https://github\\.com/" + regexp.QuoteMeta(slug) + `/\.github/workflows/[^@]+@refs/(tags|heads)/.+$`, nil
}

// CertificateIdentityRegexpForEntry binds the accepted Sigstore certificate
// identity for an entry. For eshu-hq first-party entries (which sign with
// keyless DSSE bundles and SLSA v1 attestations rather than simple-signing -a
// annotations), the identity is pinned to the exact release tag v<version> so
// an artifact from another branch or older release cannot pass verification.
func CertificateIdentityRegexpForEntry(e Entry) (string, error) {
	if !isFirstParty(e) {
		return CertificateIdentityRegexp(e.Source.Repository)
	}
	slug, err := repoSlug(e.Source.Repository)
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(e.Version)
	if version == "" {
		return "", fmt.Errorf("first-party entry %q requires non-empty version for release-tag identity pin", e.ComponentID)
	}
	return "^https://github\\.com/" + regexp.QuoteMeta(slug) + `/\.github/workflows/[^@]+@refs/tags/v` + regexp.QuoteMeta(version) + `$`, nil
}

// ExpectedAnnotations returns the eshu.component.* signature annotations core
// binds for an entry, in the format core's strict mode checks. The payload
// schema reference annotation is omitted because the index does not carry it.
func ExpectedAnnotations(e Entry) []string {
	common := []string{
		"eshu.component.id=" + e.ComponentID,
		"eshu.component.publisher=" + e.Publisher,
		"eshu.component.version=" + e.Version,
		"eshu.component.compatible-core=" + e.CompatibleCore,
	}
	if e.ComponentType == ComponentTypeRulePack {
		return append(common,
			"eshu.component.type="+ComponentTypeRulePack,
			"eshu.component.consumed-facts="+annotationFacts(e.ConsumedFacts, schemaVersionsOf),
			"eshu.component.emitted-graph=nodes="+sortedJoin(e.EmittedGraph.Nodes)+";edges="+sortedJoin(e.EmittedGraph.Edges)+";findings="+sortedJoin(e.EmittedGraph.Findings),
			"eshu.component.conformance-schema="+e.Conformance.SchemaVersion,
			"eshu.component.conformance-proof="+e.Conformance.ProofURI,
			"eshu.component.metrics-prefix="+e.Telemetry.MetricsPrefix,
		)
	}
	kinds := make([]string, 0, len(e.EmittedFacts))
	for _, fact := range e.EmittedFacts {
		kinds = append(kinds, fact.Kind)
	}
	return append(common,
		"eshu.component.sdk-protocol="+e.CompatibilityBadge.RuntimeProtocol,
		"eshu.component.adapter="+e.CompatibilityBadge.Adapter,
		"eshu.component.collector-kinds="+sortedJoin(e.CollectorKinds),
		"eshu.component.fact-kinds="+sortedJoin(kinds),
		"eshu.component.fact-schema-versions="+annotationFacts(e.EmittedFacts, schemaVersionsOf),
		"eshu.component.fact-source-confidence="+annotationFacts(e.EmittedFacts, confidenceOf),
		"eshu.component.reducer-phases="+sortedJoin(e.ConsumerContracts.Reducer.Phases),
		"eshu.component.metrics-prefix="+e.Telemetry.MetricsPrefix,
	)
}

func schemaVersionsOf(f FactClaim) []string { return f.SchemaVersions }
func confidenceOf(f FactClaim) []string     { return f.SourceConfidence }

func annotationFacts(facts []FactClaim, values func(FactClaim) []string) string {
	out := make([]string, 0, len(facts))
	for _, fact := range facts {
		out = append(out, fact.Kind+":"+strings.Join(sortedCopy(values(fact)), "|"))
	}
	return sortedJoin(out)
}

func sortedJoin(values []string) string { return strings.Join(sortedCopy(values), ",") }

func sortedCopy(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

// VerifyPublished runs Cosign signature verification and SLSA provenance
// attestation verification for every artifact of every published, non-revoked
// entry. Community entries verify repository OIDC identity plus every
// eshu.component.* signature annotation; eshu-hq first-party entries verify
// exact release-tag (@refs/tags/v<version>) OIDC identity on their eshu-hq
// source repository (with dev.eshu.collector.<name> collectors automatically
// bound to https://github.com/eshu-hq/eshu-collector-<name>) plus SLSA v1
// provenance (with non-digest metadata attested by maintainer PR review and CI
// conformance until collector release workflows emit eshu.component.*
// annotations). Draft entries have no released artifact to verify and are
// skipped; they carry the missing_proof badge instead. It returns one error
// joining every failure.
func VerifyPublished(ctx context.Context, run CommandRunner, cosign string, entries []Entry) error {
	_, err := VerifyPublishedRecords(ctx, run, cosign, entries)
	return err
}

// VerifyPublishedRecords is VerifyPublished plus one provenance record per
// verified entry: passed only when every artifact verified, failed otherwise.
// The records, not the entry's authored signature string, are what badge
// derivation trusts. The returned error joins every failure.
func VerifyPublishedRecords(ctx context.Context, run CommandRunner, cosign string, entries []Entry) ([]VerificationRecord, error) {
	var failures []error
	var records []VerificationRecord
	for _, e := range entries {
		if e.Publication.Status != PublicationPublished || e.Revocation.Revoked {
			continue
		}
		record := VerificationRecord{
			Publisher:      e.Publisher,
			ComponentID:    e.ComponentID,
			Version:        e.Version,
			ArtifactDigest: firstArtifactDigest(e.Artifacts),
			Check:          CheckProvenance,
			Status:         string(OutcomePassed),
		}
		identity, err := CertificateIdentityRegexpForEntry(e)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s@%s: %w", e.ComponentID, e.Version, err))
			record.Status = string(OutcomeFailed)
			records = append(records, record)
			continue
		}
		for _, artifact := range e.Artifacts {
			if err := verifyArtifact(ctx, run, cosign, e, identity, artifact.Image); err != nil {
				failures = append(failures, fmt.Errorf("%s@%s: %w", e.ComponentID, e.Version, err))
				record.Status = string(OutcomeFailed)
			}
		}
		records = append(records, record)
	}
	return records, errors.Join(failures...)
}

func verifyArtifact(ctx context.Context, run CommandRunner, cosign string, e Entry, identity, image string) error {
	base := []string{"--certificate-identity-regexp", identity, "--certificate-oidc-issuer", GitHubOIDCIssuer, "--check-claims", "--output", "json"}
	verify := append([]string{"verify"}, base...)
	// First-party collector release workflows sign images with keyless Sigstore
	// v0.3 DSSE bundles (without simple-signing -a annotations) alongside
	// GitHub SLSA v1 provenance attestations. Community entries continue to
	// require every eshu.component.* signature annotation.
	if !isFirstParty(e) {
		for _, annotation := range ExpectedAnnotations(e) {
			verify = append(verify, "-a", annotation)
		}
	}
	verify = append(verify, image)
	if err := run(ctx, cosign, verify...); err != nil {
		if isFirstParty(e) {
			return fmt.Errorf("release-tag signature verification failed for %s: %w", imageDigest(image), err)
		}
		return fmt.Errorf("signature or annotation verification failed for %s: %w", imageDigest(image), err)
	}
	attest := append([]string{"verify-attestation", "--type", SLSAPredicateType}, base...)
	attest = append(attest, image)
	if err := run(ctx, cosign, attest...); err != nil {
		return fmt.Errorf("SLSA provenance verification failed for %s: %w", imageDigest(image), err)
	}
	return nil
}
