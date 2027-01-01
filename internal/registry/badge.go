// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"fmt"
	"strings"
)

// BadgeInputs are the facts badge derivation reads. Every field is computed
// from entry metadata, tombstones, and CI verification results, never from a
// submitted badge value or a publisher-supplied proof string.
type BadgeInputs struct {
	Revoked           bool
	ComponentType     string
	RuntimeProtocol   string
	Adapter           string
	CompatibleCore    string
	CoreTestMatrix    []string
	Blocked           bool
	PublicationStatus string
	SignatureStatus   string
	ProvenanceStatus  string
	ConformanceStatus string
}

// DeriveBadge returns the first matching badge in the documented precedence:
// revoked, unsupported_runtime, incompatible, blocked, missing_proof,
// installable.
func DeriveBadge(in BadgeInputs) Badge {
	switch {
	case in.Revoked:
		return BadgeRevoked
	case !runtimeSupported(in.ComponentType, in.RuntimeProtocol, in.Adapter):
		return BadgeUnsupportedRuntime
	case matrixExcluded(in.CompatibleCore, in.CoreTestMatrix):
		return BadgeIncompatible
	case in.Blocked:
		return BadgeBlocked
	case in.PublicationStatus == PublicationPublished &&
		in.SignatureStatus == SignatureSigned &&
		in.ProvenanceStatus == ProvenanceVerified &&
		in.ConformanceStatus == ConformancePassed:
		return BadgeInstallable
	default:
		return BadgeMissingProof
	}
}

// runtimeSupported reports whether core admits the declared runtime. Collector
// protocols and adapters follow the manifest runtime validation; rule packs
// are declarative bundles with no process runtime.
func runtimeSupported(componentType, protocol, adapter string) bool {
	switch componentType {
	case ComponentTypeCollector:
		switch protocol {
		case "collector-sdk/v1alpha1", "collector-sdk/v1alpha2", "collector-sdk/v1alpha3", "collector-sdk/v1alpha4":
		default:
			return false
		}
		return adapter == "oci" || adapter == "process"
	case ComponentTypeRulePack:
		return protocol == "correlation-dsl" && adapter == "bundle"
	default:
		return false
	}
}

// matrixExcluded reports whether any declared core test version falls outside
// the compatibleCore range. Unparseable values are not exclusions; entry
// validation reports them and the entry is blocked instead.
func matrixExcluded(compatibleCore string, matrix []string) bool {
	for _, version := range matrix {
		ok, err := CoreRangeSatisfied(compatibleCore, version)
		if err == nil && !ok {
			return true
		}
	}
	return false
}

// DerivedBadgeFields computes every badge field the compiler owns. The three
// runtime fields pass through from the submission because they describe the
// package manifest and cannot be derived from other entry metadata.
//
// A published entry reads signed, verified, and passed only when CI recorded
// that proof in the verification results (see VerificationResults); the
// authored signature string and conformance status are never evidence. Draft
// entries have no released artifact to verify, so their authored conformance
// record passes through because the core verifier requires one, and it never
// feeds the badge.
func DerivedBadgeFields(entry Entry, badge Badge, proof Proof) CompatibilityBadge {
	published := entry.Publication.Status == PublicationPublished
	signature, provenance := SignaturePending, ProvenancePending
	if published && proof.Provenance == OutcomePassed {
		signature, provenance = SignatureSigned, ProvenanceVerified
	}
	conformance := entry.Conformance.Status
	if published {
		conformance = conformanceStatus(proof.Conformance)
	}
	return CompatibilityBadge{
		ManifestAPIVersion:  entry.CompatibilityBadge.ManifestAPIVersion,
		ManifestDigest:      entry.ManifestDigest,
		CompatibleCore:      entry.CompatibleCore,
		ArtifactDigest:      firstArtifactDigest(entry.Artifacts),
		SignatureStatus:     signature,
		ProvenanceStatus:    provenance,
		RuntimeProtocol:     entry.CompatibilityBadge.RuntimeProtocol,
		Adapter:             entry.CompatibilityBadge.Adapter,
		ConformanceProofURI: entry.Conformance.ProofURI,
		ConformanceStatus:   conformance,
		PolicyResult:        string(badge),
	}
}

func conformanceStatus(outcome Outcome) string {
	switch outcome {
	case OutcomePassed:
		return ConformancePassed
	case OutcomeFailed:
		return ConformanceFailed
	default:
		return ConformancePending
	}
}

// reconcileBadge reports every authored badge field that disagrees with the
// derived value. A field left empty is fine; the compiler fills it.
func reconcileBadge(path string, authored, derived CompatibilityBadge) []Issue {
	checks := []struct {
		field, got, want string
	}{
		{"manifestDigest", authored.ManifestDigest, derived.ManifestDigest},
		{"compatibleCore", authored.CompatibleCore, derived.CompatibleCore},
		{"artifactDigest", authored.ArtifactDigest, derived.ArtifactDigest},
		{"signatureStatus", authored.SignatureStatus, derived.SignatureStatus},
		{"provenanceStatus", authored.ProvenanceStatus, derived.ProvenanceStatus},
		{"conformanceProofUri", authored.ConformanceProofURI, derived.ConformanceProofURI},
		{"conformanceStatus", authored.ConformanceStatus, derived.ConformanceStatus},
		{"policyResult", authored.PolicyResult, derived.PolicyResult},
	}
	var issues []Issue
	for _, c := range checks {
		if strings.TrimSpace(c.got) == "" || c.got == c.want {
			continue
		}
		issues = append(issues, Issue{
			Code:    "badge_override",
			Path:    path,
			Field:   "compatibilityBadge." + c.field,
			Message: fmt.Sprintf("authored value %q disagrees with derived value %q; badges are derived by registry CI and cannot be hand-authored", c.got, c.want),
		})
	}
	return issues
}

func firstArtifactDigest(artifacts []ArtifactRef) string {
	if len(artifacts) == 0 {
		return ""
	}
	return imageDigest(artifacts[0].Image)
}

func imageDigest(image string) string {
	const marker = "@sha256:"
	i := strings.LastIndex(image, marker)
	if i < 0 {
		return ""
	}
	return "sha256:" + image[i+len(marker):]
}

func isPendingSignature(signature string) bool {
	trimmed := strings.TrimSpace(signature)
	return trimmed == "" || strings.EqualFold(trimmed, "sigstore:pending")
}
