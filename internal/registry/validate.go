// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"golang.org/x/mod/semver"
)

var (
	identifierPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	digestPattern     = regexp.MustCompile(`^sha256:[A-Fa-f0-9]{64}$`)
	imagePinPattern   = regexp.MustCompile(`@sha256:[A-Fa-f0-9]{64}$`)
)

var slugPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

const correlationDSLSchema = "correlation-dsl"

// entryValidator collects issues for one entry file.
type entryValidator struct {
	path   string
	issues []Issue
}

func (v *entryValidator) add(code, field, msg string) {
	v.issues = append(v.issues, Issue{Code: code, Path: v.path, Field: field, Message: msg})
}

func (v *entryValidator) require(field, value string) {
	if strings.TrimSpace(value) == "" {
		v.add("missing_field", field, field+" is required")
	}
}

// validateEntry checks one entry file without reference to any other file.
// It mirrors the slice of the core index verifier that registry CI must
// enforce before compiling; the shipped `eshu-admin component index verify`
// still runs over the compiled output as the authoritative gate.
func validateEntry(f EntryFile) []Issue {
	e := f.Submission.Entry
	v := &entryValidator{path: f.Path}
	v.validateIdentity(f, e)
	v.validateRequired(e)
	v.validateChannelAndPublication(e)
	v.validateDigests(e)
	v.validateCore(f.Submission)
	v.validateType(e)
	v.validateConformance(e)
	v.validatePublished(f.Submission)
	return v.issues
}

func (v *entryValidator) validateIdentity(f EntryFile, e Entry) {
	if !identifierPattern.MatchString(e.Publisher) {
		v.add("invalid_identity", "publisher", "publisher must be lowercase letters, numbers, dots, underscores, or hyphens")
	}
	if !identifierPattern.MatchString(e.ComponentID) {
		v.add("invalid_identity", "componentId", "componentId must be lowercase letters, numbers, dots, underscores, or hyphens")
	}
	if strings.HasPrefix(e.Version, "v") || !semver.IsValid("v"+e.Version) {
		v.add("invalid_version", "version", "version must be semantic versioning without a leading v")
	}
	if e.Publisher != f.PathPublisher {
		v.add("path_mismatch", "publisher", fmt.Sprintf("publisher %q does not match path publisher %q", e.Publisher, f.PathPublisher))
	}
	if e.ComponentID != f.PathComponentID {
		v.add("path_mismatch", "componentId", fmt.Sprintf("componentId %q does not match path component %q", e.ComponentID, f.PathComponentID))
	}
	if e.Version != f.PathVersion {
		v.add("path_mismatch", "version", fmt.Sprintf("version %q does not match path version %q", e.Version, f.PathVersion))
	}
	if e.Publisher != "" && e.ComponentID != "" && !publisherNamespaceGranted(e.ComponentID, e.Publisher) {
		v.add("component_namespace", "componentId", "componentId must sit in the publisher namespace; index membership is discovery-only and never a runtime trust grant")
	}
}

// publisherNamespaceGranted mirrors the core publisher-namespace rule.
func publisherNamespaceGranted(componentID, publisher string) bool {
	if !strings.Contains(componentID, ".") {
		return false
	}
	if strings.HasPrefix(componentID, publisher+".") || strings.HasPrefix(componentID, "dev."+publisher+".") {
		return true
	}
	return publisher == "eshu-hq" && (strings.HasPrefix(componentID, "dev.eshu.") || strings.HasPrefix(componentID, "eshu."))
}

func (v *entryValidator) validateRequired(e Entry) {
	v.require("telemetry.metricsPrefix", e.Telemetry.MetricsPrefix)
	v.require("source.repository", e.Source.Repository)
	v.require("review.pr", e.Review.PR)
	v.require("compatibilityBadge.manifestApiVersion", e.CompatibilityBadge.ManifestAPIVersion)
	v.require("compatibilityBadge.runtimeProtocol", e.CompatibilityBadge.RuntimeProtocol)
	v.require("compatibilityBadge.adapter", e.CompatibilityBadge.Adapter)
	if e.Provenance.Required {
		v.require("provenance.mode", e.Provenance.Mode)
		v.require("provenance.signature", e.Provenance.Signature)
	}
	if repo := strings.TrimSpace(e.Source.Repository); repo != "" {
		if u, err := url.Parse(repo); err != nil || u.Scheme != "https" || u.Host == "" {
			v.add("invalid_source", "source.repository", "source.repository must be an https URL")
		} else if isFirstParty(e) {
			if strings.HasPrefix(e.ComponentID, "dev.eshu.collector.") {
				wantRepo := "https://github.com/eshu-hq/eshu-collector-" + strings.TrimPrefix(e.ComponentID, "dev.eshu.collector.")
				if strings.TrimRight(repo, "/") != wantRepo {
					v.add("invalid_source", "source.repository", fmt.Sprintf("first-party collector %q must use source.repository %q", e.ComponentID, wantRepo))
				}
			} else if slug, err := repoSlug(repo); err != nil || !strings.HasPrefix(slug, "eshu-hq/") {
				v.add("invalid_source", "source.repository", fmt.Sprintf("first-party entry %q must use an eshu-hq GitHub source.repository", e.ComponentID))
			}
		}
	}
}

// IsFirstParty reports whether e is an eshu-hq first-party entry.
func IsFirstParty(e Entry) bool { return isFirstParty(e) }

func isFirstParty(e Entry) bool {
	return e.Publisher == "eshu-hq" && e.LifecycleChannel == "first-party"
}

func (v *entryValidator) validateChannelAndPublication(e Entry) {
	switch e.LifecycleChannel {
	case "experimental", "community-maintained", "verified":
	case "first-party":
		if e.Publisher != "eshu-hq" {
			v.add("unsupported_channel", "lifecycleChannel", "lifecycleChannel \"first-party\" is reserved for publisher \"eshu-hq\"")
		}
	default:
		v.add("unsupported_channel", "lifecycleChannel", fmt.Sprintf("unsupported lifecycle channel %q", e.LifecycleChannel))
	}
	switch e.Publication.Status {
	case PublicationDraft, PublicationPublished:
	default:
		v.add("unsupported_publication_status", "publication.status", fmt.Sprintf("unsupported publication status %q", e.Publication.Status))
	}
}

func (v *entryValidator) validateDigests(e Entry) {
	if !digestPattern.MatchString(e.ManifestDigest) {
		v.add("malformed_digest", "manifestDigest", "manifestDigest must use sha256 with 64 hex characters")
	}
	if len(e.Artifacts) == 0 {
		v.add("missing_field", "artifacts", "at least one artifact is required")
	}
	for i, artifact := range e.Artifacts {
		field := fmt.Sprintf("artifacts[%d].image", i)
		switch {
		case !strings.Contains(artifact.Image, "@sha256:"):
			v.add("mutable_artifact_tag", field, "artifact image must be digest pinned")
		case !imagePinPattern.MatchString(artifact.Image):
			v.add("malformed_digest", field, "artifact digest must use sha256 with 64 hex characters")
		}
	}
}

func (v *entryValidator) validateCore(s Submission) {
	e := s.Entry
	if _, err := parseCoreRange(e.CompatibleCore); err != nil {
		v.add("invalid_core_range", "compatibleCore", err.Error())
		return
	}
	for field, p := range map[string]string{
		"registryChecks.conformance.pack":     s.RegistryChecks.Conformance.Pack,
		"registryChecks.conformance.fixtures": s.RegistryChecks.Conformance.Fixtures,
	} {
		if p != "" && !safeRelativePath(p) {
			v.add("invalid_conformance_input", field, "path must be relative to the source repository root and stay inside it")
		}
	}
	for i, version := range s.RegistryChecks.CoreTestMatrix {
		if _, err := CoreRangeSatisfied(e.CompatibleCore, version); err != nil {
			v.add("invalid_core_range", fmt.Sprintf("registryChecks.coreTestMatrix[%d]", i), err.Error())
		}
	}
}

func (v *entryValidator) validateType(e Entry) {
	switch e.ComponentType {
	case ComponentTypeCollector:
		v.validateCollector(e)
	case ComponentTypeRulePack:
		v.validateRulePack(e)
	case ComponentTypeReducer:
		v.add("reserved_component_type", "componentType", "componentType \"reducer\" is reserved until ADR-007 Decision Gate 3 opens")
	default:
		v.add("unsupported_component_type", "componentType", fmt.Sprintf("unsupported componentType %q", e.ComponentType))
	}
}

func (v *entryValidator) validateCollector(e Entry) {
	if len(e.CollectorKinds) == 0 {
		v.add("missing_field", "collectorKinds", "at least one collector kind is required")
	}
	if len(e.ConsumedFacts) > 0 || len(e.EmittedGraph.Nodes)+len(e.EmittedGraph.Edges)+len(e.EmittedGraph.Findings) > 0 {
		v.add("unsupported_component_type", "consumedFacts", "consumedFacts and emittedGraph are rule-pack-only")
	}
	if len(e.EmittedFacts) == 0 {
		v.add("missing_field", "emittedFacts", "at least one emitted fact kind is required")
	}
	firstParty := isFirstParty(e)
	seenKinds := make(map[string]struct{}, len(e.EmittedFacts))
	for i, fact := range e.EmittedFacts {
		field := fmt.Sprintf("emittedFacts[%d]", i)
		if !identifierPattern.MatchString(fact.Kind) {
			v.add("unsupported_fact_kind", field+".kind", "fact kind must be a lowercase canonical identifier")
		} else if !firstParty {
			if !strings.Contains(fact.Kind, ".") {
				v.add("unsupported_fact_kind", field+".kind", "fact kind must be a lowercase, namespaced identifier")
			} else if coreOwnedFactKind(fact.Kind) {
				v.add("unsupported_fact_kind", field+".kind", "fact kind sits in a core-owned namespace; community collectors must use a vendor reverse-DNS prefix such as <org>.<domain>.<kind>")
			}
		}
		if _, dup := seenKinds[fact.Kind]; dup {
			v.add("duplicate_fact_kind", field+".kind", fmt.Sprintf("fact kind is already claimed by %q", e.ComponentID))
		} else if fact.Kind != "" {
			seenKinds[fact.Kind] = struct{}{}
		}
		v.validateSchemaVersions(field, fact.SchemaVersions)
		if len(fact.SourceConfidence) == 0 {
			v.add("missing_field", field+".sourceConfidence", "at least one source confidence value is required")
		}
		for _, value := range fact.SourceConfidence {
			switch value {
			case "observed", "reported", "inferred", "derived":
			default:
				v.add("unsupported_source_confidence", field+".sourceConfidence", "source confidence must be observed, reported, inferred, or derived")
			}
		}
	}
	if len(e.ConsumerContracts.Reducer.Phases) == 0 {
		v.add("missing_consumer_contract", "consumerContracts.reducer.phases", "at least one reducer consumer phase is required")
	}
}

func (v *entryValidator) validateRulePack(e Entry) {
	if len(e.CollectorKinds) > 0 || len(e.EmittedFacts) > 0 {
		v.add("unsupported_component_type", "collectorKinds", "collectorKinds and emittedFacts are collector-only and must be empty for rule-pack entries")
	}
	if len(e.ConsumedFacts) == 0 {
		v.add("missing_field", "consumedFacts", "at least one consumed fact kind is required")
	}
	for i, fact := range e.ConsumedFacts {
		field := fmt.Sprintf("consumedFacts[%d]", i)
		if !identifierPattern.MatchString(fact.Kind) {
			v.add("unsupported_fact_kind", field+".kind", "consumed fact kind must be a canonical identifier")
		}
		if len(fact.SchemaVersions) == 0 {
			v.add("missing_field", field+".schemaVersions", "at least one schema version is required")
		}
	}
	graph := e.EmittedGraph
	if len(graph.Nodes)+len(graph.Edges)+len(graph.Findings) == 0 {
		v.add("missing_field", "emittedGraph", "emittedGraph must declare at least one node, edge, or finding")
	}
	for _, label := range append(append(append([]string{}, graph.Nodes...), graph.Edges...), graph.Findings...) {
		if strings.TrimSpace(label) == "" || label != strings.TrimSpace(label) || strings.ContainsAny(label, ";,=|") {
			v.add("invalid_graph_intent", "emittedGraph", fmt.Sprintf("emitted graph intent %q must be canonical and free of annotation delimiters", label))
		}
	}
	if e.Conformance.SchemaVersion != correlationDSLSchema {
		v.add("missing_conformance_proof", "conformance.schemaVersion", "rule-pack conformance proof schema must be correlation-dsl")
	}
}

func (v *entryValidator) validateSchemaVersions(field string, versions []string) {
	if len(versions) == 0 {
		v.add("missing_field", field+".schemaVersions", "at least one schema version is required")
	}
	for _, version := range versions {
		if !semver.IsValid(normalizeSemver(version)) || version != strings.TrimSpace(version) {
			v.add("unsupported_schema_version", field+".schemaVersions", "schema version must be semantic versioning")
		}
	}
}

func (v *entryValidator) validateConformance(e Entry) {
	v.require("conformance.schemaVersion", e.Conformance.SchemaVersion)
	v.require("conformance.status", e.Conformance.Status)
	v.require("conformance.proofUri", e.Conformance.ProofURI)
}

func (v *entryValidator) validatePublished(s Submission) {
	e := s.Entry
	if e.Publication.Status != PublicationPublished {
		return
	}
	if isPlaceholderDigest(e.ManifestDigest) {
		v.add("placeholder_publication_metadata", "manifestDigest", "published entries must not use placeholder digests")
	}
	for i, artifact := range e.Artifacts {
		if isPlaceholderDigest(imageDigest(artifact.Image)) {
			v.add("placeholder_publication_metadata", fmt.Sprintf("artifacts[%d].image", i), "published entries must not use placeholder digests")
		}
	}
	if isPendingSignature(e.Provenance.Signature) {
		v.add("missing_provenance_signature", "provenance.signature", "published entries require signature evidence")
	}
	if len(s.RegistryChecks.CoreTestMatrix) == 0 {
		v.add("missing_test_matrix", "registryChecks.coreTestMatrix", "published entries must declare the core versions conformance ran against")
	}
	if _, err := repoSlug(e.Source.Repository); err != nil {
		v.add("invalid_source", "source.repository", "published entries must name a GitHub source repository (optionally /tree/<ref>/<subdir>) so provenance identity can be bound to it")
	}
	if e.ComponentType == ComponentTypeRulePack &&
		(s.RegistryChecks.Conformance.Pack == "" || s.RegistryChecks.Conformance.Fixtures == "") {
		v.add("missing_conformance_inputs", "registryChecks.conformance", "published rule-pack entries must locate the pack and its fixtures in the source repository")
	}
}

// isPlaceholderDigest reports a sha256 digest made of one repeated hex digit.
func isPlaceholderDigest(digest string) bool {
	if !digestPattern.MatchString(digest) {
		return false
	}
	hex := strings.ToLower(strings.TrimPrefix(digest, "sha256:"))
	return strings.Count(hex, hex[:1]) == len(hex)
}

// repoSlug returns owner/repo for a GitHub source URL, ignoring any tree path.
func repoSlug(repository string) (string, error) {
	slug, _, err := sourceLocation(repository)
	return slug, err
}

// sourceLocation resolves source.repository into the GitHub owner/repo slug and
// the repository-relative directory that holds the component's module.
//
// Two URL shapes are accepted:
//
//	https://github.com/<owner>/<repo>                       subdir is empty (repository root)
//	https://github.com/<owner>/<repo>/tree/<ref>/<subdir>   subdir is the cleaned <subdir>
//
// <ref> is a single path segment and is not used to check anything out: CI
// always tests the release tag v<version>. A <repo>/tree/<ref> URL with no
// subdirectory means the repository root. Any other extra path (blob, issues,
// a tree path that escapes the repository) is rejected, because CI runs
// publisher code in the directory this returns.
func sourceLocation(repository string) (slug, subdir string, err error) {
	u, err := url.Parse(strings.TrimSpace(repository))
	if err != nil || u.Host != "github.com" {
		return "", "", fmt.Errorf("not a github.com repository URL")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("repository URL must name an owner and repository")
	}
	slug = parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
	if !slugPattern.MatchString(slug) {
		return "", "", fmt.Errorf("repository owner and name must be plain GitHub identifiers")
	}
	rest := parts[2:]
	if len(rest) == 0 {
		return slug, "", nil
	}
	if rest[0] != "tree" || len(rest) < 2 || rest[1] == "" {
		return "", "", fmt.Errorf("repository URL may only add /tree/<ref>/<subdir> after the repository name")
	}
	if len(rest) == 2 {
		return slug, "", nil
	}
	subdir = strings.Join(rest[2:], "/")
	if !safeRelativePath(subdir) || path.Clean(subdir) != subdir || strings.Contains("/"+subdir+"/", "/./") {
		return "", "", fmt.Errorf("source subdirectory %q must be a plain relative path inside the repository", subdir)
	}
	return slug, subdir, nil
}

// safeRelativePath accepts a plain repository-relative path. CI passes these
// values to a tool running in a checkout of the publisher repository, so they
// must not escape it or carry shell-significant characters.
func safeRelativePath(p string) bool {
	if p != strings.TrimSpace(p) || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\r\n\x00$`;|&<>*?\"' ") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." || part == "" {
			return false
		}
	}
	return true
}
