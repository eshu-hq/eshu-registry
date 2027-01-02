// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

// Badge is a derived compatibility verdict. The values follow the precedence
// documented in the plugin trust model; DeriveBadge is the only producer.
type Badge string

const (
	BadgeRevoked            Badge = "revoked"
	BadgeUnsupportedRuntime Badge = "unsupported_runtime"
	BadgeIncompatible       Badge = "incompatible"
	BadgeBlocked            Badge = "blocked"
	BadgeMissingProof       Badge = "missing_proof"
	BadgeInstallable        Badge = "installable"
)

const (
	// IndexAPIVersion is the apiVersion of the compiled index document.
	IndexAPIVersion = "eshu.dev/community-extension-index/v1alpha1"
	// IndexKind is the kind of the compiled index document.
	IndexKind = "CommunityExtensionIndex"

	ComponentTypeCollector = "collector"
	ComponentTypeRulePack  = "rule-pack"
	ComponentTypeReducer   = "reducer"

	PublicationDraft     = "draft"
	PublicationPublished = "published"

	SignaturePending   = "pending"
	SignatureSigned    = "signed"
	ProvenancePending  = "pending"
	ProvenanceVerified = "verified"

	ConformancePassed  = "passed"
	ConformancePending = "pending"
	ConformanceFailed  = "failed"

	ScopeVersion   = "version"
	ScopeComponent = "component"
	ScopePublisher = "publisher"
)

// Index is the compiled community extension index document. Its shape matches
// the document `eshu-admin component index verify` reads.
type Index struct {
	APIVersion string  `yaml:"apiVersion"`
	Kind       string  `yaml:"kind"`
	Entries    []Entry `yaml:"entries"`
}

// Entry is one compiled index entry.
type Entry struct {
	ComponentID        string             `yaml:"componentId"`
	Publisher          string             `yaml:"publisher"`
	Version            string             `yaml:"version"`
	LifecycleChannel   string             `yaml:"lifecycleChannel"`
	Installable        bool               `yaml:"installable"`
	ManifestDigest     string             `yaml:"manifestDigest"`
	Artifacts          []ArtifactRef      `yaml:"artifacts"`
	CompatibleCore     string             `yaml:"compatibleCore"`
	ComponentType      string             `yaml:"componentType"`
	CollectorKinds     []string           `yaml:"collectorKinds"`
	EmittedFacts       []FactClaim        `yaml:"emittedFacts"`
	ConsumedFacts      []FactClaim        `yaml:"consumedFacts,omitempty"`
	EmittedGraph       EmittedGraph       `yaml:"emittedGraph,omitempty"`
	ConsumerContracts  ConsumerContracts  `yaml:"consumerContracts"`
	Telemetry          Telemetry          `yaml:"telemetry"`
	Source             SourceRef          `yaml:"source"`
	Review             ReviewRef          `yaml:"review"`
	Provenance         Provenance         `yaml:"provenance"`
	Conformance        ConformanceProof   `yaml:"conformance"`
	Publication        Publication        `yaml:"publication"`
	CompatibilityBadge CompatibilityBadge `yaml:"compatibilityBadge"`
	Revocation         Revocation         `yaml:"revocation"`
}

// ArtifactRef points at a digest-pinned artifact.
type ArtifactRef struct {
	Image string `yaml:"image"`
}

// FactClaim declares an emitted or consumed fact family.
type FactClaim struct {
	Kind             string   `yaml:"kind"`
	SchemaVersions   []string `yaml:"schemaVersions"`
	SourceConfidence []string `yaml:"sourceConfidence"`
}

// EmittedGraph declares the graph intents a rule-pack entry may propose.
type EmittedGraph struct {
	Nodes    []string `yaml:"nodes,omitempty"`
	Edges    []string `yaml:"edges,omitempty"`
	Findings []string `yaml:"findings,omitempty"`
}

// ConsumerContracts declares downstream consumers required by an entry.
type ConsumerContracts struct {
	Reducer ReducerContract `yaml:"reducer"`
}

// ReducerContract names reducer phases expected by an entry.
type ReducerContract struct {
	Phases []string `yaml:"phases"`
}

// Telemetry declares extension-owned telemetry names.
type Telemetry struct {
	MetricsPrefix string `yaml:"metricsPrefix"`
}

// SourceRef identifies the public source location for review.
type SourceRef struct {
	Repository string `yaml:"repository"`
}

// ReviewRef identifies the maintainer review that approved the record.
type ReviewRef struct {
	PR string `yaml:"pr"`
}

// Provenance declares the provenance posture of the entry.
type Provenance struct {
	Required  bool   `yaml:"required"`
	Mode      string `yaml:"mode"`
	Signature string `yaml:"signature"`
}

// ConformanceProof points at the reviewed conformance artifact.
type ConformanceProof struct {
	SchemaVersion string `yaml:"schemaVersion"`
	Status        string `yaml:"status"`
	ProofURI      string `yaml:"proofUri"`
}

// Publication declares the publication state for an entry.
type Publication struct {
	Status string `yaml:"status"`
}

// CompatibilityBadge records the badge inputs and the derived policy result.
// Publishers may author only ManifestAPIVersion, RuntimeProtocol, and Adapter;
// every other field is derived by the compiler.
type CompatibilityBadge struct {
	ManifestAPIVersion  string `yaml:"manifestApiVersion"`
	ManifestDigest      string `yaml:"manifestDigest"`
	CompatibleCore      string `yaml:"compatibleCore"`
	ArtifactDigest      string `yaml:"artifactDigest"`
	SignatureStatus     string `yaml:"signatureStatus"`
	ProvenanceStatus    string `yaml:"provenanceStatus"`
	RuntimeProtocol     string `yaml:"runtimeProtocol"`
	Adapter             string `yaml:"adapter"`
	ConformanceProofURI string `yaml:"conformanceProofUri"`
	ConformanceStatus   string `yaml:"conformanceStatus"`
	PolicyResult        string `yaml:"policyResult"`
}

// Revocation describes whether an entry is revoked. The compiler sets it from
// matching tombstones; a submitted entry may not author it.
type Revocation struct {
	Revoked bool   `yaml:"revoked"`
	Reason  string `yaml:"reason,omitempty"`
}

// Checks holds registry-only submission inputs. The compiler strips them
// from the compiled index. The YAML key remains registryChecks so committed
// entries and the wire schema stay compatible.
type Checks struct {
	// CoreTestMatrix lists the core versions the publisher ran conformance
	// against. Each must satisfy the entry's compatibleCore range.
	CoreTestMatrix []string `yaml:"coreTestMatrix,omitempty"`
	// Conformance locates rule-pack conformance inputs inside the source
	// repository.
	Conformance ConformanceInputs `yaml:"conformance,omitempty"`
}

// ConformanceInputs locates a rule pack and its companion fixtures.
type ConformanceInputs struct {
	Pack     string `yaml:"pack,omitempty"`
	Fixtures string `yaml:"fixtures,omitempty"`
}

// Submission is one entry file exactly as a publisher authored it.
type Submission struct {
	Entry  `yaml:",inline"`
	Checks Checks `yaml:"registryChecks,omitempty"`
}

// Tombstone is one append-only revocation record.
type Tombstone struct {
	Scope       string    `yaml:"scope"`
	Publisher   string    `yaml:"publisher"`
	ComponentID string    `yaml:"componentId,omitempty"`
	Version     string    `yaml:"version,omitempty"`
	ReasonCode  string    `yaml:"reasonCode"`
	Reason      string    `yaml:"reason"`
	RevokedAt   string    `yaml:"revokedAt"`
	Review      ReviewRef `yaml:"review"`
}

// EntryFile is a loaded entry with its repository-relative path and the
// fields a publisher authored explicitly.
type EntryFile struct {
	Path       string
	Submission Submission
	// AuthoredInstallable and AuthoredRevocation are non-nil when the file
	// set them; a compiled value may not be hand-authored.
	AuthoredInstallable *bool
	AuthoredRevocation  *Revocation
	// PathPublisher, PathComponentID, and PathVersion come from the shard
	// path and must agree with the file contents.
	PathPublisher   string
	PathComponentID string
	PathVersion     string
}

// TombstoneFile is a loaded tombstone with its repository-relative path.
type TombstoneFile struct {
	Path            string
	Tombstone       Tombstone
	PathPublisher   string
	PathComponentID string
}

// Registry is the loaded repository content. Order is not significant; every
// consumer sorts before use.
type Registry struct {
	Entries    []EntryFile
	Tombstones []TombstoneFile
	// LoadIssues are decode and path-shape failures found while loading.
	LoadIssues []Issue
}

// Issue is one deterministic registry finding.
type Issue struct {
	Code    string `json:"code"`
	Path    string `json:"path"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}
