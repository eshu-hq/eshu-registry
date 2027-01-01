// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"strings"
	"testing"
	"testing/fstest"
)

const collectorTemplate = `componentId: dev.eshu.examples.alpha
publisher: eshu-hq
version: 1.0.0
lifecycleChannel: experimental
manifestDigest: sha256:931054e589cd0426749be92cd988bb53ebce4832593eb4c19049275987025621
artifacts:
  - image: ghcr.io/eshu-hq/alpha@sha256:1111111111111111111111111111111111111111111111111111111111111111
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
  signature: sigstore:pending
conformance:
  schemaVersion: eshu.extension.conformance.v1
  status: passed
  proofUri: local://alpha/proof.json
publication:
  status: draft
compatibilityBadge:
  manifestApiVersion: eshu.dev/v1alpha1
  runtimeProtocol: collector-sdk/v1alpha1
  adapter: process
`

const rulePackTemplate = `componentId: dev.eshu.rulepack.beta
publisher: eshu-hq
version: 1.0.0
lifecycleChannel: experimental
manifestDigest: sha256:cb2218e8c2253c649af2318b0d752c92761500aaa93419c07515eb8002770d8d
artifacts:
  - image: ghcr.io/eshu-hq/beta@sha256:2222222222222222222222222222222222222222222222222222222222222222
compatibleCore: ">=0.0.5 <0.2.0"
componentType: rule-pack
consumedFacts:
  - kind: aws_ec2_instance
    schemaVersions: [1.0.0]
    sourceConfidence: [reported]
emittedGraph:
  edges: [USES_PROFILE]
consumerContracts:
  reducer:
    phases: [correlation_pack:derived_edges]
telemetry:
  metricsPrefix: eshu_dp_rulepack_beta_
source:
  repository: https://github.com/eshu-hq/beta
review:
  pr: https://github.com/eshu-hq/eshu/issues/1
provenance:
  required: true
  mode: sigstore
  signature: sigstore:pending
conformance:
  schemaVersion: correlation-dsl
  status: passed
  proofUri: local://beta/corpus.yaml
publication:
  status: draft
compatibilityBadge:
  manifestApiVersion: eshu.dev/v1alpha1
  runtimeProtocol: correlation-dsl
  adapter: bundle
`

const publishedDigest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

// publishedCollector turns the collector template into a fully released entry.
func publishedCollector() string {
	s := strings.Replace(collectorTemplate, "status: draft", "status: published", 1)
	s = strings.Replace(s, "signature: sigstore:pending", "signature: sigstore:bundle", 1)
	s = strings.Replace(s, "sha256:1111111111111111111111111111111111111111111111111111111111111111", publishedDigest, 1)
	s = strings.Replace(s, "sha256:931054e589cd0426749be92cd988bb53ebce4832593eb4c19049275987025621", "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 1)
	return s + "registryChecks:\n  coreTestMatrix: [0.1.0]\n"
}

const tombstoneTemplate = `scope: version
publisher: eshu-hq
componentId: dev.eshu.examples.alpha
version: 1.0.0
reasonCode: vulnerability
reason: Exploitable parsing flaw.
revokedAt: "2027-02-01T00:00:00Z"
review:
  pr: https://github.com/eshu-hq/eshu/issues/2
`

const (
	alphaPath     = "entries/eshu-hq/dev.eshu.examples.alpha/1.0.0.yaml"
	betaPath      = "entries/eshu-hq/dev.eshu.rulepack.beta/1.0.0.yaml"
	tombstonePath = "tombstones/eshu-hq/dev.eshu.examples.alpha/1.0.0-vuln.yaml"
)

func mapFS(files map[string]string) fstest.MapFS {
	out := fstest.MapFS{}
	for name, content := range files {
		out[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return out
}

func analyzeFiles(t *testing.T, files map[string]string) Analysis {
	t.Helper()
	reg, err := Load(mapFS(files))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return Analyze(reg)
}

func analyzeVerified(t *testing.T, files map[string]string, results *VerificationResults) Analysis {
	t.Helper()
	reg, err := Load(mapFS(files))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return AnalyzeWithVerification(reg, results)
}

func issueCodes(a Analysis) []string {
	var codes []string
	for _, issue := range a.Issues {
		codes = append(codes, issue.Code)
	}
	return codes
}

func hasCode(a Analysis, code string) bool {
	for _, c := range issueCodes(a) {
		if c == code {
			return true
		}
	}
	return false
}

func badgeOf(t *testing.T, a Analysis, path string) Badge {
	t.Helper()
	for _, e := range a.Entries {
		if e.File.Path == path {
			return e.Badge
		}
	}
	t.Fatalf("no analyzed entry for %s", path)
	return ""
}
