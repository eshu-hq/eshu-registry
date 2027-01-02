// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"strings"
	"testing"
)

func firstPartyEntryYAML(id, kind, metricsPrefix, factsYAML string) string {
	return `componentId: ` + id + `
publisher: eshu-hq
version: 1.0.0
lifecycleChannel: first-party
manifestDigest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
artifacts:
  - image: ghcr.io/eshu-hq/` + kind + `@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
compatibleCore: ">=0.1.1 <0.2.0"
componentType: collector
collectorKinds: [` + kind + `]
emittedFacts:
` + factsYAML + `consumerContracts:
  reducer:
    phases: [cloud_materialization]
telemetry:
  metricsPrefix: ` + metricsPrefix + `
source:
  repository: https://github.com/eshu-hq/eshu-collector-` + kind + `
review:
  pr: https://github.com/eshu-hq/eshu/issues/13818
provenance:
  required: true
  mode: sigstore
  signature: sigstore:sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
conformance:
  schemaVersion: eshu.extension.conformance.v1
  status: passed
  proofUri: https://github.com/eshu-hq/eshu-collector-` + kind + `/tree/v1.0.0
publication:
  status: published
compatibilityBadge:
  manifestApiVersion: eshu.dev/v1alpha1
  runtimeProtocol: collector-sdk/v1alpha1
  adapter: process
registryChecks:
  coreTestMatrix: [0.1.1]
`
}

func TestFirstPartyCollectorsAllowCoreAndSharedFactKindsAndLegacyRootPrefix(t *testing.T) {
	files := map[string]string{
		"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
			"dev.eshu.collector.git",
			"git",
			"eshu_dp_",
			"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n  - kind: observability.source_instance\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
		),
		"entries/eshu-hq/dev.eshu.collector.grafana/1.0.0.yaml": firstPartyEntryYAML(
			"dev.eshu.collector.grafana",
			"grafana",
			"eshu_dp_grafana_",
			"  - kind: observability.source_instance\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
		),
	}
	a := analyzeFiles(t, files)
	if len(a.Issues) != 0 {
		t.Fatalf("unexpected issues for first-party collectors: %v", a.Issues)
	}
}

func TestFirstPartyRestrictionsFailClosed(t *testing.T) {
	t.Run("non-eshu-hq publisher cannot use first-party channel", func(t *testing.T) {
		entry := strings.Replace(
			firstPartyEntryYAML("dev.acme.collector.aws", "aws", "acme_aws_", "  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n"),
			"publisher: eshu-hq",
			"publisher: acme",
			1,
		)
		a := analyzeFiles(t, map[string]string{
			"entries/acme/dev.acme.collector.aws/1.0.0.yaml": entry,
		})
		if !hasCode(a, "unsupported_channel") {
			t.Fatalf("issues %v missing unsupported_channel", issueCodes(a))
		}
		if !hasCode(a, "unsupported_fact_kind") {
			t.Fatalf("issues %v missing unsupported_fact_kind", issueCodes(a))
		}
	})

	t.Run("first-party entry cannot duplicate fact kind within itself", func(t *testing.T) {
		entry := firstPartyEntryYAML(
			"dev.eshu.collector.aws-cloud",
			"aws",
			"eshu_dp_aws_",
			"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
		)
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.aws-cloud/1.0.0.yaml": entry,
		})
		if !hasCode(a, "duplicate_fact_kind") {
			t.Fatalf("issues %v missing duplicate_fact_kind", issueCodes(a))
		}
	})

	t.Run("exact metricsPrefix collision between first-party collectors is still rejected", func(t *testing.T) {
		files := map[string]string{
			"entries/eshu-hq/dev.eshu.collector.one/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.one", "one", "eshu_dp_same_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.two/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.two", "two", "eshu_dp_same_",
				"  - kind: aws_relationship\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		}
		a := analyzeFiles(t, files)
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("third-party entry overlapping first-party root prefix is rejected", func(t *testing.T) {
		acme := strings.NewReplacer(
			"componentId: dev.eshu.examples.alpha", "componentId: dev.acme.examples.alpha",
			"publisher: eshu-hq", "publisher: acme",
			"dev.eshu.examples.alpha.record", "dev.acme.examples.alpha.record",
		).Replace(collectorTemplate)
		files := map[string]string{
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
			"entries/acme/dev.acme.examples.alpha/1.0.0.yaml": acme,
		}
		a := analyzeFiles(t, files)
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("non-root overlapping metricsPrefix between eshu-hq components is rejected", func(t *testing.T) {
		files := map[string]string{
			"entries/eshu-hq/dev.eshu.collector.aws/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.aws", "aws", "eshu_dp_aws_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.aws-cloud/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.aws-cloud", "aws-cloud", "eshu_dp_aws_cloud_",
				"  - kind: aws_relationship\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		}
		a := analyzeFiles(t, files)
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("eshu-hq entry with eshu_dp_ sub-prefix coexists with first-party git root prefix", func(t *testing.T) {
		files := map[string]string{
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
			alphaPath: collectorTemplate,
		}
		a := analyzeFiles(t, files)
		if len(a.Issues) != 0 {
			t.Fatalf("unexpected issues: %v", a.Issues)
		}
	})

	t.Run("first-party and non-first-party sharing fact kind fail in both sort orders", func(t *testing.T) {
		fp := firstPartyEntryYAML(
			"dev.eshu.collector.custom", "custom", "eshu_dp_custom_",
			"  - kind: dev.eshu.examples.alpha.record\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
		)
		// Order 1: dev.eshu.collector.custom (first-party) sorts before dev.eshu.examples.alpha (experimental).
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.custom/1.0.0.yaml": fp,
			alphaPath: collectorTemplate,
		})
		if !hasCode(a, "duplicate_fact_kind") {
			t.Fatalf("first-party then experimental: issues %v missing duplicate_fact_kind", issueCodes(a))
		}
		// Order 2: dev.eshu.examples.alpha (experimental) sorts before dev.eshu.zcollector.custom (first-party).
		fpLate := firstPartyEntryYAML(
			"dev.eshu.zcollector.custom", "custom", "eshu_dp_zcustom_",
			"  - kind: dev.eshu.examples.alpha.record\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
		)
		a = analyzeFiles(t, map[string]string{
			alphaPath: collectorTemplate,
			"entries/eshu-hq/dev.eshu.zcollector.custom/1.0.0.yaml": fpLate,
		})
		if !hasCode(a, "duplicate_fact_kind") {
			t.Fatalf("experimental then first-party: issues %v missing duplicate_fact_kind", issueCodes(a))
		}
	})

	t.Run("non-first-party eshu-hq entry owning eshu_dp_ collides with eshu_dp_grafana_", func(t *testing.T) {
		expRoot := strings.Replace(collectorTemplate, "metricsPrefix: eshu_dp_alpha_", "metricsPrefix: eshu_dp_", 1)
		files := map[string]string{
			alphaPath: expRoot,
			"entries/eshu-hq/dev.eshu.collector.grafana/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.grafana", "grafana", "eshu_dp_grafana_",
				"  - kind: observability.source_instance\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		}
		a := analyzeFiles(t, files)
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("non-git first-party entry owning eshu_dp_ collides with eshu_dp_grafana_ in both sort orders", func(t *testing.T) {
		// Sorts AFTER grafana (exercises branch 2: cur.ComponentID == legacyGitCollectorID).
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.other/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.other", "other", "eshu_dp_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.grafana/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.grafana", "grafana", "eshu_dp_grafana_",
				"  - kind: observability.source_instance\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("after grafana: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
		// Sorts BEFORE grafana (exercises branch 1: owner.componentID == legacyGitCollectorID).
		a = analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.aother/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.aother", "aother", "eshu_dp_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.grafana/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.grafana", "grafana", "eshu_dp_grafana_",
				"  - kind: observability.source_instance\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("before grafana: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("experimental dev.eshu.collector.git owning eshu_dp_ collides in both sort orders", func(t *testing.T) {
		expGit := strings.Replace(
			firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_",
				"  - kind: dev.eshu.git.custom\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
			"lifecycleChannel: first-party",
			"lifecycleChannel: experimental",
			1,
		)
		// Sorts BEFORE grafana (exercises branch 1: owner.firstParty).
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": expGit,
			"entries/eshu-hq/dev.eshu.collector.grafana/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.grafana", "grafana", "eshu_dp_grafana_",
				"  - kind: observability.source_instance\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("exp git before grafana: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
		// Sorts AFTER aaa (exercises branch 2: isFirstParty(cur)).
		a = analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.aaa/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.aaa", "aaa", "eshu_dp_aaa_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": expGit,
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("exp git after aaa: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("first-party collector source repository must match componentId", func(t *testing.T) {
		mismatched := strings.Replace(
			firstPartyEntryYAML(
				"dev.eshu.collector.aws-cloud", "aws-cloud", "eshu_dp_aws_cloud_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"https://github.com/eshu-hq/eshu-collector-aws-cloud",
			"https://github.com/eshu-hq/eshu-collector-other",
			1,
		)
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.aws-cloud/1.0.0.yaml": mismatched,
		})
		if !hasCode(a, "invalid_source") {
			t.Fatalf("issues %v missing invalid_source for mismatched first-party repo", issueCodes(a))
		}
	})

	t.Run("non-collector first-party entry must still use an eshu-hq repository", func(t *testing.T) {
		external := strings.Replace(
			firstPartyEntryYAML(
				"dev.eshu.tool.custom", "custom", "eshu_dp_custom_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"https://github.com/eshu-hq/eshu-collector-custom",
			"https://github.com/other-org/custom",
			1,
		)
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.tool.custom/1.0.0.yaml": external,
		})
		if !hasCode(a, "invalid_source") {
			t.Fatalf("issues %v missing invalid_source for non-eshu-hq first-party repo", issueCodes(a))
		}
	})

	t.Run("exact eshu_dp_ collision with first-party git is rejected", func(t *testing.T) {
		files := map[string]string{
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.other/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.other", "other", "eshu_dp_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		}
		a := analyzeFiles(t, files)
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("first-party git with non-root overlapping prefix is rejected in both sort orders", func(t *testing.T) {
		// git sorts BEFORE zgit (exercises other != legacyFirstPartyMetricsRoot).
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_git_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.zgit/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.zgit", "zgit", "eshu_dp_git_v2_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("git before zgit: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
		// agit sorts BEFORE git (exercises prefix != legacyFirstPartyMetricsRoot).
		a = analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.agit/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.agit", "agit", "eshu_dp_git_v2_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_git_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("agit before git: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("shorter parent prefix overlapping first-party git eshu_dp_ is rejected in both sort orders", func(t *testing.T) {
		// git sorts BEFORE zparent (exercises HasPrefix(prefix, legacyFirstPartyMetricsRoot)).
		a := analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.zparent/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.zparent", "zparent", "eshu_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("git before zparent: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
		// aparent sorts BEFORE git (exercises HasPrefix(other, legacyFirstPartyMetricsRoot)).
		a = analyzeFiles(t, map[string]string{
			"entries/eshu-hq/dev.eshu.collector.aparent/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.aparent", "aparent", "eshu_",
				"  - kind: aws_resource\n    schemaVersions: [1.0.0]\n    sourceConfidence: [reported]\n",
			),
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
		})
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("aparent before git: issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})

	t.Run("third-party publisher sorting after eshu-hq overlapping eshu_dp_ is rejected", func(t *testing.T) {
		zeta := strings.NewReplacer(
			"componentId: dev.eshu.examples.alpha", "componentId: dev.zeta.examples.alpha",
			"publisher: eshu-hq", "publisher: zeta",
			"dev.eshu.examples.alpha.record", "dev.zeta.examples.alpha.record",
			"eshu_dp_alpha_", "eshu_dp_zeta_",
		).Replace(collectorTemplate)
		files := map[string]string{
			"entries/eshu-hq/dev.eshu.collector.git/1.0.0.yaml": firstPartyEntryYAML(
				"dev.eshu.collector.git", "git", "eshu_dp_",
				"  - kind: repository\n    schemaVersions: [1.0.0]\n    sourceConfidence: [observed]\n",
			),
			"entries/zeta/dev.zeta.examples.alpha/1.0.0.yaml": zeta,
		}
		a := analyzeFiles(t, files)
		if !hasCode(a, "metrics_prefix_collision") {
			t.Fatalf("issues %v missing metrics_prefix_collision", issueCodes(a))
		}
	})
}
