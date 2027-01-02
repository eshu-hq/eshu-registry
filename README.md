# eshu-registry

The community extension registry for [Eshu](https://github.com/eshu-hq/eshu).
It holds one reviewed record per published extension version and compiles them
into a signed `CommunityExtensionIndex` that `eshu-admin component index verify`
accepts.

> **Index membership is discovery-only. It never grants runtime trust.**
> A listing means maintainers reviewed a record and CI derived a badge from it.
> It does not install, enable, or authorize anything. The Eshu runtime
> re-verifies digest, signature, provenance, and policy before install, on
> readback, and before claiming, whatever the index says. An `installable` badge
> is advice to a human browsing the index, not a trust decision.

The governance rules live in the core repository: the
[plugin trust model](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/plugin-trust-model.md)
and the collector extraction policy.

## Layout

```text
entries/<publisher>/<id>/<version>.yaml      one record per published version
tombstones/<publisher>/<id>/<name>.yaml      append-only revocation records
tombstones/<publisher>/_publisher/<name>.yaml  publisher-scope revocations
cmd/registry-index/                          compiler and verifier CLI
internal/registry/                           loading, derivation, compilation
.github/workflows/                           verify.yml (shared gate), pr-verify.yml, release-index.yml
```

An entry file is one element of `entries` in
`eshu.dev/community-extension-index/v1alpha1`, plus an optional
`registryChecks` block that is registry-only and stripped from the compiled
index:

```yaml
registryChecks:
  coreTestMatrix: [0.1.0]      # core versions conformance ran against
  conformance:                 # rule packs: where the pack and fixtures live
    pack: packs/example.yaml   # relative to the source repository root
    fixtures: fixtures
```

Fact kinds an emitted collector claims must use a vendor reverse-DNS prefix
(`<org>.<domain>.<kind>`) for community and experimental entries. Core-owned
namespaces (`ci.*`, `code.*`, `cloud.*`, `aws.*`, `k8s.*`, `kubernetes.*`,
`git.*`, `repo.*`, `iac.*`, `sbom.*`, `incident.*`, `observability.*`,
`vulnerability.*`, `finding.*`, `security.*`, `supplychain.*`, and the other
dotted roots in core's fact kind registry) are rejected for non-first-party
entries. Only `publisher: eshu-hq` entries on `lifecycleChannel: first-party`
may declare and share core-owned fact kinds.

Publishers author the three runtime inputs of `compatibilityBadge`
(`manifestApiVersion`, `runtimeProtocol`, `adapter`). Everything else in the
badge, the `installable` flag, and the `revocation` block is **derived**. An
entry that sets one of them to a disagreeing value fails CI; it is never
copied through.

### Tombstones

A tombstone has exactly these fields and is never edited or deleted:

```yaml
scope: version            # version | component | publisher
publisher: eshu-hq
componentId: dev.eshu.examples.revoked-sample   # omit for publisher scope
version: 0.0.1                                  # version scope only
reasonCode: policy_violation   # key_compromise | malicious_behavior | vulnerability | policy_violation
reason: one trimmed line
revokedAt: "2027-01-15T00:00:00Z"               # metadata; compilation never reads the clock
review:
  pr: https://github.com/eshu-hq/eshu/issues/13763
```

Compilation applies every matching tombstone: `revocation.revoked: true`,
`revocation.reason`, `installable: false`, badge `revoked`. A component-scope
tombstone also covers versions added later.

## Badge derivation

The first matching rule wins:

| Badge | When |
| --- | --- |
| `revoked` | a tombstone matches the entry |
| `unsupported_runtime` | the runtime protocol/adapter is not admitted by core (`reducer` is reserved until ADR-007 Decision Gate 3) |
| `incompatible` | a declared core test version falls outside `compatibleCore` |
| `blocked` | the entry has validation findings (such entries cannot compile, so they cannot merge) |
| `missing_proof` | not published, or CI has not recorded verified provenance and passed conformance for the entry |
| `installable` | published, and CI recorded verified Cosign/SLSA provenance **and** passed conformance for every declared core version |

### Verification records

Nothing an entry authors can make it `installable`: not `provenance.signature`,
not `conformance.status`, not a non-placeholder digest. Those pass schema
checks only. The badge reads **verification records**, written by the CI jobs
that did the verifying:

```json
{"apiVersion": "eshu.dev/registry-verification/v1alpha1",
 "records": [{"publisher": "eshu-hq", "componentId": "dev.eshu.x", "version": "1.0.0",
              "artifactDigest": "sha256:…", "check": "provenance|conformance",
              "coreVersion": "0.1.0", "status": "passed|failed"}]}
```

- `verify-provenance --results-out` writes the `provenance` record after
  `cosign verify` and `cosign verify-attestation --type slsaprovenance1` pass
  for every artifact. Community entries verify repository OIDC identity plus
  every `eshu.component.*` signature annotation. First-party `eshu-hq` entries
  verify keyless Sigstore DSSE signatures and SLSA v1 attestations pinned to
  the exact release tag (`@refs/tags/v<version>`) of their `eshu-hq` source
  repository (with `dev.eshu.collector.<name>` collectors automatically bound
  to `https://github.com/eshu-hq/eshu-collector-<name>`); entry metadata beyond
  the signed image digest and release tag is intentionally governed by `eshu-hq`
  maintainer PR review and CI conformance until first-party collector release
  workflows emit `eshu.component.*` annotations.
- Each conformance matrix cell writes a `conformance` record for its
  `coreVersion`. The entry needs a passed record for every core version in
  `registryChecks.coreTestMatrix`.
- `compile`, `check`, and `check-drift` take `--verification-results <file|dir>`.

Without records a published entry compiles as `missing_proof` with
`provenanceStatus`, `signatureStatus`, and `conformanceStatus` left `pending`.
A `failed` record, a record for another artifact digest, a record for a core
version the entry does not declare, or a record naming no entry fails
compilation (`verification_failed`, `verification_stale`,
`verification_unmatched`) and the entry reads `blocked`. For published entries
the compiled `conformance.status` is derived the same way; the authored value
is ignored. Draft entries keep their authored conformance record because core
requires one, and it never feeds the badge.

## The compiled index

`registry-index compile` writes `community-extension-index.yaml`: no
timestamps, stable ordering, byte-identical across runs and file-walk orders.

The shipped verifier accepts one entry per `componentId`, so the compiled index
lists the **latest version** of each component. Older versions stay in
`entries/` as history and keep their own tombstones.

`community-extension-index.yaml` is not committed (it would conflict on every
PR). Release CI compiles it, signs it, and attaches it to a release. If you do
commit one, CI requires it to exist and equal the compiled output.

Revoked entries (both `published` and `draft`) compile with
`revocation.revoked: true`, `installable: false`, and
`compatibilityBadge.policyResult: revoked`, which core's
`eshu-admin component index verify` validates starting at `eshu` commit
`8d61283bba` (eshu-hq/eshu#13829).

## Commands

```sh
make verify                     # format, vet, race tests, check, reproducibility; append-only and core verifier when available
make compile                    # dist/community-extension-index.yaml
make check-append-only BASE=origin/main
make verify-core ESHU_CORE=<eshu-checkout-dir>   # run the shipped verifier
go run ./cmd/registry-index conformance-plan
```

`make verify` prints `SKIPPED` for append-only when `BASE` does not resolve and
for the core verifier when `ESHU_CORE` is unset. It never runs Cosign or
conformance, which need published artifacts and publisher source; CI runs those.

| Mode | Fails when |
| --- | --- |
| `check` | any entry or tombstone is invalid, a badge/`installable`/`revocation` is authored and disagrees, `componentId`, fact kind, or metrics prefix collides across the registry, or compilation is not deterministic |
| `compile` | the same conditions as `check`, or a verification record fails, is stale, or names no entry |
| `check-drift [--committed-index <path>]` | two compiles into separate temporary files differ byte-for-byte, or `--committed-index` names a file that is missing or differs from the compiled output |
| `check-append-only --base <ref>` | a file under `entries/` or `tombstones/` changed or was deleted since the merge base, or a tombstone scope narrowed |
| `verify-provenance [--results-out <path>]` | a published entry fails `cosign verify` (exact release-tag identity for `eshu-hq` `first-party` entries, or repo identity + `eshu.component.*` annotations for community entries) or SLSA provenance verification; `--results-out` also writes the provenance records, failures included |
| `conformance-plan` | (prints the PR conformance matrix) |

## CI

`verify.yml` is the shared gate. `pr-verify.yml` calls it on pull requests and
`release-index.yml` calls it on pushes to `main` and version tags, so the bytes
a release signs went through the same checks a pull request does.

1. **registry checks**: formatting, `go vet`, `go test -race`,
   `registry-index check`, append-only history verification (on PRs against the
   target branch; on `main` pushes against `github.event.before`, failing closed
   if empty; on `v*` release tags failing closed unless `HEAD` equals the
   current `origin/main` tip, is a descendant of the highest-sorting prior
   previous `v[0-9]*` release tag (ordered with `versionsort.suffix=-`), and passes
   `check-append-only` against every first-parent ancestor commit on `main`),
   compile reproducibility, and the conformance plan.
2. **signature and provenance**: `verify-provenance` with Cosign, writing the
   provenance records.
3. **conformance matrix**: one cell per published entry and declared core
   version, each checking out `eshu-hq/eshu` at `v<coreVersion>`. Collector
   cells run the publisher's own tests at the release tag with
   `go test -json -run Conformance` and **fail when zero Conformance tests
   passed**, because `go test` exits 0 on `[no tests to run]`. The tests can
   read `ESHU_CORE_DIR` and `ESHU_CORE_VERSION`. Where `go test` runs comes
   from `source.repository`: a root URL (`https://github.com/<owner>/<repo>`)
   means the repository root, and `https://github.com/<owner>/<repo>/tree/<ref>/<subdir>`
   means `<subdir>` (the plan's `sourceSubdir`). The checkout is always the
   release tag `v<version>`, `<ref>` is ignored, and a missing `<subdir>` or one
   without a `go.mod` fails the cell. Unsafe subdirectories (`..`, absolute,
   shell-significant characters) are rejected when the entry is validated. Rule-pack cells run
   `eshu-conformance correlation-dsl -pack` from that core checkout. A gated
   reducer row stays reserved until ADR-007 Decision Gate 3. Draft entries skip
   with `draft_unreleased` and carry the `missing_proof` badge. Each cell
   uploads its conformance record under a unique `resultFile` name from the
   plan (`conformance-<publisher>-<id>-<version>-core<core>-<hash>.json`), so the
   verdict job's `merge-multiple` download keeps every cell's record instead of
   letting the last one overwrite the rest. `--verification-results <dir>` loads
   `.json` records from the directory and its subdirectories.
4. **compile and verify the index**: runs only when all of the above passed.
   It merges the records, compiles, proves reproducibility (and equality with a
   tracked index, if any), runs the shipped `eshu-admin component index verify`
   built from a pinned core revision, and uploads the index and its SHA-256.

Because the conformance job runs publisher source code, it uses
`pull_request` (never `pull_request_target`), a read-only token, no secrets,
and `persist-credentials: false`. The record it writes comes from the step
outcome, so a publisher's tests could in principle forge a passing record; the
tests already decide the verdict, and nothing here grants trust.

`release-index.yml` then signs the verified index with `cosign sign-blob` using
keyless OIDC, verifies the bundle, and publishes
`community-extension-index.yaml`, its `.sha256`, and
`community-extension-index.yaml.sigstore.json`. Only the publish job holds
`contents: write` and `id-token: write`, and it runs after every check.

## Not checked yet

- A change of publisher signing identity without a rotation record is not
  blocked by this tooling.
- The `eshu.component.fact-payload-schema-refs` annotation is not compared,
  because the index does not carry payload schema references.

## License

MIT. See [LICENSE](LICENSE).
