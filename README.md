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

Governance lives in core: the
[plugin trust model](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/plugin-trust-model.md)
and the collector extraction policy.

## Trust boundary

```mermaid
flowchart LR
  A[Publisher PR] --> B[CI Verification]
  B --> C[Signed Index Release]
  C --> D[Offline Client Verification]
```

A publisher pull request is reviewed and checked in CI. Release CI signs the
compiled index. Clients verify that signature offline. Listing remains
discovery-only: it never grants runtime trust.

## Layout

```text
entries/<publisher>/<id>/<version>.yaml      one record per published version
tombstones/<publisher>/<id>/<name>.yaml      append-only revocation records
tombstones/<publisher>/_publisher/<name>.yaml  publisher-scope revocations
cmd/registry-index/                          compiler and verifier CLI
internal/registry/                           loading, derivation, compilation
.github/workflows/                           verify.yml, pr-verify.yml, release-index.yml
```

An entry file is one element of `entries` in
`eshu.dev/community-extension-index/v1alpha1`, plus an optional
`registryChecks` block that is registry-only and stripped from the compiled
index. Publishers author the three runtime inputs of `compatibilityBadge`
(`manifestApiVersion`, `runtimeProtocol`, `adapter`). The badge, `installable`,
and `revocation` are derived; a disagreeing authored value fails CI.

Fact kinds for community and experimental entries must use a vendor reverse-DNS
prefix. Core-owned namespaces are rejected except for `publisher: eshu-hq` on
`lifecycleChannel: first-party`. Merged files under `entries/` and
`tombstones/` are never edited or deleted; ship a fix as a new version and
revoke with a tombstone.

## Badges

The first matching rule wins: `revoked`, `unsupported_runtime`, `incompatible`,
`blocked`, `missing_proof`, then `installable`. Nothing an entry authors can
make it `installable`. The badge reads CI verification records written after
Cosign/SLSA provenance and conformance actually passed. Without those records a
published entry compiles as `missing_proof`.

`registry-index compile` writes `community-extension-index.yaml` with no
timestamps and stable ordering. The shipped verifier accepts one entry per
`componentId`, so the compiled index lists the latest version of each
component. The index is not committed; release CI compiles it, signs it, and
attaches it to a release.

## Commands

```sh
make verify                     # format, vet, race tests, check, reproducibility
make compile                    # dist/community-extension-index.yaml
make check-append-only BASE=origin/main
make verify-core ESHU_CORE=<eshu-checkout-dir>
go run ./cmd/registry-index conformance-plan
```

`make verify` prints `SKIPPED` for append-only when `BASE` does not resolve and
for the core verifier when `ESHU_CORE` is unset. Cosign provenance and
conformance run only in CI.

| Mode | Fails when |
| --- | --- |
| `check` | an entry or tombstone is invalid, a derived field is authored and disagrees, names collide, or compilation is not deterministic |
| `compile` | the same conditions as `check`, or a verification record fails, is stale, or names no entry |
| `check-drift` | two compiles differ, or `--committed-index` is missing or differs |
| `check-append-only --base <ref>` | a merged entry or tombstone changed, was deleted, or a tombstone scope narrowed |
| `verify-provenance` | a published entry fails Cosign or SLSA provenance verification |
| `conformance-plan` | (prints the PR conformance matrix) |

Submit a version by following [CONTRIBUTING.md](CONTRIBUTING.md): publish a
digest-pinned, Cosign-signed artifact with SLSA provenance, add
`entries/<publisher>/<id>/<version>.yaml`, and run `make verify`.

## CI

`verify.yml` is the shared gate. `pr-verify.yml` calls it on pull requests and
`release-index.yml` calls it on pushes to `main` and version tags, so the bytes
a release signs went through the same checks a pull request does.

1. **registry checks**: formatting, `go vet`, `go test -race`, entry
   validation, append-only history, compile reproducibility, and the
   conformance plan.
2. **sec_scan**: `govulncheck` and `gosec` over the Go module.
3. **sbom**: an SPDX JSON bill of materials for the repository.
4. **signature and provenance**: `verify-provenance` with Cosign.
5. **conformance matrix**: one cell per published entry and declared core
   version. Collector cells run the publisher's own Conformance tests and fail
   when zero pass. Rule-pack cells run `eshu-conformance correlation-dsl`.
   Reducer conformance cells are wired in `verify.yml` but remain reserved and
   gated until ADR-007 Decision Gate 3 opens, so only collector and rule-pack
   entries run conformance today. Draft entries skip with `draft_unreleased`.
6. **compile and verify the index**: merge the records, compile, prove
   reproducibility, and run `eshu-admin component index verify`.

Because the conformance job runs publisher source, it uses `pull_request`
(never `pull_request_target`), a read-only token, no secrets, and
`persist-credentials: false`. `release-index.yml` then signs the verified index
with keyless `cosign sign-blob` and publishes the index, its SHA-256, the
Sigstore bundle, and the SPDX SBOM.

## Not checked yet

- A change of publisher signing identity without a rotation record is not
  blocked by this tooling.
- The `eshu.component.fact-payload-schema-refs` annotation is not compared,
  because the index does not carry payload schema references.

## Links

- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Third-party notices](NOTICE)
- [Plugin trust model](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/plugin-trust-model.md)
- [Eshu core](https://github.com/eshu-hq/eshu)

## License

MIT. See [LICENSE](LICENSE).
