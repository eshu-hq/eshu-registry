# Contributing

Index membership is discovery-only. It never grants runtime trust, and nothing
in a pull request changes that.

## Submit an extension version

1. Publish a digest-pinned, Cosign-signed artifact with SLSA provenance from a
   GitHub workflow in your source repository. Community entries must attach the
   `eshu.component.*` annotations core expects; `eshu-hq` `first-party` entries
   verify exact release-tag (`@refs/tags/v<version>`) keyless signatures and
   SLSA v1 attestations bound to the component's source repository, with entry
   metadata governed by maintainer PR review and CI conformance until collector
   release workflows emit `eshu.component.*` annotations.
2. Add `entries/<publisher>/<id>/<version>.yaml`. The path, `publisher`,
   `componentId`, and `version` must agree.
3. Author only the three runtime inputs in `compatibilityBadge`
   (`manifestApiVersion`, `runtimeProtocol`, `adapter`). Do not author
   `installable`, `revocation`, or the derived badge fields; CI derives them
   and rejects disagreeing values.
4. Put `componentId` under your publisher namespace (`<publisher>.`,
   `dev.<publisher>.`). For community and experimental entries, fact kinds must
   use a vendor reverse-DNS prefix (`<org>.<domain>.<kind>`), must not sit in a
   core-owned namespace such as `ci.*`, `code.*`, or `vulnerability.*`, and
   must not collide with another component (`publisher: eshu-hq` on
   `lifecycleChannel: first-party` is the sole exception for declaring and
   sharing core-owned fact kinds). Reducer entries are reserved until ADR-007
   Decision Gate 3.
5. For a published entry, declare `registryChecks.coreTestMatrix` with the core
   versions you ran conformance against. Each must satisfy `compatibleCore`.
   Rule packs also declare `registryChecks.conformance.pack` and `fixtures`,
   relative to your source repository root. Collector sources must ship tests
   whose names contain `Conformance`; CI fails when none pass.
   `source.repository` decides where collector conformance runs:
   `https://github.com/<owner>/<repo>` (one repository per collector) runs
   `go test` at the repository root, and
   `https://github.com/<owner>/<repo>/tree/<ref>/<subdir>` runs it in
   `<subdir>`. CI checks out the release tag `v<version>` either way, never
   `<ref>`, and fails the cell when `<subdir>` is missing or has no `go.mod`.
   `<ref>` is one path segment; `<subdir>` must be a plain relative path with no
   `..`, `.`, empty, or shell-significant segments.
6. Run `make verify` and, with a core checkout,
   `make verify-core ESHU_CORE=<eshu-checkout-dir>`. Cosign provenance and
   conformance run only in CI; `installable` comes from those CI records, never
   from a field you author.

Entries start as `publication.status: draft` with `sigstore:pending` and a
placeholder digest. Those compile with the `missing_proof` badge. Move to
`published` only with real digests and signature evidence.

## Append-only history

Merged files under `entries/` and `tombstones/` are never edited or deleted.
Ship a fix as a new version. Revoke by adding a tombstone; you may widen a
scope with a new record but never narrow or lift one.
`make check-append-only BASE=origin/main` runs the same check CI does.

## Code changes

- Go 1.26.12, `gofmt` clean, `go vet`, and `go test -race` must pass.
- Every Go file starts with the SPDX MIT header.
- Compilation stays a pure function of file content: no clock, environment,
  or map-order dependence. Add a determinism test for any new output.
- Files stay under 800 lines (tests exempt).
- Do not commit credentials, private endpoints, local paths, or usernames.
