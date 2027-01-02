# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Package documentation for the `registry-index` binary.
- Repository `SECURITY.md`, `CODEOWNERS`, `NOTICE`, and this changelog.
- CI `sec_scan` (`govulncheck` and `gosec`) and SPDX SBOM generation on the
  shared verify gate, with the SBOM attached to signed index releases.
- Initial sharded community extension registry, PR verification, and signed
  index release (`#1`).
- Publication of the signed first-party collector set (`#5`).

### Changed

- Rename the Go type `RegistryChecks` to `Checks` and the `Submission` field
  to `Checks`. The YAML key remains `registryChecks`, so committed entries and
  the wire schema stay compatible.
- Tighten `README.md` around purpose, the trust boundary, layout, commands,
  and links.

### Fixed

- Append-only enforcement on release tags, ancestor history, and version-sort
  checks (`#2`, `#4`).
- Reducer conformance cell wired in the shared `verify.yml` gate (`#6`).
