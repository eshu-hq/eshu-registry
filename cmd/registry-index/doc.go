// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

// Command registry-index compiles and verifies the Eshu community extension
// registry.
//
// The binary loads sharded entry files under entries/ and append-only
// revocation tombstones under tombstones/, derives compatibility badges from
// CI verification records, and writes a deterministic
// CommunityExtensionIndex. Every mode is a pure function of file content
// (and, for check-append-only, of git history): no clock, environment, or
// directory-walk order may change the compiled bytes.
//
// Modes:
//
//   - compile writes community-extension-index.yaml
//   - check validates entries, prints derived badges, and proves compile is
//     deterministic
//   - check-drift compiles twice and requires identical bytes
//   - check-append-only fails when merged entries or tombstones changed
//   - verify-provenance checks Cosign signatures and SLSA provenance
//   - conformance-plan prints the CI conformance matrix as JSON
//
// Index membership is discovery-only. Nothing this binary emits grants
// runtime trust; the Eshu runtime re-verifies digest, signature, provenance,
// and policy before install, on readback, and before claiming.
package main
