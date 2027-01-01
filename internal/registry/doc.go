// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

// Package registry loads, validates, and compiles the Eshu community
// extension registry.
//
// A registry is a directory tree of sharded entry files
// (entries/<publisher>/<id>/<version>.yaml) and append-only revocation
// tombstones (tombstones/<publisher>/<id>/<name>.yaml). Compile turns that
// tree into one CommunityExtensionIndex document. Everything here is a pure
// function of file content: no clock, no environment, no map-order or
// directory-walk dependence, so repeated runs are byte-identical.
//
// Index membership is discovery-only. Nothing in this package grants runtime
// trust; the Eshu runtime re-verifies every component before install, on
// readback, and before claiming.
//
// The compatibility badge, the installable flag, and the revocation state are
// derived here (DeriveBadge, matching tombstones) and can never be authored in
// an entry. Entries list only the three runtime inputs the manifest owns.
//
// Published entries reach installable only through VerificationResults, the
// provenance and conformance records CI jobs write after actually verifying
// the artifact and running conformance. Authored signature strings, digests,
// and conformance status are never evidence; without records a published
// entry compiles as missing_proof.
package registry
