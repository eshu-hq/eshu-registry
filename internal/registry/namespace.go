// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import "strings"

// coreFactNamespaces are the leading fact-kind segments Eshu core owns. They
// mirror the dotted roots in core's fact kind registry; the shipped
// `eshu-admin component index verify` rejects the exact core kinds and stays
// the authoritative gate, while this list lets registry CI reject the whole
// namespace earlier. Core kinds are also produced by first-party collectors
// under a core-issued grant, and the registry carries no such grant, so a
// community entry can never claim these roots.
var coreFactNamespaces = map[string]bool{
	"attestation": true, "aws": true, "change": true, "ci": true, "cloud": true,
	"code": true, "codeowners": true, "finding": true, "git": true, "iac": true,
	"incident": true, "incident_routing": true, "k8s": true, "kubernetes": true,
	"kubernetes_live": true, "observability": true, "oci_registry": true,
	"package_registry": true, "ref_overlay": true, "repo": true, "runtime_declaration": true,
	"sbom": true, "scanner_worker": true, "security": true, "security_alert": true,
	"semantic": true, "service_catalog": true, "submodule": true, "supplychain": true,
	"vulnerability": true, "work_item": true,
}

// coreOwnedFactKind reports whether a dotted fact kind sits in a namespace
// reserved for Eshu core.
func coreOwnedFactKind(kind string) bool {
	root, _, dotted := strings.Cut(kind, ".")
	return dotted && coreFactNamespaces[root]
}
