// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

// Command registry-index compiles and verifies the Eshu community extension
// registry. Every mode is deterministic: output depends only on the files in
// entries/ and tombstones/ (and, for check-append-only, on git history).
package main

import (
	"context"
	"os"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
