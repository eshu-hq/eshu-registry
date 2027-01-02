// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package main

import (
	"context"
	"os"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
