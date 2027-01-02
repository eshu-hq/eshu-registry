// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/eshu-hq/eshu-registry/internal/registry"
)

const usage = `usage: registry-index <mode> [flags]

modes:
  compile             compile entries/ and tombstones/ into community-extension-index.yaml
  check               validate everything, print derived badges, and prove compile is deterministic
  check-drift         compile twice and require identical bytes; with --committed-index, also require
                      that committed index to exist and equal the compiled output
  check-append-only   fail when merged entries or tombstones were modified, deleted, or narrowed
  verify-provenance   verify Cosign signatures and SLSA provenance of published entries (plus eshu.component.* annotations for community entries)
                      (--results-out writes the provenance verification records)
  conformance-plan    print the conformance matrix for CI as JSON

compile, check, and check-drift accept --verification-results <file|dir>: the CI
verification records (provenance and conformance) that badge derivation trusts.
Without them every published entry compiles as missing_proof, never installable.

A leading "--" on the mode is accepted, so --check-append-only --base origin/main works.
`

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	mode := strings.TrimPrefix(args[0], "--")
	rest := args[1:]
	var err error
	switch mode {
	case "compile":
		err = runCompile(rest, stdout)
	case "check":
		err = runCheck(rest, stdout)
	case "check-drift":
		err = runDrift(rest, stdout)
	case "check-append-only":
		err = runAppendOnly(ctx, rest, stdout)
	case "verify-provenance":
		err = runProvenance(ctx, rest, stdout)
	case "conformance-plan":
		err = runPlan(rest, stdout)
	case "help", "-h", "-help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "registry-index: unknown mode %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "registry-index %s: %v\n", mode, err)
		return 1
	}
	return 0
}

type commonFlags struct {
	fs   *flag.FlagSet
	root *string
}

func newFlags(mode string) commonFlags {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return commonFlags{fs: fs, root: fs.String("root", ".", "registry repository root")}
}

// withVerification registers --verification-results on a mode that compiles.
func (f commonFlags) withVerification() *string {
	return f.fs.String("verification-results", "", "CI verification records (a JSON file or a directory of them); absent records fail published entries closed to missing_proof")
}

func compileRoot(root, verificationPath string) ([]byte, registry.Analysis, error) {
	reg, err := registry.Load(os.DirFS(root))
	if err != nil {
		return nil, registry.Analysis{}, err
	}
	var results *registry.VerificationResults
	if verificationPath != "" {
		if results, err = registry.LoadVerificationResults(verificationPath); err != nil {
			return nil, registry.Analysis{}, err
		}
	}
	return registry.CompileWithVerification(reg, results)
}

func runCompile(args []string, stdout io.Writer) error {
	f := newFlags("compile")
	out := f.fs.String("out", "community-extension-index.yaml", "output path, or - for stdout")
	verification := f.withVerification()
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	data, analysis, err := compileRoot(*f.root, *verification)
	if err != nil {
		return err
	}
	if *out == "-" {
		_, err = stdout.Write(data)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil { // #nosec G306 -- the index is a public artifact
		return fmt.Errorf("write %s: %w", *out, err)
	}
	fmt.Fprintf(stdout, "compiled %d component(s) from %d entry version(s) into %s\n", len(analysis.Index().Entries), len(analysis.Entries), *out)
	return nil
}

func runCheck(args []string, stdout io.Writer) error {
	f := newFlags("check")
	verification := f.withVerification()
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	first, analysis, err := compileRoot(*f.root, *verification)
	if err != nil {
		return err
	}
	second, _, err := compileRoot(*f.root, *verification)
	if err != nil {
		return err
	}
	if !bytes.Equal(first, second) {
		return errors.New("compile is not deterministic: two runs produced different bytes")
	}
	for _, entry := range analysis.Entries {
		e := entry.Compiled
		fmt.Fprintf(stdout, "%s\t%s@%s\t%s\n", entry.Badge, e.ComponentID, e.Version, entry.File.Path)
	}
	fmt.Fprintf(stdout, "ok: %d entry version(s), deterministic, no badge, duplicate, or namespace violations\n", len(analysis.Entries))
	return nil
}

// runDrift proves compilation is reproducible by compiling twice into separate
// temporary files and comparing the bytes. With --committed-index it also
// requires that index to exist and match; a requested comparison that cannot
// happen fails instead of passing silently.
func runDrift(args []string, stdout io.Writer) error {
	f := newFlags("check-drift")
	committed := f.fs.String("committed-index", "", "committed index path that must exist and equal the compiled output")
	verification := f.withVerification()
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "registry-index-drift-")
	if err != nil {
		return fmt.Errorf("create temporary directory: %w", err)
	}
	defer os.RemoveAll(dir)
	var outputs [2][]byte
	for i := range outputs {
		path := filepath.Join(dir, fmt.Sprintf("compile-%d.yaml", i))
		compileArgs := []string{"-root", *f.root, "-out", path}
		if *verification != "" {
			compileArgs = append(compileArgs, "-verification-results", *verification)
		}
		if err := runCompile(compileArgs, io.Discard); err != nil {
			return err
		}
		if outputs[i], err = os.ReadFile(path); err != nil { // #nosec G304 -- file this process just wrote in its own temporary directory
			return fmt.Errorf("read compiled index: %w", err)
		}
	}
	if !bytes.Equal(outputs[0], outputs[1]) {
		return errors.New("compile is not reproducible: two runs produced different bytes")
	}
	fmt.Fprintln(stdout, "compile is reproducible: two runs produced byte-identical indexes")
	if *committed == "" {
		return nil
	}
	path := *committed
	if !filepath.IsAbs(path) {
		path = filepath.Join(*f.root, path)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path to the committed index
	if err != nil {
		return fmt.Errorf("read committed index %s: %w", *committed, err)
	}
	if err := registry.CheckDrift(outputs[0], data); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "committed index %s matches the compiled output byte-for-byte\n", *committed)
	return nil
}

func runAppendOnly(ctx context.Context, args []string, stdout io.Writer) error {
	f := newFlags("check-append-only")
	base := f.fs.String("base", "", "git ref of the merged base (for example origin/main)")
	firstParent := f.fs.Bool("first-parent", false, "scan the entire first-parent commit history of HEAD in a single git log pass")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *firstParent && *base != "" {
		return errors.New("--base and --first-parent are mutually exclusive")
	}
	if !*firstParent && *base == "" {
		return errors.New("--base <git-ref> or --first-parent is required")
	}
	var (
		violations []registry.Violation
		err        error
		scopeLabel string
	)
	if *firstParent {
		violations, err = registry.CheckAppendOnlyFirstParent(ctx, *f.root)
		scopeLabel = "first-parent history of HEAD"
	} else {
		violations, err = registry.CheckAppendOnly(ctx, *f.root, *base)
		scopeLabel = "since " + *base
	}
	if err != nil {
		return err
	}
	if len(violations) == 0 {
		fmt.Fprintf(stdout, "append-only: no merged entry or tombstone changed (%s)\n", scopeLabel)
		return nil
	}
	var b strings.Builder
	for _, v := range violations {
		fmt.Fprintf(&b, "\n  %s\t%s\t%s", v.Code, v.Path, v.Message)
	}
	return fmt.Errorf("%d append-only violation(s):%s", len(violations), b.String())
}

func runProvenance(ctx context.Context, args []string, stdout io.Writer) error {
	f := newFlags("verify-provenance")
	cosign := f.fs.String("cosign", "cosign", "cosign binary")
	resultsOut := f.fs.String("results-out", "", "write the provenance verification records here (JSON) for badge derivation")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	_, analysis, err := compileRoot(*f.root, "")
	if err != nil {
		return err
	}
	entries := analysis.Index().Entries
	published := 0
	firstParty := 0
	for _, e := range entries {
		if e.Publication.Status == registry.PublicationPublished && !e.Revocation.Revoked {
			published++
			if registry.IsFirstParty(e) {
				firstParty++
			}
		}
	}
	if published == 0 {
		if err := writeResults(*resultsOut, nil); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "no published entries: %d draft or revoked entries carry the missing_proof or revoked badge and have no artifact to verify\n", len(entries))
		return nil
	}
	run := func(ctx context.Context, name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- operator-chosen cosign binary with arguments built from reviewed entries
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(out.String()))
		}
		return nil
	}
	records, verifyErr := registry.VerifyPublishedRecords(ctx, run, *cosign, entries)
	// Failed records are written too so the assemble step sees the failure
	// instead of a missing file.
	if err := writeResults(*resultsOut, records); err != nil {
		return errors.Join(verifyErr, err)
	}
	if verifyErr != nil {
		return verifyErr
	}
	annotated := published - firstParty
	switch {
	case firstParty == 0:
		fmt.Fprintf(stdout, "verified signatures, annotations, and SLSA provenance for %d published entr(ies)\n", published)
	case annotated == 0:
		fmt.Fprintf(stdout, "verified release-tag signatures and SLSA provenance for %d first-party published entr(ies)\n", firstParty)
	default:
		fmt.Fprintf(stdout, "verified %d published entr(ies) (%d release-tag first-party signature+SLSA; %d annotated signature+SLSA)\n", published, firstParty, annotated)
	}
	return nil
}

func writeResults(path string, records []registry.VerificationRecord) error {
	if path == "" {
		return nil
	}
	data, err := registry.MarshalVerificationResults(records)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create results directory: %w", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil { // #nosec G306 -- verification records are non-secret CI evidence
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func runPlan(args []string, stdout io.Writer) error {
	f := newFlags("conformance-plan")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	_, analysis, err := compileRoot(*f.root, "")
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(registry.PlanConformance(analysis))
}
