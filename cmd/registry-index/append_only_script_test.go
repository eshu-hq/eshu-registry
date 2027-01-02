// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyAppendOnlyScript(t *testing.T) {
	t.Parallel()

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	scriptPath := filepath.Join(repoRoot, "scripts", "verify-append-only.sh")

	// Build registry-index once and share it across all subtests.
	binPath := filepath.Join(t.TempDir(), "registry-index")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build registry-index: %v\n%s", err, out)
	}

	initRepo := func(t *testing.T) (workDir, remoteDir string) {
		t.Helper()
		base := t.TempDir()
		remoteDir = filepath.Join(base, "remote.git")
		workDir = filepath.Join(base, "work")
		runGit(t, base, "init", "--bare", remoteDir)
		runGit(t, base, "init", "-b", "main", workDir)
		runGit(t, workDir, "remote", "add", "origin", remoteDir)
		return workDir, remoteDir
	}

	writeEntry := func(t *testing.T, dir, rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	runScript := func(t *testing.T, workDir string, extraEnv ...string) (string, error) {
		t.Helper()
		cmd := exec.Command("bash", scriptPath)
		cmd.Dir = workDir
		cmd.Env = append(cleanTestEnv(), "REGISTRY_INDEX_BIN="+binPath)
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("root commit tag passes", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "initial")
		runGit(t, work, "push", "origin", "main")
		runGit(t, work, "tag", "v0.1.0")

		if out, err := runScript(t, work, "REF_TYPE=tag", "REF_NAME=v0.1.0"); err != nil {
			t.Fatalf("root tag failed: %v\n%s", err, out)
		}
	})

	t.Run("prerelease versionsort selects stable over non-ancestor rc and ignores non-numeric v-tags", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c1")

		// Put both a prerelease tag (v0.2.0-rc.1) and a non-numeric tag (vfoo)
		// on a non-ancestor side branch. Without -c versionsort.suffix=- or the
		// v[0-9]* filter, PREV_TAG would select v0.2.0-rc.1 or vfoo and fail
		// the descendant check.
		runGit(t, work, "checkout", "-b", "side")
		writeEntry(t, work, "entries/p/c/1.0.1-rc.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "rc side")
		runGit(t, work, "tag", "v0.2.0-rc.1")
		runGit(t, work, "tag", "vfoo")

		runGit(t, work, "checkout", "main")
		writeEntry(t, work, "entries/p/c/1.1.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c2")
		runGit(t, work, "tag", "v0.2.0")

		writeEntry(t, work, "entries/p/c/1.2.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c3")
		runGit(t, work, "push", "origin", "main")
		runGit(t, work, "tag", "v0.2.1")

		out, err := runScript(t, work, "REF_TYPE=tag", "REF_NAME=v0.2.1")
		if err != nil {
			t.Fatalf("stable tag after side rc failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "since v0.2.0") {
			t.Fatalf("expected PREV_TAG=v0.2.0 to be checked, got:\n%s", out)
		}
	})

	t.Run("pre-PREV_TAG deletion is caught on subsequent release tag", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "add 1.0.0")

		// Simulate a deletion commit tagged v0.1.0 (whose own release failed).
		if err := os.Remove(filepath.Join(work, "entries/p/c/1.0.0.yaml")); err != nil {
			t.Fatal(err)
		}
		writeEntry(t, work, "entries/p/c/1.1.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "delete 1.0.0 and add 1.1.0")
		runGit(t, work, "tag", "v0.1.0")

		writeEntry(t, work, "entries/p/c/1.2.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "add 1.2.0")
		runGit(t, work, "push", "origin", "main")
		runGit(t, work, "tag", "v0.2.0")

		out, err := runScript(t, work, "REF_TYPE=tag", "REF_NAME=v0.2.0")
		if err == nil {
			t.Fatalf("expected pre-PREV_TAG deletion to fail, got success:\n%s", out)
		}
		if !strings.Contains(out, "history_deleted") || !strings.Contains(out, "entries/p/c/1.0.0.yaml") {
			t.Fatalf("expected history_deleted for entries/p/c/1.0.0.yaml, got:\n%s", out)
		}
	})

	t.Run("non-ancestor PREV_TAG is rejected", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "base")

		runGit(t, work, "checkout", "-b", "side")
		writeEntry(t, work, "entries/p/c/1.0.1.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "side")
		runGit(t, work, "tag", "v0.1.0")

		runGit(t, work, "checkout", "main")
		writeEntry(t, work, "entries/p/c/1.1.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "main tip")
		runGit(t, work, "push", "origin", "main")
		runGit(t, work, "tag", "v0.2.0")

		out, err := runScript(t, work, "REF_TYPE=tag", "REF_NAME=v0.2.0")
		if err == nil || !strings.Contains(out, "must be a descendant of prior release tag v0.1.0") {
			t.Fatalf("expected non-ancestor rejection, got err=%v out=%s", err, out)
		}
	})

	t.Run("tag not at origin/main tip is rejected", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c1")
		runGit(t, work, "tag", "v0.1.0")

		writeEntry(t, work, "entries/p/c/1.1.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c2")
		runGit(t, work, "push", "origin", "main")

		runGit(t, work, "checkout", "v0.1.0")
		out, err := runScript(t, work, "REF_TYPE=tag", "REF_NAME=v0.1.0")
		if err == nil || !strings.Contains(out, "must point to the current main tip") {
			t.Fatalf("expected non-main tip rejection, got err=%v out=%s", err, out)
		}
	})

	t.Run("branch mode enforces REQUIRE_APPEND_ONLY and passes with valid BASE", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c1")

		out, err := runScript(t, work, "REF_TYPE=branch", "BASE=", "REQUIRE_APPEND_ONLY=true")
		if err == nil || !strings.Contains(out, "requires a valid base commit") {
			t.Fatalf("expected fail-closed on empty base, got err=%v out=%s", err, out)
		}

		writeEntry(t, work, "entries/p/c/1.1.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c2")

		out, err = runScript(t, work, "REF_TYPE=branch", "BASE=HEAD~1", "REQUIRE_APPEND_ONLY=true")
		if err != nil {
			t.Fatalf("expected valid branch base to pass, got err=%v out=%s", err, out)
		}

		// Non-required branch fallback paths (empty, all zeros, origin/) skip with notice.
		for _, baseVal := range []string{"", "0000000000000000000000000000000000000000", "origin/"} {
			out, err = runScript(t, work, "REF_TYPE=branch", "BASE="+baseVal, "REQUIRE_APPEND_ONLY=false")
			if err != nil || !strings.Contains(out, "append-only not run") {
				t.Fatalf("branch fallback BASE=%q: err=%v out=%s", baseVal, err, out)
			}
		}
	})
}

func cleanTestEnv() []string {
	drop := map[string]bool{
		"BASE":                true,
		"REQUIRE_APPEND_ONLY": true,
		"REF_TYPE":            true,
		"REF_NAME":            true,
		"REMOTE":              true,
		"RUNNER_TEMP":         true,
		"REGISTRY_INDEX_BIN":  true,
		"GIT_CONFIG_GLOBAL":   true,
		"GIT_CONFIG_SYSTEM":   true,
		"GIT_AUTHOR_NAME":     true,
		"GIT_AUTHOR_EMAIL":    true,
		"GIT_COMMITTER_NAME":  true,
		"GIT_COMMITTER_EMAIL": true,
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if drop[k] {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = cleanTestEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}
