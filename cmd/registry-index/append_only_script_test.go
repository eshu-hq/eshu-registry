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
		runGit(t, workDir, "config", "user.email", "test@example.com")
		runGit(t, workDir, "config", "user.name", "Test")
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
		cmd.Env = append(os.Environ(), "REGISTRY_INDEX_BIN="+binPath)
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

	t.Run("prerelease versionsort orders stable after rc and passes", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c1")
		runGit(t, work, "tag", "v0.2.0-rc.1")

		writeEntry(t, work, "entries/p/c/1.1.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c2")
		runGit(t, work, "push", "origin", "main")
		runGit(t, work, "tag", "v0.2.0")

		if out, err := runScript(t, work, "REF_TYPE=tag", "REF_NAME=v0.2.0"); err != nil {
			t.Fatalf("stable tag after rc failed: %v\n%s", err, out)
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

	t.Run("branch mode enforces REQUIRE_APPEND_ONLY", func(t *testing.T) {
		t.Parallel()
		work, _ := initRepo(t)
		writeEntry(t, work, "entries/p/c/1.0.0.yaml", "id: dev.p.c\n")
		runGit(t, work, "add", "-A")
		runGit(t, work, "commit", "-m", "c1")

		out, err := runScript(t, work, "REF_TYPE=branch", "BASE=", "REQUIRE_APPEND_ONLY=true")
		if err == nil || !strings.Contains(out, "requires a valid base commit") {
			t.Fatalf("expected fail-closed on empty base, got err=%v out=%s", err, out)
		}
	})
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}
