// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// mergedRepo builds a repository whose main branch holds an entry and a
// version-scope tombstone, then moves onto a topic branch.
func mergedRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	writeFile(t, dir, alphaPath, collectorTemplate)
	writeFile(t, dir, tombstonePath, tombstoneTemplate)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "merged history")
	git(t, dir, "checkout", "-q", "-b", "topic")
	return dir
}

func commitAll(t *testing.T, dir string) {
	t.Helper()
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "change")
}

func codes(vs []Violation) map[string]string {
	out := map[string]string{}
	for _, v := range vs {
		out[v.Path] = v.Code
	}
	return out
}

func TestAppendOnlyAllowsAdditions(t *testing.T) {
	dir := mergedRepo(t)
	writeFile(t, dir, "entries/eshu-hq/dev.eshu.examples.alpha/1.1.0.yaml", strings.Replace(collectorTemplate, "version: 1.0.0", "version: 1.1.0", 1))
	writeFile(t, dir, "tombstones/eshu-hq/dev.eshu.examples.alpha/all.yaml", strings.Replace(tombstoneTemplate, "scope: version", "scope: component", 1))
	commitAll(t, dir)
	got, err := CheckAppendOnly(context.Background(), dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("additions must be allowed, got %v", got)
	}
}

func TestAppendOnlyRejectsHistoryEdits(t *testing.T) {
	dir := mergedRepo(t)
	writeFile(t, dir, alphaPath, strings.Replace(collectorTemplate, "status: draft", "status: published", 1))
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(tombstonePath))); err != nil {
		t.Fatal(err)
	}
	commitAll(t, dir)
	got, err := CheckAppendOnly(context.Background(), dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{alphaPath: "history_modified", tombstonePath: "history_deleted"}
	for path, code := range want {
		if codes(got)[path] != code {
			t.Errorf("%s: got %q, want %q (all: %v)", path, codes(got)[path], code, got)
		}
	}
}

func TestAppendOnlyRejectsNarrowedTombstone(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	component := strings.Replace(strings.Replace(tombstoneTemplate, "scope: version", "scope: component", 1), "version: 1.0.0\n", "", 1)
	writeFile(t, dir, tombstonePath, component)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "merged history")
	git(t, dir, "checkout", "-q", "-b", "topic")
	writeFile(t, dir, tombstonePath, tombstoneTemplate)
	commitAll(t, dir)
	got, err := CheckAppendOnly(context.Background(), dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if codes(got)[tombstonePath] != "tombstone_scope_narrowed" {
		t.Fatalf("got %v, want tombstone_scope_narrowed", got)
	}
}

func TestAppendOnlyComparesAgainstMergeBase(t *testing.T) {
	dir := mergedRepo(t)
	git(t, dir, "checkout", "-q", "main")
	writeFile(t, dir, "entries/eshu-hq/dev.eshu.examples.alpha/2.0.0.yaml", strings.Replace(collectorTemplate, "version: 1.0.0", "version: 2.0.0", 1))
	commitAll(t, dir)
	git(t, dir, "checkout", "-q", "topic")
	got, err := CheckAppendOnly(context.Background(), dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("a base advanced by another merge must not count against the topic branch: %v", got)
	}
}

func TestAppendOnlyRejectsBadBase(t *testing.T) {
	dir := mergedRepo(t)
	for _, base := range []string{"", "--upload-pack=x", "no-such-ref"} {
		if _, err := CheckAppendOnly(context.Background(), dir, base); err == nil {
			t.Errorf("base %q must fail", base)
		}
	}
}
