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

func TestAppendOnlyFirstParentCleanAdditionsAndMerge(t *testing.T) {
	dir := mergedRepo(t)
	// Side branch adds a new version and merges cleanly with --no-ff.
	writeFile(t, dir, "entries/eshu-hq/dev.eshu.examples.alpha/1.1.0.yaml", strings.Replace(collectorTemplate, "version: 1.0.0", "version: 1.1.0", 1))
	commitAll(t, dir)
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "merge", "--no-ff", "-q", "-m", "merge topic", "topic")

	got, err := CheckAppendOnlyFirstParent(context.Background(), dir)
	if err != nil {
		t.Fatalf("CheckAppendOnlyFirstParent: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("clean first-parent history reported violations: %v", got)
	}
}

func TestAppendOnlyFirstParentDetectsLinearViolationsAndNarrowThenWiden(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	component := strings.Replace(strings.Replace(tombstoneTemplate, "scope: version", "scope: component", 1), "version: 1.0.0\n", "", 1)
	writeFile(t, dir, alphaPath, collectorTemplate)
	writeFile(t, dir, tombstonePath, component)
	writeFile(t, dir, "entries/eshu-hq/dev.eshu.examples.alpha/1.1.0.yaml", strings.Replace(collectorTemplate, "version: 1.0.0", "version: 1.1.0", 1))
	commitAll(t, dir)

	// Commit 2: modify alpha, delete 1.1.0, and narrow tombstone to version scope.
	writeFile(t, dir, alphaPath, strings.Replace(collectorTemplate, "status: draft", "status: published", 1))
	if err := os.Remove(filepath.Join(dir, "entries/eshu-hq/dev.eshu.examples.alpha/1.1.0.yaml")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, tombstonePath, tombstoneTemplate)
	commitAll(t, dir)

	// Commit 3: widen tombstone back to component scope — the earlier narrowing
	// in commit 2 must still be caught by CheckAppendOnlyFirstParent.
	writeFile(t, dir, tombstonePath, component)
	commitAll(t, dir)

	got, err := CheckAppendOnlyFirstParent(context.Background(), dir)
	if err != nil {
		t.Fatalf("CheckAppendOnlyFirstParent: %v", err)
	}
	found := map[string]bool{}
	for _, v := range got {
		found[v.Path+"="+v.Code] = true
	}
	for _, want := range []string{
		alphaPath + "=history_modified",
		"entries/eshu-hq/dev.eshu.examples.alpha/1.1.0.yaml=history_deleted",
		tombstonePath + "=tombstone_scope_narrowed",
	} {
		if !found[want] {
			t.Errorf("missing expected violation %q in %v", want, got)
		}
	}
}

func TestAppendOnlyFirstParentDetectsMergeDeletionUnderLogDiffMergesOff(t *testing.T) {
	dir := mergedRepo(t)
	// Configure log.diffMerges=off in the repo config so -m would be suppressed;
	// --diff-merges=first-parent must still inspect the merge commit.
	git(t, dir, "config", "log.diffMerges", "off")

	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(alphaPath))); err != nil {
		t.Fatal(err)
	}
	commitAll(t, dir)

	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "merge", "--no-ff", "-q", "-m", "merge deletion", "topic")

	got, err := CheckAppendOnlyFirstParent(context.Background(), dir)
	if err != nil {
		t.Fatalf("CheckAppendOnlyFirstParent: %v", err)
	}
	if codes(got)[alphaPath] != "history_deleted" {
		t.Fatalf("merge deletion under log.diffMerges=off: got %v, want %s=history_deleted", got, alphaPath)
	}
}

func TestAppendOnlyFirstParentFailsOnNonRepo(t *testing.T) {
	if _, err := CheckAppendOnlyFirstParent(context.Background(), t.TempDir()); err == nil {
		t.Fatal("expected error for non-git directory")
	}
}
