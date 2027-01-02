// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Violation is one append-only rule breach.
type Violation struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// CheckAppendOnly compares the working tree in repoDir with the merge base of
// baseRef and HEAD. Only added files under entries/ and tombstones/ are
// allowed: a modified or deleted file, or a tombstone edited to a narrower
// scope, is a violation. Renames are reported as a deletion plus an addition.
func CheckAppendOnly(ctx context.Context, repoDir, baseRef string) ([]Violation, error) {
	if baseRef == "" || strings.HasPrefix(baseRef, "-") {
		return nil, fmt.Errorf("base ref %q is not a valid git ref", baseRef)
	}
	base, err := gitOutput(ctx, repoDir, "merge-base", baseRef, "HEAD")
	if err != nil {
		return nil, fmt.Errorf("resolve merge base of %q and HEAD: %w", baseRef, err)
	}
	mergeBase := strings.TrimSpace(string(base))
	diff, err := gitOutput(ctx, repoDir, "diff", "--name-status", "--no-renames", "-z", mergeBase, "--", entriesDir, tombstonesDir)
	if err != nil {
		return nil, fmt.Errorf("diff against %s: %w", mergeBase, err)
	}
	fields := strings.Split(strings.TrimRight(string(diff), "\x00"), "\x00")
	var violations []Violation
	for i := 0; i+1 < len(fields); i += 2 {
		status, path := fields[i], fields[i+1]
		switch status {
		case "A":
		case "D":
			violations = append(violations, Violation{Path: path, Code: "history_deleted", Message: "merged registry files cannot be deleted"})
		default:
			violations = append(violations, modifiedViolation(ctx, repoDir, mergeBase, path))
		}
	}
	return violations, nil
}

// CheckAppendOnlyFirstParent scans the entire first-parent commit history of
// HEAD in a single git log pass and reports any commit that deleted, modified,
// or narrowed a file under entries/ or tombstones/.
func CheckAppendOnlyFirstParent(ctx context.Context, repoDir string) ([]Violation, error) {
	out, err := gitOutput(
		ctx, repoDir,
		"log", "--first-parent", "--diff-merges=first-parent", "--name-status", "--no-renames", "-z",
		"--format=COMMIT:%H%x00", "HEAD", "--", entriesDir, tombstonesDir,
	)
	if err != nil {
		return nil, fmt.Errorf("walk first-parent history: %w", err)
	}
	raw := strings.TrimRight(string(out), "\x00")
	if raw == "" {
		return nil, nil
	}
	tokens := strings.Split(raw, "\x00")
	var (
		violations    []Violation
		currentCommit string
	)
	for i := 0; i < len(tokens); i++ {
		tok := strings.TrimSpace(tokens[i])
		if tok == "" {
			continue
		}
		if sha, ok := strings.CutPrefix(tok, "COMMIT:"); ok {
			currentCommit = strings.TrimSpace(sha)
			continue
		}
		// git log -z appends a trailing newline to --format before the first
		// status token, so strip any leading/trailing whitespace.
		status := tok
		if i+1 >= len(tokens) {
			break
		}
		i++
		path := strings.TrimSpace(tokens[i])
		switch status {
		case "A":
		case "D":
			violations = append(violations, Violation{Path: path, Code: "history_deleted", Message: "merged registry files cannot be deleted"})
		default:
			violations = append(violations, modifiedViolationBetween(ctx, repoDir, currentCommit+"^", currentCommit, path))
		}
	}
	return violations, nil
}

func modifiedViolation(ctx context.Context, repoDir, mergeBase, path string) Violation {
	return modifiedViolationBetween(ctx, repoDir, mergeBase, "", path)
}

func modifiedViolationBetween(ctx context.Context, repoDir, beforeRef, afterRef, path string) Violation {
	v := Violation{Path: path, Code: "history_modified", Message: "merged registry files cannot be modified; add a new version or a new tombstone instead"}
	if !strings.HasPrefix(path, tombstonesDir+"/") {
		return v
	}
	before, err := gitOutput(ctx, repoDir, "show", beforeRef+":"+path)
	if err != nil {
		return v
	}
	var after []byte
	if afterRef == "" {
		after, err = os.ReadFile(filepath.Join(repoDir, filepath.FromSlash(path))) // #nosec G304 -- path comes from git's own diff listing inside the repository
	} else {
		after, err = gitOutput(ctx, repoDir, "show", afterRef+":"+path)
	}
	if err != nil {
		return v
	}
	var oldT, newT Tombstone
	if yaml.Unmarshal(before, &oldT) != nil || yaml.Unmarshal(after, &newT) != nil {
		return v
	}
	if scopeRank(newT.Scope) < scopeRank(oldT.Scope) {
		v.Code = "tombstone_scope_narrowed"
		v.Message = fmt.Sprintf("tombstone scope narrowed from %q to %q; a tombstone can be widened by a new record but never narrowed or lifted", oldT.Scope, newT.Scope)
	}
	return v
}

func gitOutput(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- fixed git subcommands; only the operator-supplied base ref varies
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
