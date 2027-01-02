#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2025-2026 eshu-hq
#
# Enforces append-only registry history for both branch PR runs (comparing
# against BASE) and release-tag runs (REF_TYPE=tag). Release-tag verification
# checks every first-parent ancestor of HEAD^ so an unverified prior tag cannot
# hide an earlier deletion or edit.

set -euo pipefail

BASE="${BASE:-}"
REQUIRE_APPEND_ONLY="${REQUIRE_APPEND_ONLY:-false}"
REF_TYPE="${REF_TYPE:-}"
REF_NAME="${REF_NAME:-}"
REMOTE="${REMOTE:-origin}"
REGISTRY_INDEX_BIN="${REGISTRY_INDEX_BIN:-}"

tmp_dir=""
cleanup() {
  if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
    rm -rf "$tmp_dir"
  fi
}
trap cleanup EXIT

ensure_binary() {
  if [ -n "$REGISTRY_INDEX_BIN" ]; then
    return 0
  fi
  if [ -n "${RUNNER_TEMP:-}" ]; then
    REGISTRY_INDEX_BIN="${RUNNER_TEMP}/registry-index"
  else
    tmp_dir="$(mktemp -d)"
    REGISTRY_INDEX_BIN="${tmp_dir}/registry-index"
  fi
  go build -o "$REGISTRY_INDEX_BIN" ./cmd/registry-index
}

if [ "$REF_TYPE" = "tag" ]; then
  git fetch --no-tags "$REMOTE" +refs/heads/main:refs/remotes/"$REMOTE"/main
  HEAD_SHA="$(git rev-parse HEAD)"
  MAIN_SHA="$(git rev-parse "refs/remotes/${REMOTE}/main")"
  if [ "$HEAD_SHA" != "$MAIN_SHA" ]; then
    echo "::error::release tag $REF_NAME ($HEAD_SHA) must point to the current main tip ($MAIN_SHA) so later revocations cannot be omitted"
    exit 1
  fi

  # Capture tag list before scanning to avoid SIGPIPE under pipefail when
  # stopping at the first prior tag.
  all_tags="$(git -c versionsort.suffix=- tag --list 'v[0-9]*' --sort=-v:refname)"
  PREV_TAG=""
  while IFS= read -r tag; do
    if [ -n "$tag" ] && [ "$tag" != "$REF_NAME" ]; then
      PREV_TAG="$tag"
      break
    fi
  done <<< "$all_tags"

  ensure_binary

  PREV_TAG_SHA=""
  if [ -n "$PREV_TAG" ]; then
    git merge-base --is-ancestor "$PREV_TAG" HEAD || {
      echo "::error::release tag $REF_NAME must be a descendant of prior release tag $PREV_TAG"
      exit 1
    }
    PREV_TAG_SHA="$(git rev-parse "${PREV_TAG}^{commit}")"
    "$REGISTRY_INDEX_BIN" check-append-only --base "$PREV_TAG"
  fi

  if git rev-parse --verify --quiet HEAD^ >/dev/null; then
    ancestors="$(git rev-list --first-parent HEAD^)"
    while IFS= read -r ancestor; do
      [ -n "$ancestor" ] || continue
      if [ -n "$PREV_TAG_SHA" ] && [ "$ancestor" = "$PREV_TAG_SHA" ]; then
        continue
      fi
      "$REGISTRY_INDEX_BIN" check-append-only --base "$ancestor"
    done <<< "$ancestors"
  fi
  exit 0
fi

if [ -z "$BASE" ] || [ -z "${BASE//0/}" ] || [ "$BASE" = "origin/" ]; then
  if [ "$REQUIRE_APPEND_ONLY" = "true" ]; then
    echo "::error::append-only verification requires a valid base commit"
    exit 1
  fi
  echo "::notice title=append-only not run::no merged base to compare against"
  exit 0
fi

ensure_binary
"$REGISTRY_INDEX_BIN" check-append-only --base "$BASE"
