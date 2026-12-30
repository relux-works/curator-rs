#!/usr/bin/env bash
# Standalone Git ancestry fixture exercising .github/ci/isolate-test-env.sh
# under clean and hostile inherited Git environment variables.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOTDIR="$(cd "$HERE/../../.." && pwd)"
cd "$ROOTDIR" || exit 2

WORK="$(mktemp -d "${TMPDIR:-/tmp}/shell-ancestry-fixture.XXXXXX")" || exit 2
WORK="$(cd "$WORK" && pwd -P)" || exit 2
trap 'chmod -R u+w "$WORK" 2>/dev/null || true; rm -rf "$WORK"' EXIT

. "$ROOTDIR/.github/ci/isolate-test-env.sh"
isolate_test_env "$WORK/environment" || exit 2

FAIL=0
REPO="$WORK/ancestry-repo"
git init -q "$REPO" || FAIL=1
git -C "$REPO" config user.name "Fixture Operator" || FAIL=1
git -C "$REPO" config user.email "fixture@example.invalid" || FAIL=1
printf 'main\n' >"$REPO/state.txt"
git -C "$REPO" add state.txt || FAIL=1
git -C "$REPO" commit -q -m "main commit" || FAIL=1
MAIN_COMMIT="$(git -C "$REPO" rev-parse HEAD)"
printf 'topic\n' >"$REPO/state.txt"
git -C "$REPO" add state.txt || FAIL=1
git -C "$REPO" commit -q -m "topic commit" || FAIL=1
TOPIC_COMMIT="$(git -C "$REPO" rev-parse HEAD)"
