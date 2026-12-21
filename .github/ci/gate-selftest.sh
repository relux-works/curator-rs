#!/usr/bin/env bash
# Gate self-test.
#
# Every gate in this directory is only worth its exit code if it rejects what
# it claims to reject. This drives each one against synthetic inputs and
# asserts a REAL exit code for every case -- including the negative cases,
# which are the ones a gate silently loses when it is refactored.
#
# It needs no conformance root or network. One timeout regression builds and
# runs a tiny synthetic Go package; cases that need a `go` launcher are named
# and reported when one is absent, never quietly dropped.
#
# Usage:
#   gate-selftest.sh

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOTDIR="$(cd "$HERE/../.." && pwd)"
cd "$ROOTDIR" || exit 2

WORK="$(mktemp -d "${TMPDIR:-/tmp}/gate-selftest.XXXXXX")" || exit 2
WORK="$(cd "$WORK" && pwd -P)" || exit 2
trap 'chmod -R u+w "$WORK" 2>/dev/null || true; rm -rf "$WORK"' EXIT

# This script is also run directly, outside Go TestMain. Isolate before even
# the first ancestry-fixture Git call; inherited selectors/signing config must
# never reach an operator repository. The gate owns this process and scratch.
. "$HERE/isolate-test-env.sh"
isolate_test_env "$WORK/environment" || exit 2

PASS=0; FAIL=0; SKIPPED=0

# Read the committed pin out of the workflow rather than duplicating it, so
# these cases also assert that the pin CI actually uses is itself a full,
# immutable, lowercase 40-hex revision -- the same shape a candidate must have.
PIN="$(awk '/^[ \t]*SPEC_PIN:[ \t]*/{print $2; exit}' .github/workflows/ci.yml)"

# The module path, so cases can name import paths the way `go list` prints them.
MODULE_PATH="$(awk '/^module[ \t]/{print $2; exit}' go.mod)"

ok()   { PASS=$((PASS + 1)); printf 'ok    %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n      %s\n' "$1" "$2"; }
skip() { SKIPPED=$((SKIPPED + 1)); printf 'skip  %s\n      %s\n' "$1" "$2"; }

# assert <name> <want-exit> <command...>
assert() {
	name="$1"; want="$2"; shift 2
	out="$WORK/out.txt"
	"$@" >"$out" 2>&1
	got=$?
	if [ "$got" -eq "$want" ]; then ok "$name"
	else bad "$name" "exit $got, want $want; output: $(tr '\n' ' ' <"$out" | cut -c1-200)"
	fi
}

# assert_contains <name> <needle> <file>
assert_contains() {
	if grep -qF "$2" "$3"; then ok "$1"
	else bad "$1" "expected to find: $2"
	fi
}

echo '=== candidate-suite.sh verify-ref: only a full immutable revision is a candidate ==='
CS="$HERE/candidate-suite.sh"
assert 'candidate inputs reject revision plus root' 1 bash "$CS" verify-inputs '1234567890abcdef1234567890abcdef12345678' '/candidate/root'
assert 'candidate inputs accept revision only'     0 bash "$CS" verify-inputs '1234567890abcdef1234567890abcdef12345678' ''
assert 'candidate inputs accept root only'         0 bash "$CS" verify-inputs '' '/candidate/root'

echo ''
echo '=== release-source-gate.sh: versioned Go installs stay publishable ==='
RSG="$HERE/release-source-gate.sh"
printf 'module example.test/clean\n\ngo 1.25.5\n\nrequire example.test/helper v1.0.0\n' >"$WORK/go-clean.mod"
printf 'module example.test/replaced\n\ngo 1.25.5\n\nreplace example.test/helper => ./helper\n' >"$WORK/go-replace.mod"
printf 'module example.test/excluded\n\ngo 1.25.5\n\nexclude example.test/helper v1.0.0\n' >"$WORK/go-exclude.mod"
assert 'a release module without local interpretation directives passes' 0 bash "$RSG" "$WORK/go-clean.mod"
assert 'a replace directive that breaks versioned go install is rejected' 1 bash "$RSG" "$WORK/go-replace.mod"
assert 'an exclude directive that changes versioned resolution is rejected' 1 bash "$RSG" "$WORK/go-exclude.mod"
assert 'a missing module file is a read failure, not a clean module' 1 bash "$RSG" "$WORK/go-missing.mod"
assert 'the repository module passes the release-source gate' 0 bash "$RSG" go.mod

ANCESTRY_REPO="$WORK/release-ancestry"
git init -q -b main "$ANCESTRY_REPO"
printf 'main\n' >"$ANCESTRY_REPO/content.txt"
git -C "$ANCESTRY_REPO" add content.txt
git -C "$ANCESTRY_REPO" -c user.name='Gate Fixture' -c user.email='gate@example.invalid' commit -q -m main
MAIN_COMMIT="$(git -C "$ANCESTRY_REPO" rev-parse HEAD)"
git -C "$ANCESTRY_REPO" switch -q -c topic
printf 'topic\n' >"$ANCESTRY_REPO/content.txt"
git -C "$ANCESTRY_REPO" add content.txt
git -C "$ANCESTRY_REPO" -c user.name='Gate Fixture' -c user.email='gate@example.invalid' commit -q -m topic
TOPIC_COMMIT="$(git -C "$ANCESTRY_REPO" rev-parse HEAD)"
assert 'a candidate commit contained in main is accepted' 0 bash -c 'cd "$1" && "$2" "$3" "$4" main' _ "$ANCESTRY_REPO" "$RSG" "$WORK/go-clean.mod" "$MAIN_COMMIT"
assert 'an unmerged branch candidate is rejected' 1 bash -c 'cd "$1" && "$2" "$3" "$4" main' _ "$ANCESTRY_REPO" "$RSG" "$WORK/go-clean.mod" "$TOPIC_COMMIT"
assert 'missing ancestry evidence is rejected, not treated as absent' 1 bash -c 'cd "$1" && "$2" "$3" "$4" missing-main' _ "$ANCESTRY_REPO" "$RSG" "$WORK/go-clean.mod" "$MAIN_COMMIT"
assert 'a half-specified ancestry check is rejected' 1 bash "$RSG" "$WORK/go-clean.mod" "$MAIN_COMMIT"

WORKFLOW='.github/workflows/ci.yml'
RELEASE_WORKFLOW='.github/workflows/release.yml'
RWG="$HERE/release-workflow-gate.sh"
assert 'production workflows invoke the source gates before every publisher' 0 bash "$RWG" "$WORKFLOW" "$RELEASE_WORKFLOW"

cp "$WORKFLOW" "$WORK/ci-without-release-source-gate.yml"
sed -i.bak '/run: bash \.github\/ci\/release-source-gate\.sh$/d' "$WORK/ci-without-release-source-gate.yml"
assert 'workflow checker rejects a missing normal-CI source gate' 1 bash "$RWG" "$WORK/ci-without-release-source-gate.yml" "$RELEASE_WORKFLOW"

cp "$RELEASE_WORKFLOW" "$WORK/release-without-source-gate.yml"
sed -i.bak '/run: bash \.github\/ci\/release-source-gate\.sh go\.mod/d' "$WORK/release-without-source-gate.yml"
assert 'workflow checker rejects a missing release ancestry gate' 1 bash "$RWG" "$WORKFLOW" "$WORK/release-without-source-gate.yml"

awk '
	!inserted && /^[[:space:]]*steps:/ {
		print
		print "      - uses: goreleaser/goreleaser-action@v6"
		inserted = 1
		next
	}
	{ print }
' "$RELEASE_WORKFLOW" >"$WORK/release-with-early-publisher.yml"
assert 'workflow checker rejects an additional publisher before the gate' 1 bash "$RWG" "$WORKFLOW" "$WORK/release-with-early-publisher.yml"

validation_line="$(grep -nF 'Reject ambiguous candidate inputs' "$WORKFLOW" | cut -d: -f1)"
checkout_line="$(grep -nF 'Check out the candidate suite' "$WORKFLOW" | cut -d: -f1)"
record_line="$(grep -nF 'Resolve and record the candidate suite identity' "$WORKFLOW" | cut -d: -f1)"
if [ -n "$validation_line" ] &&
   [ -n "$checkout_line" ] &&
   [ -n "$record_line" ] &&
   [ "$validation_line" -lt "$checkout_line" ] &&
   [ "$validation_line" -lt "$record_line" ]; then
	ok 'workflow rejects ambiguous inputs before candidate checkout or recording'
else
	bad 'workflow rejects ambiguous inputs before candidate checkout or recording' \
		"validation=$validation_line checkout=$checkout_line record=$record_line"
fi

if [ -z "$PIN" ]; then
	bad 'the workflow declares a SPEC_PIN' 'no SPEC_PIN: line in .github/workflows/ci.yml'
	PIN='0000000000000000000000000000000000000001'
else
	# The committed pin must satisfy the same immutability shape a candidate
	# does: a branch or a mutable tag committed as the default pin is exactly
	# what `verify-ref` exists to make impossible.
	assert 'the committed SPEC_PIN is itself a full immutable revision' 0 env -u SPEC_PIN bash "$CS" verify-ref "$PIN"
fi
export SPEC_PIN="$PIN"
assert 'verify-ref rejects a branch'                1 bash "$CS" verify-ref 'main'
assert 'verify-ref rejects a tag'                   1 bash "$CS" verify-ref 'v1.0.0-rc.5'
assert 'verify-ref rejects HEAD'                    1 bash "$CS" verify-ref 'HEAD'
assert 'verify-ref rejects a short hash'            1 bash "$CS" verify-ref '00b1688'
assert 'verify-ref rejects uppercase hex'           1 bash "$CS" verify-ref '00B1688A9B2457CA397A0BB550ACF47CAD8EE967'
assert 'verify-ref rejects a placeholder'           1 bash "$CS" verify-ref '<candidate-revision>'
assert 'verify-ref rejects the empty string'        1 bash "$CS" verify-ref ''
assert 'verify-ref rejects the null commit'         1 bash "$CS" verify-ref '0000000000000000000000000000000000000000'
assert 'verify-ref rejects a revision equal to the pin' 1 bash "$CS" verify-ref "$PIN"
assert 'verify-ref accepts a full 40-hex revision'  0 bash "$CS" verify-ref '1234567890abcdef1234567890abcdef12345678'

echo ''
echo '=== candidate-suite.sh record: identity, anti-confusion, evidence wording ==='
FAKEROOT="$WORK/root"
mkdir -p "$FAKEROOT/vectors"
printf '{\n  "protocol_version": "1.0.0-rc.5"\n}\n' >"$FAKEROOT/manifest.json"
printf 'vector-a\n' >"$FAKEROOT/vectors/a.json"
MANIFEST_SHA="$(shasum -a 256 <"$FAKEROOT/manifest.json" 2>/dev/null | awk '{print $1}')"
[ -n "$MANIFEST_SHA" ] || MANIFEST_SHA="$(sha256sum <"$FAKEROOT/manifest.json" | awk '{print $1}')"

assert 'record rejects a nonexistent root'          1 bash "$CS" record "$WORK/absent" "$WORK/ev1"
mkdir -p "$WORK/noman"
assert 'record rejects a root with no manifest.json' 1 bash "$CS" record "$WORK/noman" "$WORK/ev2"
assert 'record rejects a manifest digest mismatch'  1 env CANDIDATE_EXPECTED_MANIFEST_SHA256=deadbeef bash "$CS" record "$FAKEROOT" "$WORK/ev3"
assert 'record rejects a candidate identical to the pin' 1 env PIN_MANIFEST_SHA256="$MANIFEST_SHA" bash "$CS" record "$FAKEROOT" "$WORK/ev4"
assert 'record accepts a distinct candidate'        0 env CANDIDATE_EXPECTED_MANIFEST_SHA256="$MANIFEST_SHA" bash "$CS" record "$FAKEROOT" "$WORK/ev5"

# Git for Windows shasum prefixes the entire output line with `\` when a
# filename needs escaping. This shim emits that form only when given a path,
# proving candidate-suite hashes through stdin and never consumes the escaped
# filename form.
WINDOWS_SHASUM_BIN="$WORK/windows-shasum-bin"
mkdir -p "$WINDOWS_SHASUM_BIN"
cat >"$WINDOWS_SHASUM_BIN/shasum" <<'EOF'
#!/usr/bin/env bash
if [ "$#" -gt 2 ]; then
	printf '\\%s  %s\n' "$SIMULATED_SHA256" "${!#}"
else
	printf '%s  -\n' "$SIMULATED_SHA256"
fi
EOF
chmod +x "$WINDOWS_SHASUM_BIN/shasum"
assert 'record avoids Git for Windows shasum filename escaping' 0 env PATH="$WINDOWS_SHASUM_BIN:$PATH" SIMULATED_SHA256="$MANIFEST_SHA" CANDIDATE_EXPECTED_MANIFEST_SHA256="$MANIFEST_SHA" bash "$CS" record "$FAKEROOT" "$WORK/ev6"

# A malformed hash tool must fail closed rather than persisting a textual
# backslash-prefixed digest as candidate identity.
PREFIXED_SHASUM_BIN="$WORK/prefixed-shasum-bin"
mkdir -p "$PREFIXED_SHASUM_BIN"
cat >"$PREFIXED_SHASUM_BIN/shasum" <<'EOF'
#!/usr/bin/env bash
printf '\\%s  -\n' "$SIMULATED_SHA256"
EOF
chmod +x "$PREFIXED_SHASUM_BIN/shasum"
assert 'record rejects a backslash-prefixed digest' 1 env PATH="$PREFIXED_SHASUM_BIN:$PATH" SIMULATED_SHA256="$MANIFEST_SHA" bash "$CS" record "$FAKEROOT" "$WORK/ev7"
assert_contains 'prefixed digest rejection names non-canonical output' 'hash tool returned a non-canonical sha256 digest' "$WORK/out.txt"

EV="$WORK/ev5/candidate-suite-identity.txt"
if [ -f "$EV" ]; then
	assert_contains 'evidence states it is NOT A RELEASE'    'NOT A RELEASE'         "$EV"
	assert_contains 'evidence claims no release'             'release_claim           none'    "$EV"
	assert_contains 'evidence claims no conformance'         'conformance_claim       none'    "$EV"
	assert_contains 'evidence is stamped candidate-only'     'evidence_class          candidate-only' "$EV"
	assert_contains 'evidence records the manifest digest'   "manifest_sha256         sha256:$MANIFEST_SHA" "$EV"
	assert_contains 'evidence records a tree digest'         'tree_sha256             sha256:'  "$EV"
	assert_contains 'evidence records the file count'        'file_count              2'        "$EV"
	assert_contains 'evidence records the protocol version'  '1.0.0-rc.5'            "$EV"
	assert_contains 'evidence records the committed pin'     "committed_conformance_pin  $PIN"     "$EV"
else
	bad 'record wrote its evidence file' "missing: $EV"
fi
unset SPEC_PIN

echo ''
echo '=== platform-case-gate.sh: the ledger is enforced, not decorated ==='
GATE="$HERE/platform-case-gate.sh"
LEDGER="$WORK/ledger.tsv"
CLASSES="$HERE/skip-classes.tsv"
{
	printf '# package\ttest\tmust_run_on\tskip_allowed_on\tclass\tbehaviour\n'
	printf 'internal/buildcache\tTestWindowsProtectedStateMatrix\twindows\t-\t-\tWindows DACL matrix\n'
	printf 'internal/buildcache\tTestWindowsProtectedStateMatrix/*\t-\twindows\thost-capability\ta symlink subtest may skip\n'
	printf 'internal/shell\tTestPowerShellHookRunsOnEveryPrompt\twindows\tlinux,darwin\tplatform-control\tPowerShell prompt hook\n'
	printf 'internal/godriver\tTestProbeRejectsAnUncoveredPlatformBeforeTheWorker\tlinux,darwin,windows\t-\t-\tuncovered platform rejected\n'
	# A row that TOLERATES a deferred-only skip. It requires the case nowhere,
	# so it constrains nothing else in this file; it exists to prove that
	# tolerating a skip does not repeal the policy of its class.
	printf 'internal/ledgerlisted\tTestRootUnsetIsToleratedHere\t-\tlinux,darwin,windows\troot-unset\ta ledger case whose skip is legitimate only while suite-plan defers it\n'
} >"$LEDGER"

# minimal test2json event builders
ev() { printf '{"Time":"2026-07-29T00:00:00Z","Action":"%s","Package":"%s/%s","Test":"%s"}\n' "$1" "$MODULE_PATH" "$2" "$3"; }
evout() { printf '{"Time":"2026-07-29T00:00:00Z","Action":"output","Package":"%s/%s","Test":"%s","Output":"    x_test.go:1: %s\\n"}\n' "$MODULE_PATH" "$1" "$2" "$3"; }

run_gate() {
	stream="$1"; shift
	CI_PLATFORM_CASES="$LEDGER" CI_SKIP_CLASSES="$CLASSES" CI_GATE_MODULE="$MODULE_PATH" \
		"$@" bash "$GATE" "$stream" "$WORK/gate-ev"
}

S="$WORK/s.json"
{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker; } >"$S"
assert 'a complete windows run passes'              0 run_gate "$S" env CI_GATE_GOOS=windows

{ evout internal/buildcache TestWindowsProtectedStateMatrix 'creating Windows symlink requires host support: nope'
  ev skip internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker; } >"$S"
assert 'a required DACL case that skips fails'      1 run_gate "$S" env CI_GATE_GOOS=windows

{ ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker; } >"$S"
assert 'a required case that never runs fails'      1 run_gate "$S" env CI_GATE_GOOS=windows

{ ev fail internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker; } >"$S"
assert 'a required case that fails, fails the gate' 1 run_gate "$S" env CI_GATE_GOOS=windows

{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  evout internal/buildcache 'TestWindowsProtectedStateMatrix/symlink' 'creating Windows symlink requires host support: nope'
  ev skip internal/buildcache 'TestWindowsProtectedStateMatrix/symlink'
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker; } >"$S"
assert 'a declared subtest skip is tolerated'       0 run_gate "$S" env CI_GATE_GOOS=windows

{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  evout internal/buildcache 'TestWindowsProtectedStateMatrix/symlink' 'this conformance root publishes no symlink cases'
  ev skip internal/buildcache 'TestWindowsProtectedStateMatrix/symlink'
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker; } >"$S"
assert 'a declared subtest skip for the WRONG class fails' 1 run_gate "$S" env CI_GATE_GOOS=windows

{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/registry TestSomethingElse 'because I felt like it'
  ev skip internal/registry TestSomethingElse; } >"$S"
assert 'a skip with an unrecognised reason fails'   1 run_gate "$S" env CI_GATE_GOOS=windows

{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/registry TestSomethingElse 'symlink unavailable: operation not permitted'
  ev skip internal/registry TestSomethingElse; } >"$S"
assert 'a host-capability skip is recorded and allowed' 0 run_gate "$S" env CI_GATE_GOOS=windows

# Claim: an unattributed cleanup diagnostic after a skip keeps the skip reason, while an attributed cleanup line replacing it is rejected.
evplain() { printf '{"Time":"2026-07-29T00:00:00Z","Action":"output","Package":"%s/%s","Test":"%s","Output":"%s\\n"}\n' "$MODULE_PATH" "$1" "$2" "$3"; }
{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/registry TestSomethingElse 'symlink unavailable: operation not permitted'
  evplain internal/registry TestSomethingElse 'host GOROOT test lock released: owner=TestSomethingElse pid=1 held=0s'
  ev skip internal/registry TestSomethingElse; } >"$S"
assert 'an unattributed cleanup diagnostic does not replace the skip reason' 0 run_gate "$S" env CI_GATE_GOOS=darwin
assert_contains 'the skip after the unattributed cleanup records the real reason' \
  'symlink unavailable: operation not permitted' "$WORK/gate-ev/skips-observed.tsv"
{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/registry TestSomethingElse 'symlink unavailable: operation not permitted'
  evout internal/registry TestSomethingElse 'host GOROOT test lock released: owner=TestSomethingElse pid=1 held=0s'
  ev skip internal/registry TestSomethingElse; } >"$S"
assert 'an attributed cleanup line replacing the skip reason fails' 1 run_gate "$S" env CI_GATE_GOOS=darwin
assert_contains 'the attributed cleanup replacement remains unclassified' \
  'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

# Claim: the PATH helper uses registered re-exec wording; explicit Go absence
# and missing ssh-keygen have narrow host-capability declarations on every OS.
# Positive skips must be recorded in their intended class. Nearby undeclared
# reasons and removal of exactly the accepting row must still fail that skip.
assert_contains 'helper child uses registered helper-process wording' \
  't.Skip("helper process:' \
  "$ROOTDIR/internal/envprofile/claude_seed_rename_test.go"
go_missing_posix_pattern='^real Go toolchain unavailable: selected executable is unavailable: (stat /[[:alnum:][:punct:][:blank:]]*/absent-go: no such file or directory)$'
go_missing_windows_pattern='^real Go toolchain unavailable: selected executable is unavailable: (GetFileAttributesEx [A-Za-z]:\\[[:alnum:][:punct:][:blank:]]*\\absent-go: The system cannot find the file specified[.])$'
go_missing_posix_reason='real Go toolchain unavailable: selected executable is unavailable: stat /fixture/absent-go: no such file or directory'
go_missing_windows_reason='real Go toolchain unavailable: selected executable is unavailable: GetFileAttributesEx C:\\fixture\\absent-go: The system cannot find the file specified.'
assert 'shipped skip table excludes the synthetic PATH-go identity' 0 \
	awk -F'\t' '$5 == "internal/testfixture" && $6 == "TestDeclaredPathSkip" { found++ } END { if (NR == 0) exit 2; if (found) exit 1; exit 0 }' "$CLASSES"
for path_goos in linux darwin windows; do
  for path_kind in helper go signer; do
    case "$path_kind" in
      helper)
        path_reason='helper process: only runs in the planted PATH subprocess'
        path_nearby='only runs in the planted PATH subprocess'
        path_pattern='helper process'
        path_class='helper-process'
        ;;
      go)
        path_reason="$go_missing_posix_reason"
        path_pattern="$go_missing_posix_pattern"
        if [ "$path_goos" = windows ]; then
          path_reason="$go_missing_windows_reason"
          path_pattern="$go_missing_windows_pattern"
        fi
        path_nearby="unexpected: $path_reason"
        path_class='host-capability'
        ;;
      signer)
        path_reason='ssh-keygen is unavailable'
        path_nearby='ssh-keygen is unavailable unexpectedly'
        path_pattern='^ssh-keygen is unavailable$'
        path_class='host-capability'
        ;;
    esac
    path_classes="$CLASSES"
    if [ "$path_kind" = go ]; then
      path_classes="$WORK/path-classes-go-$path_goos.tsv"
      cp "$CLASSES" "$path_classes"
      printf '%s\t%s\tscoped\t%s\tinternal/testfixture\tTestDeclaredPathSkip\t%s\t-\n' \
        host-capability "$path_pattern" \
        'the PATH-go self-test fixture is synthetic and exists only in this WORK table' \
        "$path_goos" >>"$path_classes"
    fi
    { ev pass internal/buildcache TestWindowsProtectedStateMatrix
      ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
      ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
      evout internal/testfixture TestDeclaredPathSkip "$path_reason"
      ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
    if [ "$path_kind" = go ]; then
      rm -f "$WORK/gate-ev/skips-observed.tsv"
      assert "shipped table rejects synthetic PATH-go identity on $path_goos" 1 \
        run_gate "$S" env CI_GATE_GOOS="$path_goos"
      assert_contains 'shipped synthetic PATH-go identity fails on exact scope' \
        'FATAL-scope' "$WORK/gate-ev/skips-observed.tsv"
    fi
    rm -f "$WORK/gate-ev/skips-observed.tsv"
    assert "declared PATH $path_kind skip passes on $path_goos" 0 \
      run_gate "$S" env CI_GATE_GOOS="$path_goos" CI_SKIP_CLASSES="$path_classes"
    assert_contains 'PATH skip is recorded with its intended class and allowed verdict' \
      "$(printf '%s\tallowed-' "$path_class")" "$WORK/gate-ev/skips-observed.tsv"

    PATH_PATTERN="$path_pattern" awk -F'\t' '$2 != ENVIRON["PATH_PATTERN"]' "$path_classes" >"$WORK/path-classes-minus.tsv"
    rm -f "$WORK/gate-ev/skips-observed.tsv"
    assert "missing PATH $path_kind declaration refuses on $path_goos" 1 \
      run_gate "$S" env CI_GATE_GOOS="$path_goos" CI_SKIP_CLASSES="$WORK/path-classes-minus.tsv"
    assert_contains 'missing PATH declaration fails for the intended skip' \
      'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

    { ev pass internal/buildcache TestWindowsProtectedStateMatrix
      ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
      ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
      evout internal/testfixture TestDeclaredPathSkip "$path_nearby"
      ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
    assert "nearby undeclared PATH $path_kind skip refuses on $path_goos" 1 \
      run_gate "$S" env CI_GATE_GOOS="$path_goos" CI_SKIP_CLASSES="$path_classes"
    assert_contains 'nearby PATH reason remains unclassified' \
      'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

    if [ "$path_kind" = go ]; then
      path_relative_reason='real Go toolchain unavailable: selected executable is unavailable: stat C:absent-go: The system cannot find the file specified.'
      { ev pass internal/buildcache TestWindowsProtectedStateMatrix
        ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
        ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
        evout internal/testfixture TestDeclaredPathSkip "$path_relative_reason"
        ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
      rm -f "$WORK/gate-ev/skips-observed.tsv"
      assert "drive-relative Go path is not a missing-tool skip on $path_goos" 1 \
        run_gate "$S" env CI_GATE_GOOS="$path_goos" CI_SKIP_CLASSES="$path_classes"
      assert_contains 'drive-relative Go path remains unclassified' \
        'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

      path_cross_reason="$go_missing_windows_reason"
      if [ "$path_goos" = windows ]; then
        path_cross_reason="$go_missing_posix_reason"
      fi
      { ev pass internal/buildcache TestWindowsProtectedStateMatrix
        ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
        ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
        evout internal/testfixture TestDeclaredPathSkip "$path_cross_reason"
        ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
      rm -f "$WORK/gate-ev/skips-observed.tsv"
      assert "cross-platform Go error form is refused on $path_goos" 1 \
        run_gate "$S" env CI_GATE_GOOS="$path_goos" CI_SKIP_CLASSES="$path_classes"
      assert_contains 'cross-platform Go error form reaches its exact scope refusal' \
        'FATAL-scope' "$WORK/gate-ev/skips-observed.tsv"

      path_no_separator_reason="${path_reason/absent-go/xyzabsent-go}"
      { ev pass internal/buildcache TestWindowsProtectedStateMatrix
        ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
        ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
        evout internal/testfixture TestDeclaredPathSkip "$path_no_separator_reason"
        ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
      rm -f "$WORK/gate-ev/skips-observed.tsv"
      assert "Go basename without a separator is refused on $path_goos" 1 \
        run_gate "$S" env CI_GATE_GOOS="$path_goos" CI_SKIP_CLASSES="$path_classes"
      assert_contains 'Go basename without a separator remains unclassified' \
        'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

      if [ "$path_goos" = windows ]; then
        path_nearby_op='real Go toolchain unavailable: selected executable is unavailable: CreateFile C:\\fixture\\absent-go: The system cannot find the file specified.'
        { ev pass internal/buildcache TestWindowsProtectedStateMatrix
          ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
          ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
          evout internal/testfixture TestDeclaredPathSkip "$path_nearby_op"
          ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
        rm -f "$WORK/gate-ev/skips-observed.tsv"
        assert 'nearby Windows file operation is not a missing-tool skip' 1 \
          run_gate "$S" env CI_GATE_GOOS=windows CI_SKIP_CLASSES="$path_classes"
        assert_contains 'nearby Windows operation remains unclassified' \
          'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

        path_nearby_reason='real Go toolchain unavailable: selected executable is unavailable: GetFileAttributesEx C:\\fixture\\absent-go: The system cannot find the file specified!'
        { ev pass internal/buildcache TestWindowsProtectedStateMatrix
          ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
          ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
          evout internal/testfixture TestDeclaredPathSkip "$path_nearby_reason"
          ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
        rm -f "$WORK/gate-ev/skips-observed.tsv"
        assert 'nearby Windows missing-file reason is not a missing-tool skip' 1 \
          run_gate "$S" env CI_GATE_GOOS=windows CI_SKIP_CLASSES="$path_classes"
        assert_contains 'nearby Windows reason remains unclassified' \
          'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"
      fi

      path_wrong_goos=windows
      if [ "$path_goos" = windows ]; then
        path_wrong_goos=linux,darwin
      fi
      { ev pass internal/buildcache TestWindowsProtectedStateMatrix
        ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
        ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
        evout internal/testfixture TestDeclaredPathSkip "$path_reason"
        ev skip internal/testfixture TestDeclaredPathSkip; } >"$S"
      PATH_PATTERN="$path_pattern" PATH_WRONG_GOOS="$path_wrong_goos" awk -F'\t' -v OFS='\t' '
            $2 == ENVIRON["PATH_PATTERN"] && $3 == "scoped" && $5 == "internal/testfixture" && $6 == "TestDeclaredPathSkip" { $7 = ENVIRON["PATH_WRONG_GOOS"]; matched++ }
            { print }
            END { if (matched != 1) exit 1 }
          ' "$path_classes" >"$WORK/path-classes-wrong-goos.tsv"
        path_platform_fixture_status=$?
        assert 'PATH-go platform control fixture narrows exactly its row' 0 \
          test "$path_platform_fixture_status" -eq 0
        assert "PATH-go wrong-platform control fixture declares $path_wrong_goos" 0 \
          env PATH_PATTERN="$path_pattern" PATH_WRONG_GOOS="$path_wrong_goos" awk -F'\t' '
            $2 == ENVIRON["PATH_PATTERN"] && $3 == "scoped" && $5 == "internal/testfixture" && $6 == "TestDeclaredPathSkip" && $7 == ENVIRON["PATH_WRONG_GOOS"] { matched++ }
            END { if (matched != 1) exit 1 }
          ' "$WORK/path-classes-wrong-goos.tsv"
        rm -f "$WORK/gate-ev/skips-observed.tsv"
        assert "PATH-go is refused outside its declared GOOS list on $path_goos" 1 \
          run_gate "$S" env CI_GATE_GOOS="$path_goos" CI_SKIP_CLASSES="$WORK/path-classes-wrong-goos.tsv"
        assert_contains 'PATH-go wrong platform reaches intended scope refusal' \
          'FATAL-scope' "$WORK/gate-ev/skips-observed.tsv"
    fi
  done
done


# Claim: each exact imported fixture skip retains its declared class on all
# hosts; removing its row or extending its reason is rejected as unclassified.
for train_goos in linux darwin windows; do
  while IFS="$(printf '\t')" read -r train_class train_package train_case train_reason; do
    [ -n "$train_class" ] || continue
    { ev pass internal/buildcache TestWindowsProtectedStateMatrix
      ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
      ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
      evout "$train_package" "$train_case" "$train_reason"
      ev skip "$train_package" "$train_case"; } >"$S"
    assert "declared train $train_case skip passes on $train_goos" 0 \
      run_gate "$S" env CI_GATE_GOOS="$train_goos"
    assert_contains 'train skip records its class and allowed verdict' \
      "$(printf '%s\tallowed-' "$train_class")" "$WORK/gate-ev/skips-observed.tsv"

    train_pattern="^${train_reason}$"
    if [ "$train_reason" = "CIP filesystem binding supports macOS/Linux" ]; then
      train_pattern='^CIP filesystem binding supports macOS/Linux(; pure composition contracts remain portable)?$'
    fi
    awk -F'\t' -v pattern="$train_pattern" '$2 != pattern' "$CLASSES" >"$WORK/train-classes-minus.tsv"
    assert "missing train $train_case declaration refuses on $train_goos" 1 \
      run_gate "$S" env CI_GATE_GOOS="$train_goos" CI_SKIP_CLASSES="$WORK/train-classes-minus.tsv"
    assert_contains 'missing train declaration fails for the intended skip' \
      'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

    { ev pass internal/buildcache TestWindowsProtectedStateMatrix
      ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
      ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
      evout "$train_package" "$train_case" "$train_reason unexpectedly"
      ev skip "$train_package" "$train_case"; } >"$S"
    assert "nearby undeclared train $train_case skip refuses on $train_goos" 1 \
      run_gate "$S" env CI_GATE_GOOS="$train_goos"
    assert_contains 'nearby train reason stays unclassified' \
      'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"
  done <<'TRAIN_SKIPS'
opt-in	internal/projectcontext	TestAdmissionNarrowingMutants	explicit bounded mutation lane
host-capability	internal/projectcontext	TestRegistrationCaseAlias	case-sensitive filesystem
platform-control	internal/projectcontext	TestRegistrationBindingAndNestedCWD	CIP filesystem binding supports macOS/Linux
platform-control	internal/projectlease	TestLeaseNarrowingMutants/ignore-mode-drift	native receipt mode bits are Unix-specific
host-capability	internal/projectlease	TestLeaseTransactionPolicyCurrentLock	host refuses open-lock replacement
host-capability	internal/projectlease	TestGCReferenceWitness	host refuses replacement of an open lock: sharing violation
platform-control	cmd/curator	TestProjectAdmissionCLIFlow	CIP root identities support macOS/Linux
host-capability	internal/managerlock	TestHeldWitnessRejectsRemovedLock	host refuses unlink of an open lock: sharing violation
platform-control	internal/projectlease	TestIdleRepairGeneratedDrift/mode	exact mode bits are Unix-specific
TRAIN_SKIPS
done

# Claim: only the exact absent-selector reason for the optional pinned memory
# specimen is admitted on each CI platform. Neighboring reasons and a removed
# declaration remain unclassified; an explicitly required case still cannot skip.
claude_specimen_reason='set CURATOR_CLAUDE_MEMORY_SPECIMEN to the pinned public Claude 2.1.314 distribution'
claude_specimen_pattern='^set CURATOR_CLAUDE_MEMORY_SPECIMEN to the pinned public Claude 2[.]1[.]314 distribution$'
claude_specimen_case='TestPinnedClaudeMemoryExclusion'
claude_specimen_stream() {
  ev pass internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/claudememory "$claude_specimen_case" "$1"
  ev skip internal/claudememory "$claude_specimen_case"
}
awk -F'\t' -v pattern="$claude_specimen_pattern" '$2 != pattern' "$CLASSES" >"$WORK/claude-specimen-classes-minus.tsv"
cp "$LEDGER" "$WORK/claude-specimen-required.tsv"
printf 'internal/claudememory\t%s\tlinux,darwin,windows\t-\t-\tExplicitly required memory specimen\n' "$claude_specimen_case" >>"$WORK/claude-specimen-required.tsv"
for claude_goos in linux darwin windows; do
  claude_specimen_stream "$claude_specimen_reason" >"$S"
  assert "optional pinned memory specimen skip passes on $claude_goos" 0 \
    run_gate "$S" env CI_GATE_GOOS="$claude_goos"
  assert_contains 'optional memory specimen records its opt-in class' \
    "$(printf '%s\topt-in\tallowed-' "$claude_specimen_case")" "$WORK/gate-ev/skips-observed.tsv"

  assert "removed memory specimen declaration refuses on $claude_goos" 1 \
    run_gate "$S" env CI_GATE_GOOS="$claude_goos" CI_SKIP_CLASSES="$WORK/claude-specimen-classes-minus.tsv"
  assert_contains 'removed memory specimen declaration is unclassified' \
    "$(printf '%s\tUNCLASSIFIED\tFATAL-' "$claude_specimen_case")" "$WORK/gate-ev/skips-observed.tsv"

  assert "required memory specimen cannot skip on $claude_goos" 1 \
    run_gate "$S" env CI_GATE_GOOS="$claude_goos" CI_PLATFORM_CASES="$WORK/claude-specimen-required.tsv"
  assert_contains 'required memory specimen fails for the intended ledger case' \
    "ledger case skipped where the ledger does not tolerate it ($claude_goos): internal/claudememory :: $claude_specimen_case" "$WORK/out.txt"

  for claude_nearby in "prefix $claude_specimen_reason" "$claude_specimen_reason unexpectedly" \
    'set CURATOR_CLAUDE_MEMORY_SPECIMEN to the pinned public Claude 2x1x314 distribution'; do
    claude_specimen_stream "$claude_nearby" >"$S"
    assert "nearby memory specimen reason refuses on $claude_goos: $claude_nearby" 1 \
      run_gate "$S" env CI_GATE_GOOS="$claude_goos"
    assert_contains 'nearby memory specimen reason stays unclassified' \
      "$(printf '%s\tUNCLASSIFIED\tFATAL-' "$claude_specimen_case")" "$WORK/gate-ev/skips-observed.tsv"
  done
done

# Claim: exact book tool-absence and Unix-only skips keep their declared
# classes on each platform. Nearby undeclared reasons and removal of the one
# accepting declaration fail for that skip; no broad unavailable-tool waiver.
for book_goos in linux darwin windows; do
  for book_kind in pandoc pandoc-pdf figure unix; do
    case "$book_kind" in
      pandoc|pandoc-pdf)
        book_reason='pandoc unavailable'
        [ "$book_kind" != pandoc-pdf ] || book_reason='pandoc unavailable; PDF toolchain check required separately'
        book_pattern='^pandoc unavailable(; PDF toolchain check required separately)?$'
        book_class='host-capability'
        ;;
      figure)
        book_reason='book checker prerequisite unavailable: shasum'
        book_pattern='^book checker prerequisite unavailable: (bash|grep|sed|sort|basename|awk|shasum|cut)$'
        book_class='host-capability'
        ;;
      unix)
        book_reason='book shell toolchain requires Unix paths'
        book_pattern='^book shell toolchain requires Unix paths$'
        book_class='platform-control'
        ;;
    esac
    { ev pass internal/buildcache TestWindowsProtectedStateMatrix
      ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
      ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
      evout docs/book TestStatusMarkers "$book_reason"
      ev skip docs/book TestStatusMarkers; } >"$S"
    assert "declared book $book_kind skip passes on $book_goos" 0 \
      run_gate "$S" env CI_GATE_GOOS="$book_goos"
    assert_contains 'book skip records its class and allowed verdict' \
      "$(printf '%s\tallowed-' "$book_class")" "$WORK/gate-ev/skips-observed.tsv"

    awk -F'\t' -v pattern="$book_pattern" '$2 != pattern' "$CLASSES" >"$WORK/book-classes-minus.tsv"
    assert "missing book $book_kind declaration refuses on $book_goos" 1 \
      run_gate "$S" env CI_GATE_GOOS="$book_goos" CI_SKIP_CLASSES="$WORK/book-classes-minus.tsv"
    assert_contains 'missing book declaration fails for the intended skip' \
      'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

    { ev pass internal/buildcache TestWindowsProtectedStateMatrix
      ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
      ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
      evout docs/book TestStatusMarkers "$book_reason unexpectedly"
      ev skip docs/book TestStatusMarkers; } >"$S"
    assert "nearby undeclared book $book_kind skip refuses on $book_goos" 1 \
      run_gate "$S" env CI_GATE_GOOS="$book_goos"
    assert_contains 'nearby book reason stays unclassified' \
      'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"
  done
done

# Claim: signature fixture skips are explicit and scoped. Their declarations
# accept supported limits, while a removed declaration or nearby reason fails.
while IFS="$(printf '\t')" read -r signature_reason signature_pattern; do
  { ev pass internal/buildcache TestWindowsProtectedStateMatrix
    ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
    ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
    evout internal/envprofile TestSignatureFixtureCapability "$signature_reason"
    ev skip internal/envprofile TestSignatureFixtureCapability; } >"$S"
  assert "declared signature fixture skip passes: $signature_reason" 0 run_gate "$S" env CI_GATE_GOOS=windows
  assert_contains 'signature fixture skip is explicitly allowed' 'allowed-' "$WORK/gate-ev/skips-observed.tsv"
  awk -F'\t' -v pattern="$signature_pattern" '$2 != pattern' "$CLASSES" >"$WORK/signature-classes-minus.tsv"
  assert "missing signature skip declaration refuses: $signature_reason" 1 run_gate "$S" \
    env CI_GATE_GOOS=windows CI_SKIP_CLASSES="$WORK/signature-classes-minus.tsv"
  assert_contains 'removed signature declaration fails for the intended skip' 'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"
  { ev pass internal/buildcache TestWindowsProtectedStateMatrix
    ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
    ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
    evout internal/envprofile TestSignatureFixtureCapability "unexpected: $signature_reason"
    ev skip internal/envprofile TestSignatureFixtureCapability; } >"$S"
  assert "nearby signature fixture skip refuses: $signature_reason" 1 run_gate "$S" env CI_GATE_GOOS=windows
  assert_contains 'nearby signature skip stays unclassified' 'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"
done <<'SIGNATURE_SKIPS'
inherited descriptor backend unavailable	^(inherited descriptor backend unavailable|read-only signature input transport unavailable)$
gpgv unavailable	^(gpgv unavailable|fixture generator unavailable)$
gpg-fixture-agent-cleanup-unavailable: gpgconf missing	^gpg-fixture-agent-cleanup-unavailable: gpgconf missing$
gpg-fixture-path-convention-unavailable: gpg-path-flavour-unknown: import table unreadable	^gpg-fixture-path-convention-unavailable: gpg-path-flavour-unknown:
SIGNATURE_SKIPS

# Claim: declared project fixture limits pass, while altered reasons stay
# unclassified. Removing each new declaration must fail on that exact skip.
for project_reason in \
  'CIP filesystem binding supports macOS/Linux' \
  'CIP filesystem binding supports macOS/Linux; pure composition contracts remain portable' \
  'native contribution witnesses require measured host tuple' \
  'symlink fixture requires Unix' \
  'host refuses unlink of an open lock: sharing violation'; do
  { ev pass internal/buildcache TestWindowsProtectedStateMatrix
    ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
    ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
    evout internal/projectcontext TestFixtureLimit "$project_reason"
    ev skip internal/projectcontext TestFixtureLimit; } >"$S"
  assert "declared project fixture skip passes: $project_reason" 0 run_gate "$S" env CI_GATE_GOOS=windows
  assert_contains 'the declared project fixture skip has an allowed verdict' 'allowed-' "$WORK/gate-ev/skips-observed.tsv"

  # A narrowing control removes only the declaration that accepted this reason.
  case "$project_reason" in
    CIP*) project_pattern='^CIP filesystem binding' ;;
    native*) project_pattern='^native contribution witnesses' ;;
    symlink*) project_pattern='^symlink fixture requires Unix$' ;;
    host*) project_pattern='^host refuses unlink' ;;
  esac
  awk -F'\t' -v pattern="$project_pattern" 'index($2, pattern) != 1' "$CLASSES" >"$WORK/project-classes-minus.tsv"
  assert "missing project skip declaration refuses: $project_reason" 1 run_gate "$S" \
    env CI_GATE_GOOS=windows CI_SKIP_CLASSES="$WORK/project-classes-minus.tsv"
  assert_contains 'the missing declaration fails for the intended skip' 'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"

  { ev pass internal/buildcache TestWindowsProtectedStateMatrix
    ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
    ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
    evout internal/projectcontext TestFixtureLimit "unexpected: $project_reason"
    ev skip internal/projectcontext TestFixtureLimit; } >"$S"
  assert "nearby undeclared project skip refuses: $project_reason" 1 run_gate "$S" env CI_GATE_GOOS=windows
  assert_contains 'the nearby reason remains unclassified' 'UNCLASSIFIED' "$WORK/gate-ev/skips-observed.tsv"
done

{ ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/marker TestAuthoritativeThing 'CURATOR_CONFORMANCE_ROOT is not set'
  ev skip internal/marker TestAuthoritativeThing
  evout internal/shell TestPowerShellHookRunsOnEveryPrompt 'PowerShell prompt integration is exercised on Windows'
  ev skip internal/shell TestPowerShellHookRunsOnEveryPrompt; } >"$S"
assert 'a root-unset skip in a SERVED package fails' 1 run_gate "$S" env CI_GATE_GOOS=linux
assert 'a root-unset skip in a DEFERRED package passes' 0 run_gate "$S" env CI_GATE_GOOS=linux CI_DEFERRED_PKGS=internal/marker

# The two cases above go through the class-policy branch because no ledger row
# lists them. A row that TOLERATES the skip must not be able to buy it back: the
# `deferred-only` policy decides whether an unset root is legitimate, and a lane
# that serves the package has already answered no. Without this pair the gate
# tolerates a root-unset skip in a served package for every ledger-listed case
# -- which is every case a candidate lane actually demands.
{ ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/ledgerlisted TestRootUnsetIsToleratedHere 'CURATOR_CONFORMANCE_ROOT is not set'
  ev skip internal/ledgerlisted TestRootUnsetIsToleratedHere; } >"$S"
assert 'a LEDGER-TOLERATED root-unset skip in a SERVED package fails' 1 run_gate "$S" env CI_GATE_GOOS=linux
assert 'the same ledger-tolerated skip passes once the package is deferred' 0 \
	run_gate "$S" env CI_GATE_GOOS=linux CI_DEFERRED_PKGS=internal/ledgerlisted

# ...and the toleration itself still works for a class whose policy is `allow`,
# so the fix above narrows exactly one class and not the ledger as a whole.
{ ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/shell TestPowerShellHookRunsOnEveryPrompt 'PowerShell prompt integration is exercised on Windows'
  ev skip internal/shell TestPowerShellHookRunsOnEveryPrompt
  evout internal/ledgerlisted TestRootUnsetIsToleratedHere 'CURATOR_CONFORMANCE_ROOT is not set'
  ev skip internal/ledgerlisted TestRootUnsetIsToleratedHere; } >"$S"
assert 'an allow-policy tolerated skip survives beside a deferred package' 0 \
	run_gate "$S" env CI_GATE_GOOS=linux CI_DEFERRED_PKGS=internal/ledgerlisted

{ ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  evout internal/shell TestPowerShellHookRunsOnEveryPrompt 'PowerShell prompt integration is exercised on Windows'
  ev skip internal/shell TestPowerShellHookRunsOnEveryPrompt; } >"$S"
assert 'a tolerated platform-control skip passes'   0 run_gate "$S" env CI_GATE_GOOS=linux

{ ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt; } >"$S"
assert 'an excluded package is not demanded'        0 run_gate "$S" env CI_GATE_GOOS=windows CI_EXCLUDED_PKGS=internal/buildcache

# test output that looks like a result event must not be read as one
{ ev pass internal/buildcache TestWindowsProtectedStateMatrix
  ev pass internal/shell TestPowerShellHookRunsOnEveryPrompt
  printf '{"Time":"2026-07-29T00:00:00Z","Action":"output","Package":"%s/internal/godriver","Test":"TestProbeRejectsAnUncoveredPlatformBeforeTheWorker","Output":"    got {\\"Action\\":\\"skip\\",\\"Test\\":\\"TestWindowsProtectedStateMatrix\\"}\\n"}\n' "$MODULE_PATH"
  ev pass internal/godriver TestProbeRejectsAnUncoveredPlatformBeforeTheWorker; } >"$S"
assert 'output text mimicking a result event is not counted' 0 run_gate "$S" env CI_GATE_GOOS=windows

echo ''
echo '=== platform-case-gate.sh: the SHIPPED ledger is satisfiable on each runner ==='
SHIPPED="${CI_PLATFORM_CASES:-.github/ci/platform-cases.tsv}"
for goos in linux darwin windows; do
	stream="$WORK/shipped-$goos.json"
	excluded=''
	[ "$goos" = linux ] && excluded='internal/godriver'
	awk -F'\t' -v goos="$goos" -v excl="$excluded" -v mod="$MODULE_PATH" '
		function listed(set, want,   n, i, a) {
			if (set == "-" || set == "") return 0
			n = split(set, a, ",")
			for (i = 1; i <= n; i++) if (a[i] == want) return 1
			return 0
		}
		/^[ \t]*#/ || /^[ \t]*$/ { next }
		{
			if ($2 ~ /\/\*$/) next
			if (!listed($3, goos)) next
			if ($1 == excl && $2 != "TestProbeRejectsAnUncoveredPlatformBeforeTheWorker") next
			printf "{\"Action\":\"pass\",\"Package\":\"%s/%s\",\"Test\":\"%s\"}\n", mod, $1, $2
		}
	' "$SHIPPED" >"$stream"
	if [ -s "$stream" ]; then
		CI_SKIP_CLASSES="$CLASSES" CI_GATE_MODULE="$MODULE_PATH" \
		assert "the shipped ledger is satisfiable on $goos" 0 \
			env CI_GATE_GOOS="$goos" CI_EXCLUDED_PKGS="$excluded" CI_SKIP_CLASSES="$CLASSES" \
			    CI_GATE_MODULE="$MODULE_PATH" bash "$GATE" "$stream" "$WORK/shipped-ev-$goos"
	else
		bad "the shipped ledger is satisfiable on $goos" 'the ledger required nothing at all on this platform'
	fi
done

echo ''
echo '=== exact skip scopes: case, platform and measured filesystem capability ==='
# Claim: all C8 and store scoped reasons admit only their declared case/platform.
# Copied probe helpers below model capability verdicts deterministically; these
# streams test gate policy, not native Windows/Linux/Darwin execution.
SCOPED="$WORK/scoped"
mkdir -p "$SCOPED/folding" "$SCOPED/sensitive" "$SCOPED/error"
for scope_capability in folding sensitive error; do
	cp "$GATE" "$SCOPED/$scope_capability/platform-case-gate.sh"
	if [ "$scope_capability" = error ]; then
		printf 'exit 2\n' >"$SCOPED/$scope_capability/case-folding-probe.sh"
	else
		printf 'echo %s\n' "$scope_capability" >"$SCOPED/$scope_capability/case-folding-probe.sh"
	fi
done
scoped_gate() {
	local script="$1" classes="$2" target="$3" package="$4" case_name="$5" reason="$6"
	local ledger="${7:-$SHIPPED}" excluded=''
	[ "$target" = linux ] && excluded=internal/godriver
	# Replace any required pass for this case; never let a pass mask its skip.
	awk -v name="\"Test\":\"$case_name\"" 'index($0, name) == 0' \
		"$WORK/shipped-$target.json" >"$SCOPED/stream.json"
	evout "$package" "$case_name" "$reason" >>"$SCOPED/stream.json"
	ev skip "$package" "$case_name" >>"$SCOPED/stream.json"
	CI_PLATFORM_CASES="$ledger" CI_SKIP_CLASSES="$classes" CI_GATE_GOOS="$target" \
		CI_GATE_MODULE="$MODULE_PATH" CI_EXCLUDED_PKGS="$excluded" \
		bash "$script" "$SCOPED/stream.json" "$SCOPED/evidence"
}
awk -F'\t' '$3 == "scoped" {print}' "$CLASSES" >"$SCOPED/rows.tsv"
scope_row_count=$(awk 'END {print NR + 0}' "$SCOPED/rows.tsv")
scope_controlled_count=0
scoped_inventory_is() {
	local expected_total="$1" expected_host="$2" expected_opt_in="$3" expected_platform="$4" inventory_file="$5"
	awk -F'\t' -v total="$expected_total" -v host="$expected_host" -v opt_in="$expected_opt_in" -v platform="$expected_platform" '
		$3 == "scoped" { rows++; if ($1 == "host-capability") host_rows++; else if ($1 == "opt-in") opt_in_rows++; else if ($1 == "platform-control") platform_rows++ }
		END { exit !(rows + 0 == total && host_rows + 0 == host && opt_in_rows + 0 == opt_in && platform_rows + 0 == platform) }
	' "$inventory_file"
}
assert 'operative shipped-table pin is exactly 30 scoped rows (23 host-capability + 2 opt-in + 5 platform-control)' 0 \
	scoped_inventory_is 30 23 2 5 "$CLASSES"
assert 'the scoped-row control inventory matches its frozen 30/23/2/5 composition' 0 \
	scoped_inventory_is 30 23 2 5 "$SCOPED/rows.tsv"
cp "$SCOPED/rows.tsv" "$SCOPED/count-plus.tsv"
awk -F'\t' '$1 == "host-capability" && $3 == "scoped" {print; found=1; exit} END {if (!found) exit 1}' \
	"$SCOPED/rows.tsv" >>"$SCOPED/count-plus.tsv"
assert 'plus-one control is exactly 31 scoped rows (24 host-capability + 2 opt-in + 5 platform-control)' 0 \
	scoped_inventory_is 31 24 2 5 "$SCOPED/count-plus.tsv"
assert 'exact-count check rejects a plus-one scoped row' 1 \
	scoped_inventory_is 30 23 2 5 "$SCOPED/count-plus.tsv"
awk -F'\t' '$1 == "host-capability" && $3 == "scoped" && !removed {removed=1; next} {print} END {if (!removed) exit 1}' \
	"$SCOPED/rows.tsv" >"$SCOPED/count-minus.tsv"
assert 'minus-one control is exactly 29 scoped rows (22 host-capability + 2 opt-in + 5 platform-control)' 0 \
	scoped_inventory_is 29 22 2 5 "$SCOPED/count-minus.tsv"
assert 'exact-count check rejects a removed scoped row' 1 \
	scoped_inventory_is 30 23 2 5 "$SCOPED/count-minus.tsv"
while IFS="$(printf '\t')" read -r scope_class scope_pattern scope_policy scope_note scope_pkg scope_test scope_goos scope_cap; do
	scope_reason="${scope_pattern#^}"; scope_reason="${scope_reason%\$}"
	scope_control_goos=windows
	case "$scope_pattern" in
		"$go_missing_posix_pattern") scope_reason="$go_missing_posix_reason"; scope_control_goos=linux ;;
		"$go_missing_windows_pattern") scope_reason="$go_missing_windows_reason" ;;
	esac
	# Store rehearsal cases have exact opt-in ledger rows. A missing class
	# therefore fails their required reason before the generic unclassified gate.
	scope_unknown_verdict=FATAL-unclassified
	[ "$scope_class" = opt-in ] && scope_unknown_verdict=FATAL-wrong-class
	scope_gate="$SCOPED/folding/platform-case-gate.sh"
	# Exact known case/GOOS positive beside the reviewer's unrelated-test witness.
	for scope_target in $(echo "$scope_goos" | tr ',' ' '); do
		assert "scoped exact case passes on $scope_target: $scope_test" 0 \
			scoped_gate "$scope_gate" "$CLASSES" "$scope_target" "$scope_pkg" "$scope_test" "$scope_reason"
	done
	scope_unrelated=TestReadPurityStatusMissingStore
	[ "$scope_pkg" = cmd/curator ] && scope_unrelated=TestMuseRootContextCopyFallback
	assert "unrelated Windows test cannot borrow reason: $scope_test" 1 \
		scoped_gate "$scope_gate" "$CLASSES" "$scope_control_goos" "$scope_pkg" "$scope_unrelated" "$scope_reason"
	assert_contains 'borrowed reason fails its intended scope' 'FATAL-scope' "$SCOPED/evidence/skips-observed.tsv"
	assert "same test name in another package cannot borrow reason: $scope_test" 1 \
		scoped_gate "$scope_gate" "$CLASSES" "$scope_control_goos" internal/marker "$scope_test" "$scope_reason"
	assert "a child cannot inherit an exact scope: $scope_test" 1 \
		scoped_gate "$scope_gate" "$CLASSES" "$scope_control_goos" "$scope_pkg" "$scope_test/extra" "$scope_reason"
	if [ "$scope_goos" = windows ]; then
		for scope_target in linux darwin; do
			assert "Windows-only reason refuses on $scope_target: $scope_test" 1 \
			scoped_gate "$scope_gate" "$CLASSES" "$scope_target" "$scope_pkg" "$scope_test" "$scope_reason"
			assert_contains 'wrong-platform reason fails its intended scope' 'FATAL-scope' "$SCOPED/evidence/skips-observed.tsv"
		done
	elif [ "$scope_pattern" = "$go_missing_posix_pattern" ]; then
		assert 'POSIX absent-toolchain reason is refused on Windows' 1 \
			scoped_gate "$scope_gate" "$CLASSES" windows "$scope_pkg" "$scope_test" "$scope_reason"
		assert_contains 'POSIX wrong-platform reason reaches exact scope refusal' 'FATAL-scope' "$SCOPED/evidence/skips-observed.tsv"
	fi
	# Claim: a broad matching row cannot repeal an earlier scoped reason,
	# including when another exact scoped declaration shares that reason.
	cp "$CLASSES" "$SCOPED/overlap.tsv"
	printf '%s\t%s\tallow\tsynthetic overlapping broad allowance\n' \
		"$scope_class" "$scope_pattern" >>"$SCOPED/overlap.tsv"
	assert "broad overlap cannot repeal exact scope: $scope_test" 1 \
		scoped_gate "$scope_gate" "$SCOPED/overlap.tsv" "$scope_control_goos" "$scope_pkg" "$scope_unrelated" "$scope_reason"
	assert_contains 'broad overlap reaches the scoped refusal' 'FATAL-scope' "$SCOPED/evidence/skips-observed.tsv"
	assert "broad overlap preserves exact positive: $scope_test" 0 \
		scoped_gate "$scope_gate" "$SCOPED/overlap.tsv" "$scope_control_goos" "$scope_pkg" "$scope_test" "$scope_reason"
	awk '{ old = "} else if (!broad) broad = i"; at = index($0, old); if (at) { $0 = substr($0, 1, at - 1) "} else return i" substr($0, at + length(old)); n++ } print }
		END { if (n != 1) exit 1 }' "$GATE" >"$SCOPED/folding/broad-mutant.sh"
	assert "control catches broad-overlap regression: $scope_test" 0 \
		scoped_gate "$SCOPED/folding/broad-mutant.sh" "$SCOPED/overlap.tsv" "$scope_control_goos" "$scope_pkg" "$scope_unrelated" "$scope_reason"

	# An otherwise tolerant exact ledger row cannot repeal a scoped declaration.
	cp "$SHIPPED" "$SCOPED/tolerant.tsv"
	printf '%s\t%s\t-\tlinux,darwin,windows\t%s\tsynthetic toleration control\n' \
		"$scope_pkg" "$scope_unrelated" "$scope_class" >>"$SCOPED/tolerant.tsv"
	assert "ledger toleration cannot buy another case's allowance: $scope_test" 1 \
		scoped_gate "$scope_gate" "$CLASSES" "$scope_control_goos" "$scope_pkg" "$scope_unrelated" "$scope_reason" "$SCOPED/tolerant.tsv"
	assert_contains 'ledger bypass refuses for scope, not absent required cases' 'FATAL-scope' "$SCOPED/evidence/skips-observed.tsv"

	# Both anchors matter independently. Narrowing mutants remove just one
	# anchor, and must accept the very witness the production table rejects.
	for scope_edge in prefix suffix; do
		if [ "$scope_edge" = prefix ]; then scope_near="unexpected: $scope_reason"; else scope_near="$scope_reason unexpectedly"; fi
		assert "anchored $scope_edge reason refuses: $scope_test" 1 \
			scoped_gate "$scope_gate" "$CLASSES" "$scope_control_goos" "$scope_pkg" "$scope_test" "$scope_near"
		assert_contains 'nearby reason reaches its intended rejection' "$scope_unknown_verdict" "$SCOPED/evidence/skips-observed.tsv"
		SCOPE_PATTERN="$scope_pattern" SCOPE_EDGE="$scope_edge" awk -F'\t' -v OFS='\t' '
			$2 == ENVIRON["SCOPE_PATTERN"] { if (ENVIRON["SCOPE_EDGE"] == "prefix") sub(/^\^/, "", $2); else sub(/\$$/, "", $2) } {print}
		' "$CLASSES" >"$SCOPED/anchor-mutant.tsv"
		assert "control catches removed $scope_edge anchor: $scope_test" 0 \
			scoped_gate "$scope_gate" "$SCOPED/anchor-mutant.tsv" "$scope_control_goos" "$scope_pkg" "$scope_test" "$scope_near"
	done
	SCOPE_PATTERN="$scope_pattern" awk -F'\t' '$2 != ENVIRON["SCOPE_PATTERN"]' "$CLASSES" >"$SCOPED/removed.tsv"
	assert "exact reason needs its declaration: $scope_test" 1 \
		scoped_gate "$scope_gate" "$SCOPED/removed.tsv" "$scope_control_goos" "$scope_pkg" "$scope_test" "$scope_reason"
	assert_contains 'removed declaration reaches its intended rejection' "$scope_unknown_verdict" "$SCOPED/evidence/skips-observed.tsv"

	# Narrowing mutant: restoring global allow recreates each unrelated-test bug.
	SCOPE_PATTERN="$scope_pattern" awk -F'\t' -v OFS='\t' '$2 == ENVIRON["SCOPE_PATTERN"] {$3 = "allow"} {print}' \
		"$CLASSES" >"$SCOPED/policy-mutant.tsv"
	assert "control catches global-allow regression: $scope_test" 0 \
		scoped_gate "$scope_gate" "$SCOPED/policy-mutant.tsv" "$scope_control_goos" "$scope_pkg" "$scope_unrelated" "$scope_reason"
	scope_controlled_count=$((scope_controlled_count + 1))
done <"$SCOPED/rows.tsv"
assert "all $scope_row_count scoped rows reached their controls ($scope_controlled_count)" 0 \
	test "$scope_controlled_count" -eq "$scope_row_count"

# Claim: capability is independent of target GOOS; all three targets refuse a
# folding-only skip on a synthetic sensitive filesystem, but passing tests need
# no capability exception. Probe failures are operational failures, never skips.
case_reason='case-insensitive store has no distinct positive name'
case_name='TestReadPurityBuiltinAliases/distinct-case-sensitive-profile'
for scope_target in linux darwin windows; do
	assert "case-fold skip refuses measured sensitive on $scope_target" 1 \
		scoped_gate "$SCOPED/sensitive/platform-case-gate.sh" "$CLASSES" "$scope_target" internal/envprofile "$case_name" "$case_reason"
	assert_contains 'sensitive refusal identifies the scope' 'FATAL-scope' "$SCOPED/evidence/skips-observed.tsv"
	assert_contains 'sensitive measurement is retained' 'sensitive' "$SCOPED/evidence/case-folding.txt"
	cp "$WORK/shipped-$scope_target.json" "$SCOPED/pass.json"
	ev pass internal/envprofile "$case_name" >>"$SCOPED/pass.json"
	scope_excluded=''; [ "$scope_target" = linux ] && scope_excluded=internal/godriver
	assert "case-fold positive can run on sensitive $scope_target" 0 \
		env CI_EXCLUDED_PKGS="$scope_excluded" CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" CI_GATE_GOOS="$scope_target" CI_GATE_MODULE="$MODULE_PATH" \
		bash "$SCOPED/sensitive/platform-case-gate.sh" "$SCOPED/pass.json" "$SCOPED/evidence"
done
assert 'a failed capability probe cannot grant an allowance' 2 \
	scoped_gate "$SCOPED/error/platform-case-gate.sh" "$CLASSES" windows internal/envprofile "$case_name" "$case_reason"
assert_contains 'failed probe reports its operational failure' 'filesystem case probe failed' "$WORK/out.txt"

# Claim: each new scope predicate is necessary, independently of the table.
# Each single-predicate mutant must accept its paired production rejection.
for scope_predicate in package test goos capability; do
	case "$scope_predicate" in
	package) scope_expr='cpackage[ci] != skippkg[key]'; scope_pkg=internal/marker; scope_test=TestSignaturePipeChildProtocol; scope_target=windows; scope_state=folding ;;
	test) scope_expr='ctest[ci] != skiptest[key]'; scope_pkg=internal/envprofile; scope_test=TestReadPurityStatusMissingStore; scope_target=windows; scope_state=folding ;;
	goos) scope_expr='!listed(cgoos[ci], goos)'; scope_pkg=internal/envprofile; scope_test=TestSignaturePipeChildProtocol; scope_target=linux; scope_state=folding ;;
	capability) scope_expr='casefolding != "folding"'; scope_pkg=internal/envprofile; scope_test="$case_name"; scope_target=windows; scope_state=sensitive ;;
	esac
	scope_reason='signature-child-protocol: native descriptor test; Windows private-file counterpart runs separately'
	[ "$scope_predicate" = capability ] && scope_reason="$case_reason"
	assert "production rejects $scope_predicate witness" 1 \
		scoped_gate "$SCOPED/$scope_state/platform-case-gate.sh" "$CLASSES" "$scope_target" "$scope_pkg" "$scope_test" "$scope_reason"
	awk -v expr="$scope_expr" '{ at = index($0, expr); if (at) { $0 = substr($0, 1, at - 1) "0" substr($0, at + length(expr)); n++ } print }
		END { if (n != 1) exit 1 }' "$GATE" >"$SCOPED/$scope_state/predicate-mutant.sh"
	assert "control catches removed $scope_predicate predicate" 0 \
		scoped_gate "$SCOPED/$scope_state/predicate-mutant.sh" "$CLASSES" "$scope_target" "$scope_pkg" "$scope_test" "$scope_reason"
done

# Claim: the actual probe measures the runner temporary filesystem. Independent
# case identity observation must agree; this is native evidence for this host
# only. Deterministic helpers above are explicitly synthetic policy fixtures.
probe_root="${TMPDIR:-${TMP:-${TEMP:-/tmp}}}"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    probe_ordinary="$(cygpath -w "${TMP:-${TEMP:-$probe_root}}")"
    probe_root="$(cygpath -u "${probe_ordinary:0:2}/")" ;;
esac
probe_fixture="$(mktemp -d "${probe_root%/}/case-observer.XXXXXX")"
printf 'witness\n' >"$probe_fixture/CaseProbe"
case_expected=sensitive
[ "$probe_fixture/CaseProbe" -ef "$probe_fixture/caseprobe" ] && case_expected=folding
assert 'real case-fold probe executes successfully' 0 bash "$HERE/case-folding-probe.sh"
assert_contains 'real case-fold probe agrees with independent identity observation' "$case_expected" "$WORK/out.txt"
rm -rf "$probe_fixture"
case_exit=1; [ "$case_expected" = folding ] && case_exit=0
assert 'real gate admits the exact case only with measured folding' "$case_exit" \
	scoped_gate "$GATE" "$CLASSES" darwin internal/envprofile "$case_name" "$case_reason"
assert_contains 'real gate retains its native capability observation' "$case_expected" "$SCOPED/evidence/case-folding.txt"

echo ''
echo '=== native-home ledger: measured filesystem capabilities on every runner ==='
# These controls require the new regression parents and each conditional child
# to be observed. Synthetic streams prove gate policy, not native host behavior.
native_parents='TestNativeHomeManagedCallerNarrowingMutant TestNativeHomeReviewRepair TestNativeHomeReviewUnreportedFallbackRefuses TestNativeHomeReviewGlobalNotice TestNativeHomeReviewNarrowingMutants TestRev2OpenCodeXDGContainsMachineHome TestRev2OpenCodeXDGVerifyAfterSeedMoves TestRev2ImportManagedCallerVisible TestManagedCallerHomeIsNeverNative TestManagedCallerDefaultOriginPreserved TestManagedCallerChangedCredentialLinkRefuses TestNativeHomeSelectionBoundaries TestNativeHomeUnsafeSelectionRefuses TestManagedCallerCustomOriginConflictRefuses TestNativeHomePhysicalContainment'
native_alias_cases='selector selector-missing-child manager manager-missing-child default-without-selector default-after-managed-selector'
native_row() {
	awk -F'\t' -v name="$1" -v skips="$2" -v class="$3" '
		$1 == "internal/envprofile" && $2 == name && $3 == "linux,darwin,windows" && $4 == skips && $5 == class { n++ }
		END { exit n != 1 }
	' "$SHIPPED"
}
for native_parent in $native_parents; do
	assert "native-home parent $native_parent must run everywhere" 0 native_row "$native_parent" - -
done
for native_child in $native_alias_cases case-distinct-outside; do
	assert "native-home child $native_child is required with a measured capability exception" 0 \
		native_row "TestNativeHomePhysicalContainment/$native_child" linux,darwin,windows host-capability
done
native_gate() {
	native_excluded=''; [ "$2" = linux ] && native_excluded='internal/godriver'
	CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$1" CI_GATE_MODULE="$MODULE_PATH" \
		CI_EXCLUDED_PKGS="$native_excluded" CI_GATE_GOOS="$2" \
		bash "$GATE" "$3" "$WORK/native-ev"
}
for native_goos in linux darwin windows; do
	for native_shape in alias manager distinct; do
		case "$native_shape" in
		alias) native_children="$native_alias_cases"; native_reason='fixture does not expose this same-directory case alias' ;;
		manager) native_children='manager manager-missing-child'; native_reason='fixture does not expose a same-directory manager case alias' ;;
		distinct) native_children='case-distinct-outside'; native_reason='fixture aliases these names instead of keeping distinct directories' ;;
		esac
		cp "$WORK/shipped-$native_goos.json" "$WORK/native.json"
		for native_child in $native_children; do
			native_case="TestNativeHomePhysicalContainment/$native_child"
			awk -v name="\"Test\":\"$native_case\"" 'index($0, name) == 0' "$WORK/native.json" >"$WORK/native-next.json"
			mv "$WORK/native-next.json" "$WORK/native.json"
			evout internal/envprofile "$native_case" "$native_reason" >>"$WORK/native.json"
			ev skip internal/envprofile "$native_case" >>"$WORK/native.json"
		done
		assert "native-home $native_shape capability skip passes on $native_goos" 0 native_gate "$CLASSES" "$native_goos" "$WORK/native.json"
		assert_contains "native-home $native_shape skip is recorded on $native_goos" 'host-capability' "$WORK/native-ev/skips-observed.tsv"
		# Narrowing mutants remove one exact class at a time. A real exit 1 and
		# UNCLASSIFIED record prove that each new classification is necessary.
		awk -F'\t' -v reason="^$native_reason\$" '$2 != reason' "$CLASSES" >"$WORK/native-narrow.tsv"
		assert "native-home $native_shape class deletion is rejected on $native_goos" 1 native_gate "$WORK/native-narrow.tsv" "$native_goos" "$WORK/native.json"
		assert_contains "native-home $native_shape deletion is unclassified on $native_goos" 'UNCLASSIFIED' "$WORK/native-ev/skips-observed.tsv"
		sed "s/$native_reason/$native_reason unexpectedly/" "$WORK/native.json" >"$WORK/native-extended.json"
		assert "native-home $native_shape extended reason is rejected on $native_goos" 1 native_gate "$CLASSES" "$native_goos" "$WORK/native-extended.json"
		assert_contains "native-home $native_shape extended reason is unclassified on $native_goos" 'UNCLASSIFIED' "$WORK/native-ev/skips-observed.tsv"
		sed "s/$native_reason/helper process/" "$WORK/native.json" >"$WORK/native-wrong.json"
		assert "native-home $native_shape wrong class is rejected on $native_goos" 1 native_gate "$CLASSES" "$native_goos" "$WORK/native-wrong.json"
		assert_contains "native-home $native_shape wrong class reaches the ledger refusal on $native_goos" 'skipped for the wrong reason' "$WORK/out.txt"
	done
	for native_required in $native_parents; do
		awk -v name="\"Test\":\"$native_required" 'index($0, name "\"") == 0 && index($0, name "/") == 0' "$WORK/shipped-$native_goos.json" >"$WORK/native-missing.json"
		assert "native-home missing $native_required is rejected on $native_goos" 1 native_gate "$CLASSES" "$native_goos" "$WORK/native-missing.json"
		assert_contains "native-home missing $native_required reaches the omission refusal on $native_goos" 'required case never ran' "$WORK/out.txt"
	done
	for native_child in $native_alias_cases case-distinct-outside; do
		awk -v name="\"Test\":\"TestNativeHomePhysicalContainment/$native_child\"" 'index($0, name) == 0' "$WORK/shipped-$native_goos.json" >"$WORK/native-missing.json"
		assert "native-home missing conditional $native_child is rejected on $native_goos" 1 native_gate "$CLASSES" "$native_goos" "$WORK/native-missing.json"
	done
	# The exception cannot turn a required regression parent into a skip.
	awk '!index($0, "\"Test\":\"TestNativeHomeReviewRepair\"")' "$WORK/shipped-$native_goos.json" >"$WORK/native-parent-skip.json"
	evout internal/envprofile TestNativeHomeReviewRepair 'fixture aliases these names instead of keeping distinct directories' >>"$WORK/native-parent-skip.json"
	ev skip internal/envprofile TestNativeHomeReviewRepair >>"$WORK/native-parent-skip.json"
	assert "native-home parent capability skip is rejected on $native_goos" 1 native_gate "$CLASSES" "$native_goos" "$WORK/native-parent-skip.json"
done

echo ''
echo '=== authority boundary ledger: the POSIX mode witness stays platform-specific ==='
# The exact Windows reason is allowed; Unix still has to execute the mode-bit
# witness. Removing its classification must fail as unclassified, not disappear.
authority_mode_gate() {
	authority_mode_excluded=''; [ "$2" = linux ] && authority_mode_excluded='internal/godriver'
	CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$1" CI_GATE_MODULE="$MODULE_PATH" \
		CI_EXCLUDED_PKGS="$authority_mode_excluded" CI_GATE_GOOS="$2" \
		bash "$GATE" "$3" "$WORK/authority-mode-ev"
}
authority_mode_case='TestManagedAuthorityBoundary/writable'
cp "$WORK/shipped-windows.json" "$WORK/authority-mode-windows.json"
evout internal/envauthority "$authority_mode_case" 'POSIX mode-bit contract' >>"$WORK/authority-mode-windows.json"
ev skip internal/envauthority "$authority_mode_case" >>"$WORK/authority-mode-windows.json"
assert 'Windows records the exact authority POSIX mode skip' 0 \
	authority_mode_gate "$CLASSES" windows "$WORK/authority-mode-windows.json"
assert_contains 'the authority POSIX skip is recorded with its class' \
	'platform-control' "$WORK/authority-mode-ev/skips-observed.tsv"

sed 's/POSIX mode-bit contract/POSIX mode-bit contract extended/' \
	"$WORK/authority-mode-windows.json" >"$WORK/authority-mode-extended.json"
assert 'an extended authority POSIX skip reason remains unclassified' 1 \
	authority_mode_gate "$CLASSES" windows "$WORK/authority-mode-extended.json"
assert_contains 'the extended reason reaches the unclassified refusal' \
	'ledger case skipped for the wrong reason on windows: internal/envauthority :: TestManagedAuthorityBoundary/writable' "$WORK/out.txt"
assert_contains 'the extended authority reason is unclassified' \
	'classified as UNCLASSIFIED' "$WORK/out.txt"

sed 's/POSIX mode-bit contract/helper process/' "$WORK/authority-mode-windows.json" >"$WORK/authority-mode-wrong-class.json"
assert 'Windows authority mode skip rejects another recognised class' 1 \
	authority_mode_gate "$CLASSES" windows "$WORK/authority-mode-wrong-class.json"
assert_contains 'authority mode wrong-class control reaches the intended refusal' \
	'ledger case skipped for the wrong reason' "$WORK/out.txt"

awk -F '\t' '$1 != "platform-control" || $2 != "^POSIX mode-bit contract$"' \
	"$CLASSES" >"$WORK/authority-mode-class-removed.tsv"
if cmp -s "$CLASSES" "$WORK/authority-mode-class-removed.tsv"; then
	bad 'authority mode class row-removal control is applied' 'the exact classification row is missing'
else
	assert 'removing the authority mode class row fails the Windows gate' 1 \
		authority_mode_gate "$WORK/authority-mode-class-removed.tsv" windows "$WORK/authority-mode-windows.json"
	assert_contains 'authority mode row-removal control reaches the intended refusal' \
		'ledger case skipped for the wrong reason on windows: internal/envauthority :: TestManagedAuthorityBoundary/writable' "$WORK/out.txt"
	assert_contains 'the removed authority mode row leaves the reason unclassified' \
		'classified as UNCLASSIFIED' "$WORK/out.txt"
fi

for goos in linux darwin; do
	# Removing the named Unix pass must fail even though the parent still passes.
	sed '\|"Test":"TestManagedAuthorityBoundary/writable"|d' \
		"$WORK/shipped-$goos.json" >"$WORK/authority-mode-missing-$goos.json"
	assert "the authority mode witness cannot disappear on $goos" 1 \
		authority_mode_gate "$CLASSES" "$goos" "$WORK/authority-mode-missing-$goos.json"
	assert_contains "the missing $goos authority mode witness is named" \
		"required case never ran on $goos: internal/envauthority :: TestManagedAuthorityBoundary/writable" "$WORK/out.txt"
done

echo ''
echo '=== non-git install ledger: only the two Unix PATH-shim rows may skip ==='
hygiene_reason='PATH git shell shim requires Unix; corrupt .git row runs on all platforms'
hygiene_gate() {
	CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" CI_GATE_MODULE="$MODULE_PATH" \
		CI_GATE_GOOS="$1" bash "$GATE" "$2" "$WORK/hygiene-ev"
}
cp "$WORK/shipped-windows.json" "$WORK/hygiene-windows.json"
for hygiene_row in unexpected-exit-2 unexpected-exit-128; do
	evout cmd/curator "TestInstallGitignoreEntryPoint/$hygiene_row" "$hygiene_reason" >>"$WORK/hygiene-windows.json"
	ev skip cmd/curator "TestInstallGitignoreEntryPoint/$hygiene_row" >>"$WORK/hygiene-windows.json"
done
assert 'Windows permits the two declared POSIX git shim skips' 0 hygiene_gate windows "$WORK/hygiene-windows.json"

cp "$WORK/hygiene-windows.json" "$WORK/hygiene-bad.json"
evout cmd/curator 'TestInstallGitignoreEntryPoint/non-git' "$hygiene_reason" >>"$WORK/hygiene-bad.json"
ev skip cmd/curator 'TestInstallGitignoreEntryPoint/non-git' >>"$WORK/hygiene-bad.json"
assert 'Windows cannot skip the positive non-git bytes row' 1 hygiene_gate windows "$WORK/hygiene-bad.json"

cp "$WORK/hygiene-windows.json" "$WORK/hygiene-bad.json"
evout cmd/curator 'TestInstallGitignoreEntryPoint/broken-git' "$hygiene_reason" >>"$WORK/hygiene-bad.json"
ev skip cmd/curator 'TestInstallGitignoreEntryPoint/broken-git' >>"$WORK/hygiene-bad.json"
assert 'Windows cannot skip the real corrupt Git refusal row' 1 hygiene_gate windows "$WORK/hygiene-bad.json"

cp "$WORK/shipped-darwin.json" "$WORK/hygiene-bad.json"
evout cmd/curator 'TestInstallGitignoreEntryPoint/unexpected-exit-128' "$hygiene_reason" >>"$WORK/hygiene-bad.json"
ev skip cmd/curator 'TestInstallGitignoreEntryPoint/unexpected-exit-128' >>"$WORK/hygiene-bad.json"
assert 'Unix cannot skip an unexpected Git exit fixture' 1 hygiene_gate darwin "$WORK/hygiene-bad.json"

echo ''
echo '=== platform-cases.tsv: the packages this pin promoted tolerate no skip ==='
#
# The committed SPEC_PIN publishes every artefact `root-artifacts.tsv` declares
# for these four packages. The previous pin published none of them, so
# `suite-plan.sh` deferred all four and their ledger rows tolerated the
# `root-unset` skip that deferral produced. Against this pin the plan defers
# nothing, so that tolerance can never fire again -- and a tolerance that cannot
# fire is a false ledger row: it states a survivable skip the gate would in fact
# refuse, and it becomes live again, unnoticed, if the pin is ever moved back.
#
# The list is the DELTA this pin move made and not the set of every served
# package. The `root-unset` rows for internal/skillspec, internal/marker,
# internal/moduleroots and internal/scriptpolicy were already unreachable under
# the previous pin, which published their families too; they lost no deferral
# here and are left alone. That bound is stated rather than left to be inferred
# from the absence of a check.
PROMOTED_PACKAGES='internal/config internal/envfragment internal/envmarker internal/interop/environments'
for pkg in $PROMOTED_PACKAGES; do
	rows="$(awk -F'\t' -v p="$pkg" '$1 == p { n++ } END { print n + 0 }' "$SHIPPED")"
	if [ "$rows" -eq 0 ]; then
		bad "$pkg has ledger rows to check" \
			'no row names this package, so the toleration check below would pass vacuously'
		continue
	fi
	tolerating="$(awk -F'\t' -v p="$pkg" '$1 == p && ($4 != "-" || $5 != "-") { printf "%s[skip=%s class=%s] ", $2, $4, $5 }' "$SHIPPED")"
	if [ -n "$tolerating" ]; then
		bad "$pkg tolerates no skip in the shipped ledger ($rows rows)" \
			"the committed pin serves this package, so these rows tolerate a skip that can never legitimately happen: $tolerating"
	else
		ok "$pkg tolerates no skip in the shipped ledger ($rows rows)"
	fi
done

# ...and the removal is behavioural, not cosmetic.
#
# Take the same OTHERWISE-SATISFYING stream the loop above built for each
# runner -- every case the shipped ledger requires there, observed passing --
# and change exactly one event: `TestConformanceContextVersions` skips with the
# unset-root reason, in a lane that DEFERRED its package. That is the one
# combination the old `linux,darwin,windows` / `root-unset` columns made
# survivable, and it is the narrowest weakening of the stream there is.
#
# The exit code alone would not prove this. A stream carrying only the skip
# fails anyway, because every other required case is then missing -- so the
# assertion has to run against a stream that would otherwise pass, and the
# verdict recorded for the skip itself is checked by name.
PROMOTED_CASE=TestConformanceContextVersions
for goos in linux darwin windows; do
	stream="$WORK/promoted-skip-$goos.json"
	excluded=''
	[ "$goos" = linux ] && excluded='internal/godriver'
	awk -F'\t' -v goos="$goos" -v excl="$excluded" -v skipcase="$PROMOTED_CASE" -v mod="$MODULE_PATH" '
		function listed(set, want,   n, i, a) {
			if (set == "-" || set == "") return 0
			n = split(set, a, ",")
			for (i = 1; i <= n; i++) if (a[i] == want) return 1
			return 0
		}
		/^[ \t]*#/ || /^[ \t]*$/ { next }
		{
			if ($2 ~ /\/\*$/) next
			if (!listed($3, goos)) next
			if ($1 == excl && $2 != "TestProbeRejectsAnUncoveredPlatformBeforeTheWorker") next
			if ($2 == skipcase) {
				printf "{\"Action\":\"output\",\"Package\":\"%s/%s\",\"Test\":\"%s\",\"Output\":\"    suite_test.go:1: CURATOR_CONFORMANCE_ROOT is not set\\n\"}\n", mod, $1, $2
				printf "{\"Action\":\"skip\",\"Package\":\"%s/%s\",\"Test\":\"%s\"}\n", mod, $1, $2
				seen = 1
				next
			}
			printf "{\"Action\":\"pass\",\"Package\":\"%s/%s\",\"Test\":\"%s\"}\n", mod, $1, $2
		}
		END { if (!seen) exit 3 }
	' "$SHIPPED" >"$stream"
	if [ $? -ne 0 ]; then
		bad "the shipped ledger still requires $PROMOTED_CASE on $goos" \
			'the case this narrowing is built around is no longer a required row'
		continue
	fi
	evdir="$WORK/promoted-ev-$goos"
	assert "a root-unset skip of $PROMOTED_CASE fails an otherwise-passing $goos stream, even deferred" 1 \
		env CI_GATE_GOOS="$goos" CI_DEFERRED_PKGS=internal/interop/environments \
		    CI_EXCLUDED_PKGS="$excluded" \
		    CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" \
		    CI_GATE_MODULE="$MODULE_PATH" \
		    bash "$GATE" "$stream" "$evdir"
	if [ -f "$evdir/skips-observed.tsv" ]; then
		assert_contains "the $goos verdict is the ledger refusing it, not a class policy" \
			"$PROMOTED_CASE	root-unset	FATAL-not-tolerated" "$evdir/skips-observed.tsv"
	else
		bad "the $goos run recorded its skip verdict" "missing $evdir/skips-observed.tsv"
	fi
done

echo ''
# The native-owner carve-outs apply only to their named Unix fixtures on
# Windows. The same skip is refused on Unix, and another recognised class
# cannot excuse the Windows skip. These are gate controls, not product runs.
for fixture in \
 'TestGlobalNativeOwnershipNarrowingControls/omit-build-permit-barrier|concurrency witness requires the Unix Git/FIFO harness' \
 'TestGlobalNativeOwnershipNarrowingControls/omit-parent-mode-compensation|concurrency witness requires the Unix Git/FIFO harness' \
 'TestGlobalProfileCompensationParentModes|Unix permission bits are the tested metadata' \
 'TestGlobalProfileCompensationLateParentMode|Unix special permission bits are the tested metadata' \
 'TestGlobalProfileCompensationNestedNativeHome|requires unprivileged Unix directory permissions'; do
 native_case="${fixture%%|*}"; native_reason="${fixture#*|}"
 for goos in linux darwin windows; do
  stream="$WORK/native-owner-$goos.json"
  grep -v -F "\"Test\":\"$native_case\"" "$WORK/shipped-$goos.json" >"$stream"
  evout internal/envprofile "$native_case" "$native_reason" >>"$stream"
  ev skip internal/envprofile "$native_case" >>"$stream"
  want=1; [ "$goos" = windows ] && want=0
  excluded=''; [ "$goos" = linux ] && excluded='internal/godriver'
  assert "native ownership $native_case skip has the declared policy on $goos" "$want" \
   env CI_GATE_GOOS="$goos" CI_EXCLUDED_PKGS="$excluded" CI_PLATFORM_CASES="$SHIPPED" \
   CI_SKIP_CLASSES="$CLASSES" CI_GATE_MODULE="$MODULE_PATH" \
   bash "$GATE" "$stream" "$WORK/native-owner-ev-$goos"
  if [ "$goos" = windows ]; then
   assert_contains "Windows records $native_case as the declared platform control" \
    "$(printf '%s\tplatform-control\ttolerated-by-ledger' "$native_case")" \
    "$WORK/native-owner-ev-$goos/skips-observed.tsv"
   sed "s|$native_reason|helper process|" "$stream" >"$WORK/native-owner-wrong.json" || {
    bad "prepare wrong-class control for $native_case" "cannot rewrite skip reason"; continue
   }
   assert "native ownership $native_case rejects a different recognised skip class" 1 \
    env CI_GATE_GOOS=windows CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" \
    CI_GATE_MODULE="$MODULE_PATH" bash "$GATE" "$WORK/native-owner-wrong.json" "$WORK/native-owner-wrong-ev"
   assert_contains "wrong-class control for $native_case fails for its intended reason" \
    'FATAL-wrong-class' "$WORK/native-owner-wrong-ev/skips-observed.tsv"
  fi
 done
done

echo ''
echo '=== suite-plan.sh: the plan comes from the root, not from the lane ==='
PLAN="$HERE/suite-plan.sh"
assert 'suite-plan rejects a nonexistent root'      2 bash "$PLAN" "$WORK/absent" "$WORK/planev"

if command -v go >/dev/null 2>&1 && go list ./... >/dev/null 2>&1; then
	SERVING="$WORK/serving"; PARTIAL="$WORK/partial"
	for r in "$SERVING" "$PARTIAL"; do
		mkdir -p "$r/vectors" "$r/schema-cases" "$r/expected/build-driver" "$r/fixtures"
		printf '{"protocol_version":"1.0.0-rc.5"}\n' >"$r/manifest.json"
	done
	# a root that serves every declared artefact
	while IFS="$(printf '\t')" read -r _pkg artefacts _note; do
		case "$_pkg" in ''|\#*) continue ;; esac
		oldifs="$IFS"; IFS=','
		for a in $artefacts; do mkdir -p "$SERVING/$(dirname "$a")"; : >"$SERVING/$a"; done
		IFS="$oldifs"
	done <"$HERE/root-artifacts.tsv"
	# ...and one that serves none of them
	printf '{"platforms":[{"name":"linux","status":"excluded","until_task":"T"}]}\n' >"$SERVING/vectors/conformance-claim-v3-qualification.json"

	assert 'a fully serving root defers nothing, even under CI_REQUIRE_FULL_ROOT' 0 \
		env CI_GATE_GOOS=darwin CI_REQUIRE_FULL_ROOT=1 bash "$PLAN" "$SERVING" "$WORK/plan-serving"
	assert 'a partial root defers, and that is fatal under CI_REQUIRE_FULL_ROOT' 1 \
		env CI_GATE_GOOS=darwin CI_REQUIRE_FULL_ROOT=1 bash "$PLAN" "$PARTIAL" "$WORK/plan-partial-strict"
	assert 'a partial root defers and is tolerated without it' 0 \
		env CI_GATE_GOOS=darwin bash "$PLAN" "$PARTIAL" "$WORK/plan-partial"

	if [ -f "$WORK/plan-partial/plan-deferred.txt" ]; then
		assert_contains 'the partial root defers internal/marker' 'internal/marker' "$WORK/plan-partial/plan-deferred.txt"
	else
		bad 'the partial plan wrote a deferred list' 'missing plan-deferred.txt'
	fi

	# --- one missing environments family is fatal in the candidate lane -----
	#
	# `internal/interop/environments` exists so that the environments vector
	# families can be DECLARED without deferring the pre-environments cases in
	# `internal/interop`, which the default lane runs against the committed pin.
	# The declaration is only worth something if EACH declared artefact is
	# load-bearing on its own: a root that publishes five of the six and drops
	# one must fail the candidate lane by name, not skip the family quietly.
	#
	# These cases delete exactly one artefact at a time from the otherwise fully
	# serving root -- the narrowest possible weakening of the root -- and require
	# the plan to name the package AND the missing family every time.
	ENVPKG='internal/interop/environments'
	ENV_ARTEFACTS="$(awk -F'\t' -v p="$ENVPKG" '$1 == p { gsub(/,/, " ", $2); print $2; exit }' "$HERE/root-artifacts.tsv")"

	# The row must declare at least every family the package's own cases require.
	# Reading the required set out of the row instead would make this loop
	# self-referential: shrink the row and the loop shrinks with it, and a
	# dropped family would test nothing while still reporting `ok`.
	ENV_REQUIRED="$(sed -n 's/.*requireFamily(t, root, "\([^"]*\)").*/\1/p' \
		"$ROOTDIR/$ENVPKG"/*_test.go 2>/dev/null | sort -u)"
	# The cross-referenced paths -- the trees and the expected file the VECTORS
	# name, which no requireFamily call mentions -- are deliberately NOT listed
	# here. A third hand-kept copy is a third place to forget, and one was
	# already forgotten that way. They are derived from the vectors themselves by
	# TestConformanceEveryPathTheVectorsNameIsDeclared, and the holing loop below
	# proves each of them is load-bearing for the plan whatever the row says.
	if [ -z "$(printf '%s' "$ENV_REQUIRED" | tr -d ' \n')" ]; then
		bad "$ENVPKG requires at least one environments family" 'no requireFamily call found in the package'
	fi
	for required in $ENV_REQUIRED; do
		case " $ENV_ARTEFACTS " in
		*" $required "*) ok "root-artifacts.tsv declares $required for $ENVPKG" ;;
		*) bad "root-artifacts.tsv declares $required for $ENVPKG" \
			"the package reads it, so a root dropping it must DEFER the package; undeclared, the candidate lane stays green" ;;
		esac
	done

	if [ -z "$ENV_ARTEFACTS" ]; then
		bad "$ENVPKG declares its environments artefacts" "no row for $ENVPKG in root-artifacts.tsv"
	else
		for artefact in $ENV_ARTEFACTS; do
			HOLED="$WORK/holed"
			rm -rf "$HOLED"
			cp -R "$SERVING" "$HOLED"
			rm -rf "${HOLED:?}/${artefact:?}"
			evdir="$WORK/plan-holed"
			rm -rf "$evdir"
			assert "a candidate root missing $artefact fails the lane" 1 \
				env CI_GATE_GOOS=darwin CI_REQUIRE_FULL_ROOT=1 bash "$PLAN" "$HOLED" "$evdir"
			if [ -f "$evdir/suite-plan.txt" ]; then
				assert_contains "the failure names $ENVPKG"  "FAIL  $ENVPKG was deferred" "$evdir/suite-plan.txt"
				assert_contains "the failure names $artefact" "missing: $artefact"          "$evdir/suite-plan.txt"
				assert_contains "internal/interop itself is still served for $artefact" \
					"$MODULE_PATH/internal/interop" "$evdir/plan-served.txt"
			else
				bad "the holed plan wrote its report for $artefact" "missing $evdir/suite-plan.txt"
			fi
		done
	fi

	# The pre-environments consumer must never be dragged into the deferral: it
	# is the package whose cases the default lane runs against the pinned root.
	if grep -qx "$MODULE_PATH/internal/interop" "$WORK/plan-partial/plan-deferred.txt"; then
		bad 'internal/interop is never deferred by a partial root' \
			'the pre-environments conformance cases would stop running on the default lane'
	else
		ok 'internal/interop is never deferred by a partial root'
	fi

	# A synthetic legacy table exercises exclusion support independently of
	# today's shipped Linux execution support.
	LEGACY_EXCLUSIONS="$WORK/legacy-exclusions.tsv"
	printf 'internal/godriver\tTestProbeRejectsAnUncoveredPlatformBeforeTheWorker\tlinux\tlegacy fixture\n' >"$LEGACY_EXCLUSIONS"
	assert 'a root excluding linux excludes godriver there' 0 \
		env CI_PLATFORM_EXCLUSIONS="$LEGACY_EXCLUSIONS" CI_GATE_GOOS=linux bash "$PLAN" "$SERVING" "$WORK/plan-linux"
	assert_contains 'godriver is excluded on linux' 'internal/godriver' "$WORK/plan-linux/plan-excluded.txt"
	assert_contains 'the exclusion is asserted by a case' 'TestProbeRejectsAnUncoveredPlatformBeforeTheWorker' "$WORK/plan-linux/plan-assert.txt"

	assert 'the same root does NOT exclude godriver on darwin' 0 \
		env CI_PLATFORM_EXCLUSIONS="$LEGACY_EXCLUSIONS" CI_GATE_GOOS=darwin bash "$PLAN" "$SERVING" "$WORK/plan-darwin"
	if [ -s "$WORK/plan-darwin/plan-excluded.txt" ]; then
		bad 'darwin excludes nothing under a linux-only exclusion' "excluded: $(tr '\n' ' ' <"$WORK/plan-darwin/plan-excluded.txt")"
	else
		ok 'darwin excludes nothing under a linux-only exclusion'
	fi

	# a root that predates the qualification vector falls back to the recorded default
	rm -f "$PARTIAL/vectors/conformance-claim-v3-qualification.json"
	assert 'a pre-vector root still excludes godriver on linux' 0 \
		env CI_PLATFORM_EXCLUSIONS="$LEGACY_EXCLUSIONS" CI_GATE_GOOS=linux bash "$PLAN" "$PARTIAL" "$WORK/plan-prevector"
	assert_contains 'the fallback exclusion is recorded as such' 'default_excluded_on' "$WORK/plan-prevector/suite-plan.txt"

	echo ''
	echo '=== ledger-consistency.sh: a ledger claim is checked against the real builds ==='
	BADLEDGER="$WORK/bad-ledger.tsv"
	printf 'internal/godriver\tTestThisCaseDoesNotExist\tlinux,darwin,windows\t-\t-\tinvented\n' >"$BADLEDGER"
	assert 'a ledger row naming a nonexistent case fails' 1 \
		env CI_PLATFORM_CASES="$BADLEDGER" bash "$HERE/ledger-consistency.sh" "$WORK/lc-bad"
	printf 'internal/nosuchpackage\tTestX\tlinux\t-\t-\tinvented\n' >"$BADLEDGER"
	assert 'a ledger row naming a nonexistent package fails' 1 \
		env CI_PLATFORM_CASES="$BADLEDGER" bash "$HERE/ledger-consistency.sh" "$WORK/lc-badpkg"
	assert 'the shipped ledger is consistent with every build' 0 \
		bash "$HERE/ledger-consistency.sh" "$WORK/lc-shipped"
else
	skip 'suite-plan and ledger-consistency cases' 'no usable `go list` on this runner; these gates need the module graph'
fi

echo ''
echo '=== no-broad-suppression.sh: narrow and named, or not at all ==='
NBS="$HERE/no-broad-suppression.sh"
SRC="$WORK/src"; mkdir -p "$SRC/pkg"
printf 'package pkg\n\nfunc A() {}\n' >"$SRC/pkg/a.go"
CFG_OK="$WORK/ok.yml"
printf 'version: "2"\nlinters:\n  exclusions:\n    rules:\n      - path: _test\\.go\n        linters:\n          - gosec\n' >"$CFG_OK"
assert 'a clean tree passes'                        0 env CI_GOLANGCI_CONFIG="$CFG_OK" CI_GOSEC_ALLOWED='' bash "$NBS" "$SRC"

printf 'package pkg\n\n//nolint\nfunc B() {}\n' >"$SRC/pkg/b.go"
assert 'a bare //nolint is rejected'                1 env CI_GOLANGCI_CONFIG="$CFG_OK" CI_GOSEC_ALLOWED='' bash "$NBS" "$SRC"
printf 'package pkg\n\n//nolint:all\nfunc B() {}\n' >"$SRC/pkg/b.go"
assert 'a //nolint:all is rejected'                 1 env CI_GOLANGCI_CONFIG="$CFG_OK" CI_GOSEC_ALLOWED='' bash "$NBS" "$SRC"
printf 'package pkg\n\n//nolint:gosec // G304: the path is protocol-validated\nfunc B() {}\n' >"$SRC/pkg/b.go"
assert 'a named //nolint with a reason is accepted' 0 env CI_GOLANGCI_CONFIG="$CFG_OK" CI_GOSEC_ALLOWED='' bash "$NBS" "$SRC"
printf 'package pkg\n\n//#nosec\nfunc B() {}\n' >"$SRC/pkg/b.go"
assert 'a bare //#nosec is rejected'                1 env CI_GOLANGCI_CONFIG="$CFG_OK" CI_GOSEC_ALLOWED='' bash "$NBS" "$SRC"
rm -f "$SRC/pkg/b.go"

CFG_PROD="$WORK/prod.yml"
printf 'version: "2"\nlinters:\n  exclusions:\n    rules:\n      - path: internal/install\n        linters:\n          - gosec\n' >"$CFG_PROD"
assert 'a production-path lint exclusion is rejected' 1 env CI_GOLANGCI_CONFIG="$CFG_PROD" CI_GOSEC_ALLOWED='' bash "$NBS" "$SRC"

CFG_OFF="$WORK/off.yml"
printf 'version: "2"\nlinters:\n  default: none\n' >"$CFG_OFF"
assert 'wholesale linter disabling is rejected'     1 env CI_GOLANGCI_CONFIG="$CFG_OFF" CI_GOSEC_ALLOWED='' bash "$NBS" "$SRC"

CFG_SEC="$WORK/sec.yml"
printf 'version: "2"\nlinters:\n  settings:\n    gosec:\n      excludes:\n        - G306\n        - G999\n' >"$CFG_SEC"
assert 'an unrecorded gosec exclusion is rejected'  1 env CI_GOLANGCI_CONFIG="$CFG_SEC" CI_GOSEC_ALLOWED='G306' bash "$NBS" "$SRC"
assert 'a recorded gosec exclusion is accepted'     0 env CI_GOLANGCI_CONFIG="$CFG_SEC" CI_GOSEC_ALLOWED='G306 G999' bash "$NBS" "$SRC"
assert 'the shipped .golangci.yml passes the gate'  0 bash "$NBS"

echo ''
echo '=== toolchain-identity.sh: the toolchain is read back, never assumed ==='
TI="$HERE/toolchain-identity.sh"
STUBROOT="$WORK/goroot"
mkdir -p "$STUBROOT/bin" "$WORK/bin"
make_stub() {
	version="$1"; toolchain="$2"; goenv="$3"
	cat >"$WORK/bin/go" <<STUB
#!/bin/sh
case "\$1" in
  version) echo "go version $version \$(uname -s)/\$(uname -m)" ;;
  env)
    case "\$2" in
      GOROOT) echo '$STUBROOT' ;;
      GOTOOLCHAIN) echo '$toolchain' ;;
      GOENV) echo '$goenv' ;;
      *) echo '' ;;
    esac ;;
  *) exit 0 ;;
esac
STUB
	chmod +x "$WORK/bin/go"
	cp "$WORK/bin/go" "$STUBROOT/bin/go"
	printf '#!/bin/sh\nexit 0\n' >"$WORK/bin/gofmt"; chmod +x "$WORK/bin/gofmt"
	cp "$WORK/bin/gofmt" "$STUBROOT/bin/gofmt"
}
WANT_GO="go$(awk '/^go[ \t]/{print $2; exit}' go.mod)"
make_stub "$WANT_GO" local off
assert 'a healthy toolchain passes'                 0 env PATH="$STUBROOT/bin:$PATH" bash "$TI"
make_stub 'go1.25.1' local off
assert 'a toolchain that is not go.mod'"'"'s version is rejected' 1 env PATH="$STUBROOT/bin:$PATH" bash "$TI"
make_stub "$WANT_GO" auto off
assert 'GOTOOLCHAIN=auto is rejected'               1 env PATH="$STUBROOT/bin:$PATH" bash "$TI"
make_stub "$WANT_GO" local ''
assert 'go 1.25'"'"'s empty GOENV spelling passes'    0 env PATH="$STUBROOT/bin:$PATH" bash "$TI"
make_stub "$WANT_GO" local "$WORK/user.env"
assert 'a per-user go env file is rejected'         1 env PATH="$STUBROOT/bin:$PATH" bash "$TI"

echo ''
echo '=== ci.yml: every test-gate lane pins its per-package timeout ==='

# Every workflow lane must retain the selected deadline. The matrix expression
# covers its Windows value explicitly; fixed-host and race lanes are pinned
# separately. Adding a lane or changing a timeout requires updating these pins.
# Include literal/folded run blocks, whose test command may follow HOME setup.
gate_lane_records() {
	awk '
		/^  [a-z][a-z0-9-]*:[ \t\r]*$/ {
			job = $1
			sub(/:[ \t\r]*$/, "", job)
		}
		/^      - name:/ {
			step = $0
			sub(/^      - name:[ \t]*/, "", step)
			timeout = ""
			in_run = 0
		}
		/^[ \t]*GO_TEST_TIMEOUT:/ {
			timeout = $0
			sub(/^[ \t]*GO_TEST_TIMEOUT:[ \t]*/, "", timeout)
			sub(/[ \t\r]*$/, "", timeout)
		}
		/^        [a-z][a-z0-9-]*:/ { in_run = 0 }
		/^        run:/ { in_run = 1 }
		in_run && /test-gate\.sh/ && (/^        run:/ || /^          /) {
			lane = job
			if (job == "test" && step == "Windows go test + platform-case gate")
				lane = "test-windows"
			printf "%s\t%s\t%s\n", lane, step, timeout
		}
	' "$WORKFLOW"
}

lane_records="$(gate_lane_records)"
lane_count="$(printf '%s\n' "$lane_records" | awk 'NF { count++ } END { print count + 0 }')"
if [ "$lane_count" -eq 5 ]; then
	ok 'the workflow has five explicitly budgeted test-gate lanes'
else
	bad 'the workflow has five explicitly budgeted test-gate lanes' \
		"found $lane_count lanes; records: $(printf '%s ' "$lane_records")"
fi

WINDOWS_MATRIX_TIMEOUT="\${{ runner.os == 'Windows' && '120m' || '60m' }}"
WINDOWS_MATRIX_DRIFT="\${{ runner.os == 'Windows' && '90m' || '60m' }}"

observed_lane_timeout() {
	records="$1"; job="$2"
	printf '%s\n' "$records" | awk -F '\t' -v want="$job" \
		'$1 == want { count++; value = $3 } END { if (count == 1) print value }'
}

lane_timeout_matches() {
	[ "$(observed_lane_timeout "$1" "$2")" = "$3" ]
}

workflow_timeouts_match() {
	records="$1"
	count="$(printf '%s\n' "$records" | awk 'NF { count++ } END { print count + 0 }')"
	[ "$count" -eq 5 ] || return 1
	lane_timeout_matches "$records" test "$WINDOWS_MATRIX_TIMEOUT" &&
		lane_timeout_matches "$records" test-windows '120m' &&
		lane_timeout_matches "$records" test-self-hosted '60m' &&
		lane_timeout_matches "$records" race '60m' &&
		lane_timeout_matches "$records" candidate-conformance "$WINDOWS_MATRIX_TIMEOUT"
}

check_lane_timeout() {
	job="$1"; expected="$2"
	actual="$(observed_lane_timeout "$lane_records" "$job")"
	if [ "$actual" = "$expected" ]; then
		ok "$job timeout is pinned to $expected"
	else
		bad "$job timeout is pinned to $expected" "observed: ${actual:-missing or duplicate lane}"
	fi
}

if workflow_timeouts_match "$lane_records"; then
	ok 'the self-test enforces all five workflow lane timeout pins'
else
	bad 'the self-test enforces all five workflow lane timeout pins' 'one or more lane expressions drifted'
fi
check_lane_timeout test "$WINDOWS_MATRIX_TIMEOUT"
check_lane_timeout test-windows '120m'
check_lane_timeout test-self-hosted '60m'
check_lane_timeout race '60m'
# The candidate matrix pin includes its Windows value as well as Ubuntu/macOS.
check_lane_timeout candidate-conformance "$WINDOWS_MATRIX_TIMEOUT"

mutate_timeout_lane() {
	target_job="$1"; output="$2"; replacement="$3"
	awk -v target="$target_job" -v replacement="$replacement" '
		/^  [a-z][a-z0-9-]*:[ \t\r]*$/ {
			job = $1
			sub(/:[ \t\r]*$/, "", job)
		}
		/^      - name:/ {
			step = $0
			sub(/^      - name:[ \t]*/, "", step)
		}
		/^[ \t]*GO_TEST_TIMEOUT:/ {
			lane = job
			if (job == "test" && step == "Windows go test + platform-case gate")
				lane = "test-windows"
		}
		lane == target && /^[ \t]*GO_TEST_TIMEOUT:/ {
			line = $0
			sub(/GO_TEST_TIMEOUT:.*/, "", line)
			print line "GO_TEST_TIMEOUT: " replacement
			changed++
			next
		}
		{ print }
		END { if (changed != 1) exit 2 }
	' "$WORKFLOW" >"$output"
}

check_timeout_drift_rejected() {
	name="$1"; job="$2"; expected="$3"; replacement="$4"
	mutant="$WORK/timeout-mutant-$job.yml"
	if ! mutate_timeout_lane "$job" "$mutant" "$replacement"; then
		bad "$name" "could not produce a single-lane $job mutant"
		return
	fi
	original_workflow="$WORKFLOW"
	WORKFLOW="$mutant"
	mutant_records="$(gate_lane_records)"
	WORKFLOW="$original_workflow"
	if ! workflow_timeouts_match "$mutant_records" && \
		! lane_timeout_matches "$mutant_records" "$job" "$expected"; then
		ok "$name"
	else
		bad "$name" "the changed $job timeout remained admitted"
	fi
}

check_timeout_drift_rejected 'the self-test rejects Test timeout drift' test "$WINDOWS_MATRIX_TIMEOUT" '30m'
check_timeout_drift_rejected 'the self-test rejects Windows Test budget drift' test-windows '120m' '90m'
check_timeout_drift_rejected 'the self-test rejects self-hosted Test timeout drift' test-self-hosted '60m' '30m'
check_timeout_drift_rejected 'the self-test rejects Race timeout drift' race '60m' '30m'
check_timeout_drift_rejected 'the self-test rejects candidate timeout drift' candidate-conformance "$WINDOWS_MATRIX_TIMEOUT" '30m'
check_timeout_drift_rejected 'the self-test rejects Windows candidate budget drift' \
	candidate-conformance "$WINDOWS_MATRIX_TIMEOUT" "$WINDOWS_MATRIX_DRIFT"

# The Test (rose-air) lane is pinned to the rose-air runner by label: without
# it any organisation self-hosted Apple Silicon runner can take the job.
self_hosted_runs_on() {
	awk '
		/^  [a-z][a-z0-9-]*:[ \t\r]*$/ {
			job = $1
			sub(/:[ \t\r]*$/, "", job)
		}
		job == "test-self-hosted" && /^    runs-on:/ {
			line = $0
			sub(/^    runs-on:[ \t]*/, "", line)
			sub(/[ \t\r]*$/, "", line)
			count++; value = line
		}
		END { if (count == 1) print value }
	' "$1"
}

runs_on_pins_rose_air() {
	printf '%s\n' "$(self_hosted_runs_on "$1")" |
		awk '/^\[/ && /\]$/ { gsub(/[][ \t]/, ""); n = split($0, l, ","); for (i = 1; i <= n; i++) if (l[i] == "rose-air") found = 1 } END { exit !found }'
}

if runs_on_pins_rose_air "$WORKFLOW"; then
	ok 'test-self-hosted runs-on is pinned to the rose-air label'
else
	bad 'test-self-hosted runs-on is pinned to the rose-air label' \
		"observed runs-on: $(self_hosted_runs_on "$WORKFLOW")"
fi
sed 's/^    runs-on: \[self-hosted, macOS, ARM64, rose-air\]/    runs-on: [self-hosted, macOS, ARM64]/' \
	"$WORKFLOW" >"$WORK/runs-on-unpinned.yml"
if cmp -s "$WORKFLOW" "$WORK/runs-on-unpinned.yml"; then
	bad 'the self-test rejects an unpinned self-hosted runs-on' 'could not produce the unpinned mutant'
elif runs_on_pins_rose_air "$WORK/runs-on-unpinned.yml"; then
	bad 'the self-test rejects an unpinned self-hosted runs-on' 'the unpinned runs-on remained admitted'
else
	ok 'the self-test rejects an unpinned self-hosted runs-on'
fi

# Every runs-on that can reach the self-hosted Linux label must keep fork pull
# requests on the hosted image: the guard compares the pull request head
# repository with this repository. Match it in the Linux-specific clause, since
# a combined Linux/macOS runs-on line has a separate macOS fork guard.
linux_self_hosted_guarded() {
	awk -v linux_guard="vars.LINUX_SELF_HOSTED == 'true' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)" '
		/^    runs-on:/ && /relux-linux/ {
			total++
			if (index($0, linux_guard) > 0) guarded++
		}
		END { exit !(total > 0 && total == guarded) }
	' "$1"
}

if linux_self_hosted_guarded "$WORKFLOW"; then
	ok 'every self-hosted Linux runs-on keeps fork pull requests on hosted runners'
else
	bad 'every self-hosted Linux runs-on keeps fork pull requests on hosted runners' \
		"observed: $(grep -c 'relux-linux' "$WORKFLOW") runs-on lines name relux-linux"
fi
perl -0pe 's/(vars\.LINUX_SELF_HOSTED == \x27true\x27) && \(github\.event_name != \x27pull_request\x27 \|\| github\.event\.pull_request\.head\.repo\.full_name == github\.repository\)/$1/' \
	"$WORKFLOW" >"$WORK/linux-unguarded.yml"
if cmp -s "$WORKFLOW" "$WORK/linux-unguarded.yml"; then
	bad 'the self-test rejects a self-hosted Linux runs-on without the fork guard' 'could not produce the unguarded mutant'
elif linux_self_hosted_guarded "$WORK/linux-unguarded.yml"; then
	bad 'the self-test rejects a self-hosted Linux runs-on without the fork guard' 'the unguarded runs-on remained admitted'
else
	ok 'the self-test rejects a self-hosted Linux runs-on without the fork guard'
fi

GATE_DEFAULT_TIMEOUT="$(awk -F ':-' '/^GO_TEST_TIMEOUT=/{value=$2; sub(/}.*/, "", value); print value; exit}' "$HERE/test-gate.sh")"
if [ "$GATE_DEFAULT_TIMEOUT" = '60m' ]; then
	ok 'test-gate.sh defaults to the 60m per-package budget'
else
	bad 'test-gate.sh defaults to the 60m per-package budget' "observed: ${GATE_DEFAULT_TIMEOUT:-missing}"
fi
MAKEFILE_DEFAULT_TIMEOUT="$(awk '/^GO_TEST_TIMEOUT[ \t]*\?=/{print $3; exit}' Makefile)"
if [ "$MAKEFILE_DEFAULT_TIMEOUT" = '60m' ]; then
	ok 'Makefile CI gate targets default to the 60m per-package budget'
else
	bad 'Makefile CI gate targets default to the 60m per-package budget' "observed: ${MAKEFILE_DEFAULT_TIMEOUT:-missing}"
fi

echo ''
echo '=== test-gate.sh: a synthetic hanging package still fails at its deadline ==='
if command -v go >/dev/null 2>&1; then
	SYNTHETIC_MODULE="$MODULE_PATH"
	SYNTHETIC_PACKAGE="$MODULE_PATH/internal/gatefixture"
	SYNTHETIC_FIXTURE="$WORK/gate-timeout-fixture"
	SYNTHETIC_ROOT="$WORK/gate-timeout-root"
	SYNTHETIC_GO="$WORK/gate-timeout-go"
	SYNTHETIC_CAPTURE="$WORK/gate-timeout-captured-budget.txt"
	SYNTHETIC_EVIDENCE="$WORK/gate-timeout-evidence"
	# The workflow-level self-test jobs do not install the repository toolchain,
	# and GOTOOLCHAIN=local intentionally forbids downloading it. Give this
	# standalone fixture the running launcher version so a lagging hosted image
	# still reaches the real test timeout instead of refusing its go.mod.
	REAL_GO="$(command -v go)"
	MODULE_GO_VERSION="$("$REAL_GO" env GOVERSION)"
	MODULE_GO_VERSION="${MODULE_GO_VERSION#go}"
	mkdir -p "$SYNTHETIC_FIXTURE" "$SYNTHETIC_ROOT"
	printf 'module %s\n\ngo %s\n' "$SYNTHETIC_PACKAGE" "$MODULE_GO_VERSION" >"$SYNTHETIC_FIXTURE/go.mod"
	cat >"$SYNTHETIC_FIXTURE/hang_test.go" <<'GO'
package gatefixture

import "testing"

func TestSyntheticHang(t *testing.T) {
	select {}
}
GO
	printf '{"synthetic":"timeout-test"}\n' >"$SYNTHETIC_ROOT/manifest.json"
	printf 'internal/gatefixture\tTestSyntheticHang\tlinux\t-\t-\tgate timeout negative case\n' >"$WORK/gate-timeout-ledger.tsv"
	cat >"$SYNTHETIC_GO" <<'GO'
#!/usr/bin/env bash
set -u
case "${1:-}" in
list)
	printf '%s\n' "${SYNTHETIC_PACKAGE:?}"
	;;
test)
	timeout=''
	while [ "$#" -gt 0 ]; do
		if [ "$1" = '-timeout' ]; then
			[ "$#" -ge 2 ] || exit 2
			timeout="$2"
			shift 2
			continue
		fi
		shift
	done
	[ -n "$timeout" ] || { echo 'synthetic go: missing -timeout' >&2; exit 2; }
	printf '%s\n' "$timeout" >"${SYNTHETIC_CAPTURE:?}"
	printf 'GIT_CONFIG_GLOBAL=%s\nGIT_CONFIG_NOSYSTEM=%s\n' "${GIT_CONFIG_GLOBAL-<unset>}" \
		"${GIT_CONFIG_NOSYSTEM-<unset>}" >"${SYNTHETIC_CAPTURE:?}.gitenv"
	cd "${SYNTHETIC_FIXTURE:?}" || exit 2
	exec "${REAL_GO:?}" test -json -count=1 -timeout "$timeout" .
	;;
*)
	exec "${REAL_GO:?}" "$@"
	;;
esac
GO
	chmod +x "$SYNTHETIC_GO"

	# The ambient git config is hostile and reached the way a runner's copied
	# ~/.gitconfig is: through the default global lookup, with neither variable
	# set. Only the gate's own export can put them into go test's environment.
	HOSTILE_XDG="$WORK/hostile-xdg"
	HOSTILE_GITCONFIG="$HOSTILE_XDG/git/config"
	mkdir -p "$HOSTILE_XDG/git"
	printf '[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n' >"$HOSTILE_GITCONFIG"
	HANG_STARTED="$SECONDS"
	env -u GIT_CONFIG_GLOBAL -u GIT_CONFIG_NOSYSTEM \
		XDG_CONFIG_HOME="$HOSTILE_XDG" \
		GO="$SYNTHETIC_GO" REAL_GO="$REAL_GO" \
		SYNTHETIC_MODULE="$SYNTHETIC_MODULE" SYNTHETIC_PACKAGE="$SYNTHETIC_PACKAGE" \
		SYNTHETIC_FIXTURE="$SYNTHETIC_FIXTURE" \
		SYNTHETIC_CAPTURE="$SYNTHETIC_CAPTURE" GO_TEST_TIMEOUT=2s \
		CURATOR_CONFORMANCE_ROOT="$SYNTHETIC_ROOT" CI_GATE_GOOS=linux \
		CI_GATE_MODULE="$MODULE_PATH" CI_PLATFORM_CASES="$WORK/gate-timeout-ledger.tsv" \
		CI_SKIP_CLASSES="$HERE/skip-classes.tsv" \
		bash "$HERE/test-gate.sh" "$SYNTHETIC_EVIDENCE" >"$WORK/gate-timeout.out" 2>&1
	HANG_RC=$?
	HANG_ELAPSED=$((SECONDS - HANG_STARTED))
	if [ "$HANG_RC" -eq 1 ]; then
		PASS=$((PASS + 1)); printf 'ok    synthetic package hang fails test-gate (exit=%s)\n' "$HANG_RC"
	else
		bad 'synthetic package hang fails test-gate (exit=1)' "real exit=$HANG_RC"
	fi
	if [ -f "$SYNTHETIC_CAPTURE" ] && [ "$(cat "$SYNTHETIC_CAPTURE")" = '2s' ]; then
		ok 'test-gate forwards the configured 2s package deadline to go test'
	else
		bad 'test-gate forwards the configured 2s package deadline to go test' 'captured timeout missing or changed'
	fi
	GITENV_CAPTURE="$SYNTHETIC_CAPTURE.gitenv"
	captured_global="$(sed -n 's/^GIT_CONFIG_GLOBAL=//p' "$GITENV_CAPTURE" 2>/dev/null)"
	if [ "$(sed -n 's/^GIT_CONFIG_NOSYSTEM=//p' "$GITENV_CAPTURE" 2>/dev/null)" = '1' ]; then
		ok 'test-gate exports GIT_CONFIG_NOSYSTEM=1 to go test'
	else
		bad 'test-gate exports GIT_CONFIG_NOSYSTEM=1 to go test' \
			"observed: $(cat "$GITENV_CAPTURE" 2>/dev/null || echo 'no capture')"
	fi
	if [ -n "$captured_global" ] && [ "$captured_global" != "$HOSTILE_GITCONFIG" ] && \
		[ -f "$captured_global" ] && [ ! -s "$captured_global" ]; then
		ok 'test-gate exports an empty gate-owned GIT_CONFIG_GLOBAL over a hostile ambient config'
	else
		bad 'test-gate exports an empty gate-owned GIT_CONFIG_GLOBAL over a hostile ambient config' \
			"observed: ${captured_global:-missing}"
	fi
	if grep -qF "test-gate: GIT_CONFIG_GLOBAL=$captured_global GIT_CONFIG_NOSYSTEM=1" "$WORK/gate-timeout.out"; then
		ok 'test-gate logs the isolated git config it exports'
	else
		bad 'test-gate logs the isolated git config it exports' 'log line missing'
	fi
	if [ -f "$SYNTHETIC_EVIDENCE/go-test.json" ] && \
		grep -qF 'panic: test timed out after 2s' "$SYNTHETIC_EVIDENCE/go-test.json"; then
		ok 'the synthetic Go test fails because its package deadline expires'
	else
		observed="$(awk 'NR <= 8 { print substr($0, 1, 180) }' \
			"$SYNTHETIC_EVIDENCE/go-test.json" 2>/dev/null)"
		gate_output="$(awk 'NR <= 8 { print substr($0, 1, 180) }' "$WORK/gate-timeout.out" 2>/dev/null)"
		bad 'the synthetic Go test fails because its package deadline expires' \
			"timed-out test output not found; Go stream: ${observed:-missing}; test-gate: ${gate_output:-missing}"
	fi
	ok "synthetic gate failure elapsed ${HANG_ELAPSED}s including compilation"
else
	skip 'synthetic package timeout negative case' 'no usable Go launcher on this runner'
fi

echo ''
echo '=== pnpm-pin-guard.sh: the workflow copy of the pin cannot drift ==='
PPG="$HERE/pnpm-pin-guard.sh"
WF_PIN="$(awk '/^[ \t]*PNPM_PIN:[ \t]*/{gsub(/"/, "", $2); print $2; exit}' "$WORKFLOW")"
if [ -z "$WF_PIN" ]; then
	bad 'the workflow declares a PNPM_PIN' 'no PNPM_PIN: line in .github/workflows/ci.yml'
	WF_PIN='0.0.0-drift-probe'
fi
assert 'the workflow PNPM_PIN agrees with SupportedPNPMVersion' 0 env PNPM_PIN="$WF_PIN" bash "$PPG"
assert 'a drifted workflow pin is rejected' 1 env PNPM_PIN='9.9.9-drift-probe' bash "$PPG"
assert 'an unset pin fails closed' 1 env -u PNPM_PIN bash "$PPG"
assert 'an unreadable Go source fails closed' 1 env PNPM_PIN="$WF_PIN" CI_PNPM_GO_SOURCE="$WORK/absent.go" bash "$PPG"
printf 'package pnpmsource\n\nconst SomethingElse = "1.0.0"\n' >"$WORK/no-const.go"
assert 'a Go source with no declaration fails closed' 1 env PNPM_PIN="$WF_PIN" CI_PNPM_GO_SOURCE="$WORK/no-const.go" bash "$PPG"

echo ''
echo '=== ci.yml: every suite lane verifies and installs the pinned pnpm first ==='

# A lane that runs test-gate.sh runs the TestRealPinnedPNPM* cases, so it
# must verify the workflow pin against the Go constant, then install
# exactly that release with npm into a lane-local prefix, then prepend
# that prefix to PATH -- guard, then install, then PATH, in that order,
# before any test runs. A lane that drops the guard can drift; a lane that
# drops the install silently reverts to skipping the real-pnpm cases
# (hosted: pnpm absent) or to resolving an ambient shim (self-hosted:
# macbook-iv run 35072267145); a lane that installs without prepending
# leaves the ambient shim first. These cases read the wiring back, so a
# refactor cannot drop a step without this self-test noticing.
#
# Emits one "<job> <guard?> <install?> <path?> <ordered?>" record per
# test-gate.sh lane.
pnpm_lane_records() {
	awk '
		/^  [a-z][a-z0-9-]*:[ \t\r]*$/ { job = $1; sub(/:[ \t\r]*$/, "", job); next }
		/^[ \t]*run:.*test-gate\.sh/      { gate[job] = 1; next }
		/^[ \t]*run:.*pnpm-pin-guard\.sh/ { guard[job] = 1; guardline[job] = NR; next }
		/npm install -g --prefix .*pnpm-prefix/ { install[job] = 1; installline[job] = NR; next }
		/pnpm-prefix.*GITHUB_PATH/        { path[job] = 1; pathline[job] = NR; next }
		END {
			for (j in gate) {
				ordered = (guard[j] && install[j] && path[j] && \
				           guardline[j] < installline[j] && installline[j] < pathline[j]) ? 1 : 0
				printf "%s %d %d %d %d\n", j, (guard[j] ? 1 : 0), (install[j] ? 1 : 0), \
					(path[j] ? 1 : 0), ordered
			}
		}
	' "$WORKFLOW"
}

lane_records="$(pnpm_lane_records)"
if [ -z "$lane_records" ]; then
	bad 'the workflow still runs test-gate.sh' 'no test-gate.sh step found in .github/workflows/ci.yml'
else
	unprovisioned=''
	while read -r job has_guard has_install has_path ordered; do
		[ -n "$job" ] || continue
		if [ "$has_guard" != '1' ] || [ "$has_install" != '1' ] || \
		   [ "$has_path" != '1' ] || [ "$ordered" != '1' ]; then
			unprovisioned="$unprovisioned $job(guard=$has_guard,install=$has_install,path=$has_path,ordered=$ordered)"
		fi
	done <<-RECORDS
	$lane_records
	RECORDS
	if [ -z "$unprovisioned" ]; then
		ok 'every test-gate.sh lane verifies the pin, then installs it via npm first on PATH'
	else
		bad 'every test-gate.sh lane verifies the pin, then installs it via npm first on PATH' \
			"lanes missing the guard, the install, or the order:$unprovisioned"
	fi
fi

# The pin lives in exactly one place. A lane that hardcodes pnpm@<release>
# instead of reading ${{ env.PNPM_PIN }} reinstalls the drift the guard
# exists to prevent.
if grep -nE 'pnpm@[0-9]' "$WORKFLOW" >"$WORK/out.txt"; then
	bad 'no lane hardcodes a pnpm release' "$(tr '\n' ' ' <"$WORK/out.txt" | cut -c1-200)"
else
	ok 'no lane hardcodes a pnpm release; every install reads PNPM_PIN'
fi

echo ''
echo '=== platform-cases.tsv: the real-pnpm cases are required on windows with no deferral ==='
#
# BUG-260916-2f3xbf declared pnpm's Windows junction spelling of the
# writable-store registry and the materialized links, so the two install cases
# that gate run 35098955988 deferred are required on windows-latest exactly as
# on unix. These cases read the shipped files back, so a resurrected skip, a
# narrowed column, or a reworded row fails here instead of silently changing
# what windows-latest proves.
PNPM_GO='internal/pnpmsource/conformance_test.go'
PNPM_CASES='TestRealPinnedPNPMLockSupersetSnapshotDependencies TestRealPinnedPNPMPrivateStoreAndOfflineMaterialization'

if grep -q 'BUG-260916-2f3xbf\|skipOnWindowsForStoreRegistryGap' "$PNPM_GO"; then
	bad 'the Go suite carries no Windows pnpm deferral' "deferral text survives in $PNPM_GO"
else
	ok 'the Go suite carries no Windows pnpm deferral'
fi

if grep -v '^[ \t]*#' "$CLASSES" | grep -q 'BUG-260916-2f3xbf'; then
	bad 'the class table carries no bug-naming deferral row' "deferral row survives in $CLASSES"
else
	ok 'the class table carries no bug-naming deferral row'
fi

for pcase in $PNPM_CASES; do
	row="$(awk -F'\t' -v c="$pcase" '$1 == "internal/pnpmsource" && $2 == c {print $3"|"$4"|"$5}' "$SHIPPED")"
	if [ "$row" = 'linux,darwin,windows|-|-' ]; then
		ok "the ledger requires $pcase on every runner and tolerates no skip"
	else
		bad "the ledger requires $pcase on every runner and tolerates no skip" "row: ${row:-<missing>}"
	fi
done

# Behavioural: the shipped streams the satisfiability loop above built are the
# otherwise-passing runs; narrow exactly the two install cases inside them.
# The gate counts a pass as satisfied, so the pass events are removed first
# and the verdicts below rest on the skip alone.
if [ -f "$WORK/shipped-windows.json" ] && [ -f "$WORK/shipped-linux.json" ]; then
	win_stream="$WORK/pnpm-windows-skip.json"
	grep -v -e TestRealPinnedPNPMLockSupersetSnapshotDependencies -e TestRealPinnedPNPMPrivateStoreAndOfflineMaterialization \
		"$WORK/shipped-windows.json" >"$win_stream"
	for pcase in $PNPM_CASES; do
		evout internal/pnpmsource "$pcase" 'pinned pnpm executable unavailable' >>"$win_stream"
		ev skip internal/pnpmsource "$pcase" >>"$win_stream"
	done
	assert 'a pnpm-absent skip of an install case fails on windows' 1 \
		env CI_GATE_GOOS=windows CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" \
		    CI_GATE_MODULE="$MODULE_PATH" bash "$GATE" "$win_stream" "$WORK/pnpm-ev-win"
	if [ -f "$WORK/pnpm-ev-win/skips-observed.tsv" ]; then
		for pcase in $PNPM_CASES; do
			assert_contains "windows records $pcase as ledger-refused, not tolerated" \
				"$(printf '%s\thost-capability\tFATAL-not-tolerated' "$pcase")" "$WORK/pnpm-ev-win/skips-observed.tsv"
		done
	else
		bad 'the windows run recorded its skip verdicts' 'missing $WORK/pnpm-ev-win/skips-observed.tsv'
	fi

	lin_stream="$WORK/pnpm-linux-skip.json"
	grep -v -e TestRealPinnedPNPMLockSupersetSnapshotDependencies -e TestRealPinnedPNPMPrivateStoreAndOfflineMaterialization \
		"$WORK/shipped-linux.json" >"$lin_stream"
	for pcase in $PNPM_CASES; do
		evout internal/pnpmsource "$pcase" 'pinned pnpm executable unavailable' >>"$lin_stream"
		ev skip internal/pnpmsource "$pcase" >>"$lin_stream"
	done
	assert 'the same skip fails on linux too' 1 \
		env CI_GATE_GOOS=linux CI_EXCLUDED_PKGS=internal/godriver \
		    CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" \
		    CI_GATE_MODULE="$MODULE_PATH" bash "$GATE" "$lin_stream" "$WORK/pnpm-ev-lin"
else
	bad 'the pnpm behavioural cases have shipped streams to narrow' 'missing $WORK/shipped-windows.json or $WORK/shipped-linux.json'
fi

echo ''
echo '=== rust-pin-guard.sh: the committed toolchain file cannot drift ==='
RPG="$HERE/rust-pin-guard.sh"
printf '[toolchain]\nchannel = "1.91.0"\nprofile = "minimal"\n' >"$WORK/rust-matching.toml"
assert 'a matching rust-toolchain.toml agrees with SupportedRustToolchainVersion' 0 env CI_RUST_TOOLCHAIN_FILE="$WORK/rust-matching.toml" bash "$RPG"
printf '[toolchain]\nchannel = "1.92.0"\nprofile = "minimal"\n' >"$WORK/rust-bumped.toml"
assert 'a bumped toolchain file is rejected' 1 env CI_RUST_TOOLCHAIN_FILE="$WORK/rust-bumped.toml" bash "$RPG"
printf 'package rustsource\n\nconst SupportedRustToolchainVersion = "1.92.0"\n' >"$WORK/rust-const-bumped.go"
assert 'a changed supported value is rejected' 1 env CI_RUST_GO_SOURCE="$WORK/rust-const-bumped.go" bash "$RPG"
assert 'a missing toolchain file fails closed' 1 env CI_RUST_TOOLCHAIN_FILE="$WORK/absent.toml" bash "$RPG"
printf '[toolchain]\nprofile = "minimal"\n' >"$WORK/rust-no-channel.toml"
assert 'a toolchain file with no channel fails closed' 1 env CI_RUST_TOOLCHAIN_FILE="$WORK/rust-no-channel.toml" bash "$RPG"
printf '[toolchain]\nchannel = "stable"\nprofile = "minimal"\n' >"$WORK/rust-stable.toml"
assert 'a floating channel is rejected' 1 env CI_RUST_TOOLCHAIN_FILE="$WORK/rust-stable.toml" bash "$RPG"
printf '[toolchain]\nchannel = "1.91.0"\nprofile = "default"\n' >"$WORK/rust-default-profile.toml"
assert 'a non-minimal profile is rejected' 1 env CI_RUST_TOOLCHAIN_FILE="$WORK/rust-default-profile.toml" bash "$RPG"
assert 'an unreadable Go source fails closed' 1 env CI_RUST_GO_SOURCE="$WORK/absent.go" bash "$RPG"
printf 'package rustsource\n\nconst SomethingElse = "1.0.0"\n' >"$WORK/rust-no-const.go"
assert 'a Go source with no declaration fails closed' 1 env CI_RUST_GO_SOURCE="$WORK/rust-no-const.go" bash "$RPG"

echo ''
echo '=== install-rust-toolchain.sh: rustup installs the filed channel, shims lead PATH ==='
IRS="$HERE/install-rust-toolchain.sh"
BASH_ABS="$(command -v bash)"

# A fake rustup records its install invocation; fake shims satisfy the
# post-install PATH check. Nothing here touches the network.
FAKEBIN="$WORK/fake-rust-bin"
mkdir -p "$FAKEBIN"
cat >"$FAKEBIN/rustup" <<'EOF'
#!/usr/bin/env bash
echo "rustup $*" >>"$FAKE_RUSTUP_LOG"
if [ "$1" = "show" ]; then
	echo "1.92.0-test (overridden by fake rust-toolchain.toml)"
elif [ "$1" = "which" ]; then
	if [ -n "${FAKE_PINNED_RUSTC:-}" ]; then
		echo "$FAKE_PINNED_RUSTC"
	else
		echo "rustup which fallback is unavailable in this fixture" >&2
		exit 1
	fi
fi
EOF
chmod +x "$FAKEBIN/rustup"
printf '#!/usr/bin/env bash\necho "rustc fake: $0"\n' >"$FAKEBIN/rustc"
printf '#!/usr/bin/env bash\necho "cargo fake: $0"\n' >"$FAKEBIN/cargo"
chmod +x "$FAKEBIN/rustc" "$FAKEBIN/cargo"

printf '[toolchain]\nchannel = "1.92.0"\nprofile = "minimal"\n' >"$WORK/rust-install-channel.toml"
: >"$WORK/rustup-log.txt"; : >"$WORK/github-path.txt"
assert 'the installer installs exactly the filed channel' 0 \
	env PATH="$FAKEBIN:$PATH" FAKE_RUSTUP_LOG="$WORK/rustup-log.txt" GITHUB_PATH="$WORK/github-path.txt" \
	    CARGO_HOME="$WORK/fake-cargo" CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" bash "$IRS"
assert_contains 'the install invocation names the filed channel' 'toolchain install 1.92.0 --profile minimal' "$WORK/rustup-log.txt"
assert_contains 'the shim directory is prepended for the rest of the lane' "$WORK/fake-cargo/bin" "$WORK/github-path.txt"

# A PATH with no rustup anywhere on it: the hosted images ship rustup, so
# the negative case must hide the real one rather than assume its absence.
# Entries are filtered, never replaced wholesale: a bare single-directory
# PATH breaks tool startup on Git Bash for Windows (awk died with exit 127
# loading its DLLs), failing the row for the wrong reason. Every entry stays
# except ones shipping a rustup executable, so the installer still parses
# the channel file and then fails exactly on the missing rustup.
NORUSTPATH=""
OLDIFS="$IFS"; IFS=':'
# shellcheck disable=SC2086
for _entry in $PATH; do
	[ -n "$_entry" ] || _entry='.'
	if [ -x "$_entry/rustup" ] || [ -x "$_entry/rustup.exe" ]; then
		continue
	fi
	if [ -z "$NORUSTPATH" ]; then
		NORUSTPATH="$_entry"
	else
		NORUSTPATH="$NORUSTPATH:$_entry"
	fi
done
IFS="$OLDIFS"

# For the Homebrew-keg fixture, also remove any preinstalled rustc/cargo
# directories so only its explicit keg proxies can satisfy the PATH checks.
NO_RUST_TOOLS_PATH=""
OLDIFS="$IFS"; IFS=':'
# shellcheck disable=SC2086
for _entry in $PATH; do
	[ -n "$_entry" ] || _entry='.'
	if [ -x "$_entry/rustup" ] || [ -x "$_entry/rustup.exe" ] || \
	   [ -x "$_entry/rustc" ] || [ -x "$_entry/rustc.exe" ] || \
	   [ -x "$_entry/cargo" ] || [ -x "$_entry/cargo.exe" ]; then
		continue
	fi
	if [ -z "$NO_RUST_TOOLS_PATH" ]; then
		NO_RUST_TOOLS_PATH="$_entry"
	else
		NO_RUST_TOOLS_PATH="$NO_RUST_TOOLS_PATH:$_entry"
	fi
done
IFS="$OLDIFS"

# rustup present ONLY under CARGO_HOME/bin: the self-hosted runner service
# starts from launchd with a minimal PATH and the lane shell reads no
# profiles, so a per-user rustup (~/.cargo/bin, --no-modify-path) is
# invisible until the installer prepends it. RUSTUP_HOME points elsewhere
# on purpose: resolution must not depend on it.
CARGOBIN="$WORK/fake-cargo-only/bin"
mkdir -p "$CARGOBIN" "$WORK/empty-rustup-home"
cp "$FAKEBIN/rustup" "$FAKEBIN/rustc" "$FAKEBIN/cargo" "$CARGOBIN/"
: >"$WORK/rustup-log-cargo.txt"; : >"$WORK/github-path-cargo.txt"
assert 'the installer finds rustup under CARGO_HOME/bin without PATH help' 0 \
	env PATH="$NORUSTPATH" FAKE_RUSTUP_LOG="$WORK/rustup-log-cargo.txt" GITHUB_PATH="$WORK/github-path-cargo.txt" \
	    CARGO_HOME="$WORK/fake-cargo-only" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
assert_contains 'the CARGO_HOME-only install names the filed channel' 'toolchain install 1.92.0 --profile minimal' "$WORK/rustup-log-cargo.txt"
assert_contains 'the CARGO_HOME bin dir is recorded for the rest of the lane' "$WORK/fake-cargo-only/bin" "$WORK/github-path-cargo.txt"
assert_contains 'the CARGO_HOME-only success still names its rustup' 'rust-pin: using rustup at' "$WORK/out.txt"
if [ "$(cat "$WORK/github-path-cargo.txt")" = "$WORK/fake-cargo-only/bin" ]; then
	ok 'the CARGO_HOME-only GITHUB_PATH write is exactly the shim dir'
else
	bad 'the CARGO_HOME-only GITHUB_PATH write is exactly the shim dir' \
		"got: $(tr '\n' ' ' <"$WORK/github-path-cargo.txt" | cut -c1-200)"
fi
if grep -q 'runner diagnostics:' "$WORK/out.txt"; then
	bad 'the CARGO_HOME-only success prints no diagnostics block' "$(tr '\n' ' ' <"$WORK/out.txt" | cut -c1-200)"
else
	ok 'the CARGO_HOME-only success prints no diagnostics block'
fi

# Row (b), TASK-260929-2wgjam: rustup in CARGO_HOME/bin with a go elsewhere
# on PATH -- unchanged behaviour, and go still resolves to the original.
GOONLYBIN="$WORK/fake-go-only/bin"
mkdir -p "$GOONLYBIN"
printf '#!/usr/bin/env bash\necho "go fake: $0"\n' >"$GOONLYBIN/go"
chmod +x "$GOONLYBIN/go"
: >"$WORK/github-path-cargo-b.txt"
assert 'row (b): rustup in CARGO_HOME/bin installs with go on PATH' 0 \
	env PATH="$GOONLYBIN:$NORUSTPATH" FAKE_RUSTUP_LOG="$WORK/rustup-log-cargo-b.txt" GITHUB_PATH="$WORK/github-path-cargo-b.txt" \
	    CARGO_HOME="$WORK/fake-cargo-only" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
if [ "$(cat "$WORK/github-path-cargo-b.txt")" = "$WORK/fake-cargo-only/bin" ]; then
	ok 'row (b): the GITHUB_PATH write is exactly CARGO_HOME/bin'
else
	bad 'row (b): the GITHUB_PATH write is exactly CARGO_HOME/bin' "got: $(tr '\n' ' ' <"$WORK/github-path-cargo-b.txt" | cut -c1-200)"
fi

# Row (c): a directory the script would add (CARGO_HOME/bin) holds a
# different go -> the script refuses, naming the shadowing directory, and
# records nothing on GITHUB_PATH.
SHADOWCARGO="$WORK/fake-cargo-shadow"
mkdir -p "$SHADOWCARGO/bin"
cp "$FAKEBIN/rustup" "$FAKEBIN/rustc" "$FAKEBIN/cargo" "$SHADOWCARGO/bin/"
printf '#!/usr/bin/env bash\necho "shadowing go: $0"\n' >"$SHADOWCARGO/bin/go"
chmod +x "$SHADOWCARGO/bin/go"
: >"$WORK/github-path-shadow.txt"
assert 'row (c): a Rust directory holding a different go is refused' 1 \
	env PATH="$GOONLYBIN:$NORUSTPATH" FAKE_RUSTUP_LOG="$WORK/rustup-log-shadow.txt" GITHUB_PATH="$WORK/github-path-shadow.txt" \
	    CARGO_HOME="$SHADOWCARGO" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
assert_contains 'row (c): the refusal names the shadowing directory' "rust-pin: refusing to add $SHADOWCARGO/bin to PATH: it would shadow go" "$WORK/out.txt"
if [ -s "$WORK/github-path-shadow.txt" ]; then
	bad 'row (c): the refusal records nothing on GITHUB_PATH' "got: $(tr '\n' ' ' <"$WORK/github-path-shadow.txt" | cut -c1-200)"
else
	ok 'row (c): the refusal records nothing on GITHUB_PATH'
fi

# Simulate the Homebrew rustup formula: `rustup` is linked into the prefix's
# bin directory, but its rustc/cargo proxies exist only beside the real
# executable in the versioned keg. Git Bash on Windows does not guarantee
# real symlink support, and Homebrew's layout is POSIX-only.
case "$(uname -s)" in
	MINGW*|MSYS*|CYGWIN*)
		skip 'Homebrew rustup keg fixture and mutant' 'Homebrew layout is POSIX-only; Windows Git Bash does not guarantee real symlinks'
		;;
	*)
BREWBIN="$WORK/fake-brew/bin"
BREWKEGBIN="$WORK/fake-brew/Cellar/rustup/1.28.2/bin"
BREWCARGO="$WORK/fake-cargo-brew/bin"
mkdir -p "$BREWBIN" "$BREWKEGBIN" "$BREWCARGO"
cp "$FAKEBIN/rustup" "$BREWKEGBIN/rustup"
cp "$FAKEBIN/rustc" "$FAKEBIN/cargo" "$BREWKEGBIN/"
ln -s ../Cellar/rustup/1.28.2/bin/rustup "$BREWBIN/rustup"
BREWKEG_REALBIN="$(cd -P "$BREWKEGBIN" && pwd)"
: >"$WORK/rustup-log-brew.txt"; : >"$WORK/github-path-brew.txt"
assert 'the Homebrew fixture links rustup from bin into its versioned keg' 0 \
	bash -c 'test -L "$1/rustup" && test "$(readlink "$1/rustup")" = ../Cellar/rustup/1.28.2/bin/rustup' _ "$BREWBIN"
assert 'the Homebrew fixture keeps compiler proxies only in the keg' 0 \
	bash -c 'test -x "$1/rustc" && test -x "$1/cargo" && test ! -e "$2/rustc" && test ! -e "$2/cargo" && test ! -e "$3/rustc" && test ! -e "$3/cargo"' _ "$BREWKEGBIN" "$BREWBIN" "$BREWCARGO"
assert 'the installer finds rustc and cargo from a Homebrew rustup keg' 0 \
	env PATH="$NO_RUST_TOOLS_PATH" FAKE_RUSTUP_LOG="$WORK/rustup-log-brew.txt" GITHUB_PATH="$WORK/github-path-brew.txt" \
	    CARGO_HOME="$WORK/fake-cargo-brew" HOMEBREW_PREFIX="$WORK/fake-brew" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
assert_contains 'the Homebrew-prefix install names the filed channel' 'toolchain install 1.92.0 --profile minimal' "$WORK/rustup-log-brew.txt"
assert_contains 'the rustc invocation resolves to the keg proxy' "rustc fake: $BREWKEG_REALBIN/rustc" "$WORK/out.txt"
assert_contains 'the cargo invocation resolves to the keg proxy' "cargo fake: $BREWKEG_REALBIN/cargo" "$WORK/out.txt"
assert_contains 'the CARGO_HOME bin dir (proxies) is still recorded alongside it' "$WORK/fake-cargo-brew/bin" "$WORK/github-path-brew.txt"
assert_contains 'the Homebrew keg proxy dir is recorded for the rest of the lane' "$BREWKEG_REALBIN" "$WORK/github-path-brew.txt"
_brew_want="$(printf '%s\n%s' "$WORK/fake-cargo-brew/bin" "$BREWKEG_REALBIN")"
if [ "$(cat "$WORK/github-path-brew.txt")" = "$_brew_want" ]; then
	ok 'the Homebrew GITHUB_PATH writes are CARGO_HOME then keg proxies, never the prefix bin'
else
	bad 'the Homebrew GITHUB_PATH writes are CARGO_HOME then keg proxies, never the prefix bin' \
		"got: $(tr '\n' ' ' <"$WORK/github-path-brew.txt" | cut -c1-200)"
fi
if grep -q 'runner diagnostics:' "$WORK/out.txt"; then
	bad 'the Homebrew-keg success prints no diagnostics block' "$(tr '\n' ' ' <"$WORK/out.txt" | cut -c1-200)"
else
	ok 'the Homebrew-keg success prints no diagnostics block'
fi

# Narrowing mutant: remove the single production step that adds the resolved
# Homebrew proxy directory to PATH/GITHUB_PATH. The same fixture must reject
# it at the compiler check; its rustup-which fallback is unavailable by
# design, so this specifically proves the keg-proxy row drives that step.
_keg_step_count="$(grep -cF 'prepend_lane_path "$rustup_proxy_dir"' "$IRS")"
_keg_mutant="$WORK/install-rust-without-keg-proxies.sh"
awk 'index($0, "prepend_lane_path \"$rustup_proxy_dir\"") { next } { print }' "$IRS" >"$_keg_mutant"
_keg_mutant_count="$(grep -cF 'prepend_lane_path "$rustup_proxy_dir"' "$_keg_mutant" || true)"
if [ "$_keg_step_count" -eq 1 ] && [ "$_keg_mutant_count" -eq 0 ]; then
	ok 'the Homebrew keg mutant removes exactly the keg PATH step'
else
	bad 'the Homebrew keg mutant removes exactly the keg PATH step' \
		"production occurrences: $_keg_step_count (want 1), mutant: $_keg_mutant_count (want 0)"
fi
if "$BASH_ABS" -n "$_keg_mutant"; then
	ok 'the Homebrew keg mutant is syntactically valid'
else
	bad 'the Homebrew keg mutant is syntactically valid' 'bash -n failed; the kill below would prove nothing'
fi
assert 'the Homebrew keg self-test rejects a missing keg PATH step' 1 \
	env PATH="$NO_RUST_TOOLS_PATH" FAKE_RUSTUP_LOG="$WORK/rustup-log-brew-mutant.txt" GITHUB_PATH="$WORK/github-path-brew-mutant.txt" \
	    CARGO_HOME="$WORK/fake-cargo-brew" HOMEBREW_PREFIX="$WORK/fake-brew" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$_keg_mutant"
assert_contains 'the Homebrew keg mutant fails at the pinned rustc check' \
	'rust-pin: rustc is not on PATH after installing Rust 1.92.0' "$WORK/out.txt"

# Row (a), TASK-260929-2wgjam: the shared-prefix shape of the second
# rose-air runner. rustup is a symlink in a prefix bin that also holds a
# different `go`; the lane's original `go` must still resolve afterwards and
# the prefix bin must never reach GITHUB_PATH.
SHAREDPFX="$WORK/fake-shared"
SHAREDKEG="$SHAREDPFX/Cellar/rustup/1.28.2/bin"
ORIGGOBIN="$WORK/fake-setup-go/bin"
mkdir -p "$SHAREDPFX/bin" "$SHAREDKEG" "$ORIGGOBIN" "$WORK/fake-cargo-shared/bin"
cp "$FAKEBIN/rustup" "$FAKEBIN/rustc" "$FAKEBIN/cargo" "$SHAREDKEG/"
ln -s ../Cellar/rustup/1.28.2/bin/rustup "$SHAREDPFX/bin/rustup"
printf '#!/usr/bin/env bash\necho "go fake: $0"\n' >"$ORIGGOBIN/go"
printf '#!/usr/bin/env bash\necho "shadowing go: $0"\n' >"$SHAREDPFX/bin/go"
chmod +x "$ORIGGOBIN/go" "$SHAREDPFX/bin/go"
SHARED_REALKEG="$(cd -P "$SHAREDKEG" && pwd)"
# The lane resolves rustup through the shared prefix (as a launchd PATH
# with the runner's .path would), and the setup-go bin leads PATH.
cat >"$WORK/rust-shared-probe.sh" <<'EOF'
#!/usr/bin/env bash
set -e
bash "$IRS_UNDER_TEST"
# Replay the lane's later steps: GITHUB_PATH entries lead PATH.
while IFS= read -r _d; do PATH="$_d:$PATH"; done <"$GITHUB_PATH"
echo "later-step go: $(command -v go)"
EOF
: >"$WORK/github-path-shared.txt"
assert 'row (a): a rustup symlinked from a shared prefix with go installs' 0 \
	env PATH="$ORIGGOBIN:$SHAREDPFX/bin:$NO_RUST_TOOLS_PATH" IRS_UNDER_TEST="$IRS" \
	    FAKE_RUSTUP_LOG="$WORK/rustup-log-shared.txt" GITHUB_PATH="$WORK/github-path-shared.txt" \
	    CARGO_HOME="$WORK/fake-cargo-shared" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$WORK/rust-shared-probe.sh"
assert_contains 'row (a): later steps still resolve the original go' "later-step go: $ORIGGOBIN/go" "$WORK/out.txt"
if grep -qxF "$SHAREDPFX/bin" "$WORK/github-path-shared.txt"; then
	bad 'row (a): GITHUB_PATH never records the shared prefix bin' "got: $(tr '\n' ' ' <"$WORK/github-path-shared.txt" | cut -c1-200)"
else
	ok 'row (a): GITHUB_PATH never records the shared prefix bin'
fi
assert_contains 'row (a): the keg proxy dir is recorded instead' "$SHARED_REALKEG" "$WORK/github-path-shared.txt"

# Mutant: restore the old dirname(rustup) prepend. Row (a) must reject it
# (real exit 1 from the probe: the prepend puts the shadowing go first).
_old_mutant="$WORK/install-rust-old-prepend.sh"
awk '{ print } /^echo "rust-pin: using rustup at \$rustup_bin"$/ && !done { print "printf '"'"'%s\\n'"'"' \"$rustup_dir\" >>\"$GITHUB_PATH\"; export PATH=\"$rustup_dir:$PATH\""; done=1 }' "$IRS" >"$_old_mutant"
if [ "$(grep -c 'export PATH="$rustup_dir:$PATH"' "$_old_mutant")" -eq 1 ] && "$BASH_ABS" -n "$_old_mutant"; then
	ok 'the old-prepend mutant restores exactly the dirname(rustup) prepend'
else
	bad 'the old-prepend mutant restores exactly the dirname(rustup) prepend' 'mutant not built; the kill below would prove nothing'
fi
: >"$WORK/github-path-shared-mutant.txt"
assert 'row (a) kills the old dirname(rustup) prepend mutant' 1 \
	env PATH="$ORIGGOBIN:$SHAREDPFX/bin:$NO_RUST_TOOLS_PATH" IRS_UNDER_TEST="$_old_mutant" \
	    FAKE_RUSTUP_LOG="$WORK/rustup-log-shared-mutant.txt" GITHUB_PATH="$WORK/github-path-shared-mutant.txt" \
	    CARGO_HOME="$WORK/fake-cargo-shared" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$WORK/rust-shared-probe.sh"
assert_contains 'the old-prepend mutant is caught by the resolution invariant' 'the Rust lane changed go resolution' "$WORK/out.txt"
;;
esac

# If the resolved rustup directory does not contain proxies, rustup's exact
# pinned `which` result supplies the toolchain bin directory instead.
FALLBACKBREW="$WORK/fake-brew-fallback"
FALLBACKKEGBIN="$FALLBACKBREW/Cellar/rustup/1.28.2/bin"
FALLBACKBIN="$WORK/fake-pinned-toolchain/bin"
mkdir -p "$FALLBACKBREW/bin" "$FALLBACKKEGBIN" "$FALLBACKBIN"
cp "$FAKEBIN/rustup" "$FALLBACKKEGBIN/rustup"
cp "$FAKEBIN/rustc" "$FAKEBIN/cargo" "$FALLBACKBIN/"
ln -s ../Cellar/rustup/1.28.2/bin/rustup "$FALLBACKBREW/bin/rustup"
: >"$WORK/rustup-log-fallback.txt"; : >"$WORK/github-path-fallback.txt"
assert 'the pinned rustup-which fallback finds rustc and cargo' 0 \
	env PATH="$NO_RUST_TOOLS_PATH" FAKE_PINNED_RUSTC="$FALLBACKBIN/rustc" \
	    FAKE_RUSTUP_LOG="$WORK/rustup-log-fallback.txt" GITHUB_PATH="$WORK/github-path-fallback.txt" \
	    CARGO_HOME="$WORK/fake-cargo-brew" HOMEBREW_PREFIX="$FALLBACKBREW" RUSTUP_HOME="$WORK/empty-rustup-home" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
assert_contains 'the fallback asks rustup for the filed channel compiler' \
	'which --toolchain 1.92.0 rustc' "$WORK/rustup-log-fallback.txt"
assert_contains 'the fallback compiler resolves from its pinned toolchain bin' \
	"rustc fake: $FALLBACKBIN/rustc" "$WORK/out.txt"
assert_contains 'the fallback cargo resolves from its pinned toolchain bin' \
	"cargo fake: $FALLBACKBIN/cargo" "$WORK/out.txt"
# Where ln -s makes a real symlink the middle entry is the keg; where Git
# Bash copies instead, rustup is a plain file in the prefix bin and the
# middle entry is the lane-private link directory. Never the prefix bin.
if [ -L "$FALLBACKBREW/bin/rustup" ]; then
	_fallback_mid="$(cd -P "$FALLBACKKEGBIN" && pwd)"
else
	_fallback_mid="$(sed -n 2p "$WORK/github-path-fallback.txt")"
	case "$_fallback_mid" in */rust-lane-bin.*) ;; *) _fallback_mid="<lane-private rust-lane-bin dir>" ;; esac
fi
_fallback_want="$(printf '%s\n%s\n%s' "$WORK/fake-cargo-brew/bin" "$_fallback_mid" "$FALLBACKBIN")"
if [ "$(cat "$WORK/github-path-fallback.txt")" = "$_fallback_want" ]; then
	ok 'the pinned fallback GITHUB_PATH writes CARGO_HOME, keg, then toolchain bin'
else
	bad 'the pinned fallback GITHUB_PATH writes CARGO_HOME, keg, then toolchain bin' \
		"got: $(tr '\n' ' ' <"$WORK/github-path-fallback.txt" | cut -c1-200)"
fi

# Absent from PATH, CARGO_HOME/bin and the Homebrew prefix: CARGO_HOME and
# HOMEBREW_PREFIX point at empty prefixes so neither a real ~/.cargo/bin nor
# a real Homebrew rustup on this host can leak into the row. The fixed
# /opt/homebrew/bin and /usr/local/bin probes are hidden the same way as
# PATH entries: the row is skipped (named) on a host that ships rustup
# there, since the script cannot be told to ignore them.
mkdir -p "$WORK/empty-cargo/bin" "$WORK/empty-brew/bin"
# A present-but-not-executable rustup under the Homebrew prefix: resolution
# ([ -x ]) skips it, so the row still fails, and the diagnostics must name
# the middle state exactly.
: >"$WORK/empty-brew/bin/rustup"
chmod -x "$WORK/empty-brew/bin/rustup" 2>/dev/null || true
if [ -x /opt/homebrew/bin/rustup ] || [ -x /usr/local/bin/rustup ]; then
	skip 'a runner without rustup fails' 'this host ships rustup under /opt/homebrew/bin or /usr/local/bin, which the script probes unconditionally; the row runs on the hosted lanes'
	skip 'rustup-absent diagnostics rows' 'same host rustup; the block, the defaulted-CARGO_HOME fixture and the narrowing mutant run on the hosted lanes'
else
	assert 'a runner without rustup fails' 1 \
		env PATH="$NORUSTPATH" GITHUB_PATH="$WORK/github-path.txt" CARGO_HOME="$WORK/empty-cargo" HOMEBREW_PREFIX="$WORK/empty-brew" \
		    RUNNER_NAME='fake-rose-air' RUNNER_OS='fake-macOS' \
		    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
	assert_contains 'the failure names the runner-setup note' 'docs/self-hosted-runner-setup.md' "$WORK/out.txt"
	assert_contains 'the failure prints the runner diagnostics block' 'rust-pin: rustup not found; runner diagnostics:' "$WORK/out.txt"
	assert_contains 'the failure names RUNNER_NAME' 'rust-pin:   RUNNER_NAME=fake-rose-air' "$WORK/out.txt"
	assert_contains 'the failure names RUNNER_OS' 'rust-pin:   RUNNER_OS=fake-macOS' "$WORK/out.txt"
	assert_contains 'the failure names hostname' 'rust-pin:   hostname=' "$WORK/out.txt"
	assert_contains 'the failure names whoami' 'rust-pin:   whoami=' "$WORK/out.txt"
	assert_contains 'the failure names HOME' 'rust-pin:   HOME=' "$WORK/out.txt"
	assert_contains 'the failure names a set CARGO_HOME' "rust-pin:   CARGO_HOME=$WORK/empty-cargo (set)" "$WORK/out.txt"
	assert_contains 'the failure names HOMEBREW_PREFIX' "rust-pin:   HOMEBREW_PREFIX=$WORK/empty-brew" "$WORK/out.txt"
	assert_contains 'the failure names the searched PATH' 'rust-pin:   PATH=' "$WORK/out.txt"
	assert_contains 'the failure lists the CARGO_HOME candidate as absent' "rust-pin:   candidate $WORK/empty-cargo/bin/rustup: absent" "$WORK/out.txt"
	assert_contains 'the failure lists the Homebrew-prefix candidate as not executable' "rust-pin:   candidate $WORK/empty-brew/bin/rustup: exists-not-executable" "$WORK/out.txt"
	assert_contains 'the failure lists the Apple-silicon Homebrew candidate' 'rust-pin:   candidate /opt/homebrew/bin/rustup:' "$WORK/out.txt"
	assert_contains 'the failure lists the Intel Homebrew candidate' 'rust-pin:   candidate /usr/local/bin/rustup:' "$WORK/out.txt"
	assert_contains 'the failure lists the empty CARGO_HOME bin dir' "rust-pin:   listing $WORK/empty-cargo/bin: no names containing rust or cargo" "$WORK/out.txt"
	assert_contains 'the failure lists the Apple-silicon Homebrew bin dir' 'rust-pin:   listing /opt/homebrew/bin' "$WORK/out.txt"
	assert_contains 'the failure lists the Intel Homebrew bin dir' 'rust-pin:   listing /usr/local/bin' "$WORK/out.txt"
	assert_contains 'the failure reports command -v rustup' 'rust-pin:   command -v rustup:' "$WORK/out.txt"
	assert_contains 'the failure reports type -a rustup' 'rust-pin:   type -a rustup:' "$WORK/out.txt"
	_diag_last="$(tail -n 1 "$WORK/out.txt")"
	if [ "$_diag_last" = 'rust-pin: rustup is not installed on this runner; install it once per docs/self-hosted-runner-setup.md, then re-run this lane' ]; then
		ok 'the remedy sentence is still the last line of the failure'
	else
		bad 'the remedy sentence is still the last line of the failure' "last line: $(printf '%s' "$_diag_last" | cut -c1-200)"
	fi

	# CARGO_HOME unset and HOMEBREW_PREFIX unset: HOME points at an empty
	# fixture home so the defaulted $HOME/.cargo/bin resolves inside the
	# fixture, and the conditional Homebrew-prefix candidate drops out of
	# both the resolution and the enumeration -- three candidate lines, not
	# four. A diagnostics enumeration that hardcoded all four would fail
	# the count below.
	mkdir -p "$WORK/empty-home"
	assert 'a runner without rustup and without CARGO_HOME fails' 1 \
		env -u CARGO_HOME -u HOMEBREW_PREFIX -u RUNNER_NAME -u RUNNER_OS \
		    PATH="$NORUSTPATH" HOME="$WORK/empty-home" GITHUB_PATH="$WORK/github-path.txt" \
		    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
	assert_contains 'the failure names a defaulted CARGO_HOME' "rust-pin:   CARGO_HOME=$WORK/empty-home/.cargo (defaulted)" "$WORK/out.txt"
	assert_contains 'the failure names an unset RUNNER_NAME' 'rust-pin:   RUNNER_NAME=unset' "$WORK/out.txt"
	assert_contains 'the failure names an unset HOMEBREW_PREFIX' 'rust-pin:   HOMEBREW_PREFIX=unset' "$WORK/out.txt"
	assert_contains 'the failure lists the defaulted candidate as absent' "rust-pin:   candidate $WORK/empty-home/.cargo/bin/rustup: absent" "$WORK/out.txt"
	_diag_count="$(grep -c 'rust-pin:   candidate ' "$WORK/out.txt")"
	if [ "$_diag_count" -eq 3 ]; then
		ok 'the failure lists exactly the three probed candidates when HOMEBREW_PREFIX is unset'
	else
		bad 'the failure lists exactly the three probed candidates when HOMEBREW_PREFIX is unset' "candidate lines: $_diag_count, want 3"
	fi

	# Bounded listing: 25 rust-matching names under CARGO_HOME/bin must
	# surface at most 20 entry lines. The row still fails -- none of the
	# 25 is named rustup -- with the remedy sentence last.
	mkdir -p "$WORK/many-cargo/bin"
	_seed=1
	while [ "$_seed" -le 25 ]; do
		: >"$WORK/many-cargo/bin/rust-tool-$(printf '%02d' "$_seed")"
		_seed=$((_seed + 1))
	done
	assert 'a runner with many rust-named files still fails' 1 \
		env PATH="$NORUSTPATH" GITHUB_PATH="$WORK/github-path.txt" CARGO_HOME="$WORK/many-cargo" HOMEBREW_PREFIX="$WORK/empty-brew" \
		    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$IRS"
	assert_contains 'the failure lists the seeded CARGO_HOME bin dir' "rust-pin:   listing $WORK/many-cargo/bin:" "$WORK/out.txt"
	_many_count="$(grep -c 'rust-tool-' "$WORK/out.txt")"
	if [ "$_many_count" -eq 20 ]; then
		ok 'the bounded listing shows exactly 20 of the 25 rust-named entries'
	else
		bad 'the bounded listing shows exactly 20 of the 25 rust-named entries' "entry lines: $_many_count, want 20"
	fi
	_many_last="$(tail -n 1 "$WORK/out.txt")"
	if [ "$_many_last" = 'rust-pin: rustup is not installed on this runner; install it once per docs/self-hosted-runner-setup.md, then re-run this lane' ]; then
		ok 'the remedy sentence is still the last line after the bounded listing'
	else
		bad 'the remedy sentence is still the last line after the bounded listing' "last line: $(printf '%s' "$_many_last" | cut -c1-200)"
	fi

	# Narrowing mutant: drop the /opt/homebrew/bin candidate from the
	# DIAGNOSTIC enumeration only (production call site:
	# print_rustup_diagnostics in .github/ci/install-rust-toolchain.sh,
	# reached from the `Install pinned Rust toolchain via rustup` lane
	# step in .github/workflows/ci.yml). A middle line of the loop is
	# dropped so the mutant stays syntactically valid -- dropping the
	# last word would take `; do` with it and fail for the wrong reason.
	# The mutant must still exit 1 -- resolution is untouched -- and the
	# named Apple-silicon-candidate row above must fail against it,
	# proving the row kills the narrowing rather than passing vacuously.
	_diag_prod_count="$(grep -c '/opt/homebrew/bin/rustup' "$IRS")"
	_mutant="$WORK/install-rust-mutant.sh"
	awk 'BEGIN{in_fn=0} /^print_rustup_diagnostics\(\)/{in_fn=1} in_fn && /^}/{in_fn=0} in_fn && /\/opt\/homebrew\/bin\/rustup/{next} {print}' "$IRS" >"$_mutant"
	_diag_mutant_count="$(grep -c '/opt/homebrew/bin/rustup' "$_mutant")"
	if [ "$_diag_prod_count" -eq 2 ] && [ "$_diag_mutant_count" -eq 1 ]; then
		ok 'the narrowing mutant drops exactly the diagnostic Apple-silicon candidate'
	else
		bad 'the narrowing mutant drops exactly the diagnostic Apple-silicon candidate' \
			"production occurrences: $_diag_prod_count (want 2), mutant: $_diag_mutant_count (want 1)"
	fi
	if "$BASH_ABS" -n "$_mutant"; then
		ok 'the narrowing mutant is syntactically valid'
	else
		bad 'the narrowing mutant is syntactically valid' 'bash -n failed; the kill below would prove nothing'
	fi
	env PATH="$NORUSTPATH" GITHUB_PATH="$WORK/github-path.txt" CARGO_HOME="$WORK/empty-cargo" HOMEBREW_PREFIX="$WORK/empty-brew" \
	    CI_RUST_TOOLCHAIN_FILE="$WORK/rust-install-channel.toml" "$BASH_ABS" "$_mutant" >"$WORK/mutant-out.txt" 2>&1
	_mutant_got=$?
	if [ "$_mutant_got" -eq 1 ]; then
		ok 'the narrowed mutant still exits 1'
	else
		bad 'the narrowed mutant still exits 1' "exit $_mutant_got, want 1"
	fi
	if grep -qF 'rust-pin:   candidate /opt/homebrew/bin/rustup:' "$WORK/mutant-out.txt"; then
		bad 'the named Apple-silicon-candidate row kills the narrowing mutant' \
			'the /opt/homebrew/bin candidate line still appears in the mutant output, so the row would pass vacuously'
	else
		ok 'the named Apple-silicon-candidate row kills the narrowing mutant'
	fi
	assert_contains 'the narrowed mutant keeps its other candidate lines' 'rust-pin:   candidate /usr/local/bin/rustup:' "$WORK/mutant-out.txt"
fi

if grep -nE '[0-9]+\.[0-9]+\.[0-9]+' "$IRS" >"$WORK/out.txt"; then
	bad 'the installer names no release; it reads the channel from the file' "$(tr '\n' ' ' <"$WORK/out.txt" | cut -c1-200)"
else
	ok 'the installer names no release; it reads the channel from the file'
fi
if grep -qF 'CI_RUST_TOOLCHAIN_FILE:-rust-toolchain.toml' "$IRS"; then
	ok 'the installer reads its channel from rust-toolchain.toml'
else
	bad 'the installer reads its channel from rust-toolchain.toml' 'install-rust-toolchain.sh does not reference rust-toolchain.toml'
fi

echo ''
echo '=== ci.yml: every suite lane verifies and installs the pinned Rust toolchain first ==='

# A lane that runs test-gate.sh runs the rustsource production cases, so it
# must verify the toolchain file against the Go constant, then install
# exactly that channel with rustup and prepend the shims to PATH -- guard,
# then install, in that order, before any test runs. A lane that drops the
# guard can drift; a lane that drops the install fails the production cases
# on rustc-not-found (rose-air run 35121791685). These cases read the wiring
# back, so a refactor cannot drop a step without this self-test noticing.
#
# Emits one "<job> <guard?> <install?> <ordered?>" record per test-gate.sh
# lane.
rust_lane_records() {
	awk '
		/^  [a-z][a-z0-9-]*:[ \t\r]*$/ { job = $1; sub(/:[ \t\r]*$/, "", job); next }
		/^[ \t]*run:.*test-gate\.sh/      { gate[job] = 1; gateline[job] = NR; next }
		/^[ \t]*run:.*rust-pin-guard\.sh/ { guard[job] = 1; guardline[job] = NR; next }
		/^[ \t]*run:.*install-rust-toolchain\.sh/ { install[job] = 1; installline[job] = NR; next }
		END {
			for (j in gate) {
				ordered = (guard[j] && install[j] && \
				           guardline[j] < installline[j] && installline[j] < gateline[j]) ? 1 : 0
				printf "%s %d %d %d\n", j, (guard[j] ? 1 : 0), (install[j] ? 1 : 0), ordered
			}
		}
	' "$WORKFLOW"
}

rust_records="$(rust_lane_records)"
if [ -z "$rust_records" ]; then
	bad 'the workflow still runs test-gate.sh' 'no test-gate.sh step found in .github/workflows/ci.yml'
else
	rust_unprovisioned=''
	while read -r job has_guard has_install ordered; do
		[ -n "$job" ] || continue
		if [ "$has_guard" != '1' ] || [ "$has_install" != '1' ] || [ "$ordered" != '1' ]; then
			rust_unprovisioned="$rust_unprovisioned $job(guard=$has_guard,install=$has_install,ordered=$ordered)"
		fi
	done <<-RECORDS
	$rust_records
	RECORDS
	if [ -z "$rust_unprovisioned" ]; then
		ok 'every test-gate.sh lane verifies the rust pin, then installs it via rustup before go test'
	else
		bad 'every test-gate.sh lane verifies the rust pin, then installs it via rustup before go test' \
			"lanes missing the guard, the install, or the order:$rust_unprovisioned"
	fi
fi

# The install lives in exactly one place. A lane that spells out its own
# `rustup toolchain install` reinstalls the drift the guard exists to
# prevent.
if grep -nF 'rustup toolchain install' "$WORKFLOW" >"$WORK/out.txt"; then
	bad 'no lane spells its own rustup install; every lane uses install-rust-toolchain.sh' "$(tr '\n' ' ' <"$WORK/out.txt" | cut -c1-200)"
else
	ok 'no lane spells its own rustup install; every lane uses install-rust-toolchain.sh'
fi

echo ''
# The four case-folding witnesses may skip on Linux only, with the existing
# filesystem host-capability class. Wrong reasons and missing required witnesses
# still fail; the CLI parent must execute on every platform.
echo '=== platform-cases.tsv: Markdown alias controls retain platform obligations ==='
for goos in linux darwin windows; do
	stream="$WORK/markdown-alias-$goos.json"
	awk '
		!/"Test":"TestMarkdownScopeInvalidatesRulesetSixAllowance"/ &&
		!/"Test":"TestNetworkContactNarrowingMutants\/markdown-(case-sensitive-entry|reuse-ruleset-six)"/ &&
		!/"Test":"TestProfileInstallMarkdownCaseAliasesCLI\/SKILL.MD"/
	' "$WORK/shipped-$goos.json" >"$stream"
	for casekey in 'internal/audit TestMarkdownScopeInvalidatesRulesetSixAllowance' \
		'internal/audit TestNetworkContactNarrowingMutants/markdown-case-sensitive-entry' \
		'internal/audit TestNetworkContactNarrowingMutants/markdown-reuse-ruleset-six' \
		'internal/envprofile TestProfileInstallMarkdownCaseAliasesCLI/SKILL.MD'; do
		read -r pkg tst <<<"$casekey"
		evout "$pkg" "$tst" 'test filesystem is case-sensitive: alias witness requires case folding' >>"$stream"
		ev skip "$pkg" "$tst" >>"$stream"
	done
	want=1; [ "$goos" = linux ] && want=0
	excluded=''; [ "$goos" = linux ] && excluded='internal/godriver'
	assert "Markdown alias skips have the declared policy on $goos" "$want" \
		env CI_GATE_GOOS="$goos" CI_EXCLUDED_PKGS="$excluded" CI_PLATFORM_CASES="$SHIPPED" \
		CI_SKIP_CLASSES="$CLASSES" CI_GATE_MODULE="$MODULE_PATH" \
		bash "$GATE" "$stream" "$WORK/markdown-alias-ev-$goos"
	if [ "$goos" = linux ]; then
		sed 's/test filesystem is case-sensitive: alias witness requires case folding/helper process/' "$stream" >"$WORK/markdown-wrong-class.json"
		assert 'Markdown alias skips reject a different recognised class on linux' 1 \
			env CI_GATE_GOOS=linux CI_EXCLUDED_PKGS="$excluded" CI_PLATFORM_CASES="$SHIPPED" \
			CI_SKIP_CLASSES="$CLASSES" CI_GATE_MODULE="$MODULE_PATH" \
			bash "$GATE" "$WORK/markdown-wrong-class.json" "$WORK/markdown-wrong-ev"
		assert_contains 'Markdown alias wrong-class control fails for its intended reason' \
			'ledger case skipped for the wrong reason' "$WORK/out.txt"
		cp "$stream" "$WORK/markdown-directory-skip.json"
		evout internal/envprofile TestProfileInstallMarkdownCaseAliasesCLI/References/guide.md \
			'test filesystem is case-sensitive: directory alias must execute here' >>"$WORK/markdown-directory-skip.json"
		ev skip internal/envprofile TestProfileInstallMarkdownCaseAliasesCLI/References/guide.md >>"$WORK/markdown-directory-skip.json"
		assert 'Markdown directory alias cannot skip on linux' 1 \
			env CI_GATE_GOOS=linux CI_EXCLUDED_PKGS="$excluded" CI_PLATFORM_CASES="$SHIPPED" \
			CI_SKIP_CLASSES="$CLASSES" CI_GATE_MODULE="$MODULE_PATH" \
			bash "$GATE" "$WORK/markdown-directory-skip.json" "$WORK/markdown-directory-ev"
		assert_contains 'Markdown directory skip control fails for its intended reason' \
			'ledger case skipped where the ledger does not tolerate it' "$WORK/out.txt"
	fi
done

echo '=== platform-cases.tsv: the production rust cases run on darwin, tolerate host absence elsewhere ==='
RUST_CASES='TestProductionManagerCapturesRegistryFromRawPaths TestProductionManagerCapturesGitWithoutCallerProjection'
for rcase in $RUST_CASES; do
	row="$(awk -F'\t' -v c="$rcase" '$1 == "internal/rustsource" && $2 == c { print }' "$SHIPPED")"
	if [ -z "$row" ]; then
		bad "$rcase has a ledger row" 'no internal/rustsource row names this case'
		continue
	fi
	must="$(printf '%s' "$row" | awk -F'\t' '{print $3}')"
	skip="$(printf '%s' "$row" | awk -F'\t' '{print $4}')"
	cls="$(printf '%s' "$row" | awk -F'\t' '{print $5}')"
	if [ "$must" = "darwin" ] && [ "$skip" = "linux,windows" ] && [ "$cls" = "host-capability" ]; then
		ok "$rcase is required on darwin and tolerates host-capability absence on linux,windows"
	else
		bad "$rcase is required on darwin and tolerates host-capability absence on linux,windows" \
			"must_run_on=$must skip_allowed_on=$skip class=$cls"
	fi
done

if [ -f "$WORK/shipped-darwin.json" ] && [ -f "$WORK/shipped-linux.json" ]; then
	# A skip on darwin is fatal even though the same reason is tolerated
	# on linux: the lane installed the toolchain, so absence there means
	# the install regressed, not a platform gap.
	rust_dar_stream="$WORK/rust-darwin-skip.json"
	cp "$WORK/shipped-darwin.json" "$rust_dar_stream"
	for rcase in $RUST_CASES; do
		evout internal/rustsource "$rcase" 'pinned Cargo toolchain root or executable unavailable for native target aarch64-apple-darwin' >>"$rust_dar_stream"
		ev skip internal/rustsource "$rcase" >>"$rust_dar_stream"
	done
	assert 'a toolchain-absent skip of a production rust case fails on darwin' 1 \
		env CI_GATE_GOOS=darwin CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" \
		    CI_GATE_MODULE="$MODULE_PATH" bash "$GATE" "$rust_dar_stream" "$WORK/rust-ev-darwin"

	rust_lin_stream="$WORK/rust-linux-skip.json"
	cp "$WORK/shipped-linux.json" "$rust_lin_stream"
	for rcase in $RUST_CASES; do
		evout internal/rustsource "$rcase" 'no operator-approved Cargo descriptor for native target x86_64-unknown-linux-gnu' >>"$rust_lin_stream"
		ev skip internal/rustsource "$rcase" >>"$rust_lin_stream"
	done
	assert 'the same absence skip of a production rust case passes on linux' 0 \
		env CI_GATE_GOOS=linux CI_EXCLUDED_PKGS=internal/godriver \
		    CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" \
		    CI_GATE_MODULE="$MODULE_PATH" bash "$GATE" "$rust_lin_stream" "$WORK/rust-ev-linux"

	# A different reason on linux is fatal too: the ledger pins the class,
	# so an unrelated skip cannot masquerade as the toolchain absence.
	rust_cls_stream="$WORK/rust-linux-wrongclass.json"
	cp "$WORK/shipped-linux.json" "$rust_cls_stream"
	for rcase in $RUST_CASES; do
		evout internal/rustsource "$rcase" 'CURATOR_CONFORMANCE_ROOT is not set' >>"$rust_cls_stream"
		ev skip internal/rustsource "$rcase" >>"$rust_cls_stream"
	done
	assert 'a non-absence skip of a production rust case fails on linux' 1 \
		env CI_GATE_GOOS=linux CI_EXCLUDED_PKGS=internal/godriver \
		    CI_PLATFORM_CASES="$SHIPPED" CI_SKIP_CLASSES="$CLASSES" \
		    CI_GATE_MODULE="$MODULE_PATH" bash "$GATE" "$rust_cls_stream" "$WORK/rust-ev-linux-cls"
else
	bad 'the rust behavioural cases have shipped streams to narrow' 'missing $WORK/shipped-darwin.json or $WORK/shipped-linux.json'
fi

echo ''
echo '=== goreleaser rc channel values: the lint lane runs the Go gate ==='
# rev4: the rev1-rev3 awk gate (.github/ci/goreleaser-config-gate.sh) is
# deleted -- a text walk cannot tell a block scalar body or a
# first-position nested map from a real entry key (rev3 R1), and it
# admitted duplicate keys yaml.v3 rejects (rev3 R2). tools/goreleaserconfig
# (gopkg.in/yaml.v3) enforces the values; it runs in the lint job on every
# push and in every go list ./... lane. This job has no setup-go step, so
# this section pins what it can without Go: the awk gate stays deleted,
# and ci.yml structurally carries exactly one live lint step running the
# gate. The value negatives live as executed rows in
# tools/goreleaserconfig/gate_test.go.
if [ -e "$HERE/goreleaser-config-gate.sh" ]; then
	bad 'the awk config gate stays deleted (values are enforced by tools/goreleaserconfig)' '.github/ci/goreleaser-config-gate.sh exists'
else
	ok 'the awk config gate stays deleted (values are enforced by tools/goreleaserconfig)'
fi

# Structural wiring pin (rev3 R3): the old substring grep counted a
# commented-out run line and an if:false step as live invocations. This pin
# walks the workflow structure -- jobs/lint/steps, one live step whose
# parsed run value is the gate command and which carries no if key -- with
# stdlib-only python3, present on all three runners. Quoting is YAML
# syntax, so a quoted run value still counts; duplicate run keys in one
# step disqualify it.
GRW_PIN="$WORK/grw-pin.py"
cat >"$GRW_PIN" <<'PYEOF'
import sys

EXPECTED = "go test -count=1 ./tools/goreleaserconfig/"

KEY_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")


def strip_comment(line):
    out = []
    quote = None
    prev_ws = True
    i = 0
    while i < len(line):
        c = line[i]
        if quote is None:
            if c == "#" and prev_ws:
                break
            if c == '"' or c == "'":
                quote = c
            out.append(c)
            prev_ws = c == " " or c == "\t"
        else:
            out.append(c)
            if quote == '"' and c == "\\" and i + 1 < len(line):
                i += 1
                out.append(line[i])
            elif c == quote:
                if quote == "'" and i + 1 < len(line) and line[i + 1] == "'":
                    i += 1
                    out.append(line[i])
                else:
                    quote = None
            prev_ws = False
        i += 1
    return "".join(out)


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        inner = value[1:-1]
        if value[0] == "'":
            inner = inner.replace("''", "'")
        return inner
    return value


def split_key(text):
    cut = text.find(":")
    if cut <= 0:
        return None, None
    key = text[:cut]
    if not key or any(c not in KEY_CHARS for c in key):
        return None, None
    rest = text[cut + 1:]
    if rest != "" and rest[0] != " " and rest[0] != "\t":
        return None, None
    return key, rest.strip()


def main(path):
    try:
        with open(path, encoding="utf-8") as handle:
            raw_lines = handle.read().splitlines()
    except OSError as exc:
        print("wiring-pin: cannot read %s: %s" % (path, exc))
        return 1
    in_jobs = False
    job = None
    in_steps = False
    steps_indent = 0
    step_open = False
    run = None
    run_keys = 0
    has_if = False
    live = 0

    def flush():
        nonlocal live, step_open, run, run_keys, has_if
        if step_open and run_keys == 1 and not has_if and run == EXPECTED:
            live += 1
        step_open = False
        run = None
        run_keys = 0
        has_if = False

    def step_key(key, value):
        nonlocal run, run_keys, has_if
        if key == "run":
            run_keys += 1
            run = unquote(value)
        elif key == "if":
            has_if = True

    for raw in raw_lines:
        line = strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if indent == 0:
            key, _ = split_key(body)
            in_jobs = key == "jobs"
            job = None
            in_steps = False
            flush()
            continue
        if not in_jobs:
            continue
        if body == "-" or (body.startswith("-") and body[1] in (" ", "\t")):
            if in_steps and indent == steps_indent + 2:
                flush()
                step_open = True
                rest = body[1:].strip()
                if rest:
                    key, value = split_key(rest)
                    if key is not None:
                        step_key(key, value)
            continue
        key, value = split_key(body)
        if key is None:
            continue
        if indent == 2 and not in_steps:
            job = key
            in_steps = False
            flush()
            continue
        if job != "lint":
            continue
        if indent == 4 and not in_steps and key == "steps":
            in_steps = True
            steps_indent = 4
            flush()
            continue
        if in_steps and indent <= steps_indent:
            in_steps = False
            flush()
            if indent == 2:
                job = key
            continue
        if in_steps and step_open and indent == steps_indent + 4:
            step_key(key, value)
    flush()

    if live == 1:
        print("wiring-pin: %s: exactly one live lint step runs the gate" % path)
        return 0
    if live == 0:
        print("wiring-pin: %s: no live lint step runs %s, want exactly one" % (path, EXPECTED))
        return 1
    print("wiring-pin: %s: %d live lint steps run %s, want exactly one" % (path, live, EXPECTED))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else ".github/workflows/ci.yml"))
PYEOF
GRW='.github/workflows/ci.yml'
if command -v python3 >/dev/null 2>&1; then
	assert 'the lint job carries exactly one live gate step' 0 python3 "$GRW_PIN" "$GRW"
	assert_contains 'the pin reports the live step' 'exactly one live lint step runs the gate' "$WORK/out.txt"
	# R3 negatives, generated from the committed workflow at self-test
	# time so they track the file: each must fail the pin.
	sed 's|^\( *\)run: go test -count=1 \./tools/goreleaserconfig/$|\1# run: go test -count=1 ./tools/goreleaserconfig/|' "$GRW" >"$WORK/grw-commented.yml"
	assert 'a commented-out run line is not a live invocation' 1 python3 "$GRW_PIN" "$WORK/grw-commented.yml"
	assert_contains 'the pin names the miss' 'no live lint step runs' "$WORK/out.txt"
	awk '{ print } index($0, "run: go test -count=1 ./tools/goreleaserconfig/") { print "        if: false" }' "$GRW" >"$WORK/grw-if-false.yml"
	assert 'an if:false gate step is not live' 1 python3 "$GRW_PIN" "$WORK/grw-if-false.yml"
	grep -v 'run: go test -count=1 ./tools/goreleaserconfig/' "$GRW" >"$WORK/grw-deleted.yml"
	assert 'a deleted gate step fails the pin' 1 python3 "$GRW_PIN" "$WORK/grw-deleted.yml"
	sed 's|./tools/goreleaserconfig/|./tools/othergate/|' "$GRW" >"$WORK/grw-otherpath.yml"
	assert 'a changed gate path fails the pin' 1 python3 "$GRW_PIN" "$WORK/grw-otherpath.yml"
	sed 's|run: go test -count=1 ./tools/goreleaserconfig/|run: "go test -count=1 ./tools/goreleaserconfig/"|' "$GRW" >"$WORK/grw-quoted.yml"
	assert 'a quoted run value is the same invocation' 0 python3 "$GRW_PIN" "$WORK/grw-quoted.yml"
	sed "s|run: go test -count=1 ./tools/goreleaserconfig/|run: 'go test -count=1 ./tools/goreleaserconfig/'|" "$GRW" >"$WORK/grw-squoted.yml"
	assert 'a single-quoted run value is the same invocation' 0 python3 "$GRW_PIN" "$WORK/grw-squoted.yml"
	sed 's|run: go test -count=1 ./tools/goreleaserconfig/$|run: go test -count=1 ./tools/goreleaserconfig/ # the rc channel guard|' "$GRW" >"$WORK/grw-trailing.yml"
	assert 'a trailing comment on the run line still counts' 0 python3 "$GRW_PIN" "$WORK/grw-trailing.yml"
	awk '{ print } index($0, "run: go test -count=1 ./tools/goreleaserconfig/") { print "        run: go test -count=1 ./tools/goreleaserconfig/" }' "$GRW" >"$WORK/grw-dup-run.yml"
	assert 'duplicate run keys disqualify the step' 1 python3 "$GRW_PIN" "$WORK/grw-dup-run.yml"
	assert 'an unreadable workflow fails the pin closed' 1 python3 "$GRW_PIN" "$WORK/grw-absent.yml"
else
	skip 'the lint wiring pin needs python3' 'python3 not on PATH (the lint lane still asserts its own wiring via TestCommittedWiring)'
fi

echo '=== naming-gate.sh: real mentions fail, binary-patch base85 noise does not ==='
NG="$HERE/naming-gate.sh"
if command -v python3 >/dev/null 2>&1; then
	# Names assembled at runtime so this file never spells either one.
	ng_full="$(printf '%s%s' wild berries)"
	ng_short="$(printf '%s%s' w b)"
	ng_tree() { rm -rf "$WORK/ng"; mkdir -p "$WORK/ng/docs"; printf 'clean text\n' >"$WORK/ng/docs/readme.md"; }
	ng_binary_patch() { # $1 = one line placed inside the binary block
		printf 'diff --git a/x.bin b/x.bin\nindex 1..2 100644\nGIT binary patch\nliteral 12\n%s\nzcmZ?wbhEHbWMp7uXkcIfVnzmrf\n\nliteral 0\nHcmV?d00001\n\ndiff --git a/y.txt b/y.txt\n+clean\n' "$1" >"$WORK/ng/change.patch"
	}
	ng_tree; ng_binary_patch "zq*>K|@dcWsQ;${ng_short};M7nsyfzNC>Fby"
	assert 'naming (a): short word on a base85 line in a binary block passes' 0 bash "$NG" "$WORK/ng"
	ng_tree; printf 'diff --git a/n.md b/n.md\n+ask %s about it\n' "$ng_short" >"$WORK/ng/change.patch"
	assert 'naming (b): short word on a text line of a .patch fails' 1 bash "$NG" "$WORK/ng"
	assert_contains 'naming (b) fails for the short-name reason' "the employer's short name must not appear" "$WORK/out.txt"
	ng_tree; ng_binary_patch "zq*>K|@dc ${ng_short} M7nsyf"
	assert 'naming (c): non-base85 line inside a binary block fails' 1 bash "$NG" "$WORK/ng"
	assert_contains 'naming (c) fails for the short-name reason' "the employer's short name must not appear" "$WORK/out.txt"
	ng_tree; printf 'Written at %s.\n' "$(printf '%s' "$ng_full" | tr a-z A-Z)" >"$WORK/ng/docs/history.md"
	assert 'naming (d): full name in markdown fails' 1 bash "$NG" "$WORK/ng"
	assert_contains 'naming (d) fails for the full-name reason' 'the employer name must not appear' "$WORK/out.txt"
	ng_tree
	assert 'naming (e): a clean tree passes' 0 bash "$NG" "$WORK/ng"
	ng_sig='Employer name gate'
	ng_tree; printf -- '- CI: %s\t2026-09-28T10:11:12.3456789Z ./docs/x.md:3:ask %s\n' "$ng_sig" "$ng_short" >"$WORK/ng/progress.md"
	assert 'naming (f): a historical CI echo with the step signature passes' 0 bash "$NG" "$WORK/ng"
	ng_tree; printf '{"log":"%s\\t2026-09-28T10:11:12.3456789Z ./docs/x.md:3:ask %s"}\n' "$ng_sig" "$ng_short" >"$WORK/ng/events.ndjson"
	assert 'naming (g): a JSON-escaped CI echo with the step signature passes' 0 bash "$NG" "$WORK/ng"
	ng_tree; printf '%s: ask %s about ./docs\n' "$ng_sig" "$ng_short" >"$WORK/ng/docs/notes.md"
	assert 'naming (h): the step name without timestamp and ./ is still scanned' 1 bash "$NG" "$WORK/ng"
	ng_tree; printf '  log: \342\200\246-29T01:51:52.8528587Z ./docs/x.patch:9:zq*>K|@dc %s M7\n' "$ng_short" >"$WORK/ng/progress.md"
	assert 'naming (j): a prefix-truncated CI echo (ellipsis + timestamp tail + ./) passes' 0 bash "$NG" "$WORK/ng"
	ng_tree; printf 'as said \342\200\246 ask %s about ./docs\n' "$ng_short" >"$WORK/ng/docs/notes.md"
	assert 'naming (k): prose with an ellipsis but no timestamp tail is still scanned' 1 bash "$NG" "$WORK/ng"
	ng_tree; printf 'ask %s\nand %s\n' "$ng_short" "$ng_full" >"$WORK/ng/docs/notes.md"
	assert 'naming (i): a planted mention fails' 1 bash "$NG" "$WORK/ng"
	if grep -qiF "$ng_short" "$WORK/out.txt" || grep -qiF "$ng_full" "$WORK/out.txt"; then
		bad 'naming (i): the failure report carries no line content' "planted word echoed in gate output"
	else
		ok 'naming (i): the failure report carries no line content'
	fi
	assert_contains 'naming (i) reports path:line' './docs/notes.md:1' "$WORK/out.txt"
else
	skip 'the naming gate rows need python3' 'python3 not on PATH'
fi

echo ''
printf 'gate-selftest: %d passed, %d failed' "$PASS" "$FAIL"
[ "$SKIPPED" -gt 0 ] && printf ', %d skipped (reported above, not hidden)' "$SKIPPED"
printf '\n'
[ "$FAIL" -eq 0 ] || exit 1
exit 0
