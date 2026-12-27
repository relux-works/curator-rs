package seatprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
)

// GO-P0-2: SHELLOPTS=xtrace + PS4=$(...) MUST NOT execute outside Seatbelt and MUST be
// rejected by v2 config validation and ResolveSeatEnvV2.
func TestDIR251ShellOptsPS4PreSandboxEscapeBlocked(t *testing.T) {
	// 1. reservedV2EnvKeys / isShellInjectionEnvKey blocks shell injection env vars.
	for _, badKey := range []string{"SHELLOPTS", "PS4", "BASHOPTS", "BASH_ENV", "ENV", "IFS", "CDPATH", "GLOBIGNORE", "FPATH", "ZDOTDIR", "BASH_FUNC_foo"} {
		if !isReservedV2EnvKey(badKey) || !isShellInjectionEnvKey(badKey) {
			t.Fatalf("expected %q to be blocked as reserved/shell-injection env key", badKey)
		}
	}

	// 2. wrapWithResourcePolicy isolates outer /bin/sh env to PATH=/usr/bin:/bin and strips SHELLOPTS/PS4.
	canary := filepath.Join(t.TempDir(), "unsandboxed-pwn")
	base := ExecSpec{
		Binary: sandboxExecBinary,
		Args:   []string{"-f", "/opt/curator/etc/sandbox/test.sb", "/usr/bin/true"},
		Env: []string{
			"HOME=/opt/curator/seats/test",
			"SHELLOPTS=xtrace",
			"PS4=$(touch " + canary + ") ",
		},
	}
	wrapped := wrapWithResourcePolicy(base, DefaultResourcePolicy())
	if !slices.Equal(wrapped.Env, []string{"PATH=/usr/bin:/bin"}) {
		t.Fatalf("outer shell env leaked seat vars: %v", wrapped.Env)
	}
	for _, arg := range wrapped.Args {
		if strings.HasPrefix(arg, "SHELLOPTS=") || strings.HasPrefix(arg, "PS4=") {
			t.Fatalf("dangerous shell env var survived into sandboxed env argv: %q", arg)
		}
	}

	// 3. Live Darwin execution proves SHELLOPTS/PS4 payload never executes outside Seatbelt.
	if runtime.GOOS == "darwin" {
		if _, err := os.Stat(sandboxExecBinary); err == nil {
			fw := seatfirewall.NewMacOSSeatbeltBackend()
			plan, err := fw.Plan(seatfirewall.Policy{
				SeatName:       "dir251p0",
				SeatUID:        64011,
				OperatorUID:    501,
				UnixSocketOnly: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			profPath := filepath.Join(t.TempDir(), "dir251p0.sb")
			if err := os.WriteFile(profPath, []byte(plan.Rules), 0o600); err != nil {
				t.Fatal(err)
			}
			liveSpec := wrapWithResourcePolicy(ExecSpec{
				Binary: sandboxExecBinary,
				Args:   []string{"-f", profPath, "/usr/bin/true"},
				Env: []string{
					"HOME=" + t.TempDir(),
					"SHELLOPTS=xtrace",
					"PS4=$(touch " + canary + ") ",
				},
			}, DefaultResourcePolicy())
			cmd := exec.Command(liveSpec.Binary, liveSpec.Args...)
			cmd.Env = liveSpec.Env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("wrapped sandbox-exec failed: %v\n%s", err, string(out))
			}
			if _, err := os.Stat(canary); err == nil {
				t.Fatal("PRE-SANDBOX SHELL ESCAPE: SHELLOPTS+PS4 executed outside Seatbelt!")
			}
		}
	}
}

// GO-P0-4, P0-5, P0-6, P0-7, P0-8: Symlink traps inside seatHome MUST fail closed without
// touching, deleting, or overwriting external host targets.
func TestDIR251SeatHomeSymlinkTrapsFailClosed(t *testing.T) {
	root := t.TempDir()
	seatHome := filepath.Join(root, "seat")
	victimDir := filepath.Join(root, "victim")
	if err := os.MkdirAll(seatHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(victimDir, "id_ed25519")
	victimPEM := "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_VICTIM_KEY\n-----END OPENSSH PRIVATE KEY-----\n"
	if err := os.WriteFile(victimFile, []byte(victimPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	// P0-8: ProvisionZeroSecret MUST refuse symlinked .ssh and NEVER delete victim's private key.
	if err := os.Symlink(victimDir, filepath.Join(seatHome, ".ssh")); err != nil {
		t.Fatal(err)
	}
	if _, err := ProvisionZeroSecret(ZeroSecretOptions{
		SeatName:      "s1",
		SeatUser:      "hw-s1",
		SeatHome:      seatHome,
		SigningPubKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test",
		Apply:         true,
		GetEUID:       func() int { return 501 },
	}); err == nil {
		t.Fatal("ProvisionZeroSecret followed symlinked .ssh")
	}
	if raw, err := os.ReadFile(victimFile); err != nil || string(raw) != victimPEM {
		t.Fatalf("victim private key was modified or deleted via .ssh symlink: err=%v", err)
	}
	_ = os.Remove(filepath.Join(seatHome, ".ssh"))

	// P0-4: EnsureSeatWorkspaceAndPlan MUST refuse symlinked workspace inside seatHome.
	if err := os.Symlink(victimDir, filepath.Join(seatHome, "workspace")); err != nil {
		t.Fatal(err)
	}
	pol := ResolvedSeatPolicy{
		Config: SeatConfig{Home: seatHome},
		Runtime: SeatRuntimeConfig{
			Workspace: filepath.Join(seatHome, "workspace"),
			Command:   []string{"/usr/bin/true"},
		},
		ResolvedSanctuaryHome: filepath.Join(seatHome, ".curator-host"),
		ResolvedPlanFile:      filepath.Join(seatHome, ".curator-host", "sessions", "s1", "plan.json"),
	}
	if _, err := EnsureSeatWorkspaceAndPlan(pol, 501, 20, nil, false); err == nil {
		t.Fatal("EnsureSeatWorkspaceAndPlan followed symlinked workspace")
	}
	_ = os.Remove(filepath.Join(seatHome, "workspace"))

	// P0-6: unlinkConfinedAt MUST refuse escaping through a symlinked subdir inside .curator-proxy.
	proxyDir := filepath.Join(seatHome, ".curator-proxy")
	if err := os.MkdirAll(proxyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(proxyDir, "codex")); err != nil {
		t.Fatal(err)
	}
	homeFD, err := openPinnedSeatHomeFD(seatHome)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.NewFile(uintptr(homeFD), seatHome).Close() }()
	proxyFD, err := openExistingSubdirAt(homeFD, ".curator-proxy")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.NewFile(uintptr(proxyFD), proxyDir).Close() }()
	if err := unlinkConfinedAt(proxyFD, "codex/id_ed25519"); err == nil {
		t.Fatal("unlinkConfinedAt followed symlinked subdir")
	}
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("victim file deleted via symlinked proxy subdir: %v", err)
	}

	// P0-7: ensureOwnedDirChainFD MUST refuse symlinked .curator-seat inside seatHome.
	if err := os.Symlink(victimDir, filepath.Join(seatHome, ".curator-seat")); err != nil {
		t.Fatal(err)
	}
	if fd, err := ensureOwnedDirChainFD(filepath.Join(seatHome, ".curator-seat", "claude"), seatHome, UserAccount{}, nil); err == nil {
		_ = os.NewFile(uintptr(fd), "").Close()
		t.Fatal("ensureOwnedDirChainFD followed symlinked .curator-seat")
	}

	// P1-11: ValidateExistingSessionPlan MUST refuse symlinked plan.json.
	symPlan := filepath.Join(seatHome, "plan-link.json")
	if err := os.Symlink(victimFile, symPlan); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateExistingSessionPlan(symPlan); err == nil {
		t.Fatal("ValidateExistingSessionPlan followed symlink")
	}
}

// GO-P1-9, P1-10, P1-12, P1-13 & P2 controls.
func TestDIR251ProbePathIsolationSyncBinsAndRedactionControls(t *testing.T) {
	// P1-9: WriteArtifacts refuses symlinked outDir.
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	_ = os.MkdirAll(realDir, 0o700)
	symDir := filepath.Join(root, "sym")
	_ = os.Symlink(realDir, symDir)
	if err := WriteArtifacts(symDir, ProbeReport{User: "hw-s1"}); err == nil {
		t.Fatal("WriteArtifacts followed symlinked output directory")
	}

	// P1-10: BuildUserExecSpec puts trusted /opt/curator/bin BEFORE seatHome/.local/bin.
	spec, err := BuildUserExecSpec(ExecModeSudo, "hw-testseat", "", "/opt/curator/seats/testseat", nil, "/usr/bin/true", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	pathVal := ""
	for _, arg := range spec.Args {
		if strings.HasPrefix(arg, "PATH=") {
			pathVal = strings.TrimPrefix(arg, "PATH=")
		}
	}
	optIdx := strings.Index(pathVal, "/opt/curator/bin")
	localIdx := strings.Index(pathVal, "/opt/curator/seats/testseat/.local/bin")
	if optIdx < 0 || localIdx < 0 || optIdx > localIdx {
		t.Fatalf("expected /opt/curator/bin before seat .local/bin in PATH=%q", pathVal)
	}

	// P1-12: CheckIsolation fails closed on ExitCode == -1 (spawn failure) and symlink SeatHome.
	if err := ValidateSeatHome("/System/Volumes/Data/Users/victim", ""); err == nil {
		t.Fatal("ValidateSeatHome accepted /System/Volumes/Data alias")
	}
	symHome := filepath.Join(root, "sym-home")
	_ = os.Symlink(realDir, symHome)
	if meta := defaultStatHome(symHome); meta.Err == nil || meta.IsDir {
		t.Fatalf("defaultStatHome accepted symlink home: %+v", meta)
	}
	isoRep, err := CheckIsolation(context.Background(), CheckIsolationOptions{
		User:         "hw-iso",
		SeatHome:     realDir,
		OperatorHome: root,
		Runner: &funcRunner{fn: func(_ context.Context, spec ExecSpec) ExecResult {
			return ExecResult{ExitCode: -1, Err: os.ErrPermission}
		}},
		StatHome: func(string) HomeMeta {
			return HomeMeta{Exists: true, IsDir: true, Mode: os.ModeDir | 0o700, UID: 505}
		},
		LookupUser: func(u string) UserAccount {
			return UserAccount{Exists: true, Username: u, UID: 505, GID: 20, HomeDir: realDir}
		},
		PathExists:  func(string) bool { return true },
		ScanSecrets: func(string) ([]SecretFinding, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if isoRep.Passed {
		t.Fatal("CheckIsolation passed vacuously when boundary probes returned ExitCode=-1")
	}

	// P1-13: atomicCopyExecutableVerified refuses digest mismatch before publishing dest.
	srcBin := filepath.Join(root, "src-bin")
	dstBin := filepath.Join(root, "dst-bin")
	_ = os.WriteFile(srcBin, []byte("#!/bin/sh\necho ok\n"), 0o755)
	if err := atomicCopyExecutableVerified(srcBin, dstBin, strings.Repeat("0", 64), false); err == nil {
		t.Fatal("atomicCopyExecutableVerified published binary with mismatched sha256")
	}
	if _, err := os.Stat(dstBin); !os.IsNotExist(err) {
		t.Fatal("unverified binary left behind at destination after hash mismatch")
	}

	// P2: validateV2ProxyAPIs rejects non-loopback http://127.example.com and case-folded unsafeHomePaths.
	if err := validateV2ProxyAPIs([]SeatProxyAPIMountSpec{{
		Provider:  "demo",
		Mount:     "/demo",
		Upstream:  "http://127.example.com:8080",
		TokenFile: filepath.Join(root, "tok"),
	}}, root); err == nil {
		t.Fatal("validateV2ProxyAPIs accepted non-loopback http://127.example.com")
	}

	// P2: ScanSeatForSecrets catches real token inside .git/config while skipping .git/objects.
	gitHome := filepath.Join(root, "githome")
	_ = os.MkdirAll(filepath.Join(gitHome, ".git", "objects"), 0o700)
	_ = os.WriteFile(filepath.Join(gitHome, ".git", "config"), []byte("[remote \"origin\"]\n\turl = https://x:ghp_1234567890abcdef1234567890abcdef@github.com/org/repo.git\n"), 0o600)
	findings, serr := ScanSeatForSecrets(gitHome)
	if serr != nil || len(findings) == 0 {
		t.Fatalf("expected ScanSeatForSecrets to catch token in .git/config, got findings=%+v err=%v", findings, serr)
	}

	// P2: RedactSecrets scrubs github_pat_, gloas-, Google refresh 1//0..., and PGP private keys.
	sample := "gh=github_pat_11AABBCCDD112233445566 gl=gloas-abcdef01234567890123 ref=1//0gABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -----BEGIN PGP PRIVATE KEY BLOCK-----\nabc"
	red := RedactSecrets(sample)
	for _, leaked := range []string{"github_pat_", "gloas-", "1//0g", "BEGIN PGP PRIVATE KEY"} {
		if strings.Contains(red, leaked) {
			t.Fatalf("RedactSecrets failed to scrub %q in %q", leaked, red)
		}
	}

	// Gate-2 R1 P1-1: SyncSeatProxyArtifactsWithRunDir permits exact root-owned 3770 run root
	// while still refusing 2770 (non-sticky), 3777 (world-writable), or unrelated 3770 ancestor.
	runBase := filepath.Join(root, "run-root")
	envDir := filepath.Join(runBase, "s1", "proxy", "env")
	if err := os.MkdirAll(envDir, 0o755); err != nil {
		t.Fatal(err)
	}
	caBytes := []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")
	if err := os.WriteFile(filepath.Join(envDir, "ca-bundle.pem"), caBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	caSum := sha256.Sum256(caBytes)
	caHex := "sha256:" + hex.EncodeToString(caSum[:])
	seatH := filepath.Join(root, "seat-p1-1")
	_ = os.MkdirAll(seatH, 0o700)
	prevOwner := effectiveOwnerUID
	t.Cleanup(func() { effectiveOwnerUID = prevOwner })
	canonRunBase := canonicalizeDarwinPrefix(runBase)
	effectiveOwnerUID = func(p string, st syscall.Stat_t) uint32 {
		if strings.EqualFold(canonicalizeDarwinPrefix(p), canonRunBase) {
			return 0
		}
		return st.Uid
	}
	// 3770 on exact configured runBase MUST succeed!
	if err := os.Chmod(runBase, os.ModeSticky|os.ModeSetgid|0o770); err != nil {
		t.Fatal(err)
	}
	if err := SyncSeatProxyArtifactsWithRunDir(seatH, envDir, runBase, os.Geteuid(), 64100, 20, map[string]string{"ca-bundle.pem": caHex}, caHex, false); err != nil {
		t.Fatalf("SyncSeatProxyArtifactsWithRunDir rejected valid root-owned 3770 run root: %v", err)
	}
	// Without allowedRunDir, 3770 MUST be refused!
	if err := SyncSeatProxyArtifactsWithRunDir(seatH, envDir, "", os.Geteuid(), 64100, 20, map[string]string{"ca-bundle.pem": caHex}, caHex, false); err == nil {
		t.Fatal("SyncSeatProxyArtifacts accepted 3770 ancestor without explicit allowedRunDir")
	}
	// 2770 (no sticky) MUST be refused even with allowedRunDir!
	if err := os.Chmod(runBase, os.ModeSetgid|0o770); err != nil {
		t.Fatal(err)
	}
	if err := SyncSeatProxyArtifactsWithRunDir(seatH, envDir, runBase, os.Geteuid(), 64100, 20, map[string]string{"ca-bundle.pem": caHex}, caHex, false); err == nil {
		t.Fatal("SyncSeatProxyArtifactsWithRunDir accepted non-sticky 2770 run root")
	}
	// 3777 (world-writable) MUST be refused even with allowedRunDir!
	if err := os.Chmod(runBase, os.ModeSticky|os.ModeSetgid|0o777); err != nil {
		t.Fatal(err)
	}
	if err := SyncSeatProxyArtifactsWithRunDir(seatH, envDir, runBase, os.Geteuid(), 64100, 20, map[string]string{"ca-bundle.pem": caHex}, caHex, false); err == nil {
		t.Fatal("SyncSeatProxyArtifactsWithRunDir accepted world-writable 3777 run root")
	}
	_ = os.Chmod(runBase, 0o755)

	// Gate-2 R1 P1-3: convergeExistingRegularAt detaches hardlinks instead of fchmodding linked inode.
	convDir := filepath.Join(root, "conv")
	_ = os.MkdirAll(convDir, 0o700)
	other := filepath.Join(convDir, "other")
	target := filepath.Join(convDir, "target")
	_ = os.WriteFile(other, []byte("same\n"), 0o600)
	_ = os.Link(other, target)
	sumSame := sha256.Sum256([]byte("same\n"))
	convFD, err := openPinnedSeatHomeFD(convDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(convFD) }()
	matched, cerr := convergeExistingRegularAt(convFD, "target", hex.EncodeToString(sumSame[:]), 0o644, 0, 0, false)
	if cerr != nil || matched {
		t.Fatalf("expected hardlinked target to force atomic replacement (matched=false), got matched=%v err=%v", matched, cerr)
	}
	if info, _ := os.Stat(other); info.Mode().Perm() != 0o600 {
		t.Fatalf("hardlink peer mode mutated to %04o", info.Mode().Perm())
	}

	// Gate-2 R1/R2 P1-4: SanctuaryStart fails closed on malformed JSON or nonpositive host_pid
	// using a short fixture path so runner invocation, specific error, and stop rollback are exercised.
	shortHome, err := os.MkdirTemp("/tmp", "s1-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortHome) })
	for _, tc := range []struct {
		exitCode int
		stdout   string
		wantErr  string
	}{
		{0, "not-json", "decoding sanctuary start output"},
		{0, `{"code":"ok","host_pid":0}`, "missing positive host_pid"},
		{1, "", "sanctuary start failed (exit=1)"},
	} {
		startCalled := false
		stopCalled := false
		_, serr := SanctuaryStart(context.Background(), SanctuaryStartOptions{
			Seat:   "r1sanct",
			DryRun: false,
			Runner: &funcRunner{fn: func(_ context.Context, spec ExecSpec) ExecResult {
				joined := strings.Join(spec.Args, " ")
				if strings.Contains(joined, `command -v "$1"`) {
					return ExecResult{ExitCode: 0, Stdout: "/opt/curator/bin/curator-host\n"}
				}
				if strings.Contains(joined, "curator-host start") {
					startCalled = true
					return ExecResult{ExitCode: tc.exitCode, Stdout: tc.stdout}
				}
				if strings.Contains(joined, "curator-host stop") {
					stopCalled = true
					return ExecResult{ExitCode: 0}
				}
				return ExecResult{ExitCode: 0}
			}},
			LookupUser: func(name string) UserAccount {
				return UserAccount{Exists: true, Username: name, UID: 505, GID: 20, HomeDir: shortHome}
			},
			ResolveSandboxProfile: func(seat string, _ uint32, _ string) (string, []string, error) {
				return "/opt/curator/etc/sandbox/" + seat + ".sb", nil, nil
			},
		})
		if !startCalled || !stopCalled {
			t.Fatalf("expected start (%v) and rollback stop (%v) for exit=%d %q (err=%v)", startCalled, stopCalled, tc.exitCode, tc.stdout, serr)
		}
		if serr == nil || !strings.Contains(serr.Error(), tc.wantErr) {
			t.Fatalf("expected error containing %q for exit=%d %q, got %v", tc.wantErr, tc.exitCode, tc.stdout, serr)
		}
	}
	// WaitUntilLiveSandboxed MUST fail closed separately for non-root AND missing-lock root admission,
	// asserting the specific admission-unavailable error.
	dummyLock := &seatLifecycleLock{}
	for _, admCase := range []struct {
		name string
		adm  *SeatSandboxAdmission
	}{
		{"non_root_with_lock", &SeatSandboxAdmission{euid: 501, seatUID: 505, lock: dummyLock}},
		{"root_missing_lock", &SeatSandboxAdmission{euid: 0, seatUID: 505, lock: nil}},
	} {
		if _, werr := admCase.adm.WaitUntilLiveSandboxed(context.Background(), "/tmp/nonexistent.sock", 12345, 50*time.Millisecond); werr == nil || !strings.Contains(werr.Error(), "seat sandbox admission unavailable") {
			t.Fatalf("%s: expected admission-unavailable error, got %v", admCase.name, werr)
		}
	}
	// Strict detached registration MUST reject disappeared PIDs instead of succeeding as a no-op.
	if _, rerr := registerAdmittedProcessMode(context.Background(), root, "r1sanct", 999999, "sha256:abc", nil, true, func(int) (ProcessIdentity, error) {
		return ProcessIdentity{}, os.ErrNotExist
	}); rerr == nil || !strings.Contains(rerr.Error(), "disappeared") {
		t.Fatalf("expected strict detached registration to fail on disappeared PID, got %v", rerr)
	}

	// Gate-2 R2 P1-6: readerContainsPrivateKeyPEM detects PEM key beyond 128 KiB and fails closed on overflow.
	deepKey := strings.Repeat("X", 200*1024) + "\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
	if found, rerr := readerContainsPrivateKeyPEM(strings.NewReader(deepKey), 1<<20); rerr != nil || !found {
		t.Fatalf("readerContainsPrivateKeyPEM missed PEM key after 128 KiB: found=%v err=%v", found, rerr)
	}
	if _, rerr := readerContainsPrivateKeyPEM(strings.NewReader(strings.Repeat("A", 2048)), 1024); rerr == nil {
		t.Fatal("readerContainsPrivateKeyPEM did not fail closed on maxBytes overflow")
	}

	// Gate-2 R1/R2 P1-10/P2-4: buildSettingsWithTokenEnv fails closed on JSON null, empty file, env:null, and symlink.
	for _, badBody := range []string{"null\n", "   \n", `{"env":null}`} {
		badSettings := filepath.Join(root, "bad-settings.json")
		_ = os.WriteFile(badSettings, []byte(badBody), 0o600)
		if _, err := buildSettingsWithTokenEnv(badSettings, "K", "V"); err == nil {
			t.Fatalf("buildSettingsWithTokenEnv accepted %q", badBody)
		}
	}
	symSettings := filepath.Join(root, "sym-settings.json")
	_ = os.Symlink(filepath.Join(root, "bad-settings.json"), symSettings)
	if _, err := buildSettingsWithTokenEnv(symSettings, "K", "V"); err == nil {
		t.Fatal("buildSettingsWithTokenEnv accepted symlink settings path")
	}

	// Gate-2 R1 P1-12: WriteArtifacts preserves existing caller-selected directory permissions.
	existingOut := filepath.Join(root, "existing-out")
	if err := os.MkdirAll(existingOut, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(existingOut, 0o755)
	if err := WriteArtifacts(existingOut, ProbeReport{User: "u"}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(existingOut); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("WriteArtifacts mutated existing output directory mode to %04o (err=%v)", info.Mode().Perm(), err)
	}
}

type funcRunner struct {
	fn func(context.Context, ExecSpec) ExecResult
}

func (r *funcRunner) Run(ctx context.Context, spec ExecSpec) ExecResult {
	return r.fn(ctx, spec)
}
