package seatprobe

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
)

func intPtr(v int) *int { return &v }

func TestValidateResourcePolicyDefaultsAndCustomBounds(t *testing.T) {
	// 1. Omitted policy -> backward-compatible macOS defaults.
	got, err := ValidateResourcePolicy(nil)
	if err != nil {
		t.Fatalf("nil policy failed: %v", err)
	}
	wantDef := ResolvedResourcePolicy{
		QoS:           ResourceQoSUtility,
		Nice:          15,
		MaxProcs:      128,
		MaxOpenFiles:  2048,
		MaxFileSizeMB: 512,
	}
	if got != wantDef {
		t.Fatalf("default policy mismatch: got %+v want %+v", got, wantDef)
	}

	// 2. Empty object {} -> identical defaults.
	gotEmpty, err := ValidateResourcePolicy(&SeatResourcePolicy{})
	if err != nil || gotEmpty != wantDef {
		t.Fatalf("empty policy mismatch: got %+v err=%v", gotEmpty, err)
	}

	// 3. Background mode with custom bounds.
	bg, err := ValidateResourcePolicy(&SeatResourcePolicy{
		QoS:           ResourceQoSBackground,
		Nice:          intPtr(20),
		MaxProcs:      intPtr(64),
		MaxOpenFiles:  intPtr(1024),
		MaxFileSizeMB: intPtr(256),
	})
	if err != nil {
		t.Fatalf("background policy failed: %v", err)
	}
	if bg.QoS != ResourceQoSBackground || bg.Nice != 20 || bg.MaxProcs != 64 || bg.MaxOpenFiles != 1024 || bg.MaxFileSizeMB != 256 {
		t.Fatalf("unexpected background policy: %+v", bg)
	}

	// 4. Opt-out QoS + explicit nice=0 + min/max boundary values.
	minPol, err := ValidateResourcePolicy(&SeatResourcePolicy{
		QoS:           ResourceQoSDefault,
		Nice:          intPtr(MinResourceNice),
		MaxProcs:      intPtr(MinResourceMaxProcs),
		MaxOpenFiles:  intPtr(MinResourceMaxOpenFiles),
		MaxFileSizeMB: intPtr(MinResourceMaxFileSizeMB),
	})
	if err != nil {
		t.Fatalf("min boundary policy failed: %v", err)
	}
	if minPol.QoS != ResourceQoSDefault || minPol.Nice != 0 || minPol.MaxProcs != 32 || minPol.MaxOpenFiles != 256 || minPol.MaxFileSizeMB != 64 {
		t.Fatalf("unexpected min boundary policy: %+v", minPol)
	}
	maxPol, err := ValidateResourcePolicy(&SeatResourcePolicy{
		QoS:           ResourceQoSUtility,
		Nice:          intPtr(MaxResourceNice),
		MaxProcs:      intPtr(MaxResourceMaxProcs),
		MaxOpenFiles:  intPtr(MaxResourceMaxOpenFiles),
		MaxFileSizeMB: intPtr(MaxResourceMaxFileSizeMB),
	})
	if err != nil {
		t.Fatalf("max boundary policy failed: %v", err)
	}
	if maxPol.Nice != 20 || maxPol.MaxProcs != 1024 || maxPol.MaxOpenFiles != 16384 || maxPol.MaxFileSizeMB != 16384 {
		t.Fatalf("unexpected max boundary policy: %+v", maxPol)
	}
}

func TestValidateResourcePolicyNegativeRefusals(t *testing.T) {
	cases := []struct {
		name string
		pol  SeatResourcePolicy
		want string
	}{
		{"unknown_qos", SeatResourcePolicy{QoS: "realtime"}, "resource_policy.qos"},
		{"uppercase_qos", SeatResourcePolicy{QoS: "UTILITY"}, "resource_policy.qos"},
		{"padded_qos", SeatResourcePolicy{QoS: " utility"}, "resource_policy.qos"},
		{"negative_nice", SeatResourcePolicy{Nice: intPtr(-1)}, "resource_policy.nice"},
		{"nice_too_high", SeatResourcePolicy{Nice: intPtr(21)}, "resource_policy.nice"},
		{"max_procs_zero", SeatResourcePolicy{MaxProcs: intPtr(0)}, "resource_policy.max_procs"},
		{"max_procs_low", SeatResourcePolicy{MaxProcs: intPtr(31)}, "resource_policy.max_procs"},
		{"max_procs_high", SeatResourcePolicy{MaxProcs: intPtr(1025)}, "resource_policy.max_procs"},
		{"max_open_files_zero", SeatResourcePolicy{MaxOpenFiles: intPtr(0)}, "resource_policy.max_open_files"},
		{"max_open_files_low", SeatResourcePolicy{MaxOpenFiles: intPtr(255)}, "resource_policy.max_open_files"},
		{"max_open_files_high", SeatResourcePolicy{MaxOpenFiles: intPtr(16385)}, "resource_policy.max_open_files"},
		{"max_file_size_zero", SeatResourcePolicy{MaxFileSizeMB: intPtr(0)}, "resource_policy.max_file_size_mb"},
		{"max_file_size_low", SeatResourcePolicy{MaxFileSizeMB: intPtr(63)}, "resource_policy.max_file_size_mb"},
		{"max_file_size_high", SeatResourcePolicy{MaxFileSizeMB: intPtr(16385)}, "resource_policy.max_file_size_mb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateResourcePolicy(&tc.pol); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Unknown JSON fields inside resource_policy must also be rejected by LoadSeatConfig.
	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad-seat.json")
	raw := `{"version":"seat-config/v1","seat":"worker-a","user":"hw-worker-a","home":"/opt/curator/seats/worker-a","resource_policy":{"qos":"utility","bogus_knob":1}}`
	if err := os.WriteFile(badPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSeatConfig(badPath); err == nil {
		t.Fatal("expected unknown field in resource_policy to fail decoding")
	}

	// Invalid range inside SeatConfig.Validate fails closed.
	cfgPath := filepath.Join(dir, "bad-range.json")
	rawRange := `{"version":"seat-config/v1","seat":"worker-a","user":"hw-worker-a","home":"/opt/curator/seats/worker-a","resource_policy":{"max_procs":16}}`
	if err := os.WriteFile(cfgPath, []byte(rawRange), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadSeatConfig(cfgPath)
	if err != nil {
		t.Fatalf("unexpected decode error: %v", err)
	}
	sctx := SafetyContext{
		CurrentUser:  "operator",
		OperatorHome: "/Users/operator",
		LookupUser:   func(name string) UserAccount { return UserAccount{Exists: false, Username: name} },
	}
	if err := cfg.Validate(sctx); err == nil || !strings.Contains(err.Error(), "resource_policy.max_procs") {
		t.Fatalf("expected SeatConfig.Validate to refuse max_procs=16, got %v", err)
	}
}

func TestWrapWithResourcePolicyArgvAndDryRunRender(t *testing.T) {
	base := ExecSpec{
		Binary: sandboxExecBinary,
		Args:   []string{"-f", "/opt/curator/etc/sandbox/seat-a.sb", "/opt/curator/bin/curator-host", "start"},
		Dir:    "/opt/curator/seats/seat-a/work",
		Env:    []string{"HOME=/opt/curator/seats/seat-a"},
	}

	// 1. Default utility mode: sh (minimal env) -> taskpolicy -c utility -> nice -n 15 -> sandbox-exec -> env -i <seatEnv> -> target.
	wrappedDef := wrapWithResourcePolicy(base, DefaultResourcePolicy())
	wantDef := []string{
		"-c", rlimitExecScript, "curator-seat-rlimit", "128", "2048", "512",
		taskpolicyBinary, "-c", "utility",
		niceBinary, "-n", "15",
		sandboxExecBinary, "-f", "/opt/curator/etc/sandbox/seat-a.sb", envBinary, "-i", "HOME=/opt/curator/seats/seat-a", "/opt/curator/bin/curator-host", "start",
	}
	if wrappedDef.Binary != rlimitShellBinary || !slices.Equal(wrappedDef.Args, wantDef) {
		t.Fatalf("utility wrapper mismatch:\ngot:  %s %v\nwant: %s %v", wrappedDef.Binary, wrappedDef.Args, rlimitShellBinary, wantDef)
	}
	if !slices.Equal(wrappedDef.Env, []string{"PATH=/usr/bin:/bin"}) {
		t.Fatalf("outer shell env must be minimal PATH=/usr/bin:/bin, got %v", wrappedDef.Env)
	}

	// 2. Background mode: sh -> taskpolicy -b -> nice -n 18 -> sandbox-exec -> env -i.
	bgPol := ResolvedResourcePolicy{QoS: ResourceQoSBackground, Nice: 18, MaxProcs: 64, MaxOpenFiles: 1024, MaxFileSizeMB: 256}
	wrappedBG := wrapWithResourcePolicy(base, bgPol)
	wantBG := []string{
		"-c", rlimitExecScript, "curator-seat-rlimit", "64", "1024", "256",
		taskpolicyBinary, "-b",
		niceBinary, "-n", "18",
		sandboxExecBinary, "-f", "/opt/curator/etc/sandbox/seat-a.sb", envBinary, "-i", "HOME=/opt/curator/seats/seat-a", "/opt/curator/bin/curator-host", "start",
	}
	if !slices.Equal(wrappedBG.Args, wantBG) {
		t.Fatalf("background wrapper mismatch:\ngot:  %v\nwant: %v", wrappedBG.Args, wantBG)
	}

	// 3. Default QoS opt-out + nice=0: omits both taskpolicy and nice, keeps rlimits + sandbox-exec -> env -i.
	optOut := ResolvedResourcePolicy{QoS: ResourceQoSDefault, Nice: 0, MaxProcs: 256, MaxOpenFiles: 4096, MaxFileSizeMB: 1024}
	wrappedOpt := wrapWithResourcePolicy(base, optOut)
	wantOpt := []string{
		"-c", rlimitExecScript, "curator-seat-rlimit", "256", "4096", "1024",
		sandboxExecBinary, "-f", "/opt/curator/etc/sandbox/seat-a.sb", envBinary, "-i", "HOME=/opt/curator/seats/seat-a", "/opt/curator/bin/curator-host", "start",
	}
	if !slices.Equal(wrappedOpt.Args, wantOpt) {
		t.Fatalf("opt-out wrapper mismatch:\ngot:  %v\nwant: %v", wrappedOpt.Args, wantOpt)
	}

	// 4. SeatUp --dry-run with custom background resource_policy in seat manifest renders clearly.
	f := newNativeFixture(t)
	o := f.liveOptions()
	manifestPath := filepath.Join(f.registry, f.seat+".json")
	cfg, err := LoadSeatConfig(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ResourcePolicy = &SeatResourcePolicy{
		QoS:           ResourceQoSBackground,
		Nice:          intPtr(19),
		MaxProcs:      intPtr(96),
		MaxOpenFiles:  intPtr(1024),
		MaxFileSizeMB: intPtr(256),
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	nativeWrite(t, manifestPath, raw, 0o644)

	o.DryRun = true
	o.GetEUID = func() int { return MinSeatUID + 1 }
	b, err := SeatUp(context.Background(), o)
	if err != nil || !b.OK {
		t.Fatalf("dry-run SeatUp failed: %+v err=%v", b, err)
	}
	rendered := RenderSeatUpBatch(b)
	wantLine := "resource_policy qos=background nice=19 max_procs=96 max_open_files=1024 max_file_size_mb=256"
	if !strings.Contains(rendered, wantLine) {
		t.Fatalf("expected dry-run render to include %q, got:\n%s", wantLine, rendered)
	}
	if !slices.Contains(b.Seats[0].Steps[3].Command, "-b") || !slices.Contains(b.Seats[0].Steps[3].Command, "96") {
		t.Fatalf("expected background taskpolicy and max_procs=96 in sanctuary_start command: %v", b.Seats[0].Steps[3].Command)
	}
}

func TestResourcePolicyLiveEnforcementDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt + taskpolicy + rlimit enforcement test runs on darwin only")
	}
	for _, bin := range []string{rlimitShellBinary, taskpolicyBinary, niceBinary, sandboxExecBinary, "/usr/bin/python3"} {
		if _, err := os.Stat(bin); err != nil {
			t.Skipf("required system binary %s unavailable: %v", bin, err)
		}
	}

	fw := seatfirewall.NewMacOSSeatbeltBackend()
	plan, err := fw.Plan(seatfirewall.Policy{
		SeatName:            "rlimitprobe",
		SeatUID:             64001,
		OperatorUID:         501,
		ProxyPort:           49199,
		ProxyLoopbackFamily: "ipv4",
	})
	if err != nil {
		t.Fatal(err)
	}
	profPath := filepath.Join(t.TempDir(), "rlimitprobe.sb")
	if err := os.WriteFile(profPath, []byte(plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}

	pyCheck := `
import ctypes, json, os, resource
libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib')
res = {
    'nice': os.nice(0),
    'bg': libc.getpriority(4, 0),
    'nproc': list(resource.getrlimit(resource.RLIMIT_NPROC)),
    'nofile': list(resource.getrlimit(resource.RLIMIT_NOFILE)),
    'fsize': list(resource.getrlimit(resource.RLIMIT_FSIZE)),
    'raise_blocked': {},
    'lower_nice_blocked': False,
}
for name, kind, higher in [
    ('nproc', resource.RLIMIT_NPROC, 256),
    ('nofile', resource.RLIMIT_NOFILE, 4096),
    ('fsize', resource.RLIMIT_FSIZE, 512 * 1024 * 1024 + 1),
]:
    try:
        resource.setrlimit(kind, (higher, higher))
        res['raise_blocked'][name] = False
    except (OSError, ValueError):
        res['raise_blocked'][name] = True
try:
    os.nice(-1)
except PermissionError:
    res['lower_nice_blocked'] = True
print(json.dumps(res))
`

	for _, tc := range []struct {
		name   string
		pol    ResolvedResourcePolicy
		wantBG int
	}{
		{"utility_default", DefaultResourcePolicy(), 0},
		{"background_strict", ResolvedResourcePolicy{QoS: ResourceQoSBackground, Nice: 15, MaxProcs: 128, MaxOpenFiles: 2048, MaxFileSizeMB: 512}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := wrapWithResourcePolicy(ExecSpec{
				Binary: sandboxExecBinary,
				Args:   []string{"-f", profPath, "/usr/bin/python3", "-c", pyCheck},
			}, tc.pol)
			out, err := exec.Command(spec.Binary, spec.Args...).CombinedOutput()
			if err != nil {
				t.Fatalf("wrapped sandbox-exec failed: %v\noutput:\n%s", err, string(out))
			}
			var got struct {
				Nice             int             `json:"nice"`
				BG               int             `json:"bg"`
				NProc            []int64         `json:"nproc"`
				NoFile           []int64         `json:"nofile"`
				FSize            []int64         `json:"fsize"`
				RaiseBlocked     map[string]bool `json:"raise_blocked"`
				LowerNiceBlocked bool            `json:"lower_nice_blocked"`
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("decoding probe output %q: %v", string(out), err)
			}
			if got.Nice != 15 {
				t.Fatalf("nice=%d want 15", got.Nice)
			}
			if got.BG != tc.wantBG {
				t.Fatalf("PRIO_DARWIN_BG=%d want %d", got.BG, tc.wantBG)
			}
			if !slices.Equal(got.NProc, []int64{128, 128}) {
				t.Fatalf("RLIMIT_NPROC=%v want [128 128]", got.NProc)
			}
			if !slices.Equal(got.NoFile, []int64{2048, 2048}) {
				t.Fatalf("RLIMIT_NOFILE=%v want [2048 2048]", got.NoFile)
			}
			const wantBytes = int64(512 * 1024 * 1024)
			if !slices.Equal(got.FSize, []int64{wantBytes, wantBytes}) {
				t.Fatalf("RLIMIT_FSIZE=%v want [%d %d]", got.FSize, wantBytes, wantBytes)
			}
			for _, k := range []string{"nproc", "nofile", "fsize"} {
				if !got.RaiseBlocked[k] {
					t.Fatalf("unprivileged child was able to raise hard limit %s", k)
				}
			}
			if !got.LowerNiceBlocked {
				t.Fatal("unprivileged child was able to lower nice priority")
			}
		})
	}
}
