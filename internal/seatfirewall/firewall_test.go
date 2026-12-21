package seatfirewall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacOSPFBackendHardRefusesDeadlockingUserRules(t *testing.T) {
	pf := NewMacOSPFBackend()
	if _, err := pf.Plan(Policy{SeatName: "fleettest", SeatUID: 503, OperatorUID: 501, ProxyPort: 41234}); !errors.Is(err, ErrPFUserRulesDeadlock) {
		t.Fatalf("expected ErrPFUserRulesDeadlock from MacOSPFBackend.Plan, got %v", err)
	}
	for _, rules := range []string{
		"block return out quick proto { tcp udp } all user 503\n",
		"block return out quick proto tcp all user = 503\nblock return out quick proto udp all user = 503\n",
		"block out quick all group 502\n",
	} {
		if err := pf.ValidateRules(503, rules); !errors.Is(err, ErrPFUserRulesDeadlock) {
			t.Fatalf("expected ErrPFUserRulesDeadlock from MacOSPFBackend.ValidateRules(%q), got %v", rules, err)
		}
		if err := pf.ValidateLoadedRules(503, 41234, rules); !errors.Is(err, ErrPFUserRulesDeadlock) {
			t.Fatalf("expected ErrPFUserRulesDeadlock from MacOSPFBackend.ValidateLoadedRules, got %v", err)
		}
	}
}

func TestMacOSPFSubAnchorIsDirectChildOfComApple(t *testing.T) {
	maxSeat := "a" + strings.Repeat("b", 28)
	for _, seat := range []string{"fleettest", "hw_seat-01", maxSeat} {
		t.Run(seat, func(t *testing.T) {
			anchor, err := SubAnchorForSeat(seat)
			if err != nil {
				t.Fatalf("SubAnchorForSeat(%q) failed: %v", seat, err)
			}
			want := "com.apple/works.relux.curator-seat-" + seat
			if anchor != want || strings.Count(anchor, "/") != 1 {
				t.Fatalf("anchor=%q want=%q", anchor, want)
			}
			child, ok := strings.CutPrefix(anchor, "com.apple/")
			if !ok || strings.Contains(child, "/") || len(child) > MaxMacOSPFAnchorChildLen {
				t.Fatalf("invalid child anchor %q", anchor)
			}
			cmd, err := LegacyPFTeardownCommand(seat)
			if err != nil || cmd != `pfctl -a "`+want+`" -F all` {
				t.Fatalf("LegacyPFTeardownCommand(%q) = %q, %v", seat, cmd, err)
			}
		})
	}
	for _, badSeat := range []string{"a/b", "a" + strings.Repeat("b", 29), "../escape"} {
		if got, err := SubAnchorForSeat(badSeat); err == nil {
			t.Fatalf("SubAnchorForSeat(%q) unexpectedly succeeded with %q", badSeat, got)
		}
	}
}

func TestMacOSSeatbeltBackendPlanAndValidation(t *testing.T) {
	var fw SeatFirewall = NewMacOSSeatbeltBackend()
	sockDir := "/opt/curator/run/fleettest"
	plan, err := fw.Plan(Policy{
		SeatName:          "fleettest",
		SeatUID:           503,
		OperatorUID:       501,
		SudoUID:           501,
		ProxyPort:         41235,
		AllowLoopbackIPv6: true,
		UnixSocketDirs:    []string{sockDir, sockDir},
	})
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	if !plan.DryRun || plan.Backend != MacOSSeatbeltBackendName {
		t.Fatalf("unexpected plan metadata: %+v", plan)
	}
	if plan.Anchor != "/opt/curator/etc/sandbox/fleettest.sb" {
		t.Fatalf("Anchor=%q", plan.Anchor)
	}
	for _, want := range []string{
		"(version 1)",
		"(allow default)",
		"(deny network*)",
		"(deny system-socket (require-not (socket-domain AF_UNIX)))",
		"(deny job-creation)",
		"(deny mach-register)",
		"(deny appleevent-send)",
		"(deny mach-lookup)",
		`(allow network-outbound (remote tcp4 "localhost:41235"))`,
		`(allow network-outbound (remote tcp6 "localhost:41235"))`,
		"network-bind (local unix-socket (subpath",
		"network-inbound (local unix-socket (subpath",
		"network-outbound (remote unix-socket (subpath",
	} {
		if !strings.Contains(plan.Rules, want) {
			t.Fatalf("missing %q in profile:\n%s", want, plan.Rules)
		}
	}
	if plan.TeardownCommand != "sudo curator-seat down fleettest" {
		t.Fatalf("teardown should delegate to guarded curator-seat down: %q", plan.TeardownCommand)
	}
	if strings.Contains(plan.TeardownCommand, "pfctl -F all") || strings.Contains(plan.TeardownCommand, "pfctl -d") {
		t.Fatalf("forbidden global PF mutation in teardown: %q", plan.TeardownCommand)
	}
	if err := fw.ValidateRules(503, plan.Rules); err != nil {
		t.Fatalf("ValidateRules failed: %v", err)
	}
	if err := NewMacOSSeatbeltBackend().ValidateProfile(503, 41235, true, plan.Rules); err != nil {
		t.Fatalf("ValidateProfile failed: %v", err)
	}
	// IPv6-only family MUST emit tcp6 only (and forbid tcp4).
	v6Plan, err := NewMacOSSeatbeltBackend().Plan(Policy{
		SeatName:            "fleetv6",
		SeatUID:             503,
		OperatorUID:         501,
		ProxyPort:           41235,
		ProxyLoopbackFamily: "ipv6",
	})
	if err != nil {
		t.Fatalf("Plan ipv6-only failed: %v", err)
	}
	if strings.Contains(v6Plan.Rules, "remote tcp4") || !strings.Contains(v6Plan.Rules, `(allow network-outbound (remote tcp6 "localhost:41235"))`) {
		t.Fatalf("ipv6-only profile must allow tcp6 only:\n%s", v6Plan.Rules)
	}
	if err := NewMacOSSeatbeltBackend().ValidateProfileFamily(503, 41235, "ipv6", v6Plan.Rules); err != nil {
		t.Fatalf("ValidateProfileFamily(ipv6) failed: %v", err)
	}
	if err := NewMacOSSeatbeltBackend().ValidateProfileFamily(503, 41235, "ipv6", plan.Rules); err == nil {
		t.Fatal("ValidateProfileFamily(ipv6) accepted profile containing tcp4 allow")
	}
	// IPv6 disabled must reject profile containing tcp6 allow.
	if err := NewMacOSSeatbeltBackend().ValidateProfile(503, 41235, false, plan.Rules); err == nil {
		t.Fatal("ValidateProfile accepted tcp6 rule when allowIPv6=false")
	}
	// Wrong proxy port must fail closed.
	if err := NewMacOSSeatbeltBackend().ValidateProfile(503, 41236, true, plan.Rules); err == nil {
		t.Fatal("ValidateProfile accepted wrong proxy port")
	}
}

func TestMacOSSeatbeltBackendUnixSocketOnlyAndRefusals(t *testing.T) {
	fw := NewMacOSSeatbeltBackend()
	plan, err := fw.Plan(Policy{
		SeatName:       "strictseat",
		SeatUID:        504,
		OperatorUID:    501,
		UnixSocketOnly: true,
	})
	if err != nil {
		t.Fatalf("Plan unix-only failed: %v", err)
	}
	if strings.Contains(plan.Rules, "remote tcp") {
		t.Fatalf("unix-only profile must not allow any TCP:\n%s", plan.Rules)
	}
	if err := fw.ValidateProfile(504, 0, false, plan.Rules); err != nil {
		t.Fatalf("ValidateProfile unix-only failed: %v", err)
	}

	// Dangerous policy inputs refused.
	for _, tc := range []struct {
		name string
		pol  Policy
	}{
		{"root", Policy{SeatName: "s1", SeatUID: 0, ProxyPort: 8080}},
		{"system_uid", Policy{SeatName: "s1", SeatUID: 499, ProxyPort: 8080}},
		{"operator_uid", Policy{SeatName: "s1", SeatUID: 501, OperatorUID: 501, ProxyPort: 8080}},
		{"sudo_uid", Policy{SeatName: "s1", SeatUID: 502, SudoUID: 502, ProxyPort: 8080}},
		{"zero_port", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 0}},
		{"broad_tmp", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/tmp"}}},
		{"broad_tmp_case", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/TMP"}}},
		{"var_run_mdns", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/var/run"}}},
		{"var_run_apfs_case", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/Private/Var/Run"}}},
		{"var_run_sub", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/private/var/run/mDNSResponder"}}},
		{"var_tmp_sub", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/private/var/tmp/sub"}}},
		{"var_folders_sub", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/private/var/folders/aa/bb/T"}}},
		{"var_db_sub", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/private/var/db/sub"}}},
		{"sys_vol_data", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/System/Volumes/Data/private/var/run"}}},
		{"shared_run_root", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/opt/curator/run"}}},
		{"shared_run_case", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/Opt/Haligward/Run"}}},
		{"cross_seat_run", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/opt/curator/run/s2"}}},
		{"cross_seat_prefix_run", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/opt/curator/run/s1-other"}}},
		{"cross_seat_home", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/opt/curator/seats/s2"}}},
		{"cross_seat_voxloom", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"/opt/curator/voxloom/s2-lead"}}},
		{"sbpl_quote_inject", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{`/opt/curator/run/s1")) (allow network*) (subpath "/x`}}},
		{"relative_unix_dir", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 8080, UnixSocketDirs: []string{"relative/path"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := fw.Plan(tc.pol); err == nil {
				t.Fatalf("Plan(%+v) unexpectedly succeeded", tc.pol)
			}
		})
	}
	// Relative sandbox dir must be refused.
	if _, err := SandboxProfilePath("relative/sandbox", "s1"); err == nil {
		t.Fatal("SandboxProfilePath accepted relative directory")
	}
	if _, err := SandboxProfilePath("/opt/curator/../tmp", "s1"); err == nil {
		t.Fatal("SandboxProfilePath accepted non-clean directory")
	}

	// Dangling symlinks and symlink loops MUST be rejected by ValidateUnixSocketDir.
	base, err := os.MkdirTemp("/tmp", "hwsb-sym-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "nonexistent-target"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateUnixSocketDir(dangling); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("ValidateUnixSocketDir accepted dangling symlink: %v", err)
	}
	if _, err := ValidateUnixSocketDir(filepath.Join(dangling, "child")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("ValidateUnixSocketDir accepted child beneath dangling symlink: %v", err)
	}
	loopA := filepath.Join(base, "loopA")
	loopB := filepath.Join(base, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateUnixSocketDir(loopA); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("ValidateUnixSocketDir accepted symlink loop: %v", err)
	}
}
