package seatprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"golang.org/x/sys/unix"
)

type nativeRunner func(context.Context, ExecSpec) ExecResult

func (r nativeRunner) Run(ctx context.Context, s ExecSpec) ExecResult { return r(ctx, s) }

func nativeTemp(t *testing.T) string {
	t.Helper()
	p, err := os.MkdirTemp("/tmp", "hwseat-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(p); err != nil {
			t.Error(err)
		}
	})
	return p
}

func nativeDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
}

func nativeWrite(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, b, mode); err != nil {
		t.Fatal(err)
	}
}

func nativeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	nativeWrite(t, path, raw, 0600)
}

func nativeLink(t *testing.T, path string) {
	t.Helper()
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
}

func nativeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != mode {
		t.Fatalf("%s mode %o want %o", path, fi.Mode().Perm(), mode)
	}
}

func nativeSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
}

type nativeFixture struct {
	t                                                                                              *testing.T
	root, seat, user, home, registry, sandbox, lock, bin, session, workspace, ready, socket, token string
	uid                                                                                            int
	port                                                                                           uint16
	unhealthy                                                                                      atomic.Bool
	healthCalls                                                                                    atomic.Int32
	safety                                                                                         SafetyContext
	ownerOverrides                                                                                 map[string]uint32
}

func newNativeFixture(t *testing.T) *nativeFixture {
	t.Helper()
	t.Setenv("SUDO_UID", "")
	f := &nativeFixture{t: t, root: nativeTemp(t), seat: "fixture", uid: 64001}
	f.user = DefaultUserPrefix + f.seat
	f.home = filepath.Join(f.root, "seats", f.seat)
	f.bin = filepath.Join(f.root, "bin")
	f.registry = filepath.Join(f.root, "registry")
	f.sandbox = filepath.Join(f.root, "sandbox")
	f.lock = filepath.Join(f.root, "locks")
	f.session = filepath.Join(f.home, ".curator", "host", "sessions", f.seat+"-lead")
	f.workspace = filepath.Join(f.home, "src", f.seat)
	f.ready = filepath.Join(f.root, "run", f.seat, "proxy-ready.json")
	f.socket = filepath.Join(f.root, "s", "host.sock")
	f.token = filepath.Join(f.root, "tokens")
	for _, p := range []string{f.session, f.workspace, f.bin, filepath.Dir(f.ready), filepath.Dir(f.socket)} {
		nativeDir(t, p)
	}
	for _, b := range []string{"curator", "curator-host"} {
		nativeWrite(t, filepath.Join(f.bin, b), []byte("mock runner only"), 0755)
	}
	nativeJSON(t, MarkerPath(f.home), SeatMarker{Version: SeatMarkerSchemaVersion, User: f.user, Home: f.home})
	nativeJSON(t, filepath.Join(f.session, "launch.json"), map[string]string{"seat": f.seat, "cwd": f.workspace, "harness": "codex_cli", "mode": "headless", "model": "fixture-model", "effort": "high", "supervisor": "cto"})
	nativeWrite(t, filepath.Join(f.session, "plan.json"), []byte("{}\n"), 0600)
	for _, name := range []string{"state.json", "runtime.json", "voxloomd.json"} {
		nativeWrite(t, filepath.Join(f.session, name), []byte("persistent "+name), 0600)
	}
	nativeWrite(t, filepath.Join(f.workspace, "keep"), []byte("workspace data"), 0600)

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		f.healthCalls.Add(1)
		if f.unhealthy.Load() {
			fmt.Fprint(w, "unhealthy")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(s.Close)
	f.port = uint16(s.Listener.Addr().(*net.TCPAddr).Port)
	nativeJSON(t, f.ready, map[string]string{"listen_addr": s.Listener.Addr().String()})
	f.safety.LookupUser = func(name string) UserAccount {
		return UserAccount{Exists: name == f.user, UID: f.uid, GID: 64002}
	}
	return f
}

func (f *nativeFixture) registerOptions() RegisterOptions {
	return RegisterOptions{Discover: true, SeatsRoot: filepath.Dir(f.home), RegistryDir: f.registry, RunDir: filepath.Join(f.root, "run"), SharedBinDir: f.bin, Safety: &f.safety}
}

func (f *nativeFixture) register() SeatConfig {
	f.t.Helper()
	b, err := RegisterSeats(f.registerOptions())
	if err != nil || !b.OK || len(b.Seats) != 1 {
		f.t.Fatalf("register %+v %v", b, err)
	}
	return b.Seats[0].Config
}

func (f *nativeFixture) persistentFiles() map[string]string {
	f.t.Helper()
	files := make(map[string]string)
	for _, p := range []string{filepath.Join(f.session, "launch.json"), filepath.Join(f.session, "plan.json"), filepath.Join(f.session, "state.json"), filepath.Join(f.session, "runtime.json"), filepath.Join(f.session, "voxloomd.json"), filepath.Join(f.workspace, "keep")} {
		b, err := os.ReadFile(p)
		if err != nil {
			f.t.Fatal(err)
		}
		files[p] = string(b)
	}
	return files
}

func TestNativeRegistrationDiscovery(t *testing.T) {
	f := newNativeFixture(t)
	nativeDir(t, filepath.Join(filepath.Dir(f.home), "unmarked"))
	nativeLink(t, filepath.Join(filepath.Dir(f.home), "link"))
	before := f.persistentFiles()
	o := f.registerOptions()
	o.DryRun = true
	b, err := RegisterSeats(o)
	if err != nil || !b.OK || b.Seats[0].Status != "planned" {
		t.Fatalf("dry register %+v %v", b, err)
	}
	if _, err = os.Stat(f.registry); !os.IsNotExist(err) {
		t.Fatal("dry run created registry")
	}
	cfg := f.register()
	rt := cfg.Runtime
	if rt.Execution != f.seat+"-lead" || rt.Workspace != f.workspace || rt.ProxyPort != f.port || rt.ProxyReadyFile != f.ready || rt.Socket != filepath.Join(f.root, "run", f.seat+"-lead", "host.sock") || rt.PlanFile != filepath.Join(f.session, "plan.json") || rt.Vendor != "openai" || rt.Model != "fixture-model" || rt.Reasoning != "high" || rt.Supervisor != "cto" {
		t.Fatalf("discovered runtime %+v", rt)
	}
	nativeMode(t, f.registry, 0700)
	nativeMode(t, filepath.Join(f.registry, f.seat+".json"), 0600)
	o.DryRun = false
	b, err = RegisterSeats(o)
	if err != nil || !b.OK || b.Seats[0].Status != "skipped" {
		t.Fatalf("repeat %+v %v", b, err)
	}
	o.Force = true
	b, err = RegisterSeats(o)
	if err != nil || !b.OK || b.Seats[0].Status != "updated" {
		t.Fatalf("force %+v %v", b, err)
	}
	if !reflect.DeepEqual(before, f.persistentFiles()) {
		t.Fatal("registration changed existing session/workspace")
	}
	bad := filepath.Join(filepath.Dir(f.home), "broken")
	nativeDir(t, bad)
	nativeLink(t, MarkerPath(bad))
	b, err = RegisterSeats(o)
	if err != nil || b.OK || len(b.Seats) != 2 || b.Seats[0].Status != "failed" {
		t.Fatalf("symlink marker %+v %v", b, err)
	}
}

func TestNativeManifestRefusals(t *testing.T) {
	for _, tc := range []string{"registry-symlink", "registry-mode", "manifest-symlink", "manifest-mode", "seat-owner", "unknown-field", "trailing", "oversize", "fifo", "seat-mismatch"} {
		t.Run(tc, func(t *testing.T) {
			f := newNativeFixture(t)
			f.register()
			dir, path := f.registry, filepath.Join(f.registry, f.seat+".json")
			a := newManifestAccess(os.Geteuid(), &f.safety)
			switch tc {
			case "registry-symlink":
				dir += "-link"
				if err := os.Symlink(f.registry, dir); err != nil {
					t.Fatal(err)
				}
			case "registry-mode":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "manifest-symlink", "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if tc == "fifo" {
					if err := syscall.Mkfifo(path, 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					nativeLink(t, path)
				}
			case "manifest-mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "seat-owner":
				// Keep the actual file owner trusted by the directory policy.
				// Resolve the seat to that same owner; the separate seat guard must fire.
				f.uid = os.Geteuid()
				if f.uid < MinSeatUID {
					f.uid = 64003
					a.sudo = f.uid
					if err := os.Chown(path, f.uid, -1); err != nil {
						t.Fatal(err)
					}
				}
			case "unknown-field":
				nativeWrite(t, path, []byte(`{"unrecognized":true}`), 0600)
			case "trailing":
				nativeWrite(t, path, []byte(`{} {}`), 0600)
			case "oversize":
				nativeWrite(t, path, make([]byte, metadataLimit+1), 0600)
			case "seat-mismatch":
				if err := os.Rename(path, filepath.Join(dir, "different.json")); err != nil {
					t.Fatal(err)
				}
				f.seat = "different"
			}
			_, err := resolveTargetManifests(f.seat, false, "", dir, "", a)
			if err == nil {
				t.Fatal("unsafe manifest accepted")
			}
			if tc == "seat-owner" && !strings.Contains(err.Error(), "owned by seat UID") {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeExplicitTargetsAndDefaults(t *testing.T) {
	f := newNativeFixture(t)
	cfg := f.register()
	cfg.Runtime.Execution = ""
	cfg.Runtime.PlanFile = ""
	nativeDir(t, filepath.Join(filepath.Dir(f.session), f.seat+"-lead"))
	src := filepath.Join(f.root, "config.json")
	nativeJSON(t, src, cfg)
	o := RegisterOptions{ConfigPath: src, RegistryDir: f.registry, Force: true, Safety: &f.safety, Runtime: SeatRuntimeConfig{Model: "updated"}}
	b, err := RegisterSeats(o)
	if err != nil || !b.OK {
		t.Fatalf("%+v %v", b, err)
	}
	rt := b.Seats[0].Config.Runtime
	if rt.Execution != f.seat+"-lead" || rt.Model != "updated" || rt.Vendor != "openai" || rt.ProxyPort != f.port {
		t.Fatal(rt)
	}
	a := newManifestAccess(os.Geteuid(), &f.safety)
	for _, tc := range []struct {
		s    string
		all  bool
		path string
	}{{"", false, ""}, {f.seat, true, ""}, {f.seat, false, src}, {"", true, src}, {"../bad", false, ""}} {
		if _, err := resolveTargetManifests(tc.s, tc.all, tc.path, f.registry, "", a); err == nil {
			t.Fatal(tc)
		}
	}
	if _, err := resolveTargetManifests("", true, "", filepath.Join(f.root, "empty"), "", a); err == nil || !strings.Contains(err.Error(), "register --discover") {
		t.Fatal(err)
	}
	if m, err := resolveTargetManifests("", false, src, "", "", a); err != nil || len(m) != 1 {
		t.Fatal(m, err)
	}
	second := "another"
	b, err = RegisterSeats(RegisterOptions{Seat: second, RegistryDir: f.registry, Safety: &f.safety, Runtime: SeatRuntimeConfig{ProxyPort: 1234}})
	if err != nil || !b.OK {
		t.Fatal(b, err)
	}
	nativeLink(t, filepath.Join(f.registry, "ignored.json"))
	m, err := resolveTargetManifests("", true, "", f.registry, "", a)
	if err != nil || len(m) != 2 || m[0].cfg.Seat != second {
		t.Fatal(m, err)
	}
	b, err = RegisterSeats(RegisterOptions{Seat: second, RegistryDir: f.registry, Safety: &f.safety})
	if err != nil || b.OK {
		t.Fatal("missing port accepted", b, err)
	}
}

func nativeNoCommands(t *testing.T) Runner {
	return nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		t.Fatalf("unexpected command %v", s)
		return ExecResult{}
	})
}

func TestNativeRootGate(t *testing.T) {
	uid := func() int { return MinSeatUID + 1 }
	ctx := context.Background()
	u, err := SeatUp(ctx, SeatUpOptions{Seat: "fixture", GetEUID: uid, Runner: nativeNoCommands(t)})
	if err == nil || u.Error != "seatprobe: up requires root (run via sudo curator-seat up ...)" {
		t.Fatal(u, err)
	}
	d, err := SeatDown(ctx, SeatDownOptions{Seat: "fixture", GetEUID: uid, Runner: nativeNoCommands(t)})
	if err == nil || d.Error != "seatprobe: down requires root (run via sudo curator-seat down ...)" {
		t.Fatal(d, err)
	}
}

func normalizeTestPath(p string) string {
	clean := filepath.Clean(p)
	if strings.HasPrefix(clean, "/private/tmp/") || clean == "/private/tmp" {
		return strings.TrimPrefix(clean, "/private")
	}
	return clean
}

func (f *nativeFixture) setOwner(path string, uid uint32) {
	f.t.Helper()
	if os.Geteuid() == 0 {
		if err := os.Chown(path, int(uid), -1); err != nil {
			f.t.Fatal(err)
		}
		return
	}
	if f.ownerOverrides == nil {
		f.ownerOverrides = map[string]uint32{}
	}
	f.ownerOverrides[normalizeTestPath(path)] = uid
}

func (f *nativeFixture) liveOptions() SeatUpOptions {
	f.t.Helper()
	cfg := f.register()
	cfg.Runtime.Socket = f.socket
	nativeJSON(f.t, filepath.Join(f.registry, f.seat+".json"), cfg)
	if os.Geteuid() == 0 {
		err := filepath.WalkDir(f.home, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Chown(p, f.uid, 64002)
		})
		if err != nil {
			f.t.Fatal(err)
		}
		if err = os.Chown(filepath.Dir(f.socket), f.uid, 64002); err != nil {
			f.t.Fatal(err)
		}
	} else {
		prevOwner := effectiveOwnerUID
		prevChown := chownPrivateFile
		f.t.Cleanup(func() {
			effectiveOwnerUID = prevOwner
			chownPrivateFile = prevChown
		})
		chownPrivateFile = func(_ *os.File, _ int) error { return nil }
		normRoot := normalizeTestPath(f.root)
		normHome := normalizeTestPath(f.home)
		normSockDir := normalizeTestPath(filepath.Dir(f.socket))
		effectiveOwnerUID = func(path string, st syscall.Stat_t) uint32 {
			np := normalizeTestPath(path)
			if ov, ok := f.ownerOverrides[np]; ok {
				return ov
			}
			if np == normalizeTestPath(MarkerPath(f.home)) || np == normalizeTestPath(LegacyMarkerPath(f.home)) {
				return 0
			}
			if np == normHome || strings.HasPrefix(np, normHome+"/") || np == normSockDir || strings.HasPrefix(np, normSockDir+"/") {
				return uint32(f.uid)
			}
			if np == normRoot || strings.HasPrefix(np, normRoot+"/") {
				return 0
			}
			return st.Uid
		}
	}
	return SeatUpOptions{
		Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, PFTokenDir: f.token, Verify: true,
		GetEUID:      func() int { return 0 },
		Safety:       &f.safety,
		LookupGroups: func(string) ([]uint32, error) { return []uint32{64002, 64003}, nil },
		SandboxCheck: func(pid int) (bool, bool, error) { return pid > 0, pid > 0, nil },
		PeerIdentity: func(_ context.Context, _ string, _ uint32) (int, error) { return 31, nil },
		ListUIDPIDs:  func(uint32) ([]int, error) { return nil, nil },
		ProcessInfo: func(pid int) (ProcessIdentity, error) {
			ppid := 1
			if pid == 32 {
				ppid = 31
			} else if pid == 42 {
				ppid = 41
			}
			return ProcessIdentity{PID: pid, PPID: ppid, UID: uint32(f.uid), RUID: uint32(f.uid), SVUID: uint32(f.uid), StartSec: 1700000000, StartUsec: 42}, nil
		},
		Runner: nativeNoCommands(f.t),
	}
}

func TestNativeLifecycle(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	ctx := context.Background()
	before := f.persistentFiles()
	nativeSocket(t, f.socket)
	runnerSock := filepath.Join(f.session, "runner.sock")
	lock := filepath.Join(f.session, "host.lock")
	nativeSocket(t, runnerSock)
	nativeWrite(t, lock, []byte("stale"), 0600)
	// Seed pre-DIR-101 legacy PF rule + token to verify clean automatic purge.
	nativeDir(t, f.token)
	legacyTokenPath := filepath.Join(f.token, f.seat+".token")
	nativeWrite(t, legacyTokenPath, []byte("123456\n"), 0600)

	var calls []string
	legacyRules := "block return out quick proto tcp all user = 64001\n"
	liveToken := "123456"
	alive := false
	anchor := "com.apple/works.relux.curator-seat-" + f.seat
	profilePath := filepath.Join(f.sandbox, f.seat+".sb")
	statusNonroot := false
	sandboxed := true
	hostStartSec := uint64(1700000000)
	runnerPPID := 31
	var livePIDs []int
	o.SandboxCheck = func(pid int) (bool, bool, error) {
		if statusNonroot {
			return false, false, os.ErrPermission
		}
		return sandboxed && pid > 0, sandboxed && pid > 0, nil
	}
	o.ListUIDPIDs = func(uint32) ([]int, error) { return slices.Clone(livePIDs), nil }
	o.ProcessInfo = func(pid int) (ProcessIdentity, error) {
		ppid := 1
		if pid == 32 {
			ppid = runnerPPID
		}
		return ProcessIdentity{PID: pid, PPID: ppid, UID: uint32(f.uid), RUID: uint32(f.uid), SVUID: uint32(f.uid), StartSec: hostStartSec, StartUsec: 42}, nil
	}
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		args := strings.Join(s.Args, " ")
		calls = append(calls, filepath.Base(s.Binary)+" "+args)
		if s.Binary == "/sbin/pfctl" {
			if s.Credential != nil {
				t.Fatal(s)
			}
			legacyAnchor, _ := seatfirewall.LegacySubAnchorForSeat(f.seat)
			switch args {
			case "-a " + anchor + " -sr":
				return ExecResult{Stdout: legacyRules}
			case "-a " + anchor + " -F all":
				legacyRules = ""
				return ExecResult{}
			case "-a " + legacyAnchor + " -sr":
				return ExecResult{}
			case "-a " + legacyAnchor + " -F all":
				return ExecResult{}
			case "-X 123456":
				liveToken = ""
				return ExecResult{}
			case "-s References":
				if liveToken != "" {
					return ExecResult{Stdout: "Token : " + liveToken + "\n"}
				}
				return ExecResult{}
			default:
				t.Fatalf("DIR-101 violation: unexpected PF command %q (must NEVER load PF user rules or call pfctl -E)", args)
			}
		}
		if s.Binary == sandboxExecBinary || isSandboxStartInvocation(s) {
			if s.Credential == nil || s.Credential.UID != uint32(f.uid) || s.Credential.GID != 64002 || !slices.Equal(s.Credential.Groups, []uint32{64002, 64003}) {
				t.Fatal(s)
			}
			if s.Binary == sandboxExecBinary && len(s.Args) >= 3 && s.Args[0] == "-f" && s.Args[1] == profilePath && s.Args[2] == "/usr/bin/true" {
				return ExecResult{}
			}
			sbIdx := slices.Index(s.Args, sandboxExecBinary)
			if s.Binary == rlimitShellBinary && sbIdx > 0 && len(s.Args) >= sbIdx+6 && s.Args[sbIdx+1] == "-f" && s.Args[sbIdx+2] == profilePath && s.Args[sbIdx+3] == envBinary && s.Args[sbIdx+4] == "-i" {
				if s.Dir != f.workspace {
					t.Fatal(s)
				}
				wantPrefix := []string{"-c", rlimitExecScript, "curator-seat-rlimit", "128", "2048", "512", taskpolicyBinary, "-c", "utility", niceBinary, "-n", "15"}
				if !slices.Equal(s.Args[:sbIdx], wantPrefix) {
					t.Fatalf("unexpected resource-limit wrapper prefix: got %v want %v", s.Args[:sbIdx], wantPrefix)
				}
				if !slices.Equal(s.Env, []string{"PATH=/usr/bin:/bin"}) {
					t.Fatalf("expected minimal outer shell env, got %v", s.Env)
				}
				wantProxyURL := fmt.Sprintf("http://127.0.0.1:%d", f.port)
				wantEnv := []string{
					"HOME=" + f.home, "USER=" + f.user, "LOGNAME=" + f.user,
					"PATH=" + f.bin + ":/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
					"TMPDIR=" + filepath.Join(f.home, ".tmp"),
					"AXILOOM_HOME=" + filepath.Join(f.session, "axiloom"),
					"AXILOOM_HOST=" + f.seat,
					"HTTP_PROXY=" + wantProxyURL,
					"HTTPS_PROXY=" + wantProxyURL,
					"ALL_PROXY=" + wantProxyURL,
					"NO_PROXY=127.0.0.1,localhost,::1",
				}
				innerStart := sbIdx + 5
				hostBinIdx := innerStart + len(wantEnv)
				if len(s.Args) <= hostBinIdx+1 || !slices.Equal(s.Args[innerStart:hostBinIdx], wantEnv) || s.Args[hostBinIdx] != filepath.Join(f.bin, "curator-host") {
					t.Fatalf("unexpected inner env/binary invocation: %v", s.Args[sbIdx:])
				}
				wantStart := []string{"start", "--detach", "--home", filepath.Dir(filepath.Dir(f.session)), "--execution", f.seat + "-lead", "--workspace", f.workspace, "--curator-bin", filepath.Join(f.bin, "curator"), "--socket", f.socket, "--socket-group", DefaultIPCGroup, "--socket-mode", "0660", "--adapter", "json-fixture", "--plan", filepath.Join(f.session, "plan.json"), "--mode", "headless", "--resume-stopped=true", "--vendor", "openai", "--model", "fixture-model", "--reasoning", "high", "--supervisor", "cto"}
				if !slices.Equal(s.Args[hostBinIdx+1:], wantStart) {
					t.Fatal(s.Args[hostBinIdx+1:])
				}
				for _, p := range []string{f.socket, runnerSock, lock} {
					if _, err := os.Lstat(p); !os.IsNotExist(err) {
						t.Fatalf("stale path %s survived", p)
					}
				}
				nativeSocket(t, f.socket)
				alive = true
				livePIDs = []int{31, 32}
				return ExecResult{Stdout: `{"host_pid":31}`}
			}
			t.Fatalf("unexpected sandbox-exec invocation %+v", s)
		}
		if s.Binary != filepath.Join(f.bin, "curator-host") {
			t.Fatal(s)
		}
		if statusNonroot {
			if s.Credential != nil || s.Dir != neutralSeatExecDir || s.Env != nil {
				t.Fatal(s)
			}
		} else {
			if s.Credential == nil || s.Credential.UID != uint32(f.uid) || s.Credential.GID != 64002 || !slices.Equal(s.Credential.Groups, []uint32{64002, 64003}) || s.Dir != f.workspace {
				t.Fatal(s)
			}
		}
		switch s.Args[0] {
		case "status":
			if args != "status --socket "+f.socket {
				t.Fatal(args)
			}
			if !alive {
				return ExecResult{ExitCode: 1, Stderr: "not running"}
			}
			return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":32,"input_state":"idle","stop_requested":false}}`}
		case "stop":
			if args != "stop --socket "+f.socket {
				t.Fatal(args)
			}
			alive = false
			livePIDs = nil
			return ExecResult{}
		default:
			t.Fatal(s)
			return ExecResult{}
		}
	})

	b, err := SeatUp(ctx, o)
	if err != nil || !b.OK || len(b.Seats) != 1 || b.Seats[0].Verify == nil || !b.Seats[0].Verify.Passed || !b.Seats[0].Verify.SandboxEnforced || !b.Seats[0].Verify.LegacyPFClean || b.Seats[0].Sanctuary.HostPID != 31 || b.Seats[0].Sanctuary.RunnerPID != 32 {
		t.Fatalf("up %+v %v", b, err)
	}
	if b.Seats[0].Sandbox.Status != "active" || !b.Seats[0].Sandbox.ProcessSandboxed || !b.Seats[0].Sandbox.NetworkRestricted || b.Seats[0].PF.Status != "purged" {
		t.Fatalf("unexpected sandbox/pf state: %+v", b.Seats[0])
	}
	nativeMode(t, f.sandbox, 0755)
	nativeMode(t, profilePath, 0644)
	if _, err := os.Lstat(legacyTokenPath); !os.IsNotExist(err) {
		t.Fatalf("legacy PF token should have been purged: %v", err)
	}
	rawSB, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := seatfirewall.NewMacOSSeatbeltBackend().ValidateProfile(uint32(f.uid), f.port, false, string(rawSB)); err != nil {
		t.Fatalf("published SBPL failed validation: %v", err)
	}

	// Repeat up while already running under Seatbelt -> skips start, zero PF mutations.
	nativeWrite(t, lock, []byte("live"), 0600)
	nativeSocket(t, runnerSock)
	fi, err := os.Lstat(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	calls = nil
	b, err = SeatUp(ctx, o)
	if err != nil || !b.OK || b.Seats[0].Steps[len(b.Seats[0].Steps)-1].Status != "skipped" {
		t.Fatalf("repeat %+v %v", b, err)
	}
	fj, err := os.Lstat(f.socket)
	if err != nil || !os.SameFile(fi, fj) {
		t.Fatal("replaced live socket")
	}
	liveLock, err := os.ReadFile(lock)
	if err != nil || string(liveLock) != "live" {
		t.Fatal("live host lock changed", err)
	}
	if info, err := os.Lstat(runnerSock); err != nil || info.Mode().Type() != os.ModeSocket {
		t.Fatal("live runner socket changed", err)
	}
	legacyAnchor, _ := seatfirewall.LegacySubAnchorForSeat(f.seat)
	if !slices.Equal(calls, []string{
		"curator-host status --socket " + f.socket,
		"pfctl -a " + anchor + " -sr",
		"pfctl -a " + legacyAnchor + " -sr",
		"curator-host status --socket " + f.socket,
		"pfctl -a " + anchor + " -sr",
		"pfctl -a " + legacyAnchor + " -sr",
	}) {
		t.Fatal(calls)
	}

	// Status as root: healthy + active Seatbelt + clean legacy PF + AllowedUnixSocketDirs populated.
	s := SeatStatusOptions{
		Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, Safety: o.Safety, Runner: o.Runner,
		GetEUID: o.GetEUID, LookupGroups: o.LookupGroups, SandboxCheck: o.SandboxCheck,
		PeerIdentity: o.PeerIdentity, ListUIDPIDs: o.ListUIDPIDs, ProcessInfo: o.ProcessInfo,
	}
	sb, err := SeatStatus(ctx, s)
	if err != nil || !sb.OK || sb.Seats[0].Sandbox.Status != "active" || len(sb.Seats[0].Sandbox.AllowedUnixSocketDirs) == 0 || sb.Seats[0].PF.Status != "clean" || sb.Seats[0].Sanctuary.RunnerPID != 32 || sb.Seats[0].Sanctuary.InputState != "idle" || sb.Seats[0].Sanctuary.StopRequested {
		t.Fatal(sb, err)
	}
	// Foreign runner_pid (not descendant of host_pid) -> status MUST fail closed.
	runnerPPID = 9999
	sb, err = SeatStatus(ctx, s)
	if err != nil || sb.OK || sb.Seats[0].Sandbox.Status != "failed" {
		t.Fatalf("expected foreign runner_pid lineage failure, got %+v %v", sb, err)
	}
	runnerPPID = 31
	// PID reuse / start-time mismatch -> status MUST fail closed.
	hostStartSec = 1799999999
	sb, err = SeatStatus(ctx, s)
	if err != nil || sb.OK || sb.Seats[0].Sandbox.Status != "failed" {
		t.Fatalf("expected PID-reuse start-time mismatch failure, got %+v %v", sb, err)
	}
	hostStartSec = 1700000000
	// Extra UnixSocketDir tampered into on-disk .sb -> status MUST detect policy drift and fail closed.
	origSB := string(rawSB)
	tamperedSB := origSB + fmt.Sprintf("(allow network-outbound (remote unix-socket (subpath %q)))\n", filepath.Join(f.root, "extra-sock"))
	nativeWrite(t, profilePath, []byte(tamperedSB), 0644)
	sb, err = SeatStatus(ctx, s)
	if err != nil || sb.OK || sb.Seats[0].Sandbox.Status != "failed" {
		t.Fatalf("expected policy drift detection in status, got %+v %v", sb, err)
	}
	nativeWrite(t, profilePath, []byte(origSB), 0644)
	// Legacy PF rule present -> status MUST fail closed.
	legacyRules = "block return out quick proto tcp all user = 64001\n"
	sb, err = SeatStatus(ctx, s)
	if err != nil || sb.OK || sb.Seats[0].PF.Status != "legacy_pf_present" {
		t.Fatalf("expected legacy_pf_present failure, got %+v %v", sb, err)
	}
	legacyRules = ""
	// Unsandboxed live process -> status MUST fail closed.
	sandboxed = false
	sb, err = SeatStatus(ctx, s)
	if err != nil || sb.OK || sb.Seats[0].Sandbox.Status != "unsandboxed" {
		t.Fatalf("expected unsandboxed failure, got %+v %v", sb, err)
	}
	sandboxed = true

	// Non-root status: validates on-disk SBPL profile parity, flags both cross-UID sandbox check and legacy PF as unverified_non_root.
	s.GetEUID = func() int { return MinSeatUID + 1 }
	statusNonroot = true
	calls = nil
	sb, err = SeatStatus(ctx, s)
	if err != nil || !sb.OK || !sb.Seats[0].SandboxUnverifiedNonRoot || !sb.Seats[0].PFUnverifiedNonRoot || sb.Seats[0].Sandbox.Status != "unverified_non_root" || sb.Seats[0].PF.Status != "skipped" || len(calls) != 1 {
		t.Fatal(sb, err, calls)
	}
	statusNonroot = false

	// Down stops Sanctuary, removes .sb profile and root-private launch state, verifies legacy PF clean.
	calls = nil
	d := SeatDownOptions{
		Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, PFTokenDir: f.token, Safety: o.Safety, Runner: o.Runner,
		GetEUID: o.GetEUID, LookupGroups: o.LookupGroups, SandboxCheck: o.SandboxCheck, ListUIDPIDs: o.ListUIDPIDs,
	}
	db, err := SeatDown(ctx, d)
	if err != nil || !db.OK || db.Seats[0].Sandbox.Status != "removed" || db.Seats[0].PF.Status != "clean" {
		t.Fatal(db, err)
	}
	if !slices.Equal(calls, []string{
		"curator-host stop --socket " + f.socket,
		"curator-host status --socket " + f.socket,
		"pfctl -a " + anchor + " -sr",
		"pfctl -a " + legacyAnchor + " -sr",
	}) {
		t.Fatal(calls)
	}
	stateFile := filepath.Join(f.lock, f.seat+".state.json")
	for _, p := range []string{f.socket, runnerSock, lock, profilePath, legacyTokenPath, stateFile} {
		if _, err = os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s survived down", p)
		}
	}
	if !reflect.DeepEqual(before, f.persistentFiles()) {
		t.Fatal("persistent state changed")
	}
}

func TestNativeUpDryRun(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	o.DryRun = true
	o.GetEUID = func() int { return MinSeatUID + 1 }
	b, err := SeatUp(context.Background(), o)
	if err != nil || !b.OK {
		t.Fatal(b, err)
	}
	r := b.Seats[0]
	if !r.Proxy.Healthy || f.healthCalls.Load() != 1 || r.Sandbox.Status != "planned" || r.PF.Status != "planned" || r.Verify != nil || len(r.Steps) != 4 {
		t.Fatal(r)
	}
	for _, s := range r.Steps {
		if s.Status != "planned" {
			t.Fatal(s)
		}
	}
	if r.Steps[3].Name != "sanctuary_start" || r.Steps[3].Detail != f.workspace || len(r.Steps[3].Command) == 0 || r.Steps[3].Command[0] != rlimitShellBinary || !slices.Contains(r.Steps[3].Command, sandboxExecBinary) {
		t.Fatal(r.Steps[3])
	}
	if r.ResourcePolicy == nil || *r.ResourcePolicy != DefaultResourcePolicy() {
		t.Fatalf("expected default resource policy in dry-run result, got %+v", r.ResourcePolicy)
	}
	if _, err = os.Stat(f.sandbox); !os.IsNotExist(err) {
		t.Fatal("dry run created sandbox directory")
	}
	if _, err = os.Stat(f.token); !os.IsNotExist(err) {
		t.Fatal("dry run created token directory")
	}
}

func TestNativeUpPreflightRefusals(t *testing.T) {
	for _, tc := range []string{"bin-link", "home-link", "writable-bin", "writable-executable", "unhealthy", "port-mismatch", "foreign-ready", "missing-plan", "root", "system", "operator", "sudo", "root-group", "admin-group"} {
		t.Run(tc, func(t *testing.T) {
			f := newNativeFixture(t)
			o := f.liveOptions()
			switch tc {
			case "bin-link":
				nativeLink(t, filepath.Join(f.bin, "link"))
			case "home-link":
				nativeLink(t, filepath.Join(f.home, ".curator", "link"))
			case "writable-bin":
				if err := os.Chmod(f.bin, 0775); err != nil {
					t.Fatal(err)
				}
			case "writable-executable":
				if err := os.Chmod(filepath.Join(f.bin, "curator"), 0775); err != nil {
					t.Fatal(err)
				}
			case "unhealthy":
				f.unhealthy.Store(true)
			case "port-mismatch":
				nativeJSON(t, f.ready, map[string]string{"listen_addr": "127.0.0.1:1"})
			case "foreign-ready":
				f.setOwner(f.ready, uint32(f.uid))
			case "missing-plan":
				if err := os.Remove(filepath.Join(f.session, "plan.json")); err != nil {
					t.Fatal(err)
				}
			case "root":
				f.uid = 0
			case "system":
				f.uid = MinSeatUID - 1
			case "operator":
				o.DryRun = true
				o.GetEUID = func() int { return f.uid }
			case "sudo":
				t.Setenv("SUDO_UID", strconv.Itoa(f.uid))
			case "root-group":
				o.LookupGroups = func(string) ([]uint32, error) { return []uint32{64002, 0}, nil }
			case "admin-group":
				o.LookupGroups = func(string) ([]uint32, error) { return []uint32{64002, 80}, nil }
			}
			b, err := SeatUp(context.Background(), o)
			if err == nil && b.OK {
				t.Fatal("accepted", tc)
			}
			if _, err = os.Stat(f.sandbox); !os.IsNotExist(err) {
				t.Fatal("preflight failure changed sandbox directory")
			}
			if _, err = os.Stat(f.token); !os.IsNotExist(err) {
				t.Fatal("preflight failure changed PF token directory")
			}
		})
	}
}

func TestNativeProxyReadiness(t *testing.T) {
	f := newNativeFixture(t)
	e := newSeatEngine(&f.safety, os.Geteuid(), nil, 0, nil, nil, nil, nil, nil)
	rt := SeatRuntimeConfig{ProxyReadyFile: f.ready, ProxyPort: f.port}
	runRoot := filepath.Dir(filepath.Dir(f.ready))
	run := func() ProxyCheckResult {
		return e.proxyWithRunDir(context.Background(), f.seat, rt, uint32(f.uid), runRoot, nil)
	}
	if r := run(); !r.Healthy || f.healthCalls.Load() != 1 {
		t.Fatal(r)
	}
	f.unhealthy.Store(true)
	if r := run(); r.Healthy {
		t.Fatal(r)
	}
	f.unhealthy.Store(false)
	for _, addr := range []string{"127.0.0.2:1", "example.invalid:1", "127.0.0.1:0", "127.0.0.1:65536", "::1", "127.0.0.1:1"} {
		nativeJSON(t, f.ready, map[string]string{"listen_addr": addr})
		if r := run(); r.Healthy {
			t.Fatal(addr, r)
		}
	}
	// Mismatched seat_id in proxy-ready.json must fail closed even on valid port.
	nativeJSON(t, f.ready, map[string]string{"seat_id": "other-seat", "listen_addr": fmt.Sprintf("127.0.0.1:%d", f.port)})
	if r := run(); r.Healthy || !strings.Contains(r.Detail, "seat_id") {
		t.Fatalf("expected seat_id mismatch refusal, got %+v", r)
	}
	if f.healthCalls.Load() != 2 {
		t.Fatal("contacted unapproved endpoint")
	}
	if _, p, err := readyAddress([]byte(`{"seat_id":"fixture","listen_addr":"[::1]:1234"}`), "fixture"); err != nil || p != 1234 {
		t.Fatal(p, err)
	}
	// Root-owned sticky+setgid 3770 shared run root (matching curator-seat create) is accepted
	// while non-sticky 2770 and world-writable 2777 are refused fail-closed.
	nativeJSON(t, f.ready, map[string]string{"seat_id": f.seat, "listen_addr": fmt.Sprintf("127.0.0.1:%d", f.port)})
	// On macOS, /tmp inherits group wheel; set group to caller's egid so chmod preserves S_ISGID.
	if err := os.Chown(runRoot, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	prevOwner := effectiveOwnerUID
	t.Cleanup(func() { effectiveOwnerUID = prevOwner })
	normRunRoot := normalizeTestPath(runRoot)
	effectiveOwnerUID = func(p string, st syscall.Stat_t) uint32 {
		if normalizeTestPath(p) == normRunRoot {
			return 0
		}
		return st.Uid
	}
	// Non-sticky 2770 shared run root MUST be refused (sibling seats share IPC group).
	if err := os.Chmod(runRoot, os.ModeSetgid|0770); err != nil {
		t.Fatal(err)
	}
	if r := run(); r.Healthy || !strings.Contains(r.Detail, "untrusted ancestor") {
		t.Fatalf("expected non-sticky 2770 shared run root refusal, got %+v", r)
	}
	// Sticky+setgid 3770 shared run root MUST succeed.
	if err := os.Chmod(runRoot, os.ModeSticky|os.ModeSetgid|0770); err != nil {
		t.Fatal(err)
	}
	if r := run(); !r.Healthy {
		t.Fatalf("expected root-owned 3770 shared run root to succeed, got %+v", r)
	}
	// World-writable run root MUST still be refused even with sticky+setgid.
	if err := os.Chmod(runRoot, os.ModeSticky|os.ModeSetgid|0777); err != nil {
		t.Fatal(err)
	}
	if r := run(); r.Healthy || !strings.Contains(r.Detail, "untrusted ancestor") {
		t.Fatalf("expected world-writable run root refusal, got %+v", r)
	}
	if err := os.Chmod(runRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.ready, 0666); err != nil {
		t.Fatal(err)
	}
	if r := run(); !strings.Contains(r.Detail, "unsafe") {
		t.Fatal(r)
	}
}

func TestNativeCredentialRefusals(t *testing.T) {
	f := newNativeFixture(t)
	cfg := f.register()
	for _, tc := range []string{"missing", "root", "system", "operator", "sudo", "manifest", "gid", "groups"} {
		t.Run(tc, func(t *testing.T) {
			acct := UserAccount{Exists: true, UID: 64001, GID: 64002}
			m := registeredManifest{cfg: cfg}
			safety := SafetyContext{LookupUser: func(string) UserAccount { return acct }}
			e := newSeatEngine(&safety, 0, nil, 0, func(string) ([]uint32, error) { return []uint32{64002}, nil }, nil, nil, nil, nil)
			switch tc {
			case "missing":
				acct.Exists = false
			case "root":
				acct.UID = 0
			case "system":
				acct.UID = MinSeatUID - 1
			case "operator":
				e.operator = acct.UID
			case "sudo":
				e.sudo = acct.UID
			case "manifest":
				m.owner = uint32(acct.UID)
			case "gid":
				acct.GID = 0
			case "groups":
				e.groups = func(string) ([]uint32, error) { return []uint32{0}, nil }
			}
			if _, err := e.credential(m, true); err == nil {
				t.Fatal("unsafe identity accepted")
			}
		})
	}
}

func TestNativeStaleCleanupRejectsSubstitution(t *testing.T) {
	f := newNativeFixture(t)
	rt := *f.register().Runtime
	rt.Socket = f.socket
	nativeSocket(t, f.socket)
	lock := filepath.Join(f.session, "host.lock")
	if err := os.Symlink(filepath.Join(f.session, "state.json"), lock); err != nil {
		t.Fatal(err)
	}
	before := f.persistentFiles()
	if err := cleanupStale(rt, uint32(os.Geteuid())); err == nil {
		t.Fatal("accepted symlink lock")
	}
	if fi, err := os.Lstat(f.socket); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatal("partially cleaned session")
	}
	if !reflect.DeepEqual(before, f.persistentFiles()) {
		t.Fatal("changed session")
	}
}

func TestNativeInvalidTokenStopsBeforeMutation(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	nativeDir(t, f.token)
	name := filepath.Join(f.token, f.seat+".token")
	nativeLink(t, name)
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		if s.Binary == filepath.Join(f.bin, "curator-host") && len(s.Args) > 0 && s.Args[0] == "status" {
			return ExecResult{ExitCode: 1, Stderr: "not running"}
		}
		if s.Binary == sandboxExecBinary || isSandboxStartInvocation(s) {
			return ExecResult{}
		}
		if s.Binary == "/sbin/pfctl" {
			return ExecResult{}
		}
		t.Fatalf("unexpected command %+v", s)
		return ExecResult{}
	})
	b, err := SeatUp(context.Background(), o)
	if err == nil && b.OK {
		t.Fatal("accepted token symlink")
	}
	if err = os.Remove(name); err != nil {
		t.Fatal(err)
	}
	nativeWrite(t, name, []byte("123\n456"), 0600)
	d := SeatDownOptions{
		Seat: o.Seat, RegistryDir: o.RegistryDir, SandboxDir: o.SandboxDir, LockDir: o.LockDir, PFTokenDir: o.PFTokenDir,
		Runner: nativeNoCommands(t), Safety: o.Safety, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
		SandboxCheck: o.SandboxCheck, ListUIDPIDs: o.ListUIDPIDs,
	}
	db, err := SeatDown(context.Background(), d)
	if err == nil && db.OK {
		t.Fatal("accepted malformed token")
	}
}

func TestNativeFailedProbePreservesSession(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	nativeSocket(t, f.socket)
	lock := filepath.Join(f.session, "host.lock")
	nativeWrite(t, lock, []byte("existing"), 0600)
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		if s.Args[0] == "status" {
			return ExecResult{ExitCode: -1, Err: os.ErrPermission}
		}
		t.Fatal("unexpected command", s)
		return ExecResult{}
	})
	b, err := SeatUp(context.Background(), o)
	if err != nil || b.OK {
		t.Fatal(b, err)
	}
	if _, err = os.Lstat(f.socket); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(lock)
	if err != nil || string(raw) != "existing" {
		t.Fatal(string(raw), err)
	}
}

func TestNativeRegisterSudoOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("setting the operator as manifest owner requires root")
	}
	f := newNativeFixture(t)
	const operator = 64005
	t.Setenv("SUDO_UID", strconv.Itoa(operator))
	o := f.registerOptions()
	for _, rootOnly := range []bool{false, true} {
		o.RootOnly = rootOnly
		o.RegistryDir = filepath.Join(f.root, fmt.Sprintf("registry-%t", rootOnly))
		b, err := RegisterSeats(o)
		if err != nil || !b.OK {
			t.Fatal(b, err)
		}
		want := uint32(operator)
		if rootOnly {
			want = 0
		}
		for _, p := range []string{b.RegistryDir, b.Seats[0].ManifestPath} {
			info, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Sys().(*syscall.Stat_t).Uid != want {
				t.Fatal("incorrect registry ownership", p)
			}
		}
	}
}

func TestNativeRenderers(t *testing.T) {
	step := LifecycleStep{Name: "sanctuary_start", Status: "planned", Command: []string{"start", "--detach"}}
	for _, tc := range []struct {
		text string
		want []string
	}{
		{RenderSeatUpBatch(SeatUpBatchResult{Seats: []SeatUpResult{{Seat: "fixture", OK: true, Steps: []LifecycleStep{step}}}}), []string{"fixture", "planned", "start --detach"}},
		{RenderSeatDownBatch(SeatDownBatchResult{Seats: []SeatDownResult{{Seat: "fixture", Error: "still running"}}}), []string{"fixture", "failed", "still running"}},
		{RenderSeatStatusBatch(SeatStatusBatchResult{Seats: []SeatStatusResult{{Seat: "fixture", PF: PFCheckResult{Status: "skipped", Detail: "requires root"}}}}), []string{"fixture", "skipped", "requires root"}},
		{RenderRegisterBatch(RegisterBatchResult{Seats: []RegisterResult{{Seat: "fixture", Status: "updated", ManifestPath: "fixture.json"}}}), []string{"fixture", "updated", "fixture.json"}},
	} {
		for _, want := range tc.want {
			if !strings.Contains(tc.text, want) {
				t.Errorf("render missing %q: %q", want, tc.text)
			}
		}
	}
}

func TestNativeLegacyPFPurgeAndUnsandboxedGuard(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	ctx := context.Background()
	nativeDir(t, f.token)
	tokenFile := filepath.Join(f.token, f.seat+".token")
	// Simulate stale persistent legacy token surviving a reboot while PF has rules.
	nativeWrite(t, tokenFile, []byte("111111\n"), 0600)
	nativeSocket(t, f.socket)
	anchor := "com.apple/works.relux.curator-seat-" + f.seat
	profilePath := filepath.Join(f.sandbox, f.seat+".sb")
	legacyRules := "block return out quick proto tcp all user = 64001\n"
	alive := true
	sandboxed := false
	livePIDs := []int{41, 42}
	pfFlushCount := 0
	stopCount := 0

	o.SandboxCheck = func(pid int) (bool, bool, error) {
		return sandboxed && pid > 0, sandboxed && pid > 0, nil
	}
	o.PeerIdentity = func(_ context.Context, _ string, _ uint32) (int, error) { return 41, nil }
	o.ListUIDPIDs = func(uint32) ([]int, error) { return slices.Clone(livePIDs), nil }
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		args := strings.Join(s.Args, " ")
		if s.Binary == "/sbin/pfctl" {
			legacyAnchor, _ := seatfirewall.LegacySubAnchorForSeat(f.seat)
			switch args {
			case "-a " + anchor + " -sr":
				return ExecResult{Stdout: legacyRules}
			case "-a " + anchor + " -F all":
				pfFlushCount++
				legacyRules = ""
				return ExecResult{}
			case "-a " + legacyAnchor + " -sr":
				return ExecResult{}
			case "-a " + legacyAnchor + " -F all":
				return ExecResult{}
			case "-X 111111":
				return ExecResult{ExitCode: 1, Stderr: "pfctl: No such reference"}
			case "-s References":
				return ExecResult{Stdout: ""}
			default:
				t.Fatalf("unexpected pfctl %q", args)
			}
		}
		if s.Binary == sandboxExecBinary || isSandboxStartInvocation(s) {
			if s.Binary == sandboxExecBinary && len(s.Args) >= 3 && s.Args[2] == "/usr/bin/true" {
				return ExecResult{}
			}
			nativeSocket(t, f.socket)
			alive = true
			sandboxed = true
			livePIDs = []int{41, 42}
			return ExecResult{Stdout: `{"host_pid":41}`}
		}
		switch s.Args[0] {
		case "status":
			if !alive {
				return ExecResult{ExitCode: 1, Stderr: "not running"}
			}
			return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":42,"input_state":"idle","stop_requested":false}}`}
		case "stop":
			stopCount++
			alive = false
			livePIDs = nil
			return ExecResult{}
		}
		return ExecResult{}
	})

	// 1. Existing unsandboxed pre-DIR-101 Sanctuary host MUST cause SeatUp to
	// fail closed BEFORE touching legacy PF (zero unprotected window!).
	b, err := SeatUp(ctx, o)
	if err != nil || b.OK {
		t.Fatalf("expected unsandboxed running host refusal, got %+v %v", b, err)
	}
	if pfFlushCount != 0 || legacyRules == "" {
		t.Fatalf("SeatUp flushed legacy PF while unsandboxed host was still alive! flushes=%d", pfFlushCount)
	}

	// 1b. Even with Sanctuary socket dead, an orphan unsandboxed PID under seatUID
	// MUST block BOTH SeatDown AND SeatUp from purging legacy PF!
	alive = false
	_ = os.Remove(f.socket)
	livePIDs = []int{999}
	dbOrphan, err := SeatDown(ctx, SeatDownOptions{
		Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, PFTokenDir: f.token,
		Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
		SandboxCheck: o.SandboxCheck, ListUIDPIDs: o.ListUIDPIDs,
	})
	if err != nil || dbOrphan.OK || pfFlushCount != 0 || legacyRules == "" {
		t.Fatalf("SeatDown purged legacy PF while orphan unsandboxed PID 999 was alive: %+v %v", dbOrphan, err)
	}
	bOrphan, err := SeatUp(ctx, o)
	if err != nil || bOrphan.OK || pfFlushCount != 0 || legacyRules == "" {
		t.Fatalf("SeatUp purged legacy PF while orphan unsandboxed PID 999 was alive: %+v %v", bOrphan, err)
	}

	// 2. Once orphan PID exits, SeatDown flushes legacy PF anchor and self-heals stale token.
	livePIDs = nil
	nativeSocket(t, f.socket)
	alive = true
	db, err := SeatDown(ctx, SeatDownOptions{
		Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, PFTokenDir: f.token,
		Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
		SandboxCheck: o.SandboxCheck, ListUIDPIDs: o.ListUIDPIDs,
	})
	if err != nil || !db.OK || db.Seats[0].PF.Status != "purged" {
		t.Fatalf("down should stop host and self-heal stale token: %+v %v", db, err)
	}
	if _, err := os.Lstat(tokenFile); !os.IsNotExist(err) {
		t.Fatalf("stale token file survived down: %v", err)
	}

	// 3. Fresh SeatUp launches under Seatbelt and passes verify with zero PF rules.
	b, err = SeatUp(ctx, o)
	if err != nil || !b.OK || b.Seats[0].Verify == nil || !b.Seats[0].Verify.Passed || !b.Seats[0].Verify.SandboxEnforced || !b.Seats[0].Verify.LegacyPFClean {
		t.Fatalf("fresh Seatbelt up failed: %+v %v", b, err)
	}

	// 4. Profile drift guard: if on-disk .sb differs from compiled plan while
	// running (e.g. proxy port/unix dirs changed or comment drift), repeat SeatUp MUST fail closed.
	origBytes, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	drifted, err := seatfirewall.NewMacOSSeatbeltBackend().Plan(seatfirewall.Policy{
		SeatName: f.seat, SeatUID: uint32(f.uid), ProxyPort: f.port,
	})
	if err != nil {
		t.Fatal(err)
	}
	nativeWrite(t, profilePath, []byte(drifted.Rules), 0644)
	b, err = SeatUp(ctx, o)
	if err != nil || b.OK || !strings.Contains(b.Seats[0].Error, "missing ") || !strings.Contains(b.Seats[0].Error, "subpath grant") {
		t.Fatalf("expected exact policy grant refusal on drifted profile, got %+v %v", b, err)
	}
	// Harmless comment-only drift passes AST policy check and MUST still fail byte-drift guard.
	nativeWrite(t, profilePath, append([]byte("; drift\n"), origBytes...), 0644)
	b, err = SeatUp(ctx, o)
	if err != nil || b.OK || !strings.Contains(b.Seats[0].Error, "differs from compiled policy") {
		t.Fatalf("expected profile byte-drift refusal, got %+v %v", b, err)
	}

	// 5. Rollback guard: if a newly started Sanctuary fails mandatory verify,
	// SeatUp MUST stop the newly launched host BEFORE purging legacy PF.
	_, _ = SeatDown(ctx, SeatDownOptions{
		Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, PFTokenDir: f.token,
		Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
		SandboxCheck: o.SandboxCheck, ListUIDPIDs: o.ListUIDPIDs,
	})
	stopBefore := stopCount
	legacyRules = "block return out quick proto tcp all user = 64001\n"
	pfFlushBefore := pfFlushCount
	o.SandboxCheck = func(int) (bool, bool, error) { return false, false, nil }
	bFail, err := SeatUp(ctx, o)
	if err != nil || bFail.OK || stopCount <= stopBefore || pfFlushCount != pfFlushBefore {
		t.Fatalf("expected SeatUp rollback stop without purging PF on failed verify, got %+v err=%v stopCount=%d->%d pfFlush=%d->%d", bFail, err, stopBefore, stopCount, pfFlushBefore, pfFlushCount)
	}

	// 6. Cross-seat unix_socket_dir (and symlink redirection) MUST be hard-refused.
	cfgCross := f.register()
	cfgCross.Runtime.UnixSocketDirs = []string{"/opt/curator/run/other-seat"}
	if _, err := seatUnixSocketDirs(cfgCross, "", manifestAccess{}); err == nil || !strings.Contains(err.Error(), "another seat") {
		t.Fatalf("expected cross-seat unix_socket_dir refusal, got %v", err)
	}
	symTarget := filepath.Join(f.root, "real-target")
	nativeDir(t, symTarget)
	symDir := filepath.Join(f.root, "sym-unix")
	if err := os.Symlink(symTarget, symDir); err != nil {
		t.Fatal(err)
	}
	cfgCross.Runtime.UnixSocketDirs = []string{symDir}
	if _, err := seatUnixSocketDirs(cfgCross, "", manifestAccess{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink unix_socket_dir refusal, got %v", err)
	}
}

func TestNativeKernelSandboxCheckSelfAndChild(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("kernel sandbox_check test runs on darwin only")
	}
	if _, err := os.Stat(sandboxExecBinary); err != nil {
		t.Skipf("sandbox-exec unavailable: %v", err)
	}
	// Current go test process is unsandboxed and identifiable via proc_pidinfo + listProcessesByUID.
	selfPID := os.Getpid()
	id, err := queryProcessIdentity(selfPID)
	if err != nil || id.PID != selfPID || id.UID != uint32(os.Geteuid()) || id.StartSec == 0 {
		t.Fatalf("queryProcessIdentity(self) = %+v, %v", id, err)
	}
	pids, err := listProcessesByUID(uint32(os.Geteuid()))
	if err != nil || !slices.Contains(pids, selfPID) {
		t.Fatalf("listProcessesByUID did not include self pid %d: err=%v count=%d", selfPID, err, len(pids))
	}
	sb, nr, err := checkProcessSandboxed(selfPID)
	if err != nil {
		t.Fatalf("checkProcessSandboxed(self) failed: %v", err)
	}
	if sb || nr {
		t.Fatalf("expected unsandboxed self process, got sandboxed=%t netRestricted=%t", sb, nr)
	}
	// Child launched inside compiled Seatbelt profile MUST report sandboxed=true, netRestricted=true.
	plan, err := seatfirewall.NewMacOSSeatbeltBackend().Plan(seatfirewall.Policy{
		SeatName: "kernelprobe", SeatUID: 64001, OperatorUID: uint32(os.Getuid()), ProxyPort: 41235,
	})
	if err != nil {
		t.Fatal(err)
	}
	pPath := filepath.Join(t.TempDir(), "kernelprobe.sb")
	if err := os.WriteFile(pPath, []byte(plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sandboxExecBinary, "-f", pPath, "/bin/sleep", "10")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	// Wait briefly for execve into sleep under sandbox-exec.
	var gotSB, gotNR bool
	for i := 0; i < 50; i++ {
		gotSB, gotNR, err = checkProcessSandboxed(cmd.Process.Pid)
		if err == nil && gotSB && gotNR {
			break
		}
		syscall.Select(0, nil, nil, nil, &syscall.Timeval{Usec: 20000})
	}
	if err != nil || !gotSB || !gotNR {
		t.Fatalf("expected sandboxed+network-restricted child pid=%d, got sb=%t nr=%t err=%v", cmd.Process.Pid, gotSB, gotNR, err)
	}
}

func TestNativeCleanupRefusesActiveHostLock(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	_ = o
	rt := *f.register().Runtime
	rt.Socket = f.socket
	nativeSocket(t, f.socket)
	lockPath := filepath.Join(f.session, "host.lock")
	nativeWrite(t, lockPath, []byte("held"), 0600)
	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := cleanupStale(rt, uint32(f.uid)); err == nil || !strings.Contains(err.Error(), "host.lock") {
		t.Fatalf("expected held flock refusal, got %v", err)
	}
	if _, err := os.Lstat(f.socket); err != nil {
		t.Fatal("active host.lock cleanup still unlinked host.sock")
	}
}

func TestNativeHardlinkAndSpoofedSocketRefusals(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	ctx := context.Background()
	// 1. Hard-linked proxy-ready.json must be refused (Nlink != 1).
	alias := filepath.Join(filepath.Dir(f.ready), "alias.json")
	if err := os.Link(f.ready, alias); err != nil {
		t.Fatal(err)
	}
	e := newSeatEngine(o.Safety, 0, o.Runner, 0, o.LookupGroups, nil, nil, nil, nil)
	if r := e.proxy(ctx, f.seat, SeatRuntimeConfig{ProxyReadyFile: f.ready, ProxyPort: f.port}, uint32(f.uid), nil); r.Healthy {
		t.Fatal("accepted hard-linked proxy-ready.json")
	}
	_ = os.Remove(alias)

	// 2. Hard-linked --config manifest must be refused (Nlink != 1).
	manifest := filepath.Join(f.registry, f.seat+".json")
	mAlias := filepath.Join(f.registry, "alias.json")
	if err := os.Link(manifest, mAlias); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTargetManifests("", false, manifest, f.registry, "", e.manifestAccess); err == nil {
		t.Fatal("accepted hard-linked --config manifest")
	}
	_ = os.Remove(mAlias)

	// 3. Spoofed host.sock owned by another UID must be refused.
	nativeSocket(t, f.socket)
	f.setOwner(f.socket, uint32(f.uid+1))
	if _, err := socketState(SeatRuntimeConfig{Execution: "existing", Socket: f.socket}, uint32(f.uid)); err == nil {
		t.Fatal("accepted host.sock owned by foreign UID")
	}

	// 4. Non-ok Sanctuary status code must be rejected.
	f.setOwner(f.socket, uint32(f.uid))
	e.runner = nativeRunner(func(_ context.Context, _ ExecSpec) ExecResult {
		return ExecResult{Stdout: `{"code":"permission_denied","state":{"runner_pid":1}}`}
	})
	cfg := SeatConfig{Seat: f.seat, User: f.user, Home: f.home, Runtime: &SeatRuntimeConfig{
		Execution: "existing", Socket: f.socket, SharedBinDir: f.bin, Workspace: f.workspace,
		AxiloomHome: filepath.Join(f.session, "axiloom"), AxiloomHost: f.seat,
	}}
	if r, err := e.probe(ctx, cfg, nil, uint32(f.uid)); err == nil || r.Alive {
		t.Fatalf("accepted non-ok Sanctuary status code: %+v %v", r, err)
	}
}

func TestRound3SecurityHardeningRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("resolve_sandbox_launch_fails_closed_on_registry_error_and_unhealthy_proxy", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Skip("Seatbelt launcher test runs on darwin only")
		}
		f := newNativeFixture(t)
		o := f.liveOptions()
		_ = o
		cfg := f.register()
		fw := seatfirewall.NewMacOSSeatbeltBackend()
		plan, err := fw.Plan(seatfirewall.Policy{
			SeatName: f.seat, SeatUID: uint32(f.uid), ProxyPort: f.port,
		})
		if err != nil {
			t.Fatal(err)
		}
		nativeDir(t, f.sandbox)
		if err := os.Chmod(f.sandbox, 0755); err != nil {
			t.Fatal(err)
		}
		nativeWrite(t, filepath.Join(f.sandbox, f.seat+".sb"), []byte(plan.Rules), 0644)

		// 1. Unsafe registry permissions (not os.ErrNotExist) MUST fail closed instead of unregistered fallback.
		badReg := filepath.Join(f.root, "unsafe-reg")
		nativeDir(t, badReg)
		if err := os.Chmod(badReg, 0755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := resolveSeatSandboxLaunchWithLock(f.seat, uint32(f.uid), f.sandbox, badReg, 0, "", nil); err == nil {
			t.Fatal("resolveSeatSandboxLaunchWithLock fell back to unregistered mode on unsafe registry dir")
		}

		// 2. Unhealthy / port-mismatched proxy MUST fail closed even when .sb matches the mismatched port.
		mismatchPort := f.port + 1
		if mismatchPort == 0 {
			mismatchPort = 41236
		}
		mismatchPlan, err := fw.Plan(seatfirewall.Policy{
			SeatName: f.seat, SeatUID: uint32(f.uid), ProxyPort: mismatchPort,
		})
		if err != nil {
			t.Fatal(err)
		}
		nativeWrite(t, filepath.Join(f.sandbox, f.seat+".sb"), []byte(mismatchPlan.Rules), 0644)
		nativeWrite(t, f.ready, []byte(fmt.Sprintf(`{"seat_id":%q,"listen_addr":"127.0.0.1:%d"}`+"\n", cfg.Seat, mismatchPort)), 0644)
		if _, _, err := resolveSeatSandboxLaunchWithLock(f.seat, uint32(f.uid), f.sandbox, f.registry, 0, "", nil); err == nil || !strings.Contains(err.Error(), "proxy unhealthy") {
			t.Fatalf("expected unhealthy/mismatched proxy refusal, got %v", err)
		}
	})

	t.Run("execution_dir_uniqueness_across_demo_and_demo_lead", func(t *testing.T) {
		f := newNativeFixture(t)
		o := f.liveOptions()
		e := newSeatEngine(o.Safety, 0, o.Runner, 0, o.LookupGroups, nil, nil, nil, nil)
		// Fixture registers seat f.seat ("demo-like") with execution f.seat+"-lead".
		cfgMain := f.register()
		// Now register a conflicting seat named f.seat+"-lead" in the same registry.
		leadSeat := f.seat + "-lead"
		leadHome := filepath.Join(filepath.Dir(f.home), leadSeat)
		nativeDir(t, leadHome)
		leadManifest := SeatConfig{
			Seat: leadSeat,
			User: leadSeat,
			Home: leadHome,
			Runtime: &SeatRuntimeConfig{
				Execution:      leadSeat,
				Socket:         filepath.Join(DefaultRunDir, leadSeat, "host.sock"),
				ProxyReadyFile: filepath.Join(DefaultRunDir, leadSeat, "proxy-ready.json"),
			},
		}
		raw, err := json.Marshal(leadManifest)
		if err != nil {
			t.Fatal(err)
		}
		nativeWrite(t, filepath.Join(f.registry, leadSeat+".json"), raw, 0600)
		// Seat f.seat claiming execution f.seat+"-lead" MUST collide with registered seat f.seat+"-lead".
		if _, err := seatUnixSocketDirs(cfgMain, f.registry, e.manifestAccess); err == nil || !strings.Contains(err.Error(), "collides with registered seat") {
			t.Fatalf("expected execution directory collision refusal for %s, got %v", cfgMain.Seat, err)
		}
		// Conversely, seat f.seat+"-lead" MUST collide with f.seat's execution f.seat+"-lead".
		if _, err := seatUnixSocketDirs(leadManifest, f.registry, e.manifestAccess); err == nil || !strings.Contains(err.Error(), "collides with registered seat") {
			t.Fatalf("expected reverse execution directory collision refusal for %s, got %v", leadSeat, err)
		}
	})

	t.Run("intermediate_ancestor_esrch_fails_closed_for_surviving_child", func(t *testing.T) {
		// Child pid 200 is alive (seatUID=503) with PPID=150; intermediate parent 150 returns ESRCH.
		procs := map[int]ProcessIdentity{
			100: {PID: 100, PPID: 1, UID: 503, StartSec: 1},
			200: {PID: 200, PPID: 150, UID: 503, StartSec: 2},
		}
		e := seatEngine{
			listUIDPIDs:  func(uint32) ([]int, error) { return []int{100, 200}, nil },
			sandboxCheck: func(int) (bool, bool, error) { return true, true, nil },
			processInfo: func(pid int) (ProcessIdentity, error) {
				if id, ok := procs[pid]; ok {
					return id, nil
				}
				return ProcessIdentity{}, os.ErrNotExist
			},
		}
		if _, err := e.ensureSeatPIDsBelongToLaunch("demo", 503, 100, nil); err == nil || !strings.Contains(err.Error(), "pid=200") {
			t.Fatalf("expected surviving child with exited intermediate parent to fail closed, got %v", err)
		}
		// If child 200 itself exits, verification succeeds cleanly.
		delete(procs, 200)
		pids, err := e.ensureSeatPIDsBelongToLaunch("demo", 503, 100, nil)
		if err != nil || len(pids) != 1 || pids[0] != 100 {
			t.Fatalf("expected clean pass once child exited, got pids=%v err=%v", pids, err)
		}
	})

	t.Run("stop_requested_authenticates_peer_and_reports_stopping", func(t *testing.T) {
		f := newNativeFixture(t)
		o := f.liveOptions()
		nativeSocket(t, f.socket)
		f.setOwner(f.socket, uint32(f.uid))
		peerCalls := 0
		o.PeerIdentity = func(_ context.Context, _ string, _ uint32) (int, error) {
			peerCalls++
			return 0, errors.New("spoofed peer uid")
		}
		o.Runner = nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
			if spec.Binary == "/sbin/pfctl" {
				return ExecResult{}
			}
			// Attacker sends stop_requested=true with spoofed host_pid=9999.
			return ExecResult{Stdout: `{"code":"ok","host_pid":9999,"stop_requested":true}`}
		})
		sb, err := SeatStatus(ctx, SeatStatusOptions{
			Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock,
			Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
			SandboxCheck: func(int) (bool, bool, error) { return true, true, nil },
			PeerIdentity: o.PeerIdentity,
			ListUIDPIDs:  func(uint32) ([]int, error) { return nil, nil },
			ProcessInfo:  func(pid int) (ProcessIdentity, error) { return ProcessIdentity{PID: pid, UID: uint32(f.uid)}, nil },
		})
		if err != nil || sb.OK || peerCalls == 0 || sb.Seats[0].Sanctuary.HostPID != 0 || sb.Seats[0].Sandbox.Status == "active" {
			t.Fatalf("stop_requested skipped peer auth or reported active: calls=%d res=%+v err=%v", peerCalls, sb, err)
		}

		// Even when peer auth + launch state are valid, stop_requested MUST report stopping (never active).
		e := newSeatEngine(o.Safety, 0, o.Runner, 0, o.LookupGroups, nil, nil, nil, nil)
		manifests, err := resolveTargetManifests(f.seat, false, "", f.registry, "", e.manifestAccess)
		if err != nil {
			t.Fatal(err)
		}
		cfg := manifests[0].cfg
		unixDirs, err := seatUnixSocketDirs(cfg, f.registry, e.manifestAccess)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := seatfirewall.NewMacOSSeatbeltBackend().Plan(seatfirewall.Policy{
			SeatName: f.seat, SeatUID: uint32(f.uid), OperatorUID: uint32(e.operator), SudoUID: uint32(max(0, e.sudo)), ProxyPort: f.port, ProxyLoopbackFamily: "ipv4", UnixSocketDirs: unixDirs,
		})
		if err != nil {
			t.Fatal(err)
		}
		nativeDir(t, f.sandbox)
		if err := os.Chmod(f.sandbox, 0755); err != nil {
			t.Fatal(err)
		}
		profPath := filepath.Join(f.sandbox, f.seat+".sb")
		nativeWrite(t, profPath, []byte(plan.Rules), 0644)
		ld, err := openSeatLockDir(ctx, f.lock, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeSeatLaunchState(ld, seatLaunchState{
			Seat: f.seat, UID: uint32(f.uid), ProfilePath: profPath, ProfileSHA256: sha256Hex(plan.Rules),
			HostPID: 55, HostStartSec: 100, HostStartUsec: 1, ProxyPort: f.port, ProxyFamily: "ipv4",
		}); err != nil {
			ld.Close()
			t.Fatal(err)
		}
		ld.Close()
		// Spoofed JSON host_pid=9999 vs kernel LOCAL_PEERPID=55 MUST also fail closed.
		sbSpoof, err := SeatStatus(ctx, SeatStatusOptions{
			Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock,
			Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
			SandboxCheck: func(int) (bool, bool, error) { return true, true, nil },
			PeerIdentity: func(_ context.Context, _ string, _ uint32) (int, error) { return 55, nil },
			ListUIDPIDs:  func(uint32) ([]int, error) { return []int{55}, nil },
			ProcessInfo: func(pid int) (ProcessIdentity, error) {
				return ProcessIdentity{PID: pid, PPID: 1, UID: uint32(f.uid), StartSec: 100, StartUsec: 1}, nil
			},
		})
		if err != nil || sbSpoof.OK || !strings.Contains(sbSpoof.Seats[0].Error, "differs from authenticated kernel LOCAL_PEERPID") {
			t.Fatalf("expected spoofed JSON host_pid mismatch refusal, got %+v err=%v", sbSpoof, err)
		}
		stopRunner := nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
			if spec.Binary == "/sbin/pfctl" {
				return ExecResult{}
			}
			return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":55,"stop_requested":true}}`}
		})
		sb2, err := SeatStatus(ctx, SeatStatusOptions{
			Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock,
			Safety: o.Safety, Runner: stopRunner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
			SandboxCheck: func(int) (bool, bool, error) { return true, true, nil },
			PeerIdentity: func(_ context.Context, _ string, _ uint32) (int, error) { return 55, nil },
			ListUIDPIDs:  func(uint32) ([]int, error) { return []int{55}, nil },
			ProcessInfo: func(pid int) (ProcessIdentity, error) {
				return ProcessIdentity{PID: pid, PPID: 1, UID: uint32(f.uid), StartSec: 100, StartUsec: 1}, nil
			},
		})
		if err != nil || sb2.OK || sb2.Seats[0].Sandbox.Status != "stopping" {
			t.Fatalf("expected stopping sandbox status with OK=false, got %+v err=%v", sb2, err)
		}
	})

	t.Run("fresh_up_rejects_malformed_launch_json_and_rollback_preserves_state_on_survivor", func(t *testing.T) {
		f := newNativeFixture(t)
		o := f.liveOptions()
		var livePIDs []int
		o.ListUIDPIDs = func(uint32) ([]int, error) { return append([]int(nil), livePIDs...), nil }
		o.Runner = nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
			switch {
			case spec.Binary == "/sbin/pfctl":
				return ExecResult{}
			case isSandboxStartInvocation(spec) && slices.Contains(spec.Args, "start"):
				// Missing host_pid in launch output MUST fail closed and trigger rollback.
				livePIDs = []int{777}
				return ExecResult{Stdout: `{}`}
			case spec.Binary == filepath.Join(f.bin, "curator-host") && slices.Contains(spec.Args, "status"):
				return ExecResult{ExitCode: 1, Stderr: "not running"}
			default:
				return ExecResult{}
			}
		})
		b, err := SeatUp(ctx, o)
		if err != nil || b.OK || !strings.Contains(b.Seats[0].Error, "missing positive host_pid") || !strings.Contains(b.Seats[0].Error, "surviving seat process") {
			t.Fatalf("expected missing host_pid + surviving rollback error, got %+v err=%v", b, err)
		}
		// Profile MUST be removed on rollback so admission is closed.
		if _, statErr := os.Lstat(filepath.Join(f.sandbox, f.seat+".sb")); !os.IsNotExist(statErr) {
			t.Fatalf("rollback left sandbox profile behind: %v", statErr)
		}
	})

	t.Run("down_closes_admission_before_pid_check_and_removes_recorded_profile_across_dirs", func(t *testing.T) {
		f := newNativeFixture(t)
		o := f.liveOptions()
		altSandbox := filepath.Join(f.root, "sandbox-alt")
		nativeDir(t, altSandbox)
		if err := os.Chmod(altSandbox, 0755); err != nil {
			t.Fatal(err)
		}
		var livePIDs []int
		alive := false
		o.SandboxDir = altSandbox
		o.ListUIDPIDs = func(uint32) ([]int, error) { return append([]int(nil), livePIDs...), nil }
		o.PeerIdentity = func(_ context.Context, _ string, _ uint32) (int, error) { return 88, nil }
		o.ProcessInfo = func(pid int) (ProcessIdentity, error) {
			return ProcessIdentity{PID: pid, PPID: 1, UID: uint32(f.uid), StartSec: 1000, StartUsec: 1}, nil
		}
		o.Runner = nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
			switch {
			case spec.Binary == "/sbin/pfctl":
				return ExecResult{}
			case isSandboxStartInvocation(spec) && slices.Contains(spec.Args, "start"):
				nativeSocket(t, f.socket)
				f.setOwner(f.socket, uint32(f.uid))
				alive = true
				livePIDs = []int{88}
				return ExecResult{Stdout: `{"host_pid":88}`}
			case spec.Binary == filepath.Join(f.bin, "curator-host") && slices.Contains(spec.Args, "stop"):
				alive = false
				_ = os.Remove(f.socket)
				return ExecResult{}
			case spec.Binary == filepath.Join(f.bin, "curator-host") && slices.Contains(spec.Args, "status"):
				if alive {
					return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":88}}`}
				}
				return ExecResult{ExitCode: 1, Stderr: "not running"}
			default:
				return ExecResult{}
			}
		})
		b, err := SeatUp(ctx, o)
		if err != nil || !b.OK {
			t.Fatalf("SeatUp into altSandbox failed: %+v %v", b, err)
		}
		altProf := filepath.Join(altSandbox, f.seat+".sb")
		if _, err := os.Lstat(altProf); err != nil {
			t.Fatalf("expected profile in altSandbox: %v", err)
		}
		// Run SeatDown with a DIFFERENT --sandbox-dir (f.sandbox) while an orphan PID 999 survives:
		// 1. Admission on altSandbox/<seat>.sb MUST already be closed (profile removed) BEFORE ensureZeroSeatPIDs!
		// 2. state.json MUST still be preserved because PID 999 survived!
		livePIDs = []int{999}
		db1, err := SeatDown(ctx, SeatDownOptions{
			Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, PFTokenDir: f.token,
			Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
			SandboxCheck: o.SandboxCheck, ListUIDPIDs: o.ListUIDPIDs,
		})
		if err != nil || db1.OK {
			t.Fatalf("expected SeatDown refusal while orphan PID 999 survives: %+v %v", db1, err)
		}
		if _, statErr := os.Lstat(altProf); !os.IsNotExist(statErr) {
			t.Fatalf("SeatDown with different --sandbox-dir failed to remove recorded active profile %s: %v", altProf, statErr)
		}
		if _, statErr := os.Lstat(filepath.Join(f.lock, f.seat+".state.json")); statErr != nil {
			t.Fatalf("SeatDown prematurely removed launch state while orphan PID survived: %v", statErr)
		}
		// Once orphan PID exits, SeatDown succeeds cleanly and removes state.json.
		livePIDs = nil
		db2, err := SeatDown(ctx, SeatDownOptions{
			Seat: f.seat, RegistryDir: f.registry, SandboxDir: f.sandbox, LockDir: f.lock, PFTokenDir: f.token,
			Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups,
			SandboxCheck: o.SandboxCheck, ListUIDPIDs: o.ListUIDPIDs,
		})
		if err != nil || !db2.OK {
			t.Fatalf("second SeatDown after orphan exit failed: %+v %v", db2, err)
		}
		if _, statErr := os.Lstat(filepath.Join(f.lock, f.seat+".state.json")); !os.IsNotExist(statErr) {
			t.Fatalf("launch state survived clean SeatDown: %v", statErr)
		}
	})

	t.Run("shared_admission_lock_blocks_while_exclusive_lifecycle_lock_held", func(t *testing.T) {
		f := newNativeFixture(t)
		_ = f.liveOptions()
		ex, err := lockSeatLifecycle(ctx, f.lock, f.seat, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer ex.Close()
		shortCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
		defer cancel()
		if sh, err := lockSeatAdmissionShared(shortCtx, f.lock, f.seat, 120*time.Millisecond); err == nil {
			if sh != nil {
				sh.Close()
			}
			t.Fatal("lockSeatAdmissionShared succeeded while exclusive lifecycle lock was held")
		}
	})

	t.Run("round4_hardening_invariants", func(t *testing.T) {
		// 1. Canonical path overlap outside /opt/curator/{run,voxloom} MUST fail closed.
		f := newNativeFixture(t)
		o := f.liveOptions()
		e := newSeatEngine(o.Safety, 0, o.Runner, 0, o.LookupGroups, nil, nil, nil, nil)
		sharedCustom := filepath.Join(f.root, "custom-ipc")
		nativeDir(t, sharedCustom)
		sibHome := filepath.Join(filepath.Dir(f.home), "sibling")
		nativeDir(t, sibHome)
		sibCfg := SeatConfig{
			Seat: "sibling",
			User: "hw-sibling",
			Home: sibHome,
			Runtime: &SeatRuntimeConfig{
				Execution:      "sibling",
				Socket:         filepath.Join(f.root, "run", "sibling", "host.sock"),
				ProxyReadyFile: filepath.Join(f.root, "run", "sibling", "proxy-ready.json"),
				UnixSocketDirs: []string{sharedCustom},
			},
		}
		sibRaw, err := json.Marshal(sibCfg)
		if err != nil {
			t.Fatal(err)
		}
		nativeWrite(t, filepath.Join(f.registry, "sibling.json"), sibRaw, 0600)
		cfgMain := f.register()
		cfgMain.Runtime.UnixSocketDirs = []string{filepath.Join(sharedCustom, "sub")}
		if _, err := seatUnixSocketDirs(cfgMain, f.registry, e.manifestAccess); err == nil || !strings.Contains(err.Error(), "overlaps registered seat") {
			t.Fatalf("expected custom canonical unix_socket_dir overlap refusal, got %v", err)
		}
		_ = os.Remove(filepath.Join(f.registry, "sibling.json"))

		// 2. probe MUST reject status exit-0 when host.sock was absent at pre-check (never Alive=false, err=nil),
		//    and MUST reject a listener PID swap across the bracketed status RPC.
		eProbe := newSeatEngine(o.Safety, 0, nativeRunner(func(_ context.Context, _ ExecSpec) ExecResult {
			return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":10}}`}
		}), 0, o.LookupGroups, nil, nil, nil, func(pid int) (ProcessIdentity, error) {
			return ProcessIdentity{PID: pid, PPID: 1, UID: uint32(f.uid), StartSec: 500, StartUsec: 1}, nil
		})
		cfgP := SeatConfig{Seat: f.seat, User: f.user, Home: f.home, Runtime: &SeatRuntimeConfig{
			Execution: "existing", Socket: f.socket, SharedBinDir: f.bin, Workspace: f.workspace,
		}}
		_ = os.Remove(f.socket)
		if r, err := eProbe.probe(ctx, cfgP, nil, uint32(f.uid)); err == nil || r.Alive {
			t.Fatalf("expected error when status exited 0 with absent pre-check socket, got %+v err=%v", r, err)
		}
		nativeSocket(t, f.socket)
		f.setOwner(f.socket, uint32(f.uid))
		var calls atomic.Int32
		eProbe.peerIdentity = func(_ context.Context, _ string, _ uint32) (int, error) {
			if calls.Add(1) == 1 {
				return 100, nil
			}
			return 200, nil
		}
		if r, err := eProbe.probe(ctx, cfgP, nil, uint32(f.uid)); err == nil || !strings.Contains(err.Error(), "listener PID changed") || r.Alive {
			t.Fatalf("expected bracketed peer PID swap refusal, got %+v err=%v", r, err)
		}

		// 3. Admitted process root matching active ProfileSHA256 + StartSec passes lineage;
		//    mismatched digest or reused PID fails closed.
		ld, err := openSeatLockDir(ctx, f.lock, true)
		if err != nil {
			t.Fatal(err)
		}
		infoMap := map[int]ProcessIdentity{
			100: {PID: 100, PPID: 1, UID: uint32(f.uid), StartSec: 10, StartUsec: 1},
			300: {PID: 300, PPID: 1, UID: 0, StartSec: 20, StartUsec: 2},
			301: {PID: 301, PPID: 300, UID: uint32(f.uid), StartSec: 21, StartUsec: 3},
		}
		infoFn := func(pid int) (ProcessIdentity, error) {
			if id, ok := infoMap[pid]; ok {
				return id, nil
			}
			return ProcessIdentity{}, os.ErrNotExist
		}
		unreg, err := registerAdmittedProcess(ctx, f.lock, f.seat, 300, "sha-active", infoFn)
		if err != nil {
			ld.Close()
			t.Fatal(err)
		}
		roots, err := readLiveAdmittedRoots(ld, f.seat, "sha-active", infoFn)
		if err != nil || !slices.Contains(roots, 300) {
			ld.Close()
			t.Fatalf("expected admitted root 300, got %v err=%v", roots, err)
		}
		eLin := seatEngine{
			listUIDPIDs:  func(uint32) ([]int, error) { return []int{100, 301}, nil },
			sandboxCheck: func(int) (bool, bool, error) { return true, true, nil },
			processInfo:  infoFn,
		}
		if _, err := eLin.ensureSeatPIDsBelongToLaunch(f.seat, uint32(f.uid), 100, roots); err != nil {
			ld.Close()
			t.Fatalf("admitted login child 301 rejected despite valid admitted root: %v", err)
		}
		// Wrong profile digest MUST NOT authorize root 300.
		wrongRoots, err := readLiveAdmittedRoots(ld, f.seat, "sha-other", infoFn)
		if err != nil || len(wrongRoots) != 0 {
			ld.Close()
			t.Fatalf("wrong digest returned admitted roots: %v %v", wrongRoots, err)
		}
		unreg()
		afterUnreg, err := readLiveAdmittedRoots(ld, f.seat, "sha-active", infoFn)
		ld.Close()
		if err != nil || len(afterUnreg) != 0 {
			t.Fatalf("unregister did not remove admitted root: %v %v", afterUnreg, err)
		}
		// Fast-exiting zombie child returning os.ErrNotExist from infoFn MUST be a benign no-op (not abort OSRunner).
		if noop, err := registerAdmittedProcess(ctx, f.lock, f.seat, 99999, "sha-active", func(int) (ProcessIdentity, error) {
			return ProcessIdentity{}, os.ErrNotExist
		}); err != nil {
			t.Fatalf("fast-exiting ESRCH child aborted registerAdmittedProcess: %v", err)
		} else {
			noop()
		}

		// 4. Reactivation in a new --sandbox-dir reconciles & removes the previous recorded .sb,
		//    and SeatDown checks recorded st.UID when manifest UID changed, AND detached-start error runs rollback.
		dirA := filepath.Join(f.root, "sb-a")
		dirB := filepath.Join(f.root, "sb-b")
		nativeDir(t, dirA)
		nativeDir(t, dirB)
		_ = os.Chmod(dirA, 0755)
		_ = os.Chmod(dirB, 0755)
		oldProf := filepath.Join(dirA, f.seat+".sb")
		nativeWrite(t, oldProf, []byte("stale"), 0644)
		ld2, err := openSeatLockDir(ctx, f.lock, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeSeatLaunchState(ld2, seatLaunchState{
			Seat: f.seat, UID: uint32(f.uid), RegistryDir: f.registry, ProfilePath: oldProf, ProfileSHA256: "old",
		}); err != nil {
			ld2.Close()
			t.Fatal(err)
		}
		ld2.Close()

		// Detached-start failure MUST run full rollback (including zero-PID check) even when sanctuary_start itself errors!
		var liveNow []int
		oFail := f.liveOptions()
		oFail.SandboxDir = dirB
		oFail.ListUIDPIDs = func(uint32) ([]int, error) { return append([]int(nil), liveNow...), nil }
		oFail.Runner = nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
			switch {
			case spec.Binary == "/sbin/pfctl":
				return ExecResult{}
			case isSandboxStartInvocation(spec) && slices.Contains(spec.Args, "start"):
				// Simulate detached child launched right before launcher timed out / errored.
				liveNow = []int{919}
				return ExecResult{ExitCode: 1, TimedOut: true, Stderr: "timeout after detach"}
			case spec.Binary == filepath.Join(f.bin, "curator-host") && slices.Contains(spec.Args, "status"):
				return ExecResult{ExitCode: 1, Stderr: "not running"}
			default:
				return ExecResult{}
			}
		})
		bFail, err := SeatUp(ctx, oFail)
		if err != nil || bFail.OK || !strings.Contains(bFail.Seats[0].Error, "surviving seat process") {
			t.Fatalf("expected detached-start timeout rollback to catch survivor PID 919, got %+v err=%v", bFail, err)
		}
		// Prior dirA profile MUST have been reconciled & removed BEFORE publishing dirB!
		if _, statErr := os.Lstat(oldProf); !os.IsNotExist(statErr) {
			t.Fatalf("reactivation in dirB left prior profile %s intact: %v", oldProf, statErr)
		}

		// SeatDown MUST refuse clearing state if recorded old UID (f.uid + 99) still has a live PID.
		ld3, err := openSeatLockDir(ctx, f.lock, true)
		if err != nil {
			t.Fatal(err)
		}
		_ = writeSeatLaunchState(ld3, seatLaunchState{
			Seat: f.seat, UID: uint32(f.uid + 99), RegistryDir: f.registry, ProfilePath: filepath.Join(dirB, f.seat+".sb"), ProfileSHA256: "old",
		})
		ld3.Close()
		dbOldUID, err := SeatDown(ctx, SeatDownOptions{
			Seat: f.seat, RegistryDir: f.registry, SandboxDir: dirB, LockDir: f.lock, PFTokenDir: f.token,
			Safety: oFail.Safety, Runner: oFail.Runner, GetEUID: oFail.GetEUID, LookupGroups: oFail.LookupGroups,
			ListUIDPIDs: func(uid uint32) ([]int, error) {
				if uid == uint32(f.uid+99) {
					return []int{4040}, nil
				}
				return nil, nil
			},
		})
		if err != nil || dbOldUID.OK || !strings.Contains(dbOldUID.Seats[0].Error, "4040") {
			t.Fatalf("SeatDown ignored surviving process under recorded old UID: %+v err=%v", dbOldUID, err)
		}

		// 5. AcquireSeatSandboxLaunch binds custom RegistryDir from launch state and holds LOCK_SH until Close().
		if runtime.GOOS == "darwin" {
			cfgCur := f.register()
			_ = cfgCur
			eAdm := newSeatEngine(o.Safety, 0, o.Runner, 0, o.LookupGroups, nil, nil, nil, nil)
			ms, merr := resolveTargetManifests(f.seat, false, "", f.registry, "", eAdm.manifestAccess)
			if merr != nil {
				t.Fatal(merr)
			}
			uDirs, uerr := seatUnixSocketDirs(ms[0].cfg, f.registry, eAdm.manifestAccess)
			if uerr != nil {
				t.Fatal(uerr)
			}
			planAdm, perr := seatfirewall.NewMacOSSeatbeltBackend().Plan(seatfirewall.Policy{
				SeatName: f.seat, SeatUID: uint32(f.uid), OperatorUID: uint32(eAdm.operator), SudoUID: uint32(max(0, eAdm.sudo)),
				ProxyPort: f.port, ProxyLoopbackFamily: "ipv4", UnixSocketDirs: uDirs,
			})
			if perr != nil {
				t.Fatal(perr)
			}
			profB := filepath.Join(dirB, f.seat+".sb")
			nativeWrite(t, profB, []byte(planAdm.Rules), 0644)
			// Create lock file so LOCK_SH is acquired and held.
			lckInit, err := lockSeatLifecycle(ctx, f.lock, f.seat, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = writeSeatLaunchState(lckInit.dir, seatLaunchState{
				Seat: f.seat, UID: uint32(f.uid), RegistryDir: f.registry, ProfilePath: profB, ProfileSHA256: sha256Hex(planAdm.Rules),
			})
			lckInit.Close()

			// Passing empty sandboxDir & registryDir MUST bind to recorded dirB & f.registry and hold LOCK_SH!
			adm, err := acquireSeatSandboxLaunchWithLock(f.seat, uint32(f.uid), "", "", 0, f.lock, nil)
			if err != nil {
				t.Fatalf("acquireSeatSandboxLaunchWithLock failed: %v", err)
			}
			// While adm is open, exclusive lifecycle lock MUST block!
			shortCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			if ex, exErr := lockSeatLifecycle(shortCtx, f.lock, f.seat, 100*time.Millisecond); exErr == nil {
				ex.Close()
				adm.Close()
				cancel()
				t.Fatal("exclusive lifecycle lock succeeded while SeatSandboxAdmission held LOCK_SH")
			}
			cancel()
			adm.Close()
			// Passing a mismatched registryDir MUST fail closed!
			if badAdm, err := acquireSeatSandboxLaunchWithLock(f.seat, uint32(f.uid), dirB, "/opt/curator/etc/seats", 0, f.lock, nil); err == nil {
				badAdm.Close()
				t.Fatal("acquireSeatSandboxLaunchWithLock allowed mismatched registryDir")
			}
		}
	})
}
