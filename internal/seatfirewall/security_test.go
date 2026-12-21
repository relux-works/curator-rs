package seatfirewall

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestSeatbeltClientEndpointsAndPolicyValidation(t *testing.T) {
	raw, err := os.MkdirTemp("/tmp", "hwsb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(raw) })
	dir, err := filepath.EvalSymlinks(raw)
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(dir, "external")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	endpoint := filepath.Join(parent, "client.sock")
	fw := NewMacOSSeatbeltBackend()
	pol := Policy{SeatName: fmt.Sprintf("s%d", os.Getpid()), SeatUID: 64001, ProxyPort: 41235}
	pol.UnixSocketDirs = []string{filepath.Join(protectedSeatParentDirs[0], pol.SeatName), parent + "-local"}
	pol.UnixSocketEndpoints = []string{endpoint, filepath.Join(parent, "a.sock"), endpoint}

	t.Run("legacy_profile", func(t *testing.T) {
		legacy := pol
		legacy.UnixSocketEndpoints = nil
		legacy.UnixSocketDirs = []string{filepath.Join(dir, "legacy dir")}
		plan, err := fw.Plan(legacy)
		if err != nil {
			t.Fatal(err)
		}
		var denies strings.Builder
		for _, root := range protectedSeatParentDirs {
			fmt.Fprintf(&denies, "(deny file-write* (subpath %q))\n(deny file-read-data (subpath %q))\n", root, root)
		}
		if !strings.Contains(plan.Rules, denies.String()) {
			t.Fatal("legacy deny block changed")
		}
		if err := fw.ValidateProfile(legacy.SeatUID, legacy.ProxyPort, false, plan.Rules); err != nil {
			t.Fatal(err)
		}
		if err := fw.ValidateProfileFamily(legacy.SeatUID, legacy.ProxyPort, "ipv4", plan.Rules); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("length", func(t *testing.T) {
		for _, n := range []int{99, 100, 101} {
			path := dir + "/" + strings.Repeat("x", n-len(dir)-1)
			got, err := ValidateUnixSocketEndpoint(path)
			if n <= 100 {
				if err != nil || got != path {
					t.Fatalf("%d bytes: got %q, %v", n, got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "unix_socket_path_too_long") {
				t.Fatalf("%d bytes: expected length refusal, got %v", n, err)
			}
			if runtime.GOOS == "darwin" {
				alias := strings.TrimPrefix(path, "/private")
				got, err = ValidateUnixSocketEndpoint(alias)
				if n <= 100 && (err != nil || got != path) {
					t.Fatalf("%d canonical bytes: got %q, %v", n, got, err)
				}
				if n > 100 && (err == nil || !strings.Contains(err.Error(), "unix_socket_path_too_long")) {
					t.Fatalf("canonical length overflow accepted: %v", err)
				}
			}
		}
	})

	t.Run("invalid_paths", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		if err := os.Symlink(parent, link); err != nil {
			t.Fatal(err)
		}
		dangling := filepath.Join(parent, "dangling")
		if err := os.Symlink(endpoint, dangling); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{
			"", "/", "/x", "relative/a", parent + "/", parent + "//a", parent + "/../a",
			" " + endpoint, endpoint + " ", "/tmp/test.sock", "/UsErS/Shared/test.sock",
			"/private/VAR/RUN/sub/test.sock", "/dev/sub/test.sock", "/System/Volumes/Data/path/s",
			link, filepath.Join(link, "a.sock"), dangling,
		} {
			if got, err := ValidateUnixSocketEndpoint(path); err == nil {
				t.Errorf("accepted %q as %q", path, got)
			}
		}
		for _, c := range " \t\r\n\x00\x1f\x7f\"\\();é" {
			if _, err := ValidateUnixSocketEndpoint(endpoint + string(c) + "x"); err == nil {
				t.Errorf("accepted unsafe endpoint character %q", c)
			}
		}
	})

	t.Run("overlap", func(t *testing.T) {
		for _, grant := range []string{dir, parent, endpoint, filepath.Join(parent, "nested"), filepath.Join(dir, "EXTERNAL")} {
			bad := pol
			bad.UnixSocketDirs = []string{grant}
			if _, err := fw.Plan(bad); err == nil || !strings.Contains(err.Error(), "unix_socket_overlap") {
				t.Errorf("grant %q: expected unix_socket_overlap, got %v", grant, err)
			}
		}
	})

	plan, err := fw.Plan(pol)
	if err != nil {
		t.Fatal(err)
	}
	rules := plan.Rules
	if err := ValidateProfileForPolicy(pol, "; comment\n"+rules); err != nil {
		t.Fatal(err)
	}
	if err := fw.ValidateProfile(pol.SeatUID, pol.ProxyPort, false, rules); err == nil {
		t.Fatal("legacy validator accepted client endpoints")
	}
	readDeny := fmt.Sprintf("(deny file-read-data (subpath %q))", parent)
	writeDeny := fmt.Sprintf("(deny file-write* (subpath %q))", parent)
	client := fmt.Sprintf("(allow network-outbound (remote unix-socket (literal %q)))", endpoint)
	for _, rule := range []string{readDeny, writeDeny, client} {
		if strings.Count(rules, rule) != 1 {
			t.Fatalf("expected one %s in:\n%s", rule, rules)
		}
	}
	var parents, literals []string
	for line := range strings.SplitSeq(rules, "\n") {
		switch {
		case strings.HasPrefix(line, "(deny file-write* "):
			parents = append(parents, line)
		case strings.Contains(line, "(literal "):
			literals = append(literals, line)
		}
	}
	if len(parents) != len(protectedSeatParentDirs)+1 || !slices.IsSorted(parents) || len(literals) != 2 || !slices.IsSorted(literals) {
		t.Fatalf("unexpected parent or endpoint order: %v, %v", parents, literals)
	}
	if strings.LastIndex(rules, "(deny file-") > strings.Index(rules, "(allow file-") {
		t.Fatal("parent denies must precede file allows")
	}
	bind := fmt.Sprintf("(allow network-bind (local unix-socket (subpath %q)))", pol.UnixSocketDirs[0])
	for name, tampered := range map[string]string{
		"bind":                 rules + fmt.Sprintf("(allow network-bind (local unix-socket (literal %q)))", endpoint),
		"inbound":              rules + fmt.Sprintf("(allow network-inbound (local unix-socket (literal %q)))", endpoint),
		"read":                 rules + fmt.Sprintf("(allow file-read-data (literal %q))", endpoint),
		"write":                rules + fmt.Sprintf("(allow file-write* (literal %q))", endpoint),
		"parent_allow":         rules + fmt.Sprintf("(allow file-read-data (subpath %q))", parent),
		"missing_read":         strings.Replace(rules, readDeny, "", 1),
		"missing_write":        strings.Replace(rules, writeDeny, "", 1),
		"late_deny":            strings.Replace(rules, readDeny, "", 1) + readDeny,
		"extra_deny":           strings.Replace(rules, readDeny, readDeny+"\n"+strings.Replace(readDeny, parent, dir, 1), 1),
		"extra_endpoint":       rules + strings.Replace(client, endpoint, endpoint+".other", 1),
		"missing_endpoint":     strings.Replace(rules, client, "", 1),
		"wrong_direction":      strings.Replace(rules, client, strings.Replace(client, "remote", "local", 1), 1),
		"broaden_endpoint":     strings.Replace(rules, client, strings.Replace(client, "literal", "subpath", 1), 1),
		"missing_bind":         strings.Replace(rules, bind, "", 1),
		"extra_directory":      rules + strings.Replace(bind, pol.UnixSocketDirs[0], dir, 1),
		"wrong_port":           strings.Replace(rules, "localhost:41235", "localhost:41236", 1),
		"missing_network_deny": strings.Replace(rules, "(deny network*)", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if tampered == rules || fw.ValidateProfileForPolicy(pol, tampered) == nil {
				t.Fatalf("failed to reject %s", name)
			}
		})
	}

	t.Run("darwin_kernel", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Skip("requires Darwin sandbox-exec")
		}
		// Both sockets must be live, in the same directory, with only one granted.
		sibling := filepath.Join(parent, "sibling.sock")
		for _, path := range []string{endpoint, sibling} {
			ln, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
		}
		live := pol
		live.UnixSocketDirs = nil
		live.UnixSocketEndpoints = []string{endpoint}
		live.UnixSocketOnly = true
		plan, err := fw.Plan(live)
		if err != nil {
			t.Fatal(err)
		}
		py := `import errno, os, socket, sys
parent, endpoint, sibling = sys.argv[1:]
# Darwin sys/fcntl.h defines O_SEARCH as O_EXEC | O_DIRECTORY.
search = getattr(os, "O_SEARCH", 0x40000000 | os.O_DIRECTORY)
os.close(os.open(parent, search))
def connect(path):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
connect(endpoint)
def denied(op, action):
    try:
        action()
    except OSError as e:
        if e.errno == errno.EPERM:
            return
        raise
    raise SystemExit(op + " unexpectedly allowed")
denied("readdir", lambda: os.listdir(parent))
with socket.socket(socket.AF_UNIX) as s:
    denied("bind", lambda: s.bind(os.path.join(parent, "new.sock")))
denied("unlink", lambda: os.unlink(endpoint))
denied("sibling connect", lambda: connect(sibling))
`
		cmd := exec.Command(SandboxExecBinary, "-p", plan.Rules, "/usr/bin/python3", "-I", "-B", "-c", py, parent, endpoint, sibling)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("client endpoint sandbox enforcement: %v\n%s", err, out)
		}
	})
}

func TestMacOSSeatbeltMechanicalSBPLRefusals(t *testing.T) {
	fw := NewMacOSSeatbeltBackend()
	base := "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" +
		`(deny file-write* (subpath "/opt/curator/run"))` + "\n" +
		`(deny file-read-data (subpath "/opt/curator/run"))` + "\n" +
		`(deny file-write* (subpath "/opt/curator/voxloom"))` + "\n" +
		`(deny file-read-data (subpath "/opt/curator/voxloom"))` + "\n" +
		`(deny file-write* (subpath "/opt/curator/seats"))` + "\n" +
		`(deny file-read-data (subpath "/opt/curator/seats"))` + "\n"
	badProfiles := []struct {
		name      string
		uid       uint32
		proxyPort uint16
		allowV6   bool
		profile   string
	}{
		{"empty", 503, 41235, false, ""},
		{"wrong_version", 503, 41235, false, "(version 2)\n(deny network*)\n"},
		{"low_uid", 200, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"allow_default_after_deny_network", 503, 41235, false, "(version 1)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n(allow default)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_network", 503, 41235, false, "(version 1)\n(allow default)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_sys_socket", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_job_creation", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_mach_lookup", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"unapproved_mach_service", 503, 41235, false, base + `(allow mach-lookup (global-name "com.apple.nsurlsessiond"))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"wildcard_mach_lookup", 503, 41235, false, base + `(allow mach-lookup)` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"wildcard_network_outbound", 503, 41235, false, base + "(allow network-outbound)\n"},
		{"wildcard_tcp_host", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "*:41235"))` + "\n"},
		{"wildcard_tcp_port", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:*"))` + "\n"},
		{"udp_allowed", 503, 41235, false, base + `(allow network-outbound (remote udp "localhost:41235"))` + "\n"},
		{"external_ip", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "1.1.1.1:443"))` + "\n"},
		{"wrong_port", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:41236"))` + "\n"},
		{"tcp_in_unix_only", 503, 0, false, base + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"import_smuggling", 503, 41235, false, base + `(import "bsd.sb")` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"wildcard_unix_socket", 503, 41235, false, base + `(allow network-outbound (remote unix-socket))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"broad_var_run_unix", 503, 41235, false, base + `(allow network-outbound (remote unix-socket (subpath "/private/var/run")))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"apfs_case_var_run_unix", 503, 41235, false, base + `(allow network-outbound (remote unix-socket (subpath "/Private/Var/Run")))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"nul_in_comment", 503, 41235, false, base + "; comment\x00smuggle\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"cr_in_comment", 503, 41235, false, base + "; comment\r(allow network*)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"deep_nesting", 503, 41235, false, base + "((((((((((((((((((a))))))))))))))))))" + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"unbalanced_paren", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:41235")` + "\n"},
		{"pf_user_rule_rejected", 503, 41235, false, "block return out quick proto { tcp udp } all user 503\n"},
		{"missing_cross_seat_file_deny", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"unbacked_cross_seat_file_write", 503, 41235, false, base + `(allow file-write* (subpath "/opt/curator/run/other-seat"))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
	}
	for _, tc := range badProfiles {
		t.Run(tc.name, func(t *testing.T) {
			if err := fw.ValidateProfile(tc.uid, tc.proxyPort, tc.allowV6, tc.profile); err == nil {
				t.Fatalf("ValidateProfile accepted unsafe profile %q", tc.name)
			}
		})
	}
}

// Live macOS kernel Seatbelt enforcement test (non-root, zero PF rules!):
// proves compiled SBPL allows exact loopback proxy TCP and allowlisted AF_UNIX
// while kernel MACF hard-denies sibling loopback ports, external TCP, UDP, DNS
// (/var/run/mDNSResponder), and symlink escape inside an allowlisted socket dir.
func TestMacOSSeatbeltLiveKernelEnforcement(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt live kernel test runs on darwin only")
	}
	if _, err := os.Stat(SandboxExecBinary); err != nil {
		t.Skipf("sandbox-exec unavailable: %v", err)
	}
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer okSrv.Close()
	denySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "nope") }))
	defer denySrv.Close()
	okPort := uint16(okSrv.Listener.Addr().(*net.TCPAddr).Port)
	denyPort := uint16(denySrv.Listener.Addr().(*net.TCPAddr).Port)

	rawDir, err := os.MkdirTemp("/tmp", "hwsb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rawDir) })
	dir, err := filepath.EvalSymlinks(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	sockDir := filepath.Join(dir, "seat-sock")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/private/var/run/mDNSResponder", filepath.Join(sockDir, "escape.sock")); err != nil {
		t.Fatal(err)
	}
	plan, err := NewMacOSSeatbeltBackend().Plan(Policy{
		SeatName:       "livetest",
		SeatUID:        64001,
		OperatorUID:    uint32(os.Getuid()),
		ProxyPort:      okPort,
		UnixSocketDirs: []string{sockDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "livetest.sb")
	if err := os.WriteFile(profilePath, []byte(plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Exact proxy loopback port allowed.
	out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/curl", "-fsS", "--noproxy", "*", "--max-time", "2", fmt.Sprintf("http://127.0.0.1:%d/", okPort)).CombinedOutput()
	if err != nil || string(out) != "ok" {
		t.Fatalf("allowed loopback proxy port blocked: err=%v out=%q", err, out)
	}
	// 2. Sibling loopback port hard-denied.
	if out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/curl", "-fsS", "--noproxy", "*", "--max-time", "2", fmt.Sprintf("http://127.0.0.1:%d/", denyPort)).CombinedOutput(); err == nil {
		t.Fatalf("sibling loopback port %d unexpectedly allowed: %q", denyPort, out)
	}
	// 3. External TCP hard-denied.
	if out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/curl", "-fsS", "--noproxy", "*", "--max-time", "2", "https://1.1.1.1/").CombinedOutput(); err == nil {
		t.Fatalf("external TCP 1.1.1.1 unexpectedly allowed: %q", out)
	}
	// 4. AF_UNIX inside sockDir allowed; reachable sibling unix socket, mDNSResponder,
	// symlink escape, UDP, ICMP raw socket, and launchctl/DNS hard-denied with EPERM.
	siblingDir := filepath.Join(dir, "seat-sock-evil")
	if err := os.MkdirAll(siblingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Listen on a real reachable Unix socket in siblingDir OUTSIDE Seatbelt so
	// negative connect check proves EPERM (not ENOENT/ECONNREFUSED).
	siblingSock := filepath.Join(siblingDir, "live.sock")
	sibLn, err := net.Listen("unix", siblingSock)
	if err != nil {
		t.Fatal(err)
	}
	defer sibLn.Close()
	// Listen on a real reachable loopback UDP socket OUTSIDE Seatbelt so
	// negative UDP check proves EPERM.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	py := `import errno, os, socket, sys
sock_dir, sibling_dir, sibling_sock, udp_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
sp = os.path.join(sock_dir, "ok.sock")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sp); s.listen(1)
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(sp); c.close(); s.close()
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
a.send(b"ok")
assert b.recv(2) == b"ok"
a.close(); b.close()
eb = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    eb.bind(os.path.join(sibling_dir, "nope.sock"))
    raise SystemExit("unexpected sibling prefix unix bind allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on sibling bind, got {e}"
finally:
    eb.close()
for target in [sibling_sock, "/private/var/run/mDNSResponder", os.path.join(sock_dir, "escape.sock")]:
    b = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        b.connect(target)
        raise SystemExit("unexpected unix allow: " + target)
    except OSError as e:
        assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on {target}, got {e}"
    finally:
        b.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    u.sendto(b"x", ("127.0.0.1", udp_port))
    raise SystemExit("unexpected udp allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on udp, got {e}"
finally:
    u.close()
ic = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
try:
    ic.sendto(b"\x08\x00\xf7\xff\x00\x00\x00\x00", ("127.0.0.1", 0))
    raise SystemExit("unexpected ICMP sendto allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on ICMP sendto, got {e}"
finally:
    ic.close()
try:
    sy = socket.socket(32, socket.SOCK_DGRAM, 2)  # AF_SYSTEM / SYSPROTO_CONTROL
    sy.close()
    raise SystemExit("unexpected AF_SYSTEM socket allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on AF_SYSTEM, got {e}"
`
	if out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/python3", "-c", py, sockDir, siblingDir, siblingSock, fmt.Sprintf("%d", udpPort)).CombinedOutput(); err != nil {
		t.Fatalf("Seatbelt unix/udp/icmp/symlink/prefix enforcement check failed: err=%v out=%s", err, out)
	}
}

func TestGate2Dir213_P1_1_UnixSocketEndpointsEnforceProtectedRootOwnership(t *testing.T) {
	fw := NewMacOSSeatbeltBackend()
	for _, badEndpoint := range []string{
		"/opt/haligward/run/beta/sanctuary/host.sock",
		"/opt/curator/run/beta/sanctuary/host.sock",
		"/opt/haligward/seats/beta/s.sock",
		"/opt/curator/seats/beta/s.sock",
		"/opt/curator/voxloom/beta-lead/ipc.sock",
		"/opt/curator/bin/evil.sock",
		"/opt/haligward/etc/evil.sock",
	} {
		_, err := fw.Plan(Policy{
			SeatName:            "alpha",
			Execution:           "alpha-lead",
			SeatUID:             512,
			ProxyPort:           41235,
			UnixSocketDirs:      []string{"/opt/curator/run/alpha/sanctuary"},
			UnixSocketEndpoints: []string{badEndpoint},
		})
		if err == nil {
			t.Fatalf("Plan unexpectedly admitted foreign/protected UnixSocketEndpoint %q", badEndpoint)
		}
	}

	// Own execution endpoint under protected root succeeds.
	if _, err := fw.Plan(Policy{
		SeatName:            "alpha",
		Execution:           "alpha-lead",
		SeatUID:             512,
		ProxyPort:           41235,
		UnixSocketDirs:      []string{"/opt/curator/run/alpha/sanctuary"},
		UnixSocketEndpoints: []string{"/opt/curator/voxloom/alpha-lead/ipc.sock"},
	}); err != nil {
		t.Fatalf("Plan rejected seat's own UnixSocketEndpoint: %v", err)
	}

	// P1-10: Verify both Curator and legacy Haligward direct-child PF anchors.
	anchors, err := AllSubAnchorsForSeat("alpha")
	if err != nil || len(anchors) != 2 || anchors[0] != "com.apple/works.relux.curator-seat-alpha" || anchors[1] != "com.apple/works.relux.haligward-seat-alpha" {
		t.Fatalf("unexpected AllSubAnchorsForSeat = %v err=%v", anchors, err)
	}
}
