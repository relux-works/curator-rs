package seatfirewall

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestMacOSSeatbeltLocalTCPListenValidation(t *testing.T) {
	fw := NewMacOSSeatbeltBackend()
	pol := Policy{
		SeatName:            "agyseat",
		SeatUID:             555,
		OperatorUID:         501,
		ProxyPort:           41235,
		ProxyLoopbackFamily: "ipv4",
		UnixSocketDirs:      []string{"/opt/haligward/run/agyseat"},
		AllowLocalTCPListen: true,
	}
	plan, err := fw.Plan(pol)
	if err != nil {
		t.Fatalf("Plan(AllowLocalTCPListen=true) failed: %v", err)
	}
	bindRule := `(allow network-bind (local tcp4 "localhost:*"))`
	inboundRule := `(allow network-inbound (local tcp4 "localhost:*"))`
	if strings.Count(plan.Rules, bindRule) != 1 || strings.Count(plan.Rules, inboundRule) != 1 {
		t.Fatalf("expected exact local tcp4 bind+inbound pair:\n%s", plan.Rules)
	}
	if strings.Contains(plan.Rules, `remote tcp4 "localhost:*"`) || strings.Contains(plan.Rules, "local tcp6") || strings.Contains(plan.Rules, "local udp") {
		t.Fatalf("unexpected widened network rule in profile:\n%s", plan.Rules)
	}
	if err := fw.ValidateProfileForPolicy(pol, plan.Rules); err != nil {
		t.Fatalf("ValidateProfileForPolicy(AllowLocalTCPListen=true) failed: %v", err)
	}
	if err := fw.ValidateProfileFamilyWithOptions(pol.SeatUID, pol.ProxyPort, "ipv4", true, plan.Rules); err != nil {
		t.Fatalf("ValidateProfileFamilyWithOptions(true) failed: %v", err)
	}

	// Legacy validators MUST fail closed on local TCP listen rules (Gate-1 Q2).
	if err := fw.ValidateRules(pol.SeatUID, plan.Rules); err == nil {
		t.Fatal("ValidateRules accepted local tcp4 listen rules")
	}
	if err := fw.ValidateProfile(pol.SeatUID, pol.ProxyPort, false, plan.Rules); err == nil {
		t.Fatal("ValidateProfile accepted local tcp4 listen rules")
	}
	if err := fw.ValidateProfileFamily(pol.SeatUID, pol.ProxyPort, "ipv4", plan.Rules); err == nil {
		t.Fatal("ValidateProfileFamily accepted local tcp4 listen rules")
	}
	if err := fw.ValidateProfileFamilyWithOptions(pol.SeatUID, pol.ProxyPort, "ipv4", false, plan.Rules); err == nil {
		t.Fatal("ValidateProfileFamilyWithOptions(false) accepted local tcp4 listen rules")
	}
	polOff := pol
	polOff.AllowLocalTCPListen = false
	if err := fw.ValidateProfileForPolicy(polOff, plan.Rules); err == nil {
		t.Fatal("ValidateProfileForPolicy(AllowLocalTCPListen=false) accepted local tcp4 listen rules")
	}

	// UnixSocketOnly + AllowLocalTCPListen MUST fail closed everywhere.
	unixBoth := pol
	unixBoth.UnixSocketOnly = true
	if _, err := fw.Plan(unixBoth); err == nil {
		t.Fatal("Plan accepted UnixSocketOnly + AllowLocalTCPListen")
	}
	if err := ValidatePolicy(unixBoth); err == nil {
		t.Fatal("ValidatePolicy accepted UnixSocketOnly + AllowLocalTCPListen")
	}
	if err := fw.ValidateProfileFamilyWithOptions(pol.SeatUID, 0, "ipv4", true, plan.Rules); err == nil {
		t.Fatal("ValidateProfileFamilyWithOptions accepted proxyPort=0 with allowLocalTCPListen=true")
	}

	// Default-off profile MUST NOT satisfy ValidateProfileForPolicy when AllowLocalTCPListen=true.
	offPlan, err := fw.Plan(polOff)
	if err != nil {
		t.Fatalf("Plan(AllowLocalTCPListen=false) failed: %v", err)
	}
	if strings.Contains(offPlan.Rules, "local tcp4") {
		t.Fatalf("default-off profile unexpectedly emitted local tcp4 rules:\n%s", offPlan.Rules)
	}
	if err := fw.ValidateProfileForPolicy(pol, offPlan.Rules); err == nil {
		t.Fatal("ValidateProfileForPolicy(AllowLocalTCPListen=true) accepted profile missing local tcp4 listen pair")
	}

	// Negative AST / smuggling / widening refusals even when AllowLocalTCPListen=true.
	tamperedCases := map[string]string{
		"bind_only_missing_inbound":   strings.Replace(plan.Rules, inboundRule+"\n", "", 1),
		"inbound_only_missing_bind":   strings.Replace(plan.Rules, bindRule+"\n", "", 1),
		"duplicate_bind":              plan.Rules + bindRule + "\n",
		"duplicate_inbound":           plan.Rules + inboundRule + "\n",
		"bind_wildcard_star":          strings.Replace(plan.Rules, bindRule, `(allow network-bind (local tcp4 "*:*"))`, 1),
		"inbound_wildcard_star":       strings.Replace(plan.Rules, inboundRule, `(allow network-inbound (local tcp4 "*:*"))`, 1),
		"bind_0000":                   strings.Replace(plan.Rules, bindRule, `(allow network-bind (local tcp4 "0.0.0.0:*"))`, 1),
		"inbound_0000":                strings.Replace(plan.Rules, inboundRule, `(allow network-inbound (local tcp4 "0.0.0.0:*"))`, 1),
		"bind_bare_wildcard":          strings.Replace(plan.Rules, bindRule, `(allow network-bind)`, 1),
		"inbound_bare_wildcard":       strings.Replace(plan.Rules, inboundRule, `(allow network-inbound)`, 1),
		"bind_fixed_port":             strings.Replace(plan.Rules, bindRule, `(allow network-bind (local tcp4 "localhost:8080"))`, 1),
		"bind_dual_stack_tcp":         strings.Replace(plan.Rules, bindRule, `(allow network-bind (local tcp "localhost:*"))`, 1),
		"bind_local_ip":               strings.Replace(plan.Rules, bindRule, `(allow network-bind (local ip "localhost:*"))`, 1),
		"bind_tcp6":                   strings.Replace(plan.Rules, bindRule, `(allow network-bind (local tcp6 "localhost:*"))`, 1),
		"bind_udp4":                   strings.Replace(plan.Rules, bindRule, `(allow network-bind (local udp4 "localhost:*"))`, 1),
		"bind_remote_direction":       strings.Replace(plan.Rules, bindRule, `(allow network-bind (remote tcp4 "localhost:*"))`, 1),
		"inbound_remote_direction":    strings.Replace(plan.Rules, inboundRule, `(allow network-inbound (remote tcp4 "localhost:*"))`, 1),
		"wildcard_outbound_smuggled":  plan.Rules + `(allow network-outbound (remote tcp4 "localhost:*"))` + "\n",
		"bind_before_deny_network":    strings.Replace(strings.Replace(plan.Rules, bindRule+"\n", "", 1), "(deny network*)\n", bindRule+"\n(deny network*)\n", 1),
		"inbound_before_deny_network": strings.Replace(strings.Replace(plan.Rules, inboundRule+"\n", "", 1), "(deny network*)\n", inboundRule+"\n(deny network*)\n", 1),
	}
	for name, prof := range tamperedCases {
		t.Run(name, func(t *testing.T) {
			if prof == plan.Rules {
				t.Fatalf("tamper %s did not modify profile", name)
			}
			if err := fw.ValidateProfileForPolicy(pol, prof); err == nil {
				t.Fatalf("ValidateProfileForPolicy accepted tampered profile %s", name)
			}
			if err := fw.ValidateProfileFamilyWithOptions(pol.SeatUID, pol.ProxyPort, "ipv4", true, prof); err == nil {
				t.Fatalf("ValidateProfileFamilyWithOptions accepted tampered profile %s", name)
			}
		})
	}
}

// TestSeatbeltLocalTCPListenHelper is invoked as a sandboxed subprocess by
// TestMacOSSeatbeltLocalTCPListenKernelEnforcement so Darwin kernel enforcement
// runs inside a pure Go test binary (zero ad-hoc python3 TCP listen scripts).
func TestSeatbeltLocalTCPListenHelper(t *testing.T) {
	if os.Getenv("HW_SEATBELT_LOCAL_TCP_HELPER") != "1" {
		return
	}
	proxyPort, err := strconv.Atoi(os.Getenv("HW_HELPER_PROXY_PORT"))
	if err != nil || proxyPort <= 0 {
		t.Fatalf("invalid HW_HELPER_PROXY_PORT: %v", err)
	}
	otherPort, err := strconv.Atoi(os.Getenv("HW_HELPER_OTHER_PORT"))
	if err != nil || otherPort <= 0 {
		t.Fatalf("invalid HW_HELPER_OTHER_PORT: %v", err)
	}
	allowListen := os.Getenv("HW_HELPER_ALLOW_LISTEN") == "1"

	assertConnectEPERM := func(name string, domain int, sa syscall.Sockaddr) {
		fd, err := syscall.Socket(domain, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("%s socket(): %v", name, err)
		}
		defer syscall.Close(fd)
		err = syscall.Connect(fd, sa)
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("%s connect() expected EPERM, got %v", name, err)
		}
	}
	assertBindEPERM := func(name string, domain, sockType int, sa syscall.Sockaddr) {
		fd, err := syscall.Socket(domain, sockType, 0)
		if err != nil {
			t.Fatalf("%s socket(): %v", name, err)
		}
		defer syscall.Close(fd)
		err = syscall.Bind(fd, sa)
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("%s bind() expected EPERM, got %v", name, err)
		}
	}

	// 1. Authorized proxy loopback IPv4 port MUST connect cleanly.
	conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		t.Fatalf("expected authorized proxy connect 127.0.0.1:%d to succeed: %v", proxyPort, err)
	}
	_ = conn.Close()

	// 2. Sibling loopback port MUST fail EPERM.
	assertConnectEPERM("connect_other_loopback_port", syscall.AF_INET, &syscall.SockaddrInet4{Port: otherPort, Addr: [4]byte{127, 0, 0, 1}})

	// 3. Same-port cross-address / cross-family outbound controls MUST fail EPERM (Gate-1 P1-1).
	assertConnectEPERM("same_port_ipv6_loopback", syscall.AF_INET6, &syscall.SockaddrInet6{Port: proxyPort, Addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}})
	assertConnectEPERM("same_port_127_0_0_2", syscall.AF_INET, &syscall.SockaddrInet4{Port: proxyPort, Addr: [4]byte{127, 0, 0, 2}})
	assertConnectEPERM("same_port_external_rfc5737", syscall.AF_INET, &syscall.SockaddrInet4{Port: proxyPort, Addr: [4]byte{192, 0, 2, 1}})

	if !allowListen {
		// Default-off profile strictly enforces bind(0.0.0.0:0) == EPERM and bind(127.0.0.1:0) == EPERM.
		assertBindEPERM("default_off_bind_0000", syscall.AF_INET, syscall.SOCK_STREAM, &syscall.SockaddrInet4{Port: 0, Addr: [4]byte{0, 0, 0, 0}})
		assertBindEPERM("default_off_bind_127001", syscall.AF_INET, syscall.SOCK_STREAM, &syscall.SockaddrInet4{Port: 0, Addr: [4]byte{127, 0, 0, 1}})
		return
	}

	// Opted-in profile: bind+listen on 127.0.0.1:0 MUST succeed.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("expected opted-in listen tcp4 127.0.0.1:0 to succeed: %v", err)
	}
	defer ln.Close()
	ownPort := ln.Addr().(*net.TCPAddr).Port

	// Connecting even to own bound port MUST STILL fail EPERM (zero outbound weakening).
	assertConnectEPERM("connect_own_bound_port", syscall.AF_INET, &syscall.SockaddrInet4{Port: ownPort, Addr: [4]byte{127, 0, 0, 1}})

	// Non-IPv4 / non-local / UDP binds MUST fail EPERM.
	assertBindEPERM("opted_in_bind_127_0_0_2", syscall.AF_INET, syscall.SOCK_STREAM, &syscall.SockaddrInet4{Port: 0, Addr: [4]byte{127, 0, 0, 2}})
	assertBindEPERM("opted_in_bind_ipv6_loopback", syscall.AF_INET6, syscall.SOCK_STREAM, &syscall.SockaddrInet6{Port: 0, Addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}})
	assertBindEPERM("opted_in_bind_ipv6_any", syscall.AF_INET6, syscall.SOCK_STREAM, &syscall.SockaddrInet6{Port: 0})
	assertBindEPERM("opted_in_bind_udp_loopback", syscall.AF_INET, syscall.SOCK_DGRAM, &syscall.SockaddrInet4{Port: 0, Addr: [4]byte{127, 0, 0, 1}})
}

func TestMacOSSeatbeltLocalTCPListenKernelEnforcement(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt kernel test runs on darwin only")
	}
	if _, err := os.Stat(SandboxExecBinary); err != nil {
		t.Skipf("sandbox-exec unavailable: %v", err)
	}
	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, aerr := proxyLn.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	otherLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer otherLn.Close()

	proxyPort := uint16(proxyLn.Addr().(*net.TCPAddr).Port)
	otherPort := uint16(otherLn.Addr().(*net.TCPAddr).Port)
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fw := NewMacOSSeatbeltBackend()

	for _, tc := range []struct {
		name        string
		allowListen bool
	}{
		{name: "default_off", allowListen: false},
		{name: "opted_in", allowListen: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := fw.Plan(Policy{
				SeatName:            "kern" + strings.ReplaceAll(tc.name, "_", ""),
				SeatUID:             64011,
				OperatorUID:         501,
				ProxyPort:           proxyPort,
				ProxyLoopbackFamily: "ipv4",
				AllowLocalTCPListen: tc.allowListen,
			})
			if err != nil {
				t.Fatalf("Plan failed: %v", err)
			}
			cmd := exec.Command(SandboxExecBinary, "-p", plan.Rules, selfBin, "-test.run=^TestSeatbeltLocalTCPListenHelper$", "-test.v")
			allowEnv := "0"
			if tc.allowListen {
				allowEnv = "1"
			}
			cmd.Env = append(os.Environ(),
				"HW_SEATBELT_LOCAL_TCP_HELPER=1",
				fmt.Sprintf("HW_HELPER_PROXY_PORT=%d", proxyPort),
				fmt.Sprintf("HW_HELPER_OTHER_PORT=%d", otherPort),
				"HW_HELPER_ALLOW_LISTEN="+allowEnv,
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("kernel enforcement (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}
