package seatfirewall

import (
	"strings"
	"testing"
)

// GO-P0-3: UnixSocketOnly seats MUST NOT allow com.apple.trustd / com.apple.trustd.agent
// (which can perform unsandboxed AIA/OCSP network fetches outside Seatbelt).
func TestDIR251UnixSocketOnlyOmitsAndRefusesTrustd(t *testing.T) {
	fw := NewMacOSSeatbeltBackend()
	plan, err := fw.Plan(Policy{
		SeatName:       "strictunix",
		SeatUID:        504,
		OperatorUID:    501,
		UnixSocketOnly: true,
	})
	if err != nil {
		t.Fatalf("Plan unix-only failed: %v", err)
	}
	if strings.Contains(plan.Rules, "com.apple.trustd") {
		t.Fatalf("unix-only profile must omit com.apple.trustd:\n%s", plan.Rules)
	}
	// Injecting trustd into a unix-only profile MUST fail mechanical validation.
	tampered := strings.Replace(
		plan.Rules,
		`  (global-name "com.apple.bsd.dirhelper")`,
		"  (global-name \"com.apple.bsd.dirhelper\")\n  (global-name \"com.apple.trustd\")",
		1,
	)
	if tampered == plan.Rules {
		t.Fatal("failed to tamper profile")
	}
	if err := fw.ValidateProfile(504, 0, false, tampered); err == nil {
		t.Fatal("ValidateProfile accepted com.apple.trustd in unix-only profile")
	}
}

// GO-P1-8: Protected-root subtrees, APFS /System/Volumes/Data firmlink bypass,
// sibling-seat Execution prefix collision, and mismatched tcp4/tcp6 ports MUST fail closed.
func TestDIR251ProtectedSubtreesFirmlinkExecutionAndPortParity(t *testing.T) {
	for _, badDir := range []string{
		"/opt/curator/etc/sandbox",
		"/opt/curator/bin/sub",
		"/opt/haligward/etc/seats",
		"/private/etc/curator",
		"/Users/Shared/drop",
	} {
		if _, err := ValidateUnixSocketDir(badDir); err == nil {
			t.Fatalf("ValidateUnixSocketDir unexpectedly accepted forbidden subtree %q", badDir)
		}
	}

	for _, badPath := range []string{
		"/System/Volumes/Data/opt/curator/seats/victim",
		"/system/volumes/data/Users/operator",
		"/private/opt/curator/seats/victim",
	} {
		if err := ValidateProtectedRootOwnership("seat.home", badPath, "app", ""); err == nil {
			t.Fatalf("ValidateProtectedRootOwnership accepted APFS/system alias %q", badPath)
		}
	}

	// Sibling-seat Execution prefix hijack (`app` claiming `app-prod`) MUST be refused.
	if err := ValidateProtectedRootOwnership("unix_socket_dir", "/opt/curator/run/app-prod", "app", "app-prod"); err == nil {
		t.Fatal("ValidateProtectedRootOwnership accepted arbitrary sibling execution prefix app-prod for seat app")
	}
	if err := ValidateProtectedRootOwnership("unix_socket_dir", "/opt/curator/run/app-lead", "app", "app-lead"); err != nil {
		t.Fatalf("ValidateProtectedRootOwnership rejected valid <seat>-lead execution: %v", err)
	}

	// Mismatched tcp4 and tcp6 ports in port-agnostic ValidateRules MUST be refused.
	fw := NewMacOSSeatbeltBackend()
	plan, err := fw.Plan(Policy{
		SeatName:          "dualport",
		SeatUID:           505,
		OperatorUID:       501,
		ProxyPort:         41234,
		AllowLoopbackIPv6: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mismatched := strings.Replace(
		plan.Rules,
		`(allow network-outbound (remote tcp6 "localhost:41234"))`,
		`(allow network-outbound (remote tcp6 "localhost:8080"))`,
		1,
	)
	if err := fw.ValidateRules(505, mismatched); err == nil {
		t.Fatal("ValidateRules accepted mismatched tcp4 (41234) vs tcp6 (8080) proxy ports")
	}

	// P2-1: Port-agnostic ValidateRules MUST also reject com.apple.trustd when profile has no TCP grant.
	unixPlan, err := fw.Plan(Policy{
		SeatName:       "unixonly",
		SeatUID:        505,
		OperatorUID:    501,
		UnixSocketOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tamperedUnix := strings.Replace(
		unixPlan.Rules,
		`  (global-name "com.apple.bsd.dirhelper")`,
		"  (global-name \"com.apple.bsd.dirhelper\")\n  (global-name \"com.apple.trustd\")",
		1,
	)
	if tamperedUnix == unixPlan.Rules {
		t.Fatal("failed to tamper unix-only profile")
	}
	if err := fw.ValidateRules(505, tamperedUnix); err == nil {
		t.Fatal("port-agnostic ValidateRules accepted com.apple.trustd in a profile with zero TCP grants")
	}
}
