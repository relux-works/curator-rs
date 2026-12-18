package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatfirewall"
)

func TestPlanAndValidateCLI(t *testing.T) {
	seatUID := uint32(599)
	if uint32(os.Getuid()) == seatUID {
		seatUID = 600
	}
	uidStr := strconv.FormatUint(uint64(seatUID), 10)
	unixDir := "/opt/haligward/run/testseat"

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"plan",
		"--seat", "testseat",
		"--uid", uidStr,
		"--proxy-port", "41234",
		"--unix-dir", unixDir,
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("plan exit=%d stderr=%s", code, stderr.String())
	}
	var plan seatfirewall.Plan
	if err := json.Unmarshal(stdout.Bytes(), &plan); err != nil {
		t.Fatalf("unmarshal plan: %v", err)
	}
	if !plan.DryRun || plan.Backend != seatfirewall.MacOSSeatbeltBackendName {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if plan.Anchor != "/opt/haligward/etc/sandbox/testseat.sb" {
		t.Fatalf("unexpected profile path: %q", plan.Anchor)
	}
	if !strings.Contains(plan.Rules, `(allow network-outbound (remote tcp4 "localhost:41234"))`) {
		t.Fatalf("missing proxy tcp4 rule:\n%s", plan.Rules)
	}
	if strings.Contains(plan.Rules, "block return") || strings.Contains(plan.Rules, "user "+uidStr) {
		t.Fatalf("plan must never emit PF user rules:\n%s", plan.Rules)
	}

	profileFile := filepath.Join(t.TempDir(), "seat.sb")
	if err := os.WriteFile(profileFile, []byte(plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--proxy-port", "41234", "--rules", profileFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "OK:") {
		t.Fatalf("unexpected validate output: %s", stdout.String())
	}
	// Wrong port must be refused.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--proxy-port", "41235", "--rules", profileFile}, &stdout, &stderr); code == 0 {
		t.Fatal("validate accepted wrong proxy port")
	}
	// Legacy PF user rule file must be refused.
	pfFile := filepath.Join(t.TempDir(), "legacy.pf")
	if err := os.WriteFile(pfFile, []byte("block out quick all user 599\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--rules", pfFile}, &stdout, &stderr); code == 0 {
		t.Fatal("validate accepted legacy PF user rule")
	}
	// IPv6-only family plan + validate must succeed and reject ipv4-only validate.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"plan", "--seat", "v6seat", "--uid", uidStr, "--proxy-port", "41235", "--family", "ipv6", "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("ipv6 plan exit=%d stderr=%s", code, stderr.String())
	}
	var v6Plan seatfirewall.Plan
	if err := json.Unmarshal(stdout.Bytes(), &v6Plan); err != nil {
		t.Fatal(err)
	}
	v6File := filepath.Join(t.TempDir(), "v6.sb")
	if err := os.WriteFile(v6File, []byte(v6Plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--rules", v6File, "--proxy-port", "41235", "--family", "ipv6"}, &stdout, &stderr); code != 0 {
		t.Fatalf("ipv6 validate failed: exit=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--rules", v6File, "--proxy-port", "41235", "--family", "ipv4"}, &stdout, &stderr); code == 0 {
		t.Fatalf("ipv4 validate unexpectedly accepted ipv6-only profile")
	}
	// --family or --ipv6 without --proxy-port (or combined with --unix-only in plan/validate) MUST be rejected.
	for _, badArgs := range [][]string{
		{"validate", "--uid", uidStr, "--rules", v6File, "--family", "ipv6"},
		{"validate", "--uid", uidStr, "--rules", v6File, "--ipv6"},
		{"plan", "--seat", "smoke", "--uid", uidStr, "--unix-only", "--family", "ipv6"},
		{"plan", "--seat", "smoke", "--uid", uidStr, "--unix-only", "--ipv6"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(badArgs, &stdout, &stderr); code != 2 {
			t.Fatalf("expected exit 2 for incompatible flags %v, got code=%d stderr=%s", badArgs, code, stderr.String())
		}
	}
	// Oversized rules file (> 64 KiB) must be rejected with bounded read.
	bigFile := filepath.Join(t.TempDir(), "big.sb")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("a"), 70000), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--rules", bigFile}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "exceeds") {
		t.Fatalf("expected oversized rules refusal, got code=%d stderr=%s", code, stderr.String())
	}

	// Explicit --allow-local-tcp-listen opt-in: plan + validate parity and fail-closed refusals.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"plan", "--seat", "agyseat", "--uid", uidStr, "--proxy-port", "41238", "--allow-local-tcp-listen", "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("plan --allow-local-tcp-listen failed: exit=%d stderr=%s", code, stderr.String())
	}
	var listenPlan seatfirewall.Plan
	if err := json.Unmarshal(stdout.Bytes(), &listenPlan); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(listenPlan.Rules, `(allow network-bind (local tcp4 "localhost:*"))`) ||
		!strings.Contains(listenPlan.Rules, `(allow network-inbound (local tcp4 "localhost:*"))`) {
		t.Fatalf("missing local tcp4 listen rules:\n%s", listenPlan.Rules)
	}
	listenFile := filepath.Join(t.TempDir(), "listen.sb")
	if err := os.WriteFile(listenFile, []byte(listenPlan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}
	// Validate MUST pass when --allow-local-tcp-listen + --proxy-port match.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--proxy-port", "41238", "--allow-local-tcp-listen", "--rules", listenFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate --allow-local-tcp-listen failed: exit=%d stderr=%s", code, stderr.String())
	}
	// Validate MUST fail closed when --allow-local-tcp-listen is omitted (both with and without --proxy-port).
	for _, args := range [][]string{
		{"validate", "--uid", uidStr, "--proxy-port", "41238", "--rules", listenFile},
		{"validate", "--uid", uidStr, "--rules", listenFile},
		{"validate", "--uid", uidStr, "--proxy-port", "41234", "--allow-local-tcp-listen", "--rules", profileFile},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(args, &stdout, &stderr); code == 0 {
			t.Fatalf("expected validate failure for %v", args)
		}
	}
	// Incompatible flag combinations MUST exit 2.
	for _, badArgs := range [][]string{
		{"plan", "--seat", "agyseat", "--uid", uidStr, "--unix-only", "--allow-local-tcp-listen"},
		{"validate", "--uid", uidStr, "--unix-only", "--allow-local-tcp-listen", "--rules", listenFile},
		{"validate", "--uid", uidStr, "--allow-local-tcp-listen", "--rules", listenFile},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(badArgs, &stdout, &stderr); code != 2 {
			t.Fatalf("expected exit 2 for %v, got code=%d stderr=%s", badArgs, code, stderr.String())
		}
	}
}

func TestUIDBounds(t *testing.T) {
	t.Setenv("SUDO_UID", "501")
	plan, err := seatfirewall.NewMacOSSeatbeltBackend().Plan(seatfirewall.Policy{
		SeatName:       "boundtest",
		SeatUID:        4294967295,
		OperatorUID:    501,
		UnixSocketOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rulesFile := filepath.Join(t.TempDir(), "seat.sb")
	if err := os.WriteFile(rulesFile, []byte(plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"plan", "validate"} {
		for _, uid := range []string{"4294967295", "4294967296", "4294967895", "18446744073709551615"} {
			t.Run(command+"/"+uid, func(t *testing.T) {
				args := []string{command, "--uid", uid}
				if command == "plan" {
					args = append(args, "--seat", "boundtest", "--unix-only", "--json")
				} else {
					args = append(args, "--unix-only", "--rules", rulesFile)
				}
				var stdout, stderr bytes.Buffer
				code := run(args, &stdout, &stderr)
				if uid == "4294967295" {
					if code != 0 {
						t.Fatalf("max UID refused: %d %s", code, &stderr)
					}
				} else if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--uid must be <= 4294967295") {
					t.Fatalf("overflow: code=%d out=%s err=%s", code, &stdout, &stderr)
				}
			})
		}
	}
}
