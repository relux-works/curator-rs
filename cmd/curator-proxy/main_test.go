package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/seatproxy"
)

func TestProxyReadinessConvergenceHeaders(t *testing.T) {
	// Run the command in a child so its real signal loop and loopback server
	// are exercised without registering signal handlers in the test process.
	const child = "GO_TEST_PROXY_READINESS_CHILD"
	if os.Getenv(child) == "1" {
		os.Exit(run(flag.Args(), os.Stdout, os.Stderr))
	}
	var previousID string
	for _, withPolicy := range []bool{false, true} {
		t.Run(fmt.Sprintf("policy=%t", withPolicy), func(t *testing.T) {
			root := t.TempDir()
			seatID := fmt.Sprintf("s%d", os.Getpid())
			envDir := filepath.Join(root, "env")
			ready := filepath.Join(root, "ready.json")
			if err := os.Mkdir(envDir, 0o700); err != nil {
				t.Fatal(err)
			}
			// An earlier generation's files must never be advertised as current.
			if err := os.WriteFile(filepath.Join(envDir, "stale"), []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-test.run=^TestProxyReadinessConvergenceHeaders$", "--", "run",
				"--operator-home", root, "--seat-env-dir", envDir, "--ready-file", ready,
				"--block-unknown", "--passthrough-ports", "8443,443,8443"}
			var requested, loaded []string
			var wantPolicy string
			if withPolicy {
				input := filepath.Join(root, "input")
				if err := os.WriteFile(input, []byte("synthetic-input"), 0o600); err != nil {
					t.Fatal(err)
				}
				raw, err := json.MarshalIndent(seatproxy.PolicyConfig{
					Version: seatproxy.PolicyConfigSchemaVersion, SeatID: seatID,
					APIs: []seatproxy.APIPolicySpec{{
						Provider: "fixture", Host: "api.example.invalid", TokenFile: input, MacroEnvVar: "FIXTURE_MACRO",
					}},
				}, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				raw = append(raw, '\n', ' ', '\t')
				path := filepath.Join(root, "policy.json")
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				wantPolicy = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
				var selectors []string
				for _, p := range harnessregistry.DefaultSeatProxyProfiles() {
					requested = append(requested, p.Name)
					selectors = append(selectors, p.EnvID, p.Name)
					if p.TokenEnvVar != "" {
						t.Setenv(p.TokenEnvVar, "")
					}
					if p.OperatorCredRelPath == "" {
						continue
					}
					src := filepath.Join(root, p.OperatorCredRelPath)
					if err := os.MkdirAll(filepath.Dir(src), 0o700); err != nil {
						t.Fatal(err)
					}
					const fixture = `{"tokens":{"access_token":"synthetic-input"},"token":{"access_token":"synthetic-input"}}`
					if err := os.WriteFile(src, []byte(fixture), 0o600); err != nil {
						t.Fatal(err)
					}
					loaded = append(loaded, p.Name)
				}
				slices.Sort(requested)
				slices.Sort(loaded)
				args = append(args, "--policy", path, "--harnesses", strings.Join(selectors, ","))
			} else {
				args = append(args, "--seat-id", seatID, "--harnesses", "none")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), child+"=1")
			cmd.Stderr = os.Stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = cmd.Process.Signal(syscall.SIGTERM)
				if err := cmd.Wait(); err != nil {
					t.Errorf("proxy exit: %v", err)
				}
			}()
			var printed json.RawMessage
			if err := json.NewDecoder(stdout).Decode(&printed); err != nil {
				t.Fatalf("read proxy stdout: %v", err)
			}
			raw, err := os.ReadFile(ready)
			if err != nil || !bytes.Equal(bytes.TrimSpace(raw), printed) {
				t.Fatalf("ready file missing or differs from stdout: %v", err)
			}
			var summary runSummary
			if err := json.Unmarshal(raw, &summary); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte("synthetic-input")) || summary.PID != cmd.Process.Pid || summary.SeatID != seatID {
				t.Fatal("invalid readiness metadata")
			}
			if _, err := time.Parse(time.RFC3339Nano, summary.StartedAt); err != nil {
				t.Fatal(err)
			}
			id := summary.InstanceID
			if _, err := hex.DecodeString(id); err != nil || len(id) != 32 || id != strings.ToLower(id) || id == previousID {
				t.Fatalf("invalid or reused instance ID %q", id)
			}
			previousID = id
			if summary.PolicySHA256 != wantPolicy || !summary.BlockUnknown || !slices.Equal(summary.PassthroughPorts, []int{443, 8443}) {
				t.Fatalf("incorrect effective policy %q or ports %v", summary.PolicySHA256, summary.PassthroughPorts)
			}
			if !slices.Equal(summary.RequestedHarnesses, requested) || !slices.Equal(summary.LoadedHarnesses, loaded) {
				t.Fatalf("unexpected requested/loaded harnesses: %v / %v", summary.RequestedHarnesses, summary.LoadedHarnesses)
			}
			if withPolicy {
				if summary.CapabilityRules != 1 || summary.CapabilityEnv["FIXTURE_MACRO"] == "" {
					t.Fatal("capability missing from receipt")
				}
			} else if summary.CapabilityRules != 0 || len(summary.CapabilityEnv) != 0 {
				t.Fatal("unexpected capabilities without policy")
			}
			files := make(map[string]string)
			err = filepath.WalkDir(envDir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || d.Name() == "stale" {
					return err
				}
				name, err := filepath.Rel(envDir, path)
				if err != nil {
					return err
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				files[filepath.ToSlash(name)] = fmt.Sprintf("sha256:%x", sha256.Sum256(data))
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(files) < 1+len(loaded) || len(files) > 32 || !maps.Equal(files, summary.Artifacts) ||
				summary.CABundleSHA256 == "" || summary.CABundleSHA256 != files["ca-bundle.pem"] {
				t.Fatalf("artifact receipt %v does not match files %v", summary.Artifacts, files)
			}
			profileEnv := make(map[string]map[string]string)
			for name, profile := range summary.Profiles {
				profileEnv[name] = profile.SeatEnv
			}
			envDigest := seatproxy.ComputeEnvDigest(profileEnv, summary.CapabilityEnv)
			config := seatproxy.ComputeEffectiveConfigSHA256(seatID, summary.ListenAddr, true, []int{8443, 443, 443}, requested, loaded, wantPolicy)
			artifacts := seatproxy.ComputeArtifactsSHA256(files, envDigest)
			if summary.EnvDigest != envDigest || summary.EffectiveConfigSHA256 != config || summary.ArtifactsSHA256 != artifacts {
				t.Fatal("readiness digest mismatch")
			}

			client := http.Client{
				Transport:     &http.Transport{DisableKeepAlives: true},
				Timeout:       5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			resp, err := client.Get("http://" + summary.ListenAddr + "/healthz")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
				t.Fatalf("health: %s %q, %v", resp.Status, body, err)
			}
			for header, want := range map[string]string{
				"X-Curator-Proxy-Instance":         id,
				"X-Curator-Proxy-Config-SHA256":    config,
				"X-Curator-Proxy-Artifacts-SHA256": artifacts,
			} {
				if got := resp.Header.Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
		})
	}
}

func TestSelfTestCLIJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"self-test", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("self-test exit=%d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	var rep seatproxy.SelfTestReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("parse self-test json: %v\nraw=%s", err, stdout.String())
	}
	if !rep.Passed || len(rep.Checks) < 5 {
		t.Fatalf("unexpected self-test report: %+v", rep)
	}
}

func TestExecInjectsOnlyDummyMacroIntoChildEnv(t *testing.T) {
	const realSecret = "sk-ant-oat01-REAL_HOST_ONLY_SECRET_987654321"
	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "tok.secret")
	if err := os.WriteFile(tokFile, []byte(realSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"exec",
		"--harness", "claude",
		"--claude-token-file", tokFile,
		"--",
		"/bin/sh", "-c", `printf "TOK=%s\nPROXY=%s\nCA=%s\n" "$CLAUDE_CODE_OAUTH_TOKEN" "$HTTPS_PROXY" "$SSL_CERT_FILE"`,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exec exit=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if strings.Contains(out, realSecret) {
		t.Fatalf("child env leaked real secret: %s", out)
	}
	if !strings.Contains(out, "TOK=sk-ant-oat01-HWPROXY-") {
		t.Fatalf("expected dummy macro in child env, got: %s", out)
	}
	if !strings.Contains(out, "PROXY=http://127.0.0.1:") {
		t.Fatalf("expected HTTPS_PROXY in child env, got: %s", out)
	}
}

func TestBuildChildEnvStripsReservedPrefixesAndScrubKey(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"CLAUDE_CODE_OAUTH_TOKEN=real-secret-token",
		"CURATOR_CODEX_GATEWAY_TOKEN=gw-secret-token",
		"CURATOR_CONFIG=/etc/secret/config.json",
		"HALIGWARD_CONFIG=/Users/op/.haligward/config.json",
		"ARCHON_HOME=/Users/op/.archon",
		"curator_lowercase_secret=should-strip",
	}
	overrides := map[string]string{
		"CURATOR_PROXY_ADDR":       "127.0.0.1:41234",
		"CURATOR_SEAT_CA_BUNDLE":   "/tmp/ca.pem",
		"CURATOR_SEAT_HARNESS_DIR": "/tmp/claude",
		"CLAUDE_CODE_OAUTH_TOKEN":  "sk-ant-oat01-HWPROXY-dummy",
	}
	got := buildChildEnv(base, overrides, "CLAUDE_CODE_OAUTH_TOKEN")
	envMap := map[string]string{}
	for _, kv := range got {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}
	for _, forbidden := range []string{"CURATOR_CODEX_GATEWAY_TOKEN", "CURATOR_CONFIG", "HALIGWARD_CONFIG", "ARCHON_HOME", "curator_lowercase_secret"} {
		if val, exists := envMap[forbidden]; exists {
			t.Fatalf("buildChildEnv leaked reserved env %s=%q", forbidden, val)
		}
	}
	if envMap["CLAUDE_CODE_OAUTH_TOKEN"] != "sk-ant-oat01-HWPROXY-dummy" ||
		envMap["CURATOR_PROXY_ADDR"] != "127.0.0.1:41234" ||
		envMap["PATH"] != "/usr/bin" {
		t.Fatalf("buildChildEnv dropped expected override or PATH: %+v", envMap)
	}
}
