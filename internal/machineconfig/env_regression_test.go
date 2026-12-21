package machineconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"

	"github.com/relux-works/curator-rs/internal/config"
)

func TestSourceSignerAtomicAddresses(t *testing.T) {
	const signers = `[{"type":"gpg","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567"}]`
	for _, source := range []string{"github.com/example-org/repo", "gitlab.example.net/a/b/c"} {
		t.Run(source, func(t *testing.T) {
			p, cfg := sample(t)
			knob := "source_signers." + source
			var want any
			if err := json.Unmarshal([]byte(signers), &want); err != nil {
				t.Fatal(err)
			}
			if got, err := ShowEnv(cfg, knob); err != nil || got != nil {
				t.Fatalf("absent: %v %v", got, err)
			}
			if _, err := UnsetEnv(cfg, knob); err == nil {
				t.Fatal("unset absent succeeded")
			}
			if got, err := SetEnv(cfg, knob, signers); err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("set: %#v %v", got, err)
			}
			cfg = mustLoad(t, p)
			if got, err := ShowEnv(cfg, knob); err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("show: %#v %v", got, err)
			}
			raw, err := config.ReadRaw(p)
			if err != nil {
				t.Fatal(err)
			}
			entries := raw["environments"].(map[string]any)["source_signers"].(map[string]any)
			if len(entries) != 1 || !reflect.DeepEqual(entries[source], want) {
				t.Fatalf("non-atomic source: %#v", entries)
			}
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{`{}`, `[{"type":"gpg","fingerprint":"invalid"}]`} {
				if _, err := SetEnv(cfg, knob, bad); err == nil {
					t.Fatalf("accepted %s", bad)
				}
				after, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(before, after) {
					t.Fatal("invalid signer mutated file")
				}
			}
			if removed, err := UnsetEnv(cfg, knob); err != nil || removed != knob {
				t.Fatalf("unset: %q %v", removed, err)
			}
			cfg = mustLoad(t, p)
			if got, err := ShowEnv(cfg, knob); err != nil || got != nil {
				t.Fatalf("show after unset: %v %v", got, err)
			}
			if _, err := UnsetEnv(cfg, knob); err == nil {
				t.Fatal("second unset succeeded")
			}
		})
	}
	for _, knob := range []string{"source_signers.", "unknown.github.com/example-org/repo"} {
		_, cfg := sample(t)
		if _, err := SetEnv(cfg, knob, signers); err == nil {
			t.Fatalf("set accepted %q", knob)
		}
		if _, err := ShowEnv(cfg, knob); err == nil {
			t.Fatalf("show accepted %q", knob)
		}
		if _, err := UnsetEnv(cfg, knob); err == nil {
			t.Fatalf("unset accepted %q", knob)
		}
	}
}

func TestSchema12CredentialAndRuntimeEdits(t *testing.T) {
	for _, edit := range []string{"credential_store", "runtime"} {
		t.Run(edit, func(t *testing.T) {
			p, _ := sample(t)
			// Keep fields from both newer carriers to catch demotion of real configurations.
			initial := `{"schema_version":12,"skills_root":"./skills","projects":{},"security_posture":"hardened","startup_verification":{"level":4},"providers":{"session_host":{"enabled":false,"executable":"session-host-fixture"}}}`
			if err := os.WriteFile(p, []byte(initial), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := mustLoad(t, p)
			for _, store := range []string{"file", "keychain", "native"} {
				if edit == "credential_store" {
					if _, err := SetEnv(cfg, "credential_store.*.codex_cli", store); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, _, err := SetRuntime(cfg, "codex", SetRuntimeOptions{CredentialStore: store}); err != nil {
						t.Fatal(err)
					}
				}
				cfg = mustLoad(t, p)
				if cfg.Schema != config.SchemaVersion12 || cfg.StartupVerification.Level != 4 || cfg.EffectiveSecurityPosture() != config.SecurityPostureHardened {
					t.Fatalf("schema/posture/startup changed: %+v", cfg)
				}
				if got, err := ShowEnv(cfg, "credential_store.*.codex_cli"); err != nil || fmt.Sprint(got) != store {
					t.Fatalf("store=%v err=%v", got, err)
				}
			}
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if edit == "credential_store" {
				if _, err := SetEnv(cfg, "credential_store.*.codex_cli", "invalid"); err == nil {
					t.Fatal("invalid store accepted")
				}
			} else {
				if _, _, err := SetRuntime(cfg, "codex", SetRuntimeOptions{CredentialStore: "invalid"}); err == nil {
					t.Fatal("invalid store accepted")
				}
			}
			after, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("invalid edit mutated config")
			}
			raw, err := config.ReadRaw(p)
			if err != nil {
				t.Fatal(err)
			}
			if raw["schema_version"] != float64(config.SchemaVersion12) {
				t.Fatalf("disk schema=%v", raw["schema_version"])
			}
		})
	}
}
