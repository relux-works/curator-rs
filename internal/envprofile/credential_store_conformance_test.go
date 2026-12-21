package envprofile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/envfragment"
	"github.com/relux-works/curator-rs/internal/envmarker"
	"github.com/relux-works/curator-rs/internal/envregistry"
)

// The flag-home platform/store/isolation matrix renders managed context and
// the v7 fragment, and only file-backed shared mode needs a live native token.
func TestCredentialStoreFlagHomePlatformMatrix(t *testing.T) {
	adapter, err := envregistry.ByID(envregistry.Antigravity)
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"darwin", "linux"} {
		for _, selection := range []envregistry.CredentialStoreSelection{envregistry.CredentialStoreNative, envregistry.CredentialStoreKeychain, envregistry.CredentialStoreFile} {
			for _, isolation := range []string{envregistry.IsolationShared, envregistry.IsolationIsolated} {
				t.Run(goos+"/"+string(selection)+"/"+isolation, func(t *testing.T) {
					requireLinkCapability(t)
					fx := writeManagedFixture(t, "credential-matrix")
					req := fx.request(envregistry.Antigravity)
					req.credentialGOOS = goos
					req.Repair = true
					req.Machine.CredentialStore = map[string]map[string]envregistry.CredentialStoreSelection{fx.profile: {envregistry.Antigravity: selection}}
					req.Machine.Isolation[fx.profile] = map[string]string{envregistry.Antigravity: isolation}
					effective := selection
					if selection == envregistry.CredentialStoreNative {
						effective = adapter.EffectiveCredentialStore(goos, selection)
					}
					if isolation == envregistry.IsolationShared && effective == envregistry.CredentialStoreFile {
						entry := adapter.PassthroughFor(goos)[0]
						token := filepath.Join(fx.native[adapter.ID], filepath.FromSlash(entry.FileLinkTarget))
						if err := os.MkdirAll(filepath.Dir(token), 0o700); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(token, []byte("synthetic-token"), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					result, err := Resolve(req)
					if err != nil || result == nil {
						t.Fatalf("Resolve = %v, %v", result, err)
					}
					home := ManagedHomeDir(fx.home, fx.profile, envregistry.Antigravity)
					if data, err := os.ReadFile(filepath.Join(home, "config", "AGENTS.md")); err != nil || !strings.Contains(string(data), "hello") {
						t.Fatalf("rendered root context = %q, %v", data, err)
					}
					if _, err := os.Stat(filepath.Join(home, "config", "skills", "myskill", "SKILL.md")); err != nil {
						t.Fatalf("rendered skill is absent: %v", err)
					}
					var fragment map[string]any
					if err := json.Unmarshal(result.Document, &fragment); err != nil {
						t.Fatal(err)
					}
					if fragment["fragment"] != envfragment.VersionV7 {
						t.Fatalf("fragment = %v, want v7", fragment["fragment"])
					}
					store, _ := fragment["credential_store"].(map[string]any)
					if store["selection"] != string(effective) {
						t.Fatalf("credential store = %v, want %s", store, effective)
					}
					env, _ := fragment["env"].(map[string]any)
					if effective == envregistry.CredentialStoreKeychain {
						if len(env) != 0 {
							t.Fatalf("keychain env = %v, want empty", env)
						}
					} else if env[adapter.ForcedCredentialEnvVar] != adapter.ForcedCredentialEnvValue {
						t.Fatalf("file env = %v", env)
					}
					marker, err := envmarker.Read(home)
					if err != nil || marker == nil || marker.Passthrough == nil {
						t.Fatalf("marker passthrough = %v, %v", marker, err)
					}
					entry := adapter.PassthroughFor(goos)[0]
					credentialPath := filepath.Join(home, filepath.FromSlash(entry.Path))
					if isolation == envregistry.IsolationShared && effective == envregistry.CredentialStoreFile {
						if info, err := os.Lstat(credentialPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
							t.Fatalf("file mode link = %v, %v", info, err)
						}
					} else if _, err := os.Lstat(credentialPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("no-link mode has credential path: %v", err)
					}
				})
			}
		}
	}
}

// Shared keychain skips absent native files for supported adapters; Muse and
// Codex isolated keyring modes retain their explicit refusal contracts.
func TestCredentialStoreCrossHarnessKeychainConformance(t *testing.T) {
	for _, adapter := range envregistry.Registry {
		if adapter.IsFlagHome() {
			continue
		}
		t.Run(adapter.ID, func(t *testing.T) {
			fx := writeManagedFixture(t, "cross-harness")
			req := fx.request(adapter.ID)
			req.Repair = true
			req.Machine.CredentialStore = map[string]map[string]envregistry.CredentialStoreSelection{fx.profile: {adapter.ID: envregistry.CredentialStoreKeychain}}
			result, err := Resolve(req)
			if adapter.ID == envregistry.Muse {
				if err == nil || !strings.Contains(err.Error(), envregistry.DiagCredentialStoreUnsupported) || result != nil {
					t.Fatalf("Muse keychain = %v, %v; want unsupported refusal", result, err)
				}
				return
			}
			if err != nil || result == nil {
				t.Fatalf("keychain Resolve = %v, %v", result, err)
			}
			marker, err := envmarker.Read(ManagedHomeDir(fx.home, fx.profile, adapter.ID))
			if err != nil || marker == nil || marker.Passthrough == nil {
				t.Fatalf("marker = %v, %v", marker, err)
			}
			for _, record := range *marker.Passthrough {
				if record.Path != "" {
					t.Fatalf("keychain created file-link record: %+v", record)
				}
			}
		})
	}
	fx := writeManagedFixture(t, "cross-isolated")
	req := fx.request(envregistry.CodexCLI)
	req.Repair = true
	req.Machine.CredentialStore = map[string]map[string]envregistry.CredentialStoreSelection{fx.profile: {envregistry.CodexCLI: envregistry.CredentialStoreKeychain}}
	req.Machine.Isolation[fx.profile] = map[string]string{envregistry.CodexCLI: envregistry.IsolationIsolated}
	if result, err := Resolve(req); err == nil || !strings.Contains(err.Error(), envregistry.DiagIsolatedUnsupported) || result != nil {
		t.Fatalf("isolated keychain = %v, %v; want unsupported refusal", result, err)
	}
}

// Keychain repair removes only a recorded dangling link to an absent declared
// target; every live or unowned object is refused without mutation.
func TestCredentialStoreKeychainRepairStaleLinkSafety(t *testing.T) {
	for _, shape := range []string{"dead-dangling", "live-target", "regular-file", "directory", "foreign-symlink"} {
		t.Run(shape, func(t *testing.T) {
			requireLinkCapability(t)
			fx := writeManagedFixture(t, "stale-link")
			entryAdapter, err := envregistry.ByID(envregistry.Antigravity)
			if err != nil {
				t.Fatal(err)
			}
			entry := entryAdapter.PassthroughFor("linux")[0]
			target := filepath.Join(fx.native[entryAdapter.ID], filepath.FromSlash(entry.FileLinkTarget))
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, []byte("synthetic-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			fileReq := fx.request(entryAdapter.ID)
			fileReq.credentialGOOS = "linux"
			fileReq.Repair = true
			fileReq.Machine.CredentialStore = map[string]map[string]envregistry.CredentialStoreSelection{fx.profile: {entryAdapter.ID: envregistry.CredentialStoreFile}}
			if _, err := Resolve(fileReq); err != nil {
				t.Fatal(err)
			}
			managedPath := filepath.Join(ManagedHomeDir(fx.home, fx.profile, entryAdapter.ID), filepath.FromSlash(entry.Path))
			switch shape {
			case "dead-dangling":
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			case "live-target":
			case "regular-file":
				if err := os.Remove(managedPath); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(managedPath, []byte("owned-data"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Remove(managedPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(managedPath, 0o700); err != nil {
					t.Fatal(err)
				}
			case "foreign-symlink":
				foreign := filepath.Join(t.TempDir(), "foreign")
				if err := os.WriteFile(foreign, []byte("foreign-data"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(managedPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(foreign, managedPath); err != nil {
					t.Fatal(err)
				}
			}
			keychainReq := fx.request(entryAdapter.ID)
			keychainReq.credentialGOOS = "linux"
			keychainReq.Repair = true
			keychainReq.Machine.CredentialStore = map[string]map[string]envregistry.CredentialStoreSelection{fx.profile: {entryAdapter.ID: envregistry.CredentialStoreKeychain}}
			before := snapshotCredentialScope(t, fx)
			result, err := Resolve(keychainReq)
			if shape == "dead-dangling" {
				if err != nil || result == nil {
					t.Fatalf("dead link repair = %v, %v", result, err)
				}
				if _, err := os.Lstat(managedPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("dead recorded link remains: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), envregistry.DiagCredentialConflict) || result != nil {
				t.Fatalf("repair = %v, %v; want credential conflict", result, err)
			}
			after := snapshotCredentialScope(t, fx)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("refused repair changed managed or native credential state")
			}
		})
	}
}
