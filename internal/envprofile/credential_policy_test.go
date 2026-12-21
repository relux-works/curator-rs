package envprofile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// Supported harnesses accept each declared selector; Muse retains its explicit
// keychain refusal, and the matching positive controls provision real fragments.
func TestCredentialStorePolicyActivation(t *testing.T) {
	for _, adapter := range envregistry.Registry {
		if adapter.IsFlagHome() {
			continue
		}
		id := adapter.ID
		for _, selection := range []envregistry.CredentialStoreSelection{envregistry.CredentialStoreNative, envregistry.CredentialStoreFile, envregistry.CredentialStoreKeychain} {
			t.Run(id+"/"+string(selection), func(t *testing.T) {
				fx := writeManagedFixture(t, "store-policy")
				req := fx.request(id)
				req.Repair = true
				req.Machine.CredentialStore = map[string]map[string]envregistry.CredentialStoreSelection{fx.profile: {id: selection}}
				if id == envregistry.Muse {
					req.Machine.Isolation[fx.profile] = map[string]string{id: envregistry.IsolationIsolated}
				}
				result, err := Resolve(req)
				if id == envregistry.Muse && selection == envregistry.CredentialStoreKeychain {
					if err == nil || !strings.Contains(err.Error(), envregistry.DiagCredentialStoreUnsupported) || result != nil {
						t.Fatalf("Muse keychain = %v, %v; want unsupported refusal", result, err)
					}
					if _, err := os.Lstat(ManagedHomeDir(fx.home, fx.profile, id)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("refused selector provisioned a home: %v", err)
					}
					return
				}
				if err != nil || result == nil || len(result.Document) == 0 {
					t.Fatalf("Resolve = %v, %v; want admitted fragment", result, err)
				}
			})
		}
	}
}

// Explicit file cannot turn an unreadable, malformed or unknown native selector
// into the absent-key default. Positive readable/absent-key still reaches the
// intentional delivery refusal, not a native-inspection diagnostic.
func TestCredentialStorePolicyNativeInspection(t *testing.T) {
	fx := writeManagedFixture(t, "store-inspection")
	for _, tc := range []struct {
		name, text, want string
		readErr          error
	}{
		{"unknown", "cli_auth_credentials_store = 'other'", envregistry.DiagCredentialUnsupported, nil},
		{"malformed", "[broken", envregistry.DiagSeedUnreadable, nil},
		{"permission", "", envregistry.DiagSeedUnreadable, os.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := fx.request(envregistry.CodexCLI)
			req.Repair = true
			req.Machine.CredentialStore = map[string]map[string]envregistry.CredentialStoreSelection{fx.profile: {envregistry.CodexCLI: envregistry.CredentialStoreKeychain}}
			path := filepath.Join(fx.native[envregistry.CodexCLI], "config.toml")
			if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.readErr != nil {
				req.readRegularFile = func(name string) (stateread.File, error) {
					if name == path {
						return stateread.File{}, tc.readErr
					}
					return stateread.ReadRegularFile(name)
				}
			}
			result, err := Resolve(req)
			if err == nil || !strings.Contains(err.Error(), tc.want) || result != nil {
				t.Fatalf("Resolve = %v, %v; want %s", result, err, tc.want)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != tc.text {
				t.Fatal("refusal modified native configuration")
			}
			if _, err := os.Lstat(ManagedHomeDir(fx.home, fx.profile, envregistry.CodexCLI)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refusal provisioned a home")
			}
		})
	}
}
