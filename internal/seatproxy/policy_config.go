package seatproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// PolicyConfigSchemaVersion versions the declarative per-seat proxy policy file.
const (
	PolicyConfigSchemaVersion       = "curator-proxy-policy/v1"
	LegacyPolicyConfigSchemaVersion = "haligward-proxy-policy/v1"
)

// PolicyConfig declaratively configures a dedicated per-seat curator-proxy
// instance (capability rules + optional sign.sock config). All real secrets
// come from explicit 0600 files, environment variables, or vault_ref (the
// VaultWard PQ operational broker over UDS) and are held in host RAM.
// The proxy never reads macOS Keychain or seat home directories.
type PolicyConfig struct {
	Version string            `json:"version"`
	SeatID  string            `json:"seat_id"`
	GitHub  *GitHubPolicySpec `json:"github,omitempty"`
	GitLab  *GitLabPolicySpec `json:"gitlab,omitempty"`
	APIs    []APIPolicySpec   `json:"apis,omitempty"`
}

// GitHubPolicySpec configures scoped GitHub git-HTTPS and REST API access.
type GitHubPolicySpec struct {
	Host           string            `json:"host,omitempty"`
	APIHost        string            `json:"api_host,omitempty"`
	Repos          []string          `json:"repos"`
	Access         string            `json:"access,omitempty"` // "read_only" (default) | "read_write"
	GitMacro       string            `json:"git_macro,omitempty"`
	APIMacro       string            `json:"api_macro,omitempty"`
	TokenFile      string            `json:"token_file,omitempty"` // FG-PAT 0600 file fallback
	TokenEnv       string            `json:"token_env,omitempty"`  // FG-PAT env fallback
	VaultRef       string            `json:"vault_ref,omitempty"`
	VaultSocket    string            `json:"vault_socket,omitempty"`
	AppID          string            `json:"app_id,omitempty"`          // GitHub App ID
	InstallationID string            `json:"installation_id,omitempty"` // GitHub App Installation ID
	AppKeyFile     string            `json:"app_key_file,omitempty"`    // 0600 RSA private key PEM
	AppAPIBaseURL  string            `json:"app_api_base_url,omitempty"`
	AppPermissions map[string]string `json:"app_permissions,omitempty"`
}

// GitLabPolicySpec configures scoped GitLab git-HTTPS and REST API access.
type GitLabPolicySpec struct {
	Host        string   `json:"host,omitempty"`
	Repos       []string `json:"repos"`
	Access      string   `json:"access,omitempty"` // "read_only" (default) | "read_write"
	GitMacro    string   `json:"git_macro,omitempty"`
	APIMacro    string   `json:"api_macro,omitempty"`
	TokenFile   string   `json:"token_file,omitempty"`
	TokenEnv    string   `json:"token_env,omitempty"`
	VaultRef    string   `json:"vault_ref,omitempty"`
	VaultSocket string   `json:"vault_socket,omitempty"`
}

// APIPolicySpec configures Axiloom or any generic HTTPS bearer/header tool.
type APIPolicySpec struct {
	Provider     string   `json:"provider"`
	Host         string   `json:"host,omitempty"`
	Mount        string   `json:"mount,omitempty"`
	Upstream     string   `json:"upstream,omitempty"`
	MacroEnvVar  string   `json:"macro_env_var,omitempty"`
	URLEnvVar    string   `json:"url_env_var,omitempty"`
	MatchPaths   []string `json:"match_paths,omitempty"`
	MatchMethods []string `json:"match_methods,omitempty"`
	DenyMethods  []string `json:"deny_methods,omitempty"`
	Header       string   `json:"header,omitempty"`
	Macro        string   `json:"macro,omitempty"`
	TokenFile    string   `json:"token_file,omitempty"`
	TokenEnv     string   `json:"token_env,omitempty"`
	VaultRef     string   `json:"vault_ref,omitempty"`
	VaultSocket  string   `json:"vault_socket,omitempty"`
}

// LoadPolicyConfig reads and validates a declarative proxy policy JSON file.
func LoadPolicyConfig(path string) (PolicyConfig, error) {
	raw, err := ReadBoundedRegularFile(path, maxCredFileBytes, false)
	if err != nil {
		return PolicyConfig{}, err
	}
	cfg, err := LoadPolicyConfigBytes(raw)
	if err != nil {
		return PolicyConfig{}, err
	}
	return *cfg, nil
}

// LoadPolicyConfigBytes validates exactly one policy from the bytes used for
// the readiness digest. Credential sources are resolved separately.
func LoadPolicyConfigBytes(raw []byte) (*PolicyConfig, error) {
	var cfg PolicyConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("seatproxy: decoding policy: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, errors.New("seatproxy: trailing data after policy")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// BytesSHA256 hashes the exact bytes, including whitespace and line endings.
func BytesSHA256(b []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// encoding/json sorts string map keys at every level. The receipt contains
// only strings, booleans, integers, and maps/slices of those types.
func receiptDigest(fields map[string]any) string {
	raw, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	return BytesSHA256(raw)
}

// ComputeEnvDigest binds only generated seat-visible environment entries.
// Normalize omitted, empty maps so a JSON round trip preserves the digest.
func ComputeEnvDigest(profileEnv map[string]map[string]string, capEnv map[string]string) string {
	profiles := make(map[string]map[string]string, len(profileEnv))
	for name, env := range profileEnv {
		if len(env) > 0 {
			profiles[name] = env
		}
	}
	if capEnv == nil {
		capEnv = map[string]string{}
	}
	return receiptDigest(map[string]any{"profiles": profiles, "capability_env": capEnv})
}

func sortedUnique[T int | string](values []T) []T {
	out := append([]T{}, values...)
	slices.Sort(out)
	return slices.Compact(out)
}

// ComputeEffectiveConfigSHA256 hashes the effective listener and policy with
// ports and canonical harness names treated as sets. Inputs are never mutated.
func ComputeEffectiveConfigSHA256(seatID, listenAddr string, blockUnknown bool, passthroughPorts []int, requestedHarnesses, loadedHarnesses []string, policySHA256 string) string {
	return receiptDigest(map[string]any{
		"seat_id":             seatID,
		"listen_addr":         listenAddr,
		"block_unknown":       blockUnknown,
		"passthrough_ports":   sortedUnique(passthroughPorts),
		"requested_harnesses": sortedUnique(requestedHarnesses),
		"loaded_harnesses":    sortedUnique(loadedHarnesses),
		"policy_sha256":       policySHA256,
	})
}

// ComputeArtifactsSHA256 binds the published file inventory to the generated environment.
func ComputeArtifactsSHA256(artifacts map[string]string, envDigest string) string {
	if artifacts == nil {
		artifacts = map[string]string{}
	}
	return receiptDigest(map[string]any{"artifacts": artifacts, "env_digest": envDigest})
}

// Validate checks the declarative policy without accessing credential sources.
func (cfg PolicyConfig) Validate() error {
	if cfg.Version != "" && cfg.Version != PolicyConfigSchemaVersion && cfg.Version != LegacyPolicyConfigSchemaVersion {
		return fmt.Errorf("seatproxy: unsupported policy version %q (want %s)", cfg.Version, PolicyConfigSchemaVersion)
	}
	if strings.TrimSpace(cfg.SeatID) == "" {
		return errors.New("seatproxy: policy requires non-empty seat_id")
	}
	return cfg.validateVaultSources()
}

func (cfg PolicyConfig) validateVaultSources() error {
	if gh := cfg.GitHub; gh != nil {
		appPermsSet := ""
		if len(gh.AppPermissions) > 0 {
			appPermsSet = "app_permissions"
		}
		if err := validateVaultSource(gh.VaultRef, gh.VaultSocket, gh.TokenFile, gh.TokenEnv, gh.AppID, gh.InstallationID, gh.AppKeyFile, gh.AppAPIBaseURL, appPermsSet); err != nil {
			return err
		}
	}
	if gl := cfg.GitLab; gl != nil {
		if err := validateVaultSource(gl.VaultRef, gl.VaultSocket, gl.TokenFile, gl.TokenEnv); err != nil {
			return err
		}
	}
	for _, api := range cfg.APIs {
		if err := validateVaultSource(api.VaultRef, api.VaultSocket, api.TokenFile, api.TokenEnv); err != nil {
			return err
		}
	}
	return nil
}

func validateVaultSource(ref, socket string, otherSources ...string) error {
	if ref == "" {
		if socket != "" {
			return errors.New("seatproxy: vault_socket requires vault_ref")
		}
		return nil
	}
	if _, _, err := ParseVaultRef(ref); err != nil {
		return err
	}
	for _, source := range otherSources {
		if source != "" {
			return errors.New("seatproxy: vault_ref conflicts with another credential source")
		}
	}
	if socket != "" {
		return validateVaultPath(socket)
	}
	return nil
}

// BuildCapabilityRules materializes live host-RAM TokenSources and L7
// CredentialRules from cfg (NEVER reading macOS Keychain).
func (cfg PolicyConfig) BuildCapabilityRules(lookupEnv func(string) string) ([]CredentialRule, error) {
	if err := cfg.validateVaultSources(); err != nil {
		return nil, err
	}
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	var out []CredentialRule

	if gh := cfg.GitHub; gh != nil && len(gh.Repos) > 0 {
		readOnly := !strings.EqualFold(strings.TrimSpace(gh.Access), "read_write")
		var src TokenSource
		var err error
		if strings.TrimSpace(gh.AppID) != "" {
			perms := gh.AppPermissions
			if len(perms) == 0 {
				if readOnly {
					perms = map[string]string{"contents": "read", "metadata": "read"}
				} else {
					perms = map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}
				}
			}
			src, err = NewGitHubAppTokenSource(GitHubAppConfig{
				AppID:          gh.AppID,
				InstallationID: gh.InstallationID,
				PrivateKeyFile: gh.AppKeyFile,
				APIBaseURL:     gh.AppAPIBaseURL,
				Repositories:   gh.Repos,
				Permissions:    perms,
			})
		} else {
			src, err = loadPolicyTokenSource("github", gh.TokenFile, gh.TokenEnv, gh.VaultRef, gh.VaultSocket, lookupEnv)
		}
		if err != nil {
			return nil, err
		}
		rules, rerr := NewGitHubRepoRules(gh.Host, gh.APIHost, gh.Repos, readOnly, gh.GitMacro, gh.APIMacro, src)
		if rerr != nil {
			return nil, rerr
		}
		out = append(out, rules...)
	}

	if gl := cfg.GitLab; gl != nil && len(gl.Repos) > 0 {
		readOnly := !strings.EqualFold(strings.TrimSpace(gl.Access), "read_write")
		src, err := loadPolicyTokenSource("gitlab", gl.TokenFile, gl.TokenEnv, gl.VaultRef, gl.VaultSocket, lookupEnv)
		if err != nil {
			return nil, err
		}
		rules, rerr := NewGitLabRepoRules(gl.Host, gl.Repos, readOnly, gl.GitMacro, gl.APIMacro, src)
		if rerr != nil {
			return nil, rerr
		}
		out = append(out, rules...)
	}

	for _, api := range cfg.APIs {
		src, err := loadPolicyTokenSource(api.Provider, api.TokenFile, api.TokenEnv, api.VaultRef, api.VaultSocket, lookupEnv)
		if err != nil {
			return nil, err
		}
		rule, rerr := NewBearerAPIRuleWithMount(api.Provider, api.Host, api.MatchPaths, api.MatchMethods, api.DenyMethods, api.Header, api.Macro, src, api.Mount, api.Upstream, api.MacroEnvVar, api.URLEnvVar)
		if rerr != nil {
			return nil, rerr
		}
		out = append(out, rule)
	}

	if err := validateModeAMounts(out, nil); err != nil {
		return nil, err
	}
	return out, nil
}

func loadPolicyTokenSource(name, tokenFile, tokenEnv, vaultRef, vaultSocket string, lookupEnv func(string) string) (TokenSource, error) {
	if vaultRef != "" {
		return NewVaultWardTokenSource(name, vaultRef, vaultSocket, lookupEnv)
	}
	if strings.TrimSpace(tokenFile) != "" {
		return LoadStaticTokenFile(name, tokenFile)
	}
	if strings.TrimSpace(tokenEnv) != "" {
		if val := strings.TrimSpace(lookupEnv(strings.TrimSpace(tokenEnv))); val != "" {
			return NewStaticTokenSource(name, val)
		}
	}
	return nil, fmt.Errorf("seatproxy: %s requires token_file (0600), token_env, or vault_ref", name)
}
