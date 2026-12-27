package seatprobe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"github.com/relux-works/curator-rs/internal/seatproxy"
)

// Closed refusal codes for SPEC-029 (HW-SEAT2-001..010).
const (
	ErrCodeUnsupportedVersion              = "unsupported_seat_config_version"
	ErrCodeV1V2Mismatch                    = "v1_v2_field_mismatch"
	ErrCodeProxyRequiredV2                 = "proxy_required_in_v2"
	ErrCodeRuntimeDirCollision             = "runtime_dir_collision"
	ErrCodeConflictingPlanConfig           = "conflicting_plan_config"
	ErrCodeMissingSessionPlan              = "missing_session_plan"
	ErrCodeCustodyViolation                = "custody_violation"
	ErrCodeRootRequired                    = "root_required"
	ErrCodeOperatorIdentityReq             = "operator_identity_required"
	ErrCodeInconsistentOverride            = "inconsistent_runtime_override"
	ErrCodeAmbiguousAccountOwner           = "ambiguous_seat_account_ownership"
	ErrCodeUnixSocketPathTooLong           = "unix_socket_path_too_long"
	ErrCodeProxyPortCollision              = "proxy_port_collision"
	ErrCodeProxyPortMismatch               = "proxy_port_mismatch"
	ErrCodeProxyBlockUnknownReq            = "proxy_block_unknown_required"
	ErrCodeProxyNotConverged               = "proxy_not_converged"
	ErrCodeUnixSocketOverlap               = "unix_socket_overlap"
	ErrCodeForbiddenSharedBin              = "forbidden_shared_binary"
	ErrCodeUnpinnedSharedBin               = "unpinned_shared_binary"
	ErrCodeRequiredBinMissing              = "required_binary_missing"
	ErrCodeBinaryDigestMismatch            = "binary_digest_mismatch"
	ErrCodeSharedBinConflict               = "shared_bin_version_conflict"
	ErrCodeUnapprovedToolingSrc            = "unapproved_tooling_source"
	ErrCodeUnmanagedDestConflict           = "unmanaged_destination_conflict"
	ErrCodeManagedFileModified             = "managed_file_locally_modified"
	ErrCodeUndefinedTemplateVar            = "undefined_template_var"
	ErrCodeSecretPatternRejected           = "secret_pattern_rejected"
	ErrCodeReservedEnvForbidden            = "reserved_env_var_forbidden"
	ErrCodeEnvVarCollision                 = "env_var_collision"
	ErrCodeV2RequiresRoot                  = "v2_requires_root"
	ErrCodeSeatRetirementPending           = "seat_retirement_pending"
	ErrCodeConfirmationRequired            = "confirmation_required"
	ErrCodeManifestTooLarge                = "manifest_size_exceeded"
	ErrCodeAwaitingDependency              = "awaiting_dependency"
	ErrCodeAwaitingProxy                   = "awaiting_proxy"
	ErrCodeAwaitingProxyRetire             = "awaiting_proxy_retirement"
	ErrCodeLocalTCPListenRequiresHarness   = "local_tcp_listen_requires_eligible_harness"
	ErrCodeLocalTCPListenRevocationPending = "local_tcp_listen_revocation_pending"
)

// ErrorKind maps typed seat errors to deterministic CLI exit codes (0|1|2|3).
type ErrorKind int

const (
	ErrorKindRuntime ErrorKind = 1
	ErrorKindUsage   ErrorKind = 2
	ErrorKindWaiting ErrorKind = 3
)

// SeatError carries a closed SPEC-029 refusal code and CLI exit class.
type SeatError struct {
	Code    string    `json:"code"`
	Kind    ErrorKind `json:"-"`
	Message string    `json:"message"`
	Cause   error     `json:"-"`
}

func (e *SeatError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *SeatError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func newSeatError(code string, kind ErrorKind, msg string, cause error) *SeatError {
	return &SeatError{Code: code, Kind: kind, Message: msg, Cause: cause}
}

// WaitingError represents an explicit resumable waiting state (exit code 3).
type WaitingError struct {
	Code                string   `json:"code"`
	Status              string   `json:"status"`
	Seat                string   `json:"seat,omitempty"`
	SeatUID             int      `json:"seat_uid,omitempty"`
	OperationID         string   `json:"operation_id,omitempty"`
	MissingDependencies []string `json:"missing_dependencies,omitempty"`
	Hint                string   `json:"hint,omitempty"`
	Detail              string   `json:"detail,omitempty"`
}

func (w *WaitingError) Error() string {
	if w == nil {
		return ""
	}
	if w.Hint != "" {
		return fmt.Sprintf("%s: %s (%s)", w.Code, w.Detail, w.Hint)
	}
	return fmt.Sprintf("%s: %s", w.Code, w.Detail)
}

// ExitCodeForError returns the deterministic CLI exit code (1|2|3) for err.
func ExitCodeForError(err error) int {
	if err == nil {
		return 0
	}
	var we *WaitingError
	if errors.As(err, &we) {
		return int(ErrorKindWaiting)
	}
	var se *SeatError
	if errors.As(err, &se) && se.Kind != 0 {
		return int(se.Kind)
	}
	return int(ErrorKindRuntime)
}

// SeatProxyConfig declares operator-owned capability proxy convergence for seat-config/v2.
type SeatProxyConfig struct {
	ListenPort       uint16                  `json:"listen_port"`
	BlockUnknown     *bool                   `json:"block_unknown"`
	OperatorUser     string                  `json:"operator_user,omitempty"`
	OperatorHome     string                  `json:"operator_home,omitempty"`
	PassthroughPorts []int                   `json:"passthrough_ports,omitempty"`
	APIs             []SeatProxyAPIMountSpec `json:"apis,omitempty"`
}

// SeatProxyAPIMountSpec is the restricted declarative subset of seatproxy.APIPolicySpec.
// Raw inline tokens and ambient token_env are forbidden.
type SeatProxyAPIMountSpec struct {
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
	VaultRef     string   `json:"vault_ref,omitempty"`
	VaultSocket  string   `json:"vault_socket,omitempty"`
}

// UnixSocketEndpointSpec declares a client-only external Unix domain socket endpoint.
type UnixSocketEndpointSpec struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	EnvVar string `json:"env_var,omitempty"`
}

// SharedBinSpec declares an approved pinned binary in /opt/curator/bin.
type SharedBinSpec struct {
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
	Required *bool  `json:"required,omitempty"`
}

// IsRequired reports whether the shared binary is mandatory (defaults to true).
func (s SharedBinSpec) IsRequired() bool {
	return s.Required == nil || *s.Required
}

// ManagedSkillSpec declares an allowlisted read-only skill file or directory.
type ManagedSkillSpec struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	SHA256 string `json:"sha256,omitempty"`
}

// SeatToolingConfig declares generic seat tooling, managed skills, templates, and env allowlist.
type SeatToolingConfig struct {
	SharedBins              []SharedBinSpec    `json:"shared_bins,omitempty"`
	ApprovedPlatformDigests map[string]string  `json:"approved_platform_digests,omitempty"`
	SkillRoots              []string           `json:"skill_roots,omitempty"`
	Skills                  []ManagedSkillSpec `json:"skills,omitempty"`
	AgentsMDSource          string             `json:"agents_md_source,omitempty"`
	TemplateVars            map[string]string  `json:"template_vars,omitempty"`
	EnvAllowlist            map[string]string  `json:"env_allowlist,omitempty"`
}

// OperatorIdentity is the canonical OS-resolved non-root operator identity.
type OperatorIdentity struct {
	Username     string `json:"operator_username"`
	UID          int    `json:"operator_uid"`
	GID          int    `json:"operator_gid"`
	HomeDir      string `json:"operator_home"`
	LaunchDomain string `json:"operator_launch_domain"`
}

// EffectiveDirs holds the single validated directory configuration persisted across phases.
type EffectiveDirs struct {
	RegistryDir  string `json:"registry_dir"`
	SandboxDir   string `json:"sandbox_dir"`
	SharedBinDir string `json:"shared_bin_dir"`
	RunDir       string `json:"run_dir"`
	LockDir      string `json:"lock_dir"`
	OpsDir       string `json:"ops_dir"`
	ClaimsDir    string `json:"claims_dir"`
}

// ResolvedSeatPolicy is the single version-aware resolved seat policy shared across
// sibling inspection, activation, admission, status, apply, and verify.
type ResolvedSeatPolicy struct {
	Config                SeatConfig
	Runtime               SeatRuntimeConfig
	ResourcePolicy        ResolvedResourcePolicy
	Dirs                  EffectiveDirs
	EffectiveProxyPort    uint16
	ReservedProxyDir      string
	SeatUnixSocketDirs    []string
	ExternalUnixEndpoints []string
	ResolvedSanctuaryHome string
	ResolvedHostSocket    string
	ResolvedRunnerSocket  string
	ResolvedSignSocket    string
	ResolvedPlanFile      string
	VaultSockets          []string
}

var (
	validProviderRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	validEndpointRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	validSkillRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	validBinNameRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validUpperEnvRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	validEnvKeyRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	validSHA256Re   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	validOpUserRe   = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)
	templateVarRe   = regexp.MustCompile(`\{\{([A-Z][A-Z0-9_]{0,63})\}\}`)

	forbiddenSharedBinaries = map[string]bool{
		"curator-seat":       true,
		"curator-proxy":      true,
		"curator-firewall":   true,
		"haligward-seat":     true,
		"haligward-proxy":    true,
		"haligward-firewall": true,
		"sudo":               true,
		"su":                 true,
		"launchctl":          true,
		"dscl":               true,
		"sysadminctl":        true,
		"security":           true,
		"ssh-keygen":         true,
		"ssh-agent":          true,
		"passwd":             true,
	}

	reservedV2EnvKeys = map[string]bool{
		"PATH":                             true,
		"HOME":                             true,
		"USER":                             true,
		"LOGNAME":                          true,
		"SHELL":                            true,
		"TMPDIR":                           true,
		"HTTP_PROXY":                       true,
		"HTTPS_PROXY":                      true,
		"ALL_PROXY":                        true,
		"NO_PROXY":                         true,
		"http_proxy":                       true,
		"https_proxy":                      true,
		"all_proxy":                        true,
		"no_proxy":                         true,
		"SSL_CERT_FILE":                    true,
		"NODE_EXTRA_CA_CERTS":              true,
		"REQUESTS_CA_BUNDLE":               true,
		"CURL_CA_BUNDLE":                   true,
		"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": true,
		"GIT_SSL_CAINFO":                   true,
		"LD_PRELOAD":                       true,
		"LD_LIBRARY_PATH":                  true,
		"SSH_AUTH_SOCK":                    true,
		"GIT_CONFIG_GLOBAL":                true,
		"GIT_SSH_COMMAND":                  true,
		"ANTHROPIC_BASE_URL":               true,
		"ANTHROPIC_API_KEY":                true,
		"CLAUDE_CODE_OAUTH_TOKEN":          true,
		"OPENAI_BASE_URL":                  true,
		"OPENAI_API_KEY":                   true,
		"CODEX_HOME":                       true,
		"CLAUDE_CONFIG_DIR":                true,
		"SHELLOPTS":                        true,
		"BASHOPTS":                         true,
		"BASH_ENV":                         true,
		"ENV":                              true,
		"PS4":                              true,
		"IFS":                              true,
		"CDPATH":                           true,
		"GLOBIGNORE":                       true,
		"FPATH":                            true,
		"ZDOTDIR":                          true,
	}

	reservedV2EnvPrefixes = []string{
		"DYLD_",
		"LD_",
		"BASH_",
		"HALIGWARD_",
		"SANCTUARY_",
		"ARCHON_",
		"CURATOR_",
	}

	secretKeySubstrings = []string{
		"TOKEN",
		"SECRET",
		"PASSWORD",
		"PASSWD",
		"PRIVATE_KEY",
		"API_KEY",
		"AUTH",
		"COOKIE",
		"CREDENTIAL",
		"BEARER",
	}

	secretValueRe = regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|sk-[a-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|Bearer\s+[A-Za-z0-9._~+/-]{16,})`)

	allowedCommandBinRoots = []string{
		"/opt/curator/bin",
		"/opt/haligward/bin",
		"/usr/bin",
		"/opt/homebrew/bin",
		"/usr/local/bin",
	}
)

// IsV2 reports whether cfg uses seat-config/v2.
func (c SeatConfig) IsV2() bool {
	return c.Version == SeatConfigSchemaVersionV2
}

// DecodeSeatConfig is the single shared version-dispatch decoder for standalone
// files and registry manifests. maxBytes == 0 preserves uncapped standalone v1
// decoding while still enforcing MaxRegistryManifestBytes on v2.
func DecodeSeatConfig(raw []byte, maxBytes int) (SeatConfig, error) {
	if maxBytes > 0 && len(raw) > maxBytes {
		return SeatConfig{}, newSeatError(ErrCodeManifestTooLarge, ErrorKindUsage,
			fmt.Sprintf("seat config exceeds %d bytes (%d bytes)", maxBytes, len(raw)), nil)
	}
	// First inspect raw key presence before struct decode so explicit null values
	// cannot bypass version gating.
	decMap := json.NewDecoder(bytes.NewReader(raw))
	var top map[string]json.RawMessage
	if err := decMap.Decode(&top); err != nil {
		return SeatConfig{}, newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage, "invalid JSON object", err)
	}
	if top == nil {
		return SeatConfig{}, newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage, "seat config must be a JSON object", nil)
	}
	var extra any
	if err := decMap.Decode(&extra); err != io.EOF {
		return SeatConfig{}, newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage, "trailing data after seat config JSON", nil)
	}

	version := SeatConfigSchemaVersion
	if vRaw, ok := top["version"]; ok {
		var vStr string
		if err := json.Unmarshal(vRaw, &vStr); err != nil {
			return SeatConfig{}, newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage, "version must be a string", err)
		}
		if vStr != "" {
			version = vStr
		}
	}
	if version != SeatConfigSchemaVersion && version != SeatConfigSchemaVersionV2 {
		return SeatConfig{}, newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage,
			fmt.Sprintf("unsupported seat config version %q (want %q or %q)", version, SeatConfigSchemaVersion, SeatConfigSchemaVersionV2), nil)
	}

	var rtMap map[string]json.RawMessage
	if rtRaw, ok := top["runtime"]; ok && !bytes.Equal(bytes.TrimSpace(rtRaw), []byte("null")) {
		if err := json.Unmarshal(rtRaw, &rtMap); err != nil {
			return SeatConfig{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "runtime must be a JSON object", err)
		}
	}

	if version == SeatConfigSchemaVersion {
		for _, k := range []string{"proxy", "unix_socket_endpoints", "tooling"} {
			if _, exists := top[k]; exists {
				return SeatConfig{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage,
					fmt.Sprintf("field %q is forbidden in %s", k, SeatConfigSchemaVersion), nil)
			}
		}
		if _, exists := rtMap["command"]; exists {
			return SeatConfig{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage,
				fmt.Sprintf("field \"runtime.command\" is forbidden in %s", SeatConfigSchemaVersion), nil)
		}
	} else {
		if len(raw) > MaxRegistryManifestBytes {
			return SeatConfig{}, newSeatError(ErrCodeManifestTooLarge, ErrorKindUsage,
				fmt.Sprintf("seat-config/v2 exceeds %d bytes (%d bytes)", MaxRegistryManifestBytes, len(raw)), nil)
		}
		if _, exists := top["plugins"]; exists {
			return SeatConfig{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage,
				"field \"plugins\" is forbidden in seat-config/v2 (use proxy.apis)", nil)
		}
		for _, k := range []string{"axiloom_home", "axiloom_host"} {
			if _, exists := rtMap[k]; exists {
				return SeatConfig{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage,
					fmt.Sprintf("legacy field \"runtime.%s\" is forbidden in seat-config/v2", k), nil)
			}
		}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg SeatConfig
	if err := dec.Decode(&cfg); err != nil {
		return SeatConfig{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "decoding seat config failed", err)
	}
	var extra2 any
	if err := dec.Decode(&extra2); err != io.EOF {
		return SeatConfig{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "trailing data after seat config JSON", nil)
	}
	if cfg.Version == "" {
		cfg.Version = SeatConfigSchemaVersion
	}
	if cfg.AllowLocalTCPListen {
		// Enforce against raw harnesses BEFORE WithDefaults() can expand omitted/empty harnesses.
		if err := validateLocalTCPListenHarnesses(cfg.Harnesses); err != nil {
			return SeatConfig{}, err
		}
	}
	return cfg, nil
}

// ValidateUnixSocketPathLength enforces Darwin HS-IPC-005 sun_path <= 100 bytes.
func ValidateUnixSocketPathLength(field, p string) error {
	if strings.TrimSpace(p) == "" {
		return nil
	}
	clean := filepath.Clean(p)
	canon := canonicalizeDarwinPrefix(clean)
	if len(clean) > MaxUnixSocketPathBytes {
		return newSeatError(ErrCodeUnixSocketPathTooLong, ErrorKindUsage,
			fmt.Sprintf("%s path %q is %d bytes (max %d bytes per HS-IPC-005)", field, clean, len(clean), MaxUnixSocketPathBytes), nil)
	}
	if len(canon) > MaxUnixSocketPathBytes {
		return newSeatError(ErrCodeUnixSocketPathTooLong, ErrorKindUsage,
			fmt.Sprintf("%s canonical path %q is %d bytes (max %d bytes per HS-IPC-005)", field, canon, len(canon), MaxUnixSocketPathBytes), nil)
	}
	return nil
}

func canonicalizeDarwinPrefix(p string) string {
	if runtime.GOOS != "darwin" {
		return p
	}
	low := strings.ToLower(p)
	for _, prefix := range []string{"/tmp", "/var", "/etc"} {
		if low == prefix || strings.HasPrefix(low, prefix+"/") {
			return "/private" + prefix + p[len(prefix):]
		}
	}
	return p
}

func hasUnsafeControlOrBiDi(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
		if (r >= 0x200B && r <= 0x200F) || (r >= 0x2028 && r <= 0x202F) ||
			(r >= 0x2060 && r <= 0x206F) || r == 0xFEFF {
			return true
		}
	}
	return false
}

func looksLikeSecretKey(k string) bool {
	up := strings.ToUpper(k)
	for _, sub := range secretKeySubstrings {
		if strings.Contains(up, sub) {
			return true
		}
	}
	return false
}

func isReservedV2EnvKey(k string) bool {
	if reservedV2EnvKeys[k] || reservedV2EnvKeys[strings.ToUpper(k)] {
		return true
	}
	up := strings.ToUpper(k)
	for _, p := range reservedV2EnvPrefixes {
		if strings.HasPrefix(up, p) {
			return true
		}
	}
	return false
}

// ValidateSafeAbsCleanPath checks that p is trimmed, absolute, clean, and control-free.
func ValidateSafeAbsCleanPath(field, p string) error {
	if p == "" || p != strings.TrimSpace(p) || !filepath.IsAbs(p) ||
		strings.ContainsAny(p, "\x00\r\n") || filepath.Clean(p) != p || hasUnsafeControlOrBiDi(p) {
		return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("invalid path for %s: %q", field, p), nil)
	}
	return nil
}

func validateV2Command(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	bin := argv[0]
	if err := ValidateSafeAbsCleanPath("runtime.command[0]", bin); err != nil {
		return err
	}
	allowed := false
	for _, root := range allowedCommandBinRoots {
		if isUnderDir(bin, root) {
			allowed = true
			break
		}
	}
	if !allowed {
		return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("runtime.command[0] %q must reside under an approved executable root (%s)", bin, strings.Join(allowedCommandBinRoots, ", ")), nil)
	}
	base := strings.ToLower(filepath.Base(bin))
	if isForbiddenSharedBinary(base) || base == "sh" || base == "bash" || base == "zsh" {
		return newSeatError(ErrCodeForbiddenSharedBin, ErrorKindUsage,
			fmt.Sprintf("runtime.command[0] %q must be a direct executable (not shell wrapper or privileged host tool)", bin), nil)
	}
	for i, arg := range argv {
		if strings.ContainsAny(arg, "\x00\r\n") || hasUnsafeControlOrBiDi(arg) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("runtime.command[%d] contains forbidden control characters", i), nil)
		}
	}
	return nil
}

func (c SeatConfig) validateV2(sctx SafetyContext) error {
	if err := ValidateSeatName(c.Seat); err != nil {
		return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, err.Error(), err)
	}
	if c.Plugins != nil {
		return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "plugins are forbidden in seat-config/v2 (use proxy.apis)", nil)
	}
	if c.Proxy == nil {
		return newSeatError(ErrCodeProxyRequiredV2, ErrorKindUsage, "seat-config/v2 requires proxy block", nil)
	}
	if c.Proxy.ListenPort < 1024 {
		return newSeatError(ErrCodeProxyPortMismatch, ErrorKindUsage,
			fmt.Sprintf("proxy.listen_port %d must be in 1024..65535", c.Proxy.ListenPort), nil)
	}
	if c.Proxy.BlockUnknown == nil || !*c.Proxy.BlockUnknown {
		return newSeatError(ErrCodeProxyBlockUnknownReq, ErrorKindUsage, "proxy.block_unknown must be explicitly true in seat-config/v2", nil)
	}
	if c.Proxy.OperatorUser != "" && !validOpUserRe.MatchString(c.Proxy.OperatorUser) {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, fmt.Sprintf("invalid proxy.operator_user %q", c.Proxy.OperatorUser), nil)
	}
	if c.Proxy.OperatorHome != "" {
		if err := ValidateSafeAbsCleanPath("proxy.operator_home", c.Proxy.OperatorHome); err != nil {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, err.Error(), err)
		}
		if c.Proxy.OperatorHome == "/" || unsafeHomePaths[strings.ToLower(c.Proxy.OperatorHome)] {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, fmt.Sprintf("unsafe proxy.operator_home %q", c.Proxy.OperatorHome), nil)
		}
	}
	for _, port := range c.Proxy.PassthroughPorts {
		if port < 1 || port > 65535 {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("invalid proxy.passthrough_ports entry %d", port), nil)
		}
	}
	if c.Runtime != nil {
		if c.Runtime.AxiloomHome != "" || c.Runtime.AxiloomHost != "" {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "legacy runtime.axiloom_* fields are forbidden in seat-config/v2", nil)
		}
		if c.Runtime.ProxyPort != 0 && c.Runtime.ProxyPort != c.Proxy.ListenPort {
			return newSeatError(ErrCodeProxyPortMismatch, ErrorKindUsage,
				fmt.Sprintf("runtime.proxy_port (%d) disagrees with proxy.listen_port (%d)", c.Runtime.ProxyPort, c.Proxy.ListenPort), nil)
		}
		if err := validateSeatRuntimeConfig(c.Seat, c.Home, c.Group, *c.Runtime); err != nil {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, err.Error(), err)
		}
		if err := validateV2Command(c.Runtime.Command); err != nil {
			return err
		}
	}
	if _, err := ValidateResourcePolicy(c.ResourcePolicy); err != nil {
		return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, err.Error(), err)
	}
	opHomeForCheck := c.Proxy.OperatorHome
	if opHomeForCheck == "" {
		opHomeForCheck = sctx.OperatorHome
	}
	if err := validateV2ProxyAPIs(c.Proxy.APIs, opHomeForCheck); err != nil {
		return err
	}
	if err := validateV2Endpoints(c.UnixSocketEndpoints); err != nil {
		return err
	}
	if c.Tooling != nil {
		if err := validateV2Tooling(*c.Tooling, c.Home, opHomeForCheck); err != nil {
			return err
		}
	}
	if err := validateV2EnvNamespace(c); err != nil {
		return err
	}
	return nil
}

func validateV2ProxyAPIs(apis []SeatProxyAPIMountSpec, opHome string) error {
	seenProvider := map[string]bool{}
	seenMounts := make([]string, 0, len(apis))
	for i, api := range apis {
		prov := strings.TrimSpace(api.Provider)
		if !validProviderRe.MatchString(prov) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d].provider %q invalid", i, api.Provider), nil)
		}
		if seenProvider[prov] {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("duplicate proxy.apis provider %q", prov), nil)
		}
		seenProvider[prov] = true

		hasMount := strings.TrimSpace(api.Mount) != ""
		hasUpstream := strings.TrimSpace(api.Upstream) != ""
		if hasMount != hasUpstream {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): mount and upstream must be set together", i, prov), nil)
		}
		if !hasMount && strings.TrimSpace(api.Host) == "" {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): requires host or mount+upstream", i, prov), nil)
		}
		if hasMount {
			m := strings.TrimRight(strings.TrimSpace(api.Mount), "/")
			if !strings.HasPrefix(m, "/") || m == "/healthz" || m == "/anthropic" || m == "/chatgpt" ||
				strings.Contains(m, "..") || strings.ContainsAny(m, "\\?# \t\r\n") {
				return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): invalid mount %q", i, prov, api.Mount), nil)
			}
			for _, prev := range seenMounts {
				if prev == m || strings.HasPrefix(m, prev+"/") || strings.HasPrefix(prev, m+"/") {
					return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): mount %q overlaps %q", i, prov, m, prev), nil)
				}
			}
			seenMounts = append(seenMounts, m)
			u, err := url.Parse(api.Upstream)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): invalid upstream %q", i, prov, api.Upstream), err)
			}
			if u.Scheme == "http" {
				h := strings.ToLower(u.Hostname())
				isLoopback := h == "localhost"
				if !isLoopback {
					if ip, perr := netip.ParseAddr(h); perr == nil && ip.Zone() == "" && ip.Unmap().IsLoopback() {
						isLoopback = true
					}
				}
				if !isLoopback {
					return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): http upstream must be loopback", i, prov), nil)
				}
			}
		}
		for _, kv := range []struct{ field, val string }{
			{"macro_env_var", api.MacroEnvVar},
			{"url_env_var", api.URLEnvVar},
		} {
			if kv.val != "" {
				if !validEnvKeyRe.MatchString(kv.val) || isReservedV2EnvKey(kv.val) {
					return newSeatError(ErrCodeReservedEnvForbidden, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d].%s %q invalid or reserved", i, kv.field, kv.val), nil)
				}
			}
		}
		hasTF := strings.TrimSpace(api.TokenFile) != ""
		hasVR := strings.TrimSpace(api.VaultRef) != ""
		if hasTF == hasVR {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("proxy.apis[%d] (%s): must specify exactly one of token_file or vault_ref", i, prov), nil)
		}
		if hasTF {
			if err := ValidateSafeAbsCleanPath("proxy.apis.token_file", api.TokenFile); err != nil {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, err.Error(), err)
			}
			if opHome != "" && !isUnderDir(api.TokenFile, opHome) {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("proxy.apis[%d] (%s): token_file %q must reside inside operator_home %q", i, prov, api.TokenFile, opHome), nil)
			}
		}
		if hasVR {
			if _, _, err := seatproxy.ParseVaultRef(api.VaultRef); err != nil {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): invalid vault_ref", i, prov), err)
			}
			if api.VaultSocket != "" {
				if err := ValidateSafeAbsCleanPath("proxy.apis.vault_socket", api.VaultSocket); err != nil {
					return err
				}
				if err := ValidateUnixSocketPathLength("proxy.apis.vault_socket", api.VaultSocket); err != nil {
					return err
				}
			}
		} else if api.VaultSocket != "" {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("proxy.apis[%d] (%s): vault_socket requires vault_ref", i, prov), nil)
		}
	}
	return nil
}

func validateV2Endpoints(endpoints []UnixSocketEndpointSpec) error {
	seenName := map[string]bool{}
	seenPath := map[string]bool{}
	for i, ep := range endpoints {
		if !validEndpointRe.MatchString(ep.Name) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("unix_socket_endpoints[%d].name %q invalid", i, ep.Name), nil)
		}
		if seenName[ep.Name] {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("duplicate unix_socket_endpoints name %q", ep.Name), nil)
		}
		seenName[ep.Name] = true
		if err := ValidateUnixSocketPathLength(fmt.Sprintf("unix_socket_endpoints[%d].path", i), ep.Path); err != nil {
			return err
		}
		canon, err := seatfirewall.ValidateUnixSocketEndpoint(ep.Path)
		if err != nil {
			return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage, fmt.Sprintf("unix_socket_endpoints[%d].path: %v", i, err), err)
		}
		low := strings.ToLower(canon)
		if seenPath[low] {
			return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage, fmt.Sprintf("duplicate unix_socket_endpoints path %q", canon), nil)
		}
		seenPath[low] = true
		if ep.EnvVar != "" {
			if !validUpperEnvRe.MatchString(ep.EnvVar) || isReservedV2EnvKey(ep.EnvVar) || looksLikeSecretKey(ep.EnvVar) {
				return newSeatError(ErrCodeReservedEnvForbidden, ErrorKindUsage, fmt.Sprintf("unix_socket_endpoints[%d].env_var %q invalid or reserved", i, ep.EnvVar), nil)
			}
		}
	}
	return nil
}

func isForbiddenSharedBinary(name string) bool {
	return forbiddenSharedBinaries[strings.ToLower(strings.TrimSpace(name))]
}

func validateV2Tooling(t SeatToolingConfig, seatHome, opHome string) error {
	seenBin := map[string]string{}
	for i, b := range t.SharedBins {
		if !validBinNameRe.MatchString(b.Name) || strings.Contains(b.Name, "..") {
			return newSeatError(ErrCodeForbiddenSharedBin, ErrorKindUsage, fmt.Sprintf("tooling.shared_bins[%d].name %q invalid", i, b.Name), nil)
		}
		normName := strings.ToLower(b.Name)
		if isForbiddenSharedBinary(normName) {
			return newSeatError(ErrCodeForbiddenSharedBin, ErrorKindUsage, fmt.Sprintf("tooling.shared_bins[%d]: host-only binary %q is forbidden", i, b.Name), nil)
		}
		if _, dup := seenBin[normName]; dup {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("duplicate tooling.shared_bins entry %q", b.Name), nil)
		}
		if !validSHA256Re.MatchString(b.SHA256) {
			return newSeatError(ErrCodeUnpinnedSharedBin, ErrorKindUsage, fmt.Sprintf("tooling.shared_bins[%d] (%s): pinned 64-hex sha256 is required", i, b.Name), nil)
		}
		seenBin[normName] = strings.ToLower(b.SHA256)
	}
	for name, digest := range t.ApprovedPlatformDigests {
		normName := strings.ToLower(name)
		if !validBinNameRe.MatchString(name) || isForbiddenSharedBinary(normName) {
			return newSeatError(ErrCodeForbiddenSharedBin, ErrorKindUsage, fmt.Sprintf("tooling.approved_platform_digests key %q invalid or forbidden", name), nil)
		}
		if !validSHA256Re.MatchString(digest) {
			return newSeatError(ErrCodeUnpinnedSharedBin, ErrorKindUsage, fmt.Sprintf("tooling.approved_platform_digests[%q] must be 64-hex sha256", name), nil)
		}
		if expSHA, ok := seenBin[normName]; ok && expSHA != strings.ToLower(digest) {
			return newSeatError(ErrCodeSharedBinConflict, ErrorKindUsage,
				fmt.Sprintf("tooling.shared_bins[%q] (%s) conflicts with tooling.approved_platform_digests[%q] (%s)", name, expSHA, name, digest), nil)
		}
	}
	if (len(t.Skills) > 0 || t.AgentsMDSource != "") && len(t.SkillRoots) == 0 {
		return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, "tooling.skill_roots must be non-empty when skills or agents_md_source is configured", nil)
	}
	for i, root := range t.SkillRoots {
		if err := ValidateSafeAbsCleanPath(fmt.Sprintf("tooling.skill_roots[%d]", i), root); err != nil {
			return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, err.Error(), err)
		}
		if unsafeHomePaths[strings.ToLower(root)] || (seatHome != "" && (strings.EqualFold(root, filepath.Clean(seatHome)) || isUnderDir(root, seatHome))) {
			return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("tooling.skill_roots[%d] %q is unsafe", i, root), nil)
		}
	}
	inApprovedRoot := func(p string) bool {
		for _, r := range t.SkillRoots {
			if p == r || isUnderDir(p, r) {
				return true
			}
		}
		return false
	}
	seenSkill := map[string]bool{}
	for i, sk := range t.Skills {
		if !validSkillRe.MatchString(sk.Name) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("tooling.skills[%d].name %q invalid", i, sk.Name), nil)
		}
		if seenSkill[sk.Name] {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("duplicate tooling.skills name %q", sk.Name), nil)
		}
		seenSkill[sk.Name] = true
		if err := ValidateSafeAbsCleanPath(fmt.Sprintf("tooling.skills[%d].source", i), sk.Source); err != nil {
			return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, err.Error(), err)
		}
		if !inApprovedRoot(sk.Source) {
			return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling.skills[%d].source %q is outside approved skill_roots", i, sk.Source), nil)
		}
		if sk.SHA256 != "" && !validSHA256Re.MatchString(sk.SHA256) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("tooling.skills[%d].sha256 must be 64-hex", i), nil)
		}
	}
	if t.AgentsMDSource != "" {
		if err := ValidateSafeAbsCleanPath("tooling.agents_md_source", t.AgentsMDSource); err != nil {
			return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, err.Error(), err)
		}
		if !inApprovedRoot(t.AgentsMDSource) {
			return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling.agents_md_source %q is outside approved skill_roots", t.AgentsMDSource), nil)
		}
	}
	for k, v := range t.TemplateVars {
		if !validUpperEnvRe.MatchString(k) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("tooling.template_vars key %q invalid", k), nil)
		}
		if looksLikeSecretKey(k) || secretValueRe.MatchString(v) {
			return newSeatError(ErrCodeSecretPatternRejected, ErrorKindUsage, fmt.Sprintf("tooling.template_vars[%q] rejected as secret-like", k), nil)
		}
		if len(v) > 256 || hasUnsafeControlOrBiDi(v) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("tooling.template_vars[%q] exceeds 256 bytes or contains control/BiDi chars", k), nil)
		}
	}
	for k, v := range t.EnvAllowlist {
		if !validUpperEnvRe.MatchString(k) {
			return newSeatError(ErrCodeReservedEnvForbidden, ErrorKindUsage, fmt.Sprintf("tooling.env_allowlist key %q invalid", k), nil)
		}
		if isReservedV2EnvKey(k) {
			return newSeatError(ErrCodeReservedEnvForbidden, ErrorKindUsage, fmt.Sprintf("tooling.env_allowlist key %q is reserved", k), nil)
		}
		if looksLikeSecretKey(k) || secretValueRe.MatchString(v) {
			return newSeatError(ErrCodeSecretPatternRejected, ErrorKindUsage, fmt.Sprintf("tooling.env_allowlist[%q] rejected as secret-like", k), nil)
		}
		if len(v) > 512 || hasUnsafeControlOrBiDi(v) {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("tooling.env_allowlist[%q] exceeds 512 bytes or contains control/BiDi chars", k), nil)
		}
	}
	_ = opHome
	return nil
}

// DerivedAPIEnvKeys returns the exact ordered list of capability env var names
// that proxy.apis[] will export (including default <PROVIDER>_DUMMY_MACRO keys)
// BEFORE collapsing into a map, so duplicate derived keys are caught deterministically.
func DerivedAPIEnvKeys(apis []SeatProxyAPIMountSpec) []string {
	var keys []string
	for _, api := range apis {
		if k := strings.TrimSpace(api.MacroEnvVar); k != "" {
			keys = append(keys, k)
		} else if strings.TrimSpace(api.Mount) != "" {
			san := seatproxy.SanitizeEnvIdent(api.Provider)
			if san != "" {
				keys = append(keys, san+"_DUMMY_MACRO")
			}
		}
		if k := strings.TrimSpace(api.URLEnvVar); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

func sanitizeProviderEnvPrefix(provider string) string {
	return seatproxy.SanitizeEnvIdent(provider)
}

func validateV2EnvNamespace(c SeatConfig) error {
	owners := map[string]string{}
	claim := func(key, src string) error {
		if key == "" {
			return nil
		}
		if prev, exists := owners[key]; exists {
			return newSeatError(ErrCodeEnvVarCollision, ErrorKindUsage,
				fmt.Sprintf("environment variable %q claimed by both %s and %s", key, prev, src), nil)
		}
		owners[key] = src
		return nil
	}
	if c.Proxy != nil {
		for _, k := range DerivedAPIEnvKeys(c.Proxy.APIs) {
			if isReservedV2EnvKey(k) {
				return newSeatError(ErrCodeReservedEnvForbidden, ErrorKindUsage, fmt.Sprintf("derived API env var %q collides with reserved key", k), nil)
			}
			if err := claim(k, "proxy.apis"); err != nil {
				return err
			}
		}
	}
	for _, ep := range c.UnixSocketEndpoints {
		if ep.EnvVar != "" {
			if err := claim(ep.EnvVar, "unix_socket_endpoints."+ep.Name); err != nil {
				return err
			}
		}
	}
	if c.Tooling != nil {
		keys := make([]string, 0, len(c.Tooling.EnvAllowlist))
		for k := range c.Tooling.EnvAllowlist {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := claim(k, "tooling.env_allowlist"); err != nil {
				return err
			}
		}
	}
	return nil
}

// LookupUserByID resolves an OS account by numeric UID (injectable for tests).
type LookupUserByIDFunc func(uid int) UserAccount

func defaultLookupUserByID(uid int) UserAccount {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return UserAccount{Exists: false, UID: uid}
	}
	gid, _ := strconv.Atoi(u.Gid)
	return UserAccount{
		Exists:   true,
		Username: u.Username,
		UID:      uid,
		GID:      gid,
		HomeDir:  filepath.Clean(u.HomeDir),
	}
}

// ResolveOperatorIdentityForOperator resolves the invoking non-root operator identity
// from OS account records and validates consistency against optional proxy fields.
func ResolveOperatorIdentityForOperator(cfg SeatConfig, euid int, lookupByID LookupUserByIDFunc) (OperatorIdentity, error) {
	if euid == 0 {
		return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			"operator proxy commands must run as non-root operator (never via sudo/root)", nil)
	}
	if euid < MinSeatUID {
		return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("operator UID %d must be >= %d", euid, MinSeatUID), nil)
	}
	if lookupByID == nil {
		lookupByID = defaultLookupUserByID
	}
	acct := lookupByID(euid)
	if !acct.Exists || acct.Username == "" || acct.HomeDir == "" {
		return OperatorIdentity{}, newSeatError(ErrCodeOperatorIdentityReq, ErrorKindUsage,
			fmt.Sprintf("unable to resolve OS account for operator UID %d", euid), nil)
	}
	op := OperatorIdentity{
		Username:     acct.Username,
		UID:          acct.UID,
		GID:          acct.GID,
		HomeDir:      filepath.Clean(acct.HomeDir),
		LaunchDomain: fmt.Sprintf("gui/%d", acct.UID),
	}
	if cfg.Proxy != nil {
		if cfg.Proxy.OperatorUser != "" && cfg.Proxy.OperatorUser != op.Username {
			return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("proxy.operator_user %q disagrees with invoking OS user %q", cfg.Proxy.OperatorUser, op.Username), nil)
		}
		if cfg.Proxy.OperatorHome != "" && filepath.Clean(cfg.Proxy.OperatorHome) != op.HomeDir {
			return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("proxy.operator_home %q disagrees with OS home %q for %q", cfg.Proxy.OperatorHome, op.HomeDir, op.Username), nil)
		}
	}
	if op.Username == cfg.User {
		return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("operator user %q must not equal seat user", op.Username), nil)
	}
	return op, nil
}

// ResolveOperatorIdentityForRoot resolves one canonical non-root operator identity
// during root apply/remove/verify from SUDO_UID/SUDO_USER and proxy.operator_*.
func ResolveOperatorIdentityForRoot(cfg SeatConfig, sudoUIDEnv, sudoUserEnv string, lookupByName func(string) UserAccount, lookupByID LookupUserByIDFunc) (OperatorIdentity, error) {
	if lookupByName == nil {
		lookupByName = defaultLookupUser
	}
	if lookupByID == nil {
		lookupByID = defaultLookupUserByID
	}
	var resolved *UserAccount
	checkMatch := func(acct UserAccount, src string) error {
		if !acct.Exists || acct.UID < MinSeatUID || acct.Username == "" || acct.HomeDir == "" {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, fmt.Sprintf("%s did not resolve to a valid non-root OS user (UID >= %d)", src, MinSeatUID), nil)
		}
		acct.HomeDir = filepath.Clean(acct.HomeDir)
		if resolved == nil {
			cp := acct
			resolved = &cp
			return nil
		}
		if resolved.UID != acct.UID || resolved.Username != acct.Username || resolved.HomeDir != acct.HomeDir {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("conflicting operator identities: %s (%s uid=%d home=%s) disagrees with prior (%s uid=%d home=%s)",
					src, acct.Username, acct.UID, acct.HomeDir, resolved.Username, resolved.UID, resolved.HomeDir), nil)
		}
		return nil
	}
	if s := strings.TrimSpace(sudoUIDEnv); s != "" {
		uid, err := strconv.Atoi(s)
		if err != nil || uid < MinSeatUID {
			return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, fmt.Sprintf("invalid SUDO_UID %q", s), err)
		}
		if err := checkMatch(lookupByID(uid), "SUDO_UID"); err != nil {
			return OperatorIdentity{}, err
		}
	}
	if s := strings.TrimSpace(sudoUserEnv); s != "" {
		if err := checkMatch(lookupByName(s), "SUDO_USER"); err != nil {
			return OperatorIdentity{}, err
		}
	}
	if cfg.Proxy != nil && strings.TrimSpace(cfg.Proxy.OperatorUser) != "" {
		if err := checkMatch(lookupByName(strings.TrimSpace(cfg.Proxy.OperatorUser)), "proxy.operator_user"); err != nil {
			return OperatorIdentity{}, err
		}
	}
	if resolved == nil {
		return OperatorIdentity{}, newSeatError(ErrCodeOperatorIdentityReq, ErrorKindUsage,
			"unable to resolve non-root operator identity (run via sudo or set proxy.operator_user)", nil)
	}
	if cfg.Proxy != nil && strings.TrimSpace(cfg.Proxy.OperatorHome) != "" {
		want := filepath.Clean(strings.TrimSpace(cfg.Proxy.OperatorHome))
		if want != resolved.HomeDir {
			return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("proxy.operator_home %q disagrees with resolved OS home %q for %q", want, resolved.HomeDir, resolved.Username), nil)
		}
	}
	if resolved.Username == cfg.User {
		return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("operator user %q must not equal seat user", resolved.Username), nil)
	}
	return OperatorIdentity{
		Username:     resolved.Username,
		UID:          resolved.UID,
		GID:          resolved.GID,
		HomeDir:      resolved.HomeDir,
		LaunchDomain: fmt.Sprintf("gui/%d", resolved.UID),
	}, nil
}

// ReconcileOperatorIdentity verifies that all canonical operator identity fields
// match across apply, resume, verify, and retirement (R1:10).
func ReconcileOperatorIdentity(persisted, current OperatorIdentity) error {
	if persisted.Username != current.Username ||
		persisted.UID != current.UID ||
		persisted.GID != current.GID ||
		filepath.Clean(persisted.HomeDir) != filepath.Clean(current.HomeDir) ||
		persisted.LaunchDomain != current.LaunchDomain {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("operator identity drift: persisted %s (uid=%d gid=%d home=%s domain=%s) != current %s (uid=%d gid=%d home=%s domain=%s)",
				persisted.Username, persisted.UID, persisted.GID, persisted.HomeDir, persisted.LaunchDomain,
				current.Username, current.UID, current.GID, current.HomeDir, current.LaunchDomain), nil)
	}
	return nil
}

// ReconcilePersistedOperatorAgainstOS resolves the persisted operator identity
// against the live OS account database by both UID and username and verifies
// all five canonical fields agree (P0-03 / HW-SEAT2-002).
func ReconcilePersistedOperatorAgainstOS(persisted OperatorIdentity, lookupByName func(string) UserAccount, lookupByID LookupUserByIDFunc) (OperatorIdentity, error) {
	if persisted.UID < MinSeatUID || strings.TrimSpace(persisted.Username) == "" || strings.TrimSpace(persisted.HomeDir) == "" {
		return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("persisted operator identity is incomplete or non-operator (user=%q uid=%d)", persisted.Username, persisted.UID), nil)
	}
	if lookupByName == nil {
		lookupByName = defaultLookupUser
	}
	if lookupByID == nil {
		lookupByID = defaultLookupUserByID
	}
	byID := lookupByID(persisted.UID)
	if !byID.Exists || byID.UID < MinSeatUID || byID.Username == "" || byID.HomeDir == "" {
		return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("persisted operator uid %d did not resolve to a valid OS user", persisted.UID), nil)
	}
	byName := lookupByName(persisted.Username)
	if !byName.Exists || byName.UID != byID.UID || byName.GID != byID.GID || filepath.Clean(byName.HomeDir) != filepath.Clean(byID.HomeDir) {
		return OperatorIdentity{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("persisted operator %q (uid=%d) disagrees with live OS account lookup", persisted.Username, persisted.UID), nil)
	}
	cur := OperatorIdentity{
		Username:     byID.Username,
		UID:          byID.UID,
		GID:          byID.GID,
		HomeDir:      filepath.Clean(byID.HomeDir),
		LaunchDomain: fmt.Sprintf("gui/%d", byID.UID),
	}
	if err := ReconcileOperatorIdentity(persisted, cur); err != nil {
		return OperatorIdentity{}, err
	}
	return cur, nil
}

// ValidateOperatorAgainstConfig ensures every operator field declared on cfg.Proxy
// (including home-only proxy.operator_home) agrees with op, and op != cfg.User (P0-03).
func ValidateOperatorAgainstConfig(cfg SeatConfig, op OperatorIdentity) error {
	if cfg.Proxy != nil {
		if u := strings.TrimSpace(cfg.Proxy.OperatorUser); u != "" && u != op.Username {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("proxy.operator_user %q disagrees with resolved operator %q", u, op.Username), nil)
		}
		if h := strings.TrimSpace(cfg.Proxy.OperatorHome); h != "" && filepath.Clean(h) != filepath.Clean(op.HomeDir) {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("proxy.operator_home %q disagrees with resolved OS home %q for %q", h, op.HomeDir, op.Username), nil)
		}
	}
	if op.Username != "" && op.Username == cfg.User {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("operator user %q must not equal seat user", op.Username), nil)
	}
	return nil
}

// DefaultEffectiveDirs fills omitted directory overrides with canonical defaults.
// When RegistryDir is overridden without an explicit ClaimsDir, ClaimsDir defaults
// to <filepath.Dir(RegistryDir)>/claims across ALL consumers (Apply, Register, Up, ProxyApply).
func DefaultEffectiveDirs(dirs EffectiveDirs) EffectiveDirs {
	cleanOr := func(v, def string) string {
		if s := strings.TrimSpace(v); s != "" {
			return filepath.Clean(s)
		}
		return def
	}
	regDir := cleanOr(dirs.RegistryDir, DefaultRegistryDir)
	claimsDefault := DefaultClaimsDir
	if regDir != DefaultRegistryDir {
		claimsDefault = filepath.Join(filepath.Dir(regDir), "claims")
	}
	return EffectiveDirs{
		RegistryDir:  regDir,
		SandboxDir:   cleanOr(dirs.SandboxDir, DefaultSandboxDir),
		SharedBinDir: cleanOr(dirs.SharedBinDir, SharedBinDir),
		RunDir:       cleanOr(dirs.RunDir, DefaultRunDir),
		LockDir:      cleanOr(dirs.LockDir, DefaultLockDir),
		OpsDir:       cleanOr(dirs.OpsDir, DefaultOpsDir),
		ClaimsDir:    cleanOr(dirs.ClaimsDir, claimsDefault),
	}
}

// ValidateRootDestinationPath rejects any root destination inside operatorHome,
// containing symlinks on existing ancestors, or outside allowedRoots.
func ValidateRootDestinationPath(field, target, operatorHome string, allowedRoots []string) error {
	if err := ValidateSafeAbsCleanPath(field, target); err != nil {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, err.Error(), err)
	}
	if operatorHome != "" {
		opClean := filepath.Clean(operatorHome)
		if pathsOverlapCaseInsensitive(target, opClean) {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("root destination %s (%q) must never equal or reside inside operator_home %q", field, target, opClean), nil)
		}
	}
	if len(allowedRoots) > 0 {
		ok := false
		for _, root := range allowedRoots {
			r := filepath.Clean(root)
			if strings.EqualFold(target, r) || isUnderDirCaseInsensitive(target, r) {
				ok = true
				break
			}
		}
		if !ok {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("root destination %s (%q) is outside permitted roots %v", field, target, allowedRoots), nil)
		}
	}
	return checkNoSymlinkAncestors(target)
}

func isUnderDirCaseInsensitive(path, parent string) bool {
	pLow := strings.ToLower(filepath.Clean(path))
	parLow := strings.ToLower(filepath.Clean(parent))
	if parLow == "/" {
		return strings.HasPrefix(pLow, "/") && len(pLow) > 1
	}
	return strings.HasPrefix(pLow, parLow+"/")
}

func checkNoSymlinkAncestors(target string) error {
	clean := filepath.Clean(target)
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := "/"
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, fmt.Sprintf("stat %s: %v", cur, err), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// On Darwin, /var -> private/var, /tmp -> private/tmp, /etc -> private/etc at root component 0.
			if runtime.GOOS == "darwin" && i == 0 && (strings.EqualFold(part, "tmp") || strings.EqualFold(part, "var") || strings.EqualFold(part, "etc")) {
				continue
			}
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, fmt.Sprintf("refusing symlink component %q in destination %q", cur, target), nil)
		}
	}
	return nil
}

// resolveSeatPolicy builds the single authoritative version-aware policy for cfg.
func resolveSeatPolicy(cfg SeatConfig, dirs EffectiveDirs, opID *OperatorIdentity) (ResolvedSeatPolicy, error) {
	if cfg.AllowLocalTCPListen {
		if err := validateLocalTCPListenHarnesses(cfg.Harnesses); err != nil {
			return ResolvedSeatPolicy{}, err
		}
	}
	cfg = cfg.WithDefaults()
	explicitBinOverride := strings.TrimSpace(dirs.SharedBinDir)
	dirs = DefaultEffectiveDirs(dirs)
	rp, err := ValidateResourcePolicy(cfg.ResourcePolicy)
	if err != nil {
		return ResolvedSeatPolicy{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, err.Error(), err)
	}
	if !cfg.IsV2() {
		// Preserve v1 manifest's own runtime.shared_bin_dir unless caller passed an explicit override.
		rt := resolveRuntimeDefaults(cfg, explicitBinOverride)
		cfg.Runtime = &rt
		rawDirs := collectV1UnixSocketDirs(cfg, rt)
		canonDirs := make([]string, 0, len(rawDirs))
		seen := map[string]bool{}
		for _, d := range rawDirs {
			c, cerr := seatfirewall.ValidateUnixSocketDir(d)
			if cerr != nil {
				return ResolvedSeatPolicy{}, cerr
			}
			low := strings.ToLower(c)
			if !seen[low] {
				seen[low] = true
				canonDirs = append(canonDirs, c)
			}
		}
		sort.Strings(canonDirs)
		runnerSock := filepath.Join(rt.SanctuaryHome, "sessions", rt.Execution, "runner.sock")
		return ResolvedSeatPolicy{
			Config:                cfg,
			Runtime:               rt,
			ResourcePolicy:        rp,
			Dirs:                  dirs,
			EffectiveProxyPort:    rt.ProxyPort,
			ReservedProxyDir:      canonicalizeDarwinPrefix(filepath.Dir(rt.ProxyReadyFile)),
			SeatUnixSocketDirs:    canonDirs,
			ResolvedSanctuaryHome: rt.SanctuaryHome,
			ResolvedHostSocket:    rt.Socket,
			ResolvedRunnerSocket:  runnerSock,
			ResolvedPlanFile:      rt.PlanFile,
		}, nil
	}

	// seat-config/v2 deterministic defaults (distinct proxy/sanctuary dirs, .sanctuary home).
	var rt SeatRuntimeConfig
	if cfg.Runtime != nil {
		rt = *cfg.Runtime
	}
	if cfg.Proxy == nil {
		return ResolvedSeatPolicy{}, newSeatError(ErrCodeProxyRequiredV2, ErrorKindUsage, "seat-config/v2 requires proxy block", nil)
	}
	if rt.ProxyPort != 0 && rt.ProxyPort != cfg.Proxy.ListenPort {
		return ResolvedSeatPolicy{}, newSeatError(ErrCodeProxyPortMismatch, ErrorKindUsage,
			fmt.Sprintf("runtime.proxy_port (%d) disagrees with proxy.listen_port (%d)", rt.ProxyPort, cfg.Proxy.ListenPort), nil)
	}
	rt.ProxyPort = cfg.Proxy.ListenPort
	rt.SanctuaryHome = fallback(rt.SanctuaryHome, filepath.Join(cfg.Home, ".sanctuary"))
	rt.Execution = fallback(rt.Execution, cfg.Seat)
	rt.Workspace = fallback(rt.Workspace, filepath.Join(cfg.Home, "workspace"))
	rt.ProxyReadyFile = fallback(rt.ProxyReadyFile, filepath.Join(dirs.RunDir, cfg.Seat, "proxy", "proxy-ready.json"))
	rt.Socket = fallback(rt.Socket, filepath.Join(dirs.RunDir, cfg.Seat, "sanctuary", "host.sock"))
	rt.SocketGroup = fallback(rt.SocketGroup, fallback(cfg.Group, DefaultIPCGroup))
	rt.SocketMode = fallback(rt.SocketMode, "0660")
	// Single authoritative SharedBinDir from EffectiveDirs on v2 (R1:11).
	if rt.SharedBinDir != "" && filepath.Clean(rt.SharedBinDir) != dirs.SharedBinDir && explicitBinOverride != "" {
		rt.SharedBinDir = dirs.SharedBinDir
	} else {
		rt.SharedBinDir = fallback(rt.SharedBinDir, dirs.SharedBinDir)
	}
	if rt.SharedBinDir != dirs.SharedBinDir && explicitBinOverride == "" && dirs.SharedBinDir != SharedBinDir {
		rt.SharedBinDir = dirs.SharedBinDir
	}
	defaultPlan := filepath.Join(rt.SanctuaryHome, "sessions", rt.Execution, "plan.json")
	if rt.PlanFile != "" && filepath.Clean(rt.PlanFile) != defaultPlan {
		return ResolvedSeatPolicy{}, newSeatError(ErrCodeConflictingPlanConfig, ErrorKindUsage,
			fmt.Sprintf("runtime.plan_file %q conflicts with canonical v2 plan path %q", rt.PlanFile, defaultPlan), nil)
	}
	rt.PlanFile = defaultPlan
	rt.Adapter = fallback(rt.Adapter, "json-fixture")
	rt.Mode = fallback(rt.Mode, "headless")
	cfg.Runtime = &rt

	proxyDir := canonicalizeDarwinPrefix(filepath.Dir(rt.ProxyReadyFile))
	socketDir := canonicalizeDarwinPrefix(filepath.Dir(rt.Socket))
	if pathsOverlapCaseInsensitive(proxyDir, socketDir) {
		return ResolvedSeatPolicy{}, newSeatError(ErrCodeRuntimeDirCollision, ErrorKindUsage,
			fmt.Sprintf("proxy_ready_file dir %q must not equal or overlap socket dir %q in seat-config/v2", proxyDir, socketDir), nil)
	}
	dedicatedSancDir := canonicalizeDarwinPrefix(filepath.Join(dirs.RunDir, cfg.Seat, "sanctuary"))
	if pathsOverlapCaseInsensitive(canonicalizeDarwinPrefix(filepath.Clean(cfg.Home)), dedicatedSancDir) {
		return ResolvedSeatPolicy{}, newSeatError(ErrCodeRuntimeDirCollision, ErrorKindUsage,
			fmt.Sprintf("seat home %q must not equal or overlap dedicated sanctuary dir %q in seat-config/v2", cfg.Home, dedicatedSancDir), nil)
	}

	// Build strictly disjoint v2 SeatUnixSocketDirs (ZERO legacy voxloom or proxyDir!).
	rawSeatDirs := []string{cfg.Home, filepath.Dir(rt.Socket)}
	rawSeatDirs = append(rawSeatDirs, rt.UnixSocketDirs...)
	seatDirs := make([]string, 0, len(rawSeatDirs))
	seenDir := map[string]bool{}
	for _, d := range rawSeatDirs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		c, cerr := seatfirewall.ValidateUnixSocketDir(d)
		if cerr != nil {
			return ResolvedSeatPolicy{}, newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage, cerr.Error(), cerr)
		}
		if pathsOverlapCaseInsensitive(c, proxyDir) {
			return ResolvedSeatPolicy{}, newSeatError(ErrCodeRuntimeDirCollision, ErrorKindUsage,
				fmt.Sprintf("unix_socket_dir %q overlaps reserved proxy dir %q", c, proxyDir), nil)
		}
		low := strings.ToLower(c)
		if !seenDir[low] {
			seenDir[low] = true
			seatDirs = append(seatDirs, c)
		}
	}
	sort.Strings(seatDirs)

	// Build client-only ExternalUnixEndpoints (+ optional v2 sign.sock inside operator-writable proxyDir!).
	var signSock string
	endpoints := make([]string, 0, len(cfg.UnixSocketEndpoints)+1)
	seenEP := map[string]bool{}
	addEndpoint := func(field, p string) error {
		if err := ValidateUnixSocketPathLength(field, p); err != nil {
			return err
		}
		c, cerr := seatfirewall.ValidateUnixSocketEndpoint(p)
		if cerr != nil {
			return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage, fmt.Sprintf("%s: %v", field, cerr), cerr)
		}
		parent := filepath.Dir(c)
		for _, sd := range seatDirs {
			if pathsOverlapCaseInsensitive(c, sd) || pathsOverlapCaseInsensitive(parent, sd) {
				return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
					fmt.Sprintf("unix_socket_endpoint %q (parent %q) overlaps seat unix_socket_dir %q", c, parent, sd), nil)
			}
		}
		low := strings.ToLower(c)
		if !seenEP[low] {
			seenEP[low] = true
			endpoints = append(endpoints, c)
		}
		return nil
	}
	for i, ep := range cfg.UnixSocketEndpoints {
		if err := addEndpoint(fmt.Sprintf("unix_socket_endpoints[%d].path", i), ep.Path); err != nil {
			return ResolvedSeatPolicy{}, err
		}
		epCanon := canonicalizeDarwinPrefix(filepath.Clean(ep.Path))
		if pathsOverlapCaseInsensitive(epCanon, proxyDir) || pathsOverlapCaseInsensitive(filepath.Dir(epCanon), proxyDir) {
			return ResolvedSeatPolicy{}, newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
				fmt.Sprintf("external unix_socket_endpoint %q overlaps reserved proxy dir %q", epCanon, proxyDir), nil)
		}
	}
	if cfg.ZeroSecret != nil {
		signSock = strings.TrimSpace(cfg.ZeroSecret.SignSocket)
		if signSock == "" {
			signSock = filepath.Join(filepath.Dir(rt.ProxyReadyFile), "sign.sock")
		}
		if err := addEndpoint("zero_secret.sign_socket", signSock); err != nil {
			return ResolvedSeatPolicy{}, err
		}
	}
	sort.Strings(endpoints)

	// Complete HS-IPC-005 sun_path <= 100B validation across ALL derived & implicit sockets.
	runnerSock := filepath.Join(rt.SanctuaryHome, "sessions", rt.Execution, "runner.sock")
	if err := ValidateUnixSocketPathLength("runtime.socket", rt.Socket); err != nil {
		return ResolvedSeatPolicy{}, err
	}
	if err := ValidateUnixSocketPathLength("runner.sock", runnerSock); err != nil {
		return ResolvedSeatPolicy{}, err
	}
	var vaultSockets []string
	opHome := cfg.Proxy.OperatorHome
	if opID != nil && opID.HomeDir != "" {
		opHome = opID.HomeDir
	}
	for i, api := range cfg.Proxy.APIs {
		if strings.TrimSpace(api.VaultRef) == "" {
			continue
		}
		vs := strings.TrimSpace(api.VaultSocket)
		if vs == "" && opHome != "" {
			vs = filepath.Join(opHome, ".vaultward-pq", "broker.sock")
		}
		if vs != "" {
			if err := ValidateUnixSocketPathLength(fmt.Sprintf("proxy.apis[%d].vault_socket", i), vs); err != nil {
				return ResolvedSeatPolicy{}, err
			}
			vaultSockets = append(vaultSockets, filepath.Clean(vs))
		}
	}

	return ResolvedSeatPolicy{
		Config:                cfg,
		Runtime:               rt,
		ResourcePolicy:        rp,
		Dirs:                  dirs,
		EffectiveProxyPort:    rt.ProxyPort,
		ReservedProxyDir:      proxyDir,
		SeatUnixSocketDirs:    seatDirs,
		ExternalUnixEndpoints: endpoints,
		ResolvedSanctuaryHome: rt.SanctuaryHome,
		ResolvedHostSocket:    rt.Socket,
		ResolvedRunnerSocket:  runnerSock,
		ResolvedSignSocket:    signSock,
		ResolvedPlanFile:      rt.PlanFile,
		VaultSockets:          vaultSockets,
	}, nil
}

// ValidateSerializedManifestSize checks the exact formatted registry JSON bytes
// during pure preflight before any staging, locking, or account creation (R1:32).
func ValidateSerializedManifestSize(cfg SeatConfig) ([]byte, error) {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if len(raw) > MaxRegistryManifestBytes {
		return nil, newSeatError(ErrCodeManifestTooLarge, ErrorKindUsage,
			fmt.Sprintf("serialized seat manifest is %d bytes (max %d bytes)", len(raw), MaxRegistryManifestBytes), nil)
	}
	return raw, nil
}

// BuildDesiredProxyPolicy compiles the deterministic credential-free curator-proxy-policy/v1
// JSON bytes and SHA-256 digest from cfg.Proxy.APIs. When cfg.Proxy.APIs is empty, returns nil bytes and "".
func BuildDesiredProxyPolicy(cfg SeatConfig, opHome string) (*seatproxy.PolicyConfig, []byte, string, error) {
	if !cfg.IsV2() || cfg.Proxy == nil || len(cfg.Proxy.APIs) == 0 {
		return nil, nil, "", nil
	}
	apis := make([]seatproxy.APIPolicySpec, 0, len(cfg.Proxy.APIs))
	for _, a := range cfg.Proxy.APIs {
		vs := strings.TrimSpace(a.VaultSocket)
		if strings.TrimSpace(a.VaultRef) != "" && vs == "" && opHome != "" {
			// Pass explicit resolved vault_socket so ambient env cannot drift (R1:20).
			vs = filepath.Join(filepath.Clean(opHome), ".vaultward-pq", "broker.sock")
		}
		apis = append(apis, seatproxy.APIPolicySpec{
			Provider:     a.Provider,
			Host:         a.Host,
			Mount:        a.Mount,
			Upstream:     a.Upstream,
			MacroEnvVar:  a.MacroEnvVar,
			URLEnvVar:    a.URLEnvVar,
			MatchPaths:   append([]string(nil), a.MatchPaths...),
			MatchMethods: append([]string(nil), a.MatchMethods...),
			DenyMethods:  append([]string(nil), a.DenyMethods...),
			Header:       a.Header,
			Macro:        a.Macro,
			TokenFile:    a.TokenFile,
			VaultRef:     a.VaultRef,
			VaultSocket:  vs,
		})
	}
	sort.Slice(apis, func(i, j int) bool { return apis[i].Provider < apis[j].Provider })
	pc := &seatproxy.PolicyConfig{
		Version: seatproxy.PolicyConfigSchemaVersion,
		SeatID:  cfg.Seat,
		APIs:    apis,
	}
	if err := pc.Validate(); err != nil {
		return nil, nil, "", newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "desired proxy policy invalid", err)
	}
	raw, err := json.MarshalIndent(pc, "", "  ")
	if err != nil {
		return nil, nil, "", err
	}
	raw = append(raw, '\n')
	return pc, raw, seatproxy.BytesSHA256(raw), nil
}

// BuildDesiredLegacyProxyPolicySHA256 independently serializes the validated
// desired proxy policy using the legacy haligward-proxy-policy/v1 schema tag so
// transitional convergence checks accept running legacy proxies without weakening
// API/header/digest enforcement (P1-11).
func BuildDesiredLegacyProxyPolicySHA256(cfg SeatConfig, opHome string) (string, error) {
	pc, _, _, err := BuildDesiredProxyPolicy(cfg, opHome)
	if err != nil || pc == nil {
		return "", err
	}
	legacyPC := *pc
	legacyPC.Version = seatproxy.LegacyPolicyConfigSchemaVersion
	if err := legacyPC.Validate(); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(&legacyPC, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	return seatproxy.BytesSHA256(raw), nil
}

// SeatEnvBinding records one key/value/source tuple before map construction.
type SeatEnvBinding struct {
	Key    string
	Value  string
	Source string
}

// rebaseProxyArtifactPath rewrites any path inside <proxyDir>/env or <proxyDir>
// into seatProxyDir while preserving nested relative subpaths (e.g. codex or codex/auth.json).
func rebaseProxyArtifactPath(val, reservedProxyDir, seatProxyDir string) string {
	if val == "" || !filepath.IsAbs(val) || reservedProxyDir == "" {
		return val
	}
	canonVal := canonicalizeDarwinPrefix(filepath.Clean(val))
	canonProxy := canonicalizeDarwinPrefix(filepath.Clean(reservedProxyDir))
	canonEnv := filepath.Join(canonProxy, "env")
	if strings.EqualFold(canonVal, canonEnv) {
		return filepath.Clean(seatProxyDir)
	}
	if isUnderDirCaseInsensitive(canonVal, canonEnv) {
		if rel, err := filepath.Rel(canonEnv, canonVal); err == nil && filepath.IsLocal(rel) {
			return filepath.Join(filepath.Clean(seatProxyDir), rel)
		}
	}
	if isUnderDirCaseInsensitive(canonVal, canonProxy) {
		if rel, err := filepath.Rel(canonProxy, canonVal); err == nil && filepath.IsLocal(rel) {
			return filepath.Join(filepath.Clean(seatProxyDir), rel)
		}
	}
	return val
}

// ResolveSeatEnvV2 builds the single authoritative non-secret environment map for
// a v2 seat, rebasing proxy CA and dummy artifact paths to seatProxyDir (<home>/.curator-proxy).
// Validates the complete derived slice BEFORE map collapse so collisions fail closed (R1:27).
func ResolveSeatEnvV2(pol ResolvedSeatPolicy, seatProxyDir string, readyCapEnv map[string]string, readyProfileEnv map[string]map[string]string) (map[string]string, error) {
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", pol.EffectiveProxyPort)
	caPath := filepath.Join(filepath.Clean(seatProxyDir), "ca-bundle.pem")
	sharedReserved := map[string]string{
		"HTTP_PROXY":                       proxyURL,
		"HTTPS_PROXY":                      proxyURL,
		"ALL_PROXY":                        proxyURL,
		"NO_PROXY":                         "localhost,127.0.0.1,::1",
		"http_proxy":                       proxyURL,
		"https_proxy":                      proxyURL,
		"all_proxy":                        proxyURL,
		"no_proxy":                         "localhost,127.0.0.1,::1",
		"SSL_CERT_FILE":                    caPath,
		"NODE_EXTRA_CA_CERTS":              caPath,
		"REQUESTS_CA_BUNDLE":               caPath,
		"CURL_CA_BUNDLE":                   caPath,
		"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": caPath,
		"GIT_SSL_CAINFO":                   caPath,
	}

	var tuples []SeatEnvBinding
	reservedKeys := make([]string, 0, len(sharedReserved))
	for k := range sharedReserved {
		reservedKeys = append(reservedKeys, k)
	}
	sort.Strings(reservedKeys)
	for _, k := range reservedKeys {
		tuples = append(tuples, SeatEnvBinding{Key: k, Value: sharedReserved[k], Source: "proxy.reserved"})
	}
	if pol.ResolvedSignSocket != "" {
		tuples = append(tuples, SeatEnvBinding{Key: "SSH_AUTH_SOCK", Value: pol.ResolvedSignSocket, Source: "zero_secret.sign_socket"})
	}

	// Harness profile env (rebase any proxy-env-dir paths preserving nested relative
	// structure into seatProxyDir; defer canonical ownership of shared proxy/CA keys
	// to proxy.reserved and identical capability exports to proxy.capability).
	profNames := make([]string, 0, len(readyProfileEnv))
	for p := range readyProfileEnv {
		profNames = append(profNames, p)
	}
	sort.Strings(profNames)
	for _, p := range profNames {
		pMap := readyProfileEnv[p]
		pKeys := make([]string, 0, len(pMap))
		for k := range pMap {
			pKeys = append(pKeys, k)
		}
		sort.Strings(pKeys)
		for _, k := range pKeys {
			if !validEnvKeyRe.MatchString(k) || isShellInjectionEnvKey(k) {
				return nil, newSeatError(ErrCodeReservedEnvForbidden, ErrorKindUsage,
					fmt.Sprintf("proxy.profile.%s exports forbidden environment key %q", p, k), nil)
			}
			if _, owned := sharedReserved[k]; owned {
				continue
			}
			v := rebaseProxyArtifactPath(pMap[k], pol.ReservedProxyDir, seatProxyDir)
			if capVal, capOwned := readyCapEnv[k]; capOwned {
				if v == capVal {
					continue
				}
				return nil, newSeatError(ErrCodeEnvVarCollision, ErrorKindUsage,
					fmt.Sprintf("environment variable %q value in proxy.profile.%s disagrees with proxy.capability", k, p), nil)
			}
			tuples = append(tuples, SeatEnvBinding{Key: k, Value: v, Source: "proxy.profile." + p})
		}
	}

	// Capability env from converged proxy receipt.
	capKeys := make([]string, 0, len(readyCapEnv))
	for k := range readyCapEnv {
		capKeys = append(capKeys, k)
	}
	sort.Strings(capKeys)
	for _, k := range capKeys {
		if !validEnvKeyRe.MatchString(k) || isShellInjectionEnvKey(k) {
			return nil, newSeatError(ErrCodeReservedEnvForbidden, ErrorKindUsage,
				fmt.Sprintf("proxy.capability exports forbidden environment key %q", k), nil)
		}
		tuples = append(tuples, SeatEnvBinding{Key: k, Value: readyCapEnv[k], Source: "proxy.capability"})
	}

	// External Unix socket endpoints.
	for _, ep := range pol.Config.UnixSocketEndpoints {
		if ep.EnvVar != "" {
			tuples = append(tuples, SeatEnvBinding{Key: ep.EnvVar, Value: canonicalizeDarwinPrefix(filepath.Clean(ep.Path)), Source: "unix_socket_endpoints." + ep.Name})
		}
	}

	// User env_allowlist.
	if pol.Config.Tooling != nil {
		ekeys := make([]string, 0, len(pol.Config.Tooling.EnvAllowlist))
		for k := range pol.Config.Tooling.EnvAllowlist {
			ekeys = append(ekeys, k)
		}
		sort.Strings(ekeys)
		for _, k := range ekeys {
			tuples = append(tuples, SeatEnvBinding{Key: k, Value: pol.Config.Tooling.EnvAllowlist[k], Source: "tooling.env_allowlist"})
		}
	}

	out := make(map[string]string, len(tuples))
	owner := make(map[string]string, len(tuples))
	for _, t := range tuples {
		if prevSrc, exists := owner[t.Key]; exists {
			if out[t.Key] == t.Value && strings.HasPrefix(prevSrc, "proxy.profile.") && strings.HasPrefix(t.Source, "proxy.profile.") {
				continue
			}
			return nil, newSeatError(ErrCodeEnvVarCollision, ErrorKindUsage,
				fmt.Sprintf("environment variable %q collision between %s and %s", t.Key, prevSrc, t.Source), nil)
		}
		if hasUnsafeControlOrBiDi(t.Value) {
			return nil, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage,
				fmt.Sprintf("environment variable %q value contains unsafe control/BiDi chars", t.Key), nil)
		}
		out[t.Key] = t.Value
		owner[t.Key] = t.Source
	}
	return out, nil
}

// ResolveSeatSanctuaryRuntime returns the authoritative SanctuaryHome, Execution,
// and HostSocket for cfg using the single version-aware resolveSeatPolicy.
func ResolveSeatSanctuaryRuntime(cfg SeatConfig, dirs EffectiveDirs) (sanctuaryHome, execution, socket string, err error) {
	pol, err := resolveSeatPolicy(cfg, dirs, nil)
	if err != nil {
		return "", "", "", err
	}
	return pol.ResolvedSanctuaryHome, pol.Runtime.Execution, pol.ResolvedHostSocket, nil
}
