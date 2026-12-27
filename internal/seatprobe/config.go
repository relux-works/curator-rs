package seatprobe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"golang.org/x/sys/unix"
)

const (
	SeatConfigSchemaVersion   = "seat-config/v1"
	SeatConfigSchemaVersionV2 = "seat-config/v2"
	SeatMarkerSchemaVersion   = "seat-marker/v1"
	SeatMarkerFilename        = ".curator-seat.json"
	LegacySeatMarkerFilename  = ".haligward-seat.json"
	DefaultSeatsRoot          = "/opt/curator/seats"
	DefaultRunDir             = "/opt/curator/run"
	DefaultVoxloomDir         = "/opt/curator/voxloom"
	DefaultRegistryDir        = "/opt/curator/etc/seats"
	DefaultSandboxDir         = seatfirewall.DefaultSandboxProfileDir
	DefaultLockDir            = "/opt/curator/etc/.sandbox-locks"
	DefaultOpsDir             = "/opt/curator/etc/.ops"
	DefaultClaimsDir          = "/opt/curator/etc/claims"
	DefaultPFTokenDir         = "/var/db/curator-seat-pf"
	LegacyPFTokenDir          = "/var/db/haligward-seat-pf"
	DefaultUserPrefix         = "hw-"
	MinSeatUID                = 500
	MaxUnixSocketPathBytes    = 100
	MaxRegistryManifestBytes  = 65536
)

// ErrSeatUserNotFound reports that the target seat OS account does not exist yet.
var ErrSeatUserNotFound = errors.New("seat_user_not_found")

func seatUserNotFoundError(seatUser, configHint string) error {
	hint := fmt.Sprintf("sudo curator-seat create --user %s --apply", seatUser)
	if strings.TrimSpace(configHint) != "" {
		hint = fmt.Sprintf("sudo curator-seat create --config %s --apply", strings.TrimSpace(configHint))
	}
	return fmt.Errorf("%w: seat user %q does not exist; run: %s", ErrSeatUserNotFound, seatUser, hint)
}

var (
	// Strict unprivileged seat username: 2-32 lowercase chars starting with [a-z].
	validSeatUserRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	// Strict logical seat name matching seatfirewall's PF direct-child bound (2-29 chars).
	validSeatNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,28}$`)
	// Strict identifier for execution, supervisor, vendor, model, reasoning, axiloom host.
	validRuntimeTokenRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)

	reservedSeatUsers = map[string]bool{
		"root":     true,
		"daemon":   true,
		"nobody":   true,
		"wheel":    true,
		"admin":    true,
		"staff":    true,
		"www":      true,
		"guest":    true,
		"shared":   true,
		"sys":      true,
		"bin":      true,
		"operator": true,
	}

	unsafeHomePaths = map[string]bool{
		"/":                      true,
		"/users":                 true,
		"/users/shared":          true,
		"/system":                true,
		"/library":               true,
		"/applications":          true,
		"/opt":                   true,
		"/opt/curator":           true,
		"/opt/curator/seats":     true,
		"/opt/curator/bin":       true,
		"/opt/curator/run":       true,
		"/opt/curator/etc":       true,
		"/opt/curator/voxloom":   true,
		"/opt/haligward":         true,
		"/opt/haligward/seats":   true,
		"/opt/haligward/bin":     true,
		"/opt/haligward/run":     true,
		"/opt/haligward/etc":     true,
		"/opt/haligward/voxloom": true,
		"/etc":                   true,
		"/var":                   true,
		"/tmp":                   true,
		"/private":               true,
		"/private/tmp":           true,
		"/private/var":           true,
		"/private/etc":           true,
		"/usr":                   true,
		"/bin":                   true,
		"/sbin":                  true,
	}

	unsafeHomeSubtreePrefixes = []string{
		"/opt/curator/bin/",
		"/opt/curator/run/",
		"/opt/curator/etc/",
		"/opt/curator/voxloom/",
		"/opt/haligward/bin/",
		"/opt/haligward/run/",
		"/opt/haligward/etc/",
		"/opt/haligward/voxloom/",
	}
)

// Access levels for git-host SeatPlugins.
const (
	PluginAccessReadOnly  = "read_only"
	PluginAccessReadWrite = "read_write"
)

var (
	validHostRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}[a-zA-Z0-9]$`)
	validRepoRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+(/[a-zA-Z0-9._-]+)+$`)
)

// GitHostPluginConfig configures a scoped Deploy Key git-host plugin (github or gitlab).
type GitHostPluginConfig struct {
	Host     string   `json:"host,omitempty"`
	Repos    []string `json:"repos"`
	Access   string   `json:"access,omitempty"`
	CloneDir string   `json:"clone_dir,omitempty"`
	Clone    bool     `json:"clone,omitempty"`
}

// SeatPluginsConfig declares optional pluggable seat integrations.
type SeatPluginsConfig struct {
	GitHub *GitHostPluginConfig `json:"github,omitempty"`
	GitLab *GitHostPluginConfig `json:"gitlab,omitempty"`
}

// SeatZeroSecretConfig declares zero-secret proxy and host-side sign.sock
// settings stored in seat.json (contains ONLY non-secret endpoints/pubkeys).
type SeatZeroSecretConfig struct {
	ProxyURL      string `json:"proxy_url,omitempty"`
	CABundlePath  string `json:"ca_bundle_path,omitempty"`
	SignSocket    string `json:"sign_socket,omitempty"`
	SigningPubKey string `json:"signing_pub_key,omitempty"`
	GitUserName   string `json:"git_user_name,omitempty"`
	GitUserEmail  string `json:"git_user_email,omitempty"`
}

// SeatRuntimeConfig declares optional non-secret host bring-up parameters for
// `curator-seat up`, `down`, and `status`. All fields are strictly
// non-secret identifiers, endpoints, and absolute paths.
type SeatRuntimeConfig struct {
	Execution      string   `json:"execution,omitempty"`
	Workspace      string   `json:"workspace,omitempty"`
	ProxyPort      uint16   `json:"proxy_port,omitempty"`
	ProxyReadyFile string   `json:"proxy_ready_file,omitempty"`
	Socket         string   `json:"socket,omitempty"`
	SocketGroup    string   `json:"socket_group,omitempty"`
	SocketMode     string   `json:"socket_mode,omitempty"`
	SharedBinDir   string   `json:"shared_bin_dir,omitempty"`
	SanctuaryHome  string   `json:"sanctuary_home,omitempty"`
	PlanFile       string   `json:"plan_file,omitempty"`
	Adapter        string   `json:"adapter,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	Vendor         string   `json:"vendor,omitempty"`
	Model          string   `json:"model,omitempty"`
	Reasoning      string   `json:"reasoning,omitempty"`
	Supervisor     string   `json:"supervisor,omitempty"`
	AxiloomHome    string   `json:"axiloom_home,omitempty"`
	AxiloomHost    string   `json:"axiloom_host,omitempty"`
	UnixSocketDirs []string `json:"unix_socket_dirs,omitempty"`
	Command        []string `json:"command,omitempty"`
}

// SeatConfig is the declarative seat definition stored in seat.json and
// registered manifests under /opt/curator/etc/seats/<seat>.json.
type SeatConfig struct {
	Version             string                   `json:"version"`
	Seat                string                   `json:"seat,omitempty"`
	User                string                   `json:"user"`
	FullName            string                   `json:"full_name,omitempty"`
	Home                string                   `json:"home"`
	Group               string                   `json:"group,omitempty"`
	Hidden              bool                     `json:"hidden"`
	Harnesses           []string                 `json:"harnesses,omitempty"`
	AllowLocalTCPListen bool                     `json:"allow_local_tcp_listen,omitempty"`
	Plugins             *SeatPluginsConfig       `json:"plugins,omitempty"`
	ZeroSecret          *SeatZeroSecretConfig    `json:"zero_secret,omitempty"`
	Runtime             *SeatRuntimeConfig       `json:"runtime,omitempty"`
	ResourcePolicy      *SeatResourcePolicy      `json:"resource_policy,omitempty"`
	Proxy               *SeatProxyConfig         `json:"proxy,omitempty"`
	UnixSocketEndpoints []UnixSocketEndpointSpec `json:"unix_socket_endpoints,omitempty"`
	Tooling             *SeatToolingConfig       `json:"tooling,omitempty"`
}

// SeatMarker is written into <home>/.curator-seat.json by provision --apply
// and verified before destroy --apply is ever allowed to delete a seat user.
type SeatMarker struct {
	Version   string `json:"version"`
	User      string `json:"user"`
	Home      string `json:"home"`
	Group     string `json:"group,omitempty"`
	CreatedAt string `json:"created_at"`
	CreatedBy string `json:"created_by,omitempty"`
}

// UserAccount holds resolved OS account metadata (injectable for tests).
type UserAccount struct {
	Exists   bool
	Username string
	UID      int
	GID      int
	HomeDir  string
}

// SafetyContext supplies operator/OS identity inputs for strict safety guards.
type SafetyContext struct {
	CurrentUser  string
	SudoUser     string
	OperatorHome string
	LookupUser   func(name string) UserAccount
}

func defaultSafetyContext() SafetyContext {
	var curUser, opHome string
	if u, err := user.Current(); err == nil {
		curUser = u.Username
		opHome = u.HomeDir
	}
	sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER"))
	if sudoUser != "" {
		if su, err := user.Lookup(sudoUser); err == nil && su.HomeDir != "" {
			opHome = su.HomeDir
		}
	}
	return SafetyContext{
		CurrentUser:  curUser,
		SudoUser:     sudoUser,
		OperatorHome: opHome,
		LookupUser:   defaultLookupUser,
	}
}

func defaultLookupUser(name string) UserAccount {
	u, err := user.Lookup(name)
	if err != nil {
		return UserAccount{Exists: false, Username: name}
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return UserAccount{
		Exists:   true,
		Username: u.Username,
		UID:      uid,
		GID:      gid,
		HomeDir:  u.HomeDir,
	}
}

// DefaultHarnessNames returns the registered Step-0 probe harness short names.
func DefaultHarnessNames() []string {
	targets := harnessregistry.DefaultSeatProbeTargets()
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, t.Name)
	}
	return out
}

// NormalizeSeatIdentity resolves logical seat name, OS username (defaulting to
// hw-<seat> when --seat is given), and dedicated agent home directory
// (defaulting to <seatsRoot>/<seat>, i.e. /opt/curator/seats/<seat>, while
// preserving explicit legacy --home paths such as /Users/<user>).
func NormalizeSeatIdentity(seatName, userName, home, seatsRoot string) (string, string, string) {
	seat := strings.TrimSpace(seatName)
	user := strings.TrimSpace(userName)
	h := strings.TrimSpace(home)
	root := strings.TrimSpace(seatsRoot)
	if root == "" {
		root = DefaultSeatsRoot
	}
	root = filepath.Clean(root)

	if seat != "" {
		if user == "" {
			if strings.HasPrefix(seat, DefaultUserPrefix) {
				user = seat
				seat = strings.TrimPrefix(seat, DefaultUserPrefix)
			} else {
				user = DefaultUserPrefix + seat
			}
		}
		if h == "" && seat != "" {
			h = filepath.Join(root, seat)
		}
	} else if user != "" {
		derived := strings.TrimPrefix(user, DefaultUserPrefix)
		if derived == "" {
			derived = user
		}
		seat = derived
		if h == "" {
			h = filepath.Join(root, derived)
		}
	}
	if h != "" {
		h = filepath.Clean(h)
	}
	return seat, user, h
}

// NewStarterSeatConfig builds a validated starter SeatConfig for `init`.
func NewStarterSeatConfig(seatUser, home, group, fullName string, hidden bool, harnesses []string) (SeatConfig, error) {
	return NewStarterSeatConfigWithSeat("", seatUser, home, "", group, fullName, hidden, harnesses)
}

// NewStarterSeatConfigWithSeat builds a validated starter SeatConfig from a
// logical --seat name (defaulting OS user to hw-<seat> and home to
// <seatsRoot>/<seat>) and/or explicit --user/--home overrides.
func NewStarterSeatConfigWithSeat(seatName, seatUser, home, seatsRoot, group, fullName string, hidden bool, harnesses []string) (SeatConfig, error) {
	normSeat, normUser, normHome := NormalizeSeatIdentity(seatName, seatUser, home, seatsRoot)
	cfg := SeatConfig{
		Version:   SeatConfigSchemaVersion,
		Seat:      normSeat,
		User:      normUser,
		FullName:  strings.TrimSpace(fullName),
		Home:      normHome,
		Group:     strings.TrimSpace(group),
		Hidden:    hidden,
		Harnesses: harnesses,
	}
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(defaultSafetyContext()); err != nil {
		return SeatConfig{}, err
	}
	return cfg, nil
}

// WithDefaults fills omitted optional fields deterministically.
func (c SeatConfig) WithDefaults() SeatConfig {
	c.Seat, c.User, c.Home = NormalizeSeatIdentity(c.Seat, c.User, c.Home, "")
	if c.Version == "" {
		c.Version = SeatConfigSchemaVersion
	}
	if c.User != "" {
		if strings.TrimSpace(c.FullName) == "" {
			c.FullName = "Curator Seat " + c.User
		}
	}
	if strings.TrimSpace(c.Group) == "" {
		c.Group = DefaultIPCGroup
	}
	if c.Home != "" {
		c.Home = filepath.Clean(strings.TrimSpace(c.Home))
	}
	if len(c.Harnesses) == 0 && !c.AllowLocalTCPListen {
		c.Harnesses = DefaultHarnessNames()
	}
	if c.Plugins != nil {
		if c.Plugins.GitHub != nil {
			gh := *c.Plugins.GitHub
			if strings.TrimSpace(gh.Host) == "" {
				gh.Host = "github.com"
			}
			if strings.TrimSpace(gh.Access) == "" {
				gh.Access = PluginAccessReadOnly
			}
			if strings.TrimSpace(gh.CloneDir) == "" {
				gh.CloneDir = "src/github"
			}
			c.Plugins.GitHub = &gh
		}
		if c.Plugins.GitLab != nil {
			gl := *c.Plugins.GitLab
			if strings.TrimSpace(gl.Access) == "" {
				gl.Access = PluginAccessReadOnly
			}
			if strings.TrimSpace(gl.CloneDir) == "" {
				gl.CloneDir = "src/gitlab"
			}
			c.Plugins.GitLab = &gl
		}
	}
	return c
}

// ValidateSafety enforces all hard seat-user safety guards:
// - strict regex ^[a-z][a-z0-9_-]{1,31}$
// - hard-refuses reserved/system accounts (root, daemon, nobody, etc.)
// - hard-refuses current operator and SUDO_USER
// - hard-refuses any existing account with UID < 500
// - hard-refuses unsafe or operator home paths
func ValidateSafety(seatUser, seatHome string, sctx SafetyContext) (UserAccount, error) {
	if err := ValidateUserName(seatUser); err != nil {
		return UserAccount{}, err
	}
	target := strings.TrimSpace(seatUser)
	if sctx.CurrentUser != "" && strings.EqualFold(target, strings.TrimSpace(sctx.CurrentUser)) {
		return UserAccount{}, fmt.Errorf("seatprobe: refusing to operate on current operator user %q", target)
	}
	if sctx.SudoUser != "" && strings.EqualFold(target, strings.TrimSpace(sctx.SudoUser)) {
		return UserAccount{}, fmt.Errorf("seatprobe: refusing to operate on SUDO_USER %q", target)
	}
	lookup := sctx.LookupUser
	if lookup == nil {
		lookup = defaultLookupUser
	}
	acct := lookup(target)
	if acct.Exists && acct.UID < MinSeatUID {
		return acct, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", target, acct.UID, MinSeatUID)
	}
	if seatHome != "" {
		if err := ValidateSeatHome(seatHome, sctx.OperatorHome); err != nil {
			return acct, err
		}
	}
	return acct, nil
}

// ValidateSeatHome ensures home is an absolute, shell-safe, non-system path
// distinct from the operator's home directory.
func ValidateSeatHome(home, operatorHome string) error {
	trimmed := strings.TrimSpace(home)
	if trimmed == "" || !filepath.IsAbs(trimmed) || strings.ContainsAny(trimmed, " \t\r\n'\"`$;&|") {
		return fmt.Errorf("seatprobe: invalid absolute home path %q", home)
	}
	clean := filepath.Clean(trimmed)
	low := strings.ToLower(clean)
	for _, firmlinkRoot := range []string{"/system/volumes/data", "/private/opt"} {
		if low == firmlinkRoot || strings.HasPrefix(low, firmlinkRoot+"/") {
			return fmt.Errorf("seatprobe: refusing APFS/system alias home path %q", clean)
		}
	}
	if unsafeHomePaths[low] {
		return fmt.Errorf("seatprobe: refusing unsafe home path %q", clean)
	}
	for _, prefix := range unsafeHomeSubtreePrefixes {
		if strings.HasPrefix(low, prefix) {
			return fmt.Errorf("seatprobe: refusing unsafe home path %q under protected root", clean)
		}
	}
	for _, seatsPrefix := range []string{"/opt/curator/seats/", "/opt/haligward/seats/"} {
		if strings.HasPrefix(low, seatsPrefix) {
			rest := strings.TrimPrefix(low, seatsPrefix)
			if rest == "" || strings.Contains(rest, "/") {
				return fmt.Errorf("seatprobe: refusing nested seat home path %q under %s (must be a direct dedicated child)", clean, strings.TrimSuffix(seatsPrefix, "/"))
			}
		}
	}
	if op := strings.TrimSpace(operatorHome); op != "" {
		cleanOp := filepath.Clean(op)
		if strings.EqualFold(clean, cleanOp) {
			return fmt.Errorf("seatprobe: refusing operator home directory %q", clean)
		}
	}
	return nil
}

// Validate checks schema version, user/home/group safety guards, and harnesses.
func (c SeatConfig) Validate(sctx SafetyContext) error {
	if c.Version != SeatConfigSchemaVersion && c.Version != SeatConfigSchemaVersionV2 {
		return newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage,
			fmt.Sprintf("seatprobe: unsupported seat config version %q (want %q or %q)", c.Version, SeatConfigSchemaVersion, SeatConfigSchemaVersionV2), nil)
	}
	if _, err := ValidateSafety(c.User, c.Home, sctx); err != nil {
		return err
	}
	effSeat := strings.TrimSpace(c.Seat)
	if effSeat == "" {
		effSeat = strings.TrimPrefix(strings.TrimSpace(c.User), DefaultUserPrefix)
	}
	if effSeat != "" {
		if err := seatfirewall.ValidateProtectedRootOwnership("seat.home", c.Home, effSeat, ""); err != nil {
			return fmt.Errorf("seatprobe: %w", err)
		}
	}
	if err := ValidateGroupName(c.Group); err != nil {
		return err
	}
	if len(c.Harnesses) > 0 {
		if _, err := resolveTargets(c.Harnesses); err != nil {
			return err
		}
	}
	if c.AllowLocalTCPListen {
		if err := validateLocalTCPListenHarnesses(c.Harnesses); err != nil {
			return err
		}
	}
	if c.IsV2() {
		return c.validateV2(sctx)
	}
	if c.Proxy != nil || len(c.UnixSocketEndpoints) > 0 || c.Tooling != nil || (c.Runtime != nil && len(c.Runtime.Command) > 0) {
		return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "seatprobe: v2-only fields (proxy, unix_socket_endpoints, tooling, runtime.command) are forbidden in seat-config/v1", nil)
	}
	if c.Plugins != nil {
		if c.Plugins.GitHub != nil {
			if err := validateGitHostPlugin("github", *c.Plugins.GitHub); err != nil {
				return err
			}
		}
		if c.Plugins.GitLab != nil {
			if err := validateGitHostPlugin("gitlab", *c.Plugins.GitLab); err != nil {
				return err
			}
		}
	}
	if c.Runtime != nil {
		if err := ValidateSeatName(c.Seat); err != nil {
			return err
		}
		if err := validateSeatRuntimeConfig(c.Seat, c.Home, c.Group, *c.Runtime); err != nil {
			return err
		}
	}
	if _, err := ValidateResourcePolicy(c.ResourcePolicy); err != nil {
		return err
	}
	return nil
}

// ValidateSeatName enforces strict logical seat naming compatible with
// macOS PF direct-child sub-anchor naming (com.apple/works.relux.curator-seat-<seat>).
func ValidateSeatName(seat string) error {
	trimmed := strings.TrimSpace(seat)
	if trimmed != seat || !validSeatNameRe.MatchString(trimmed) {
		return fmt.Errorf("seatprobe: invalid seat name %q (must match %s)", seat, validSeatNameRe.String())
	}
	return nil
}

func validateSafeAbsPath(field, p string) error {
	if p == "" {
		return nil
	}
	if p != strings.TrimSpace(p) || !filepath.IsAbs(p) || strings.ContainsAny(p, "\x00\r\n") || filepath.Clean(p) != p {
		return fmt.Errorf("seatprobe: invalid runtime.%s path %q", field, p)
	}
	return nil
}

func validateSeatRuntimeConfig(seat, seatHome, seatGroup string, rt SeatRuntimeConfig) error {
	for _, kv := range []struct{ field, val string }{
		{"execution", rt.Execution},
		{"vendor", rt.Vendor},
		{"model", rt.Model},
		{"reasoning", rt.Reasoning},
		{"supervisor", rt.Supervisor},
		{"axiloom_host", rt.AxiloomHost},
	} {
		if kv.val != "" && (!validRuntimeTokenRe.MatchString(kv.val) || strings.Contains(kv.val, "..")) {
			return fmt.Errorf("seatprobe: invalid runtime.%s %q", kv.field, kv.val)
		}
	}
	for _, pv := range []struct{ field, val string }{
		{"workspace", rt.Workspace},
		{"proxy_ready_file", rt.ProxyReadyFile},
		{"socket", rt.Socket},
		{"shared_bin_dir", rt.SharedBinDir},
		{"sanctuary_home", rt.SanctuaryHome},
		{"plan_file", rt.PlanFile},
		{"axiloom_home", rt.AxiloomHome},
	} {
		if err := validateSafeAbsPath(pv.field, pv.val); err != nil {
			return err
		}
	}
	if rt.SocketGroup != "" {
		if err := ValidateGroupName(rt.SocketGroup); err != nil {
			return fmt.Errorf("seatprobe: invalid runtime.socket_group: %w", err)
		}
	}
	if rt.SocketMode != "" && rt.SocketMode != "0660" && rt.SocketMode != "0600" {
		return fmt.Errorf("seatprobe: invalid runtime.socket_mode %q (want 0660 or 0600)", rt.SocketMode)
	}
	if rt.Adapter != "" && rt.Adapter != "json-fixture" {
		return fmt.Errorf("seatprobe: unsupported runtime.adapter %q", rt.Adapter)
	}
	if rt.Mode != "" && rt.Mode != "headless" && rt.Mode != "interactive" {
		return fmt.Errorf("seatprobe: invalid runtime.mode %q (want headless or interactive)", rt.Mode)
	}
	cleanHome := filepath.Clean(seatHome)
	for _, sub := range []struct{ field, val string }{
		{"workspace", rt.Workspace},
		{"sanctuary_home", rt.SanctuaryHome},
		{"plan_file", rt.PlanFile},
		{"axiloom_home", rt.AxiloomHome},
	} {
		if sub.val != "" {
			rel, err := filepath.Rel(cleanHome, sub.val)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
				return fmt.Errorf("seatprobe: runtime.%s %q must be inside seat home %q", sub.field, sub.val, cleanHome)
			}
		}
	}
	for _, dir := range rt.UnixSocketDirs {
		if _, err := seatfirewall.ValidateUnixSocketDir(dir); err != nil {
			return fmt.Errorf("seatprobe: runtime.unix_socket_dirs: %w", err)
		}
	}
	_ = seat
	_ = seatGroup
	return nil
}

func validateGitHostPlugin(name string, cfg GitHostPluginConfig) error {
	host := strings.TrimSpace(cfg.Host)
	if host == "" || !validHostRe.MatchString(host) || strings.Contains(host, "..") {
		return fmt.Errorf("seatprobe: plugins.%s.host %q is invalid", name, cfg.Host)
	}
	access := strings.TrimSpace(cfg.Access)
	if access != "" && access != PluginAccessReadOnly && access != PluginAccessReadWrite {
		return fmt.Errorf("seatprobe: plugins.%s.access %q must be %q or %q", name, cfg.Access, PluginAccessReadOnly, PluginAccessReadWrite)
	}
	if len(cfg.Repos) == 0 {
		return fmt.Errorf("seatprobe: plugins.%s.repos must declare at least one repo", name)
	}
	for _, r := range cfg.Repos {
		trimmed := strings.TrimSpace(r)
		if !validRepoRe.MatchString(trimmed) || strings.Contains(trimmed, "..") {
			return fmt.Errorf("seatprobe: plugins.%s invalid repo %q", name, r)
		}
	}
	if cd := strings.TrimSpace(cfg.CloneDir); cd != "" {
		clean := filepath.Clean(cd)
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || strings.ContainsAny(cd, " \t\r\n'\"`$;&|") {
			return fmt.Errorf("seatprobe: plugins.%s.clone_dir %q must be a safe relative path", name, cfg.CloneDir)
		}
	}
	return nil
}

// LoadSeatConfig strictly decodes a seat.json file (rejecting unknown fields).
// Standalone v1 files remain uncapped for backward compatibility; v2 files are
// bounded by MaxRegistryManifestBytes (65,536 bytes).
func LoadSeatConfig(path string) (SeatConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return SeatConfig{}, err
	}
	cfg, err := DecodeSeatConfig(raw, 0)
	if err != nil {
		return SeatConfig{}, fmt.Errorf("seatprobe: decoding %s: %w", path, err)
	}
	return cfg.WithDefaults(), nil
}

// SaveSeatConfig writes cfg as formatted JSON (refusing overwrite unless force).
func SaveSeatConfig(path string, cfg SeatConfig, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("seatprobe: %s already exists (pass --force to overwrite)", path)
		}
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, raw, 0o644)
}

// MarkerPath returns <home>/.curator-seat.json.
func MarkerPath(home string) string {
	return filepath.Join(filepath.Clean(home), SeatMarkerFilename)
}

// LegacyMarkerPath returns <home>/.haligward-seat.json.
func LegacyMarkerPath(home string) string {
	return filepath.Join(filepath.Clean(home), LegacySeatMarkerFilename)
}

// verifyMarkerRequireRoot controls root-ownership enforcement on seat marker
// and managed-inventory custody checks (defaults to os.Geteuid() == 0;
// overridable in unit tests to simulate root enforcement).
var verifyMarkerRequireRoot = func() bool { return os.Geteuid() == 0 }

func verifySingleSeatMarkerFile(p, seatUser, seatHome string) (SeatMarker, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return SeatMarker{}, fmt.Errorf("seat_marker_missing: %s not found (refusing to delete non-seat user/home)", p)
		}
		if errors.Is(err, syscall.ELOOP) {
			return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %s must be a regular file (not symlink/dir)", p)
		}
		return SeatMarker{}, fmt.Errorf("seat_marker_unreadable: %w", err)
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return SeatMarker{}, fmt.Errorf("seat_marker_unreadable: %w", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %s must be a standalone regular file (not symlink/dir/hardlink)", p)
	}
	if st.Mode&0o022 != 0 {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %s has unsafe writable mode %04o", p, st.Mode&0o7777)
	}
	uid := effectiveOwnerUID(p, st)
	if (verifyMarkerRequireRoot() && uid != 0) || (uid != 0 && uid != uint32(os.Geteuid())) {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %s owned by untrusted uid %d (must be root-owned)", p, uid)
	}
	const maxMarkerBytes = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(f, maxMarkerBytes+1))
	if err != nil {
		return SeatMarker{}, fmt.Errorf("seat_marker_unreadable: %w", err)
	}
	if len(raw) > maxMarkerBytes {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %s exceeds %d bytes", p, maxMarkerBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m SeatMarker
	if err := dec.Decode(&m); err != nil {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: trailing data in %s", p)
	}
	if m.Version != SeatMarkerSchemaVersion {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: unsupported version %q", m.Version)
	}
	if strings.TrimSpace(m.User) != strings.TrimSpace(seatUser) {
		return SeatMarker{}, fmt.Errorf("seat_marker_mismatch: marker user %q != target user %q", m.User, seatUser)
	}
	if filepath.Clean(m.Home) != filepath.Clean(seatHome) {
		return SeatMarker{}, fmt.Errorf("seat_marker_mismatch: marker home %q != target home %q", m.Home, seatHome)
	}
	return m, nil
}

// VerifySeatMarker strictly verifies that <home>/.curator-seat.json (or legacy
// <home>/.haligward-seat.json during transition) exists, is a regular non-symlink
// file, parses as seat-marker/v1, and matches user+home. If both marker files
// exist, both must be valid and agree; conflicting markers fail closed.
func VerifySeatMarker(seatUser, seatHome string) (SeatMarker, error) {
	curPath := MarkerPath(seatHome)
	legPath := LegacyMarkerPath(seatHome)
	_, curErr := os.Lstat(curPath)
	_, legErr := os.Lstat(legPath)
	curPresent := curErr == nil || !errors.Is(curErr, os.ErrNotExist)
	legPresent := legErr == nil || !errors.Is(legErr, os.ErrNotExist)
	if !curPresent && !legPresent {
		return SeatMarker{}, fmt.Errorf("seat_marker_missing: %s not found (refusing to delete non-seat user/home)", curPath)
	}
	if curPresent && legPresent {
		curM, cerr := verifySingleSeatMarkerFile(curPath, seatUser, seatHome)
		if cerr != nil {
			return SeatMarker{}, cerr
		}
		legM, lerr := verifySingleSeatMarkerFile(legPath, seatUser, seatHome)
		if lerr != nil {
			return SeatMarker{}, fmt.Errorf("seat_marker_conflict: legacy marker %s invalid while %s exists: %w", legPath, curPath, lerr)
		}
		if strings.TrimSpace(curM.User) != strings.TrimSpace(legM.User) ||
			filepath.Clean(curM.Home) != filepath.Clean(legM.Home) ||
			strings.TrimSpace(curM.Group) != strings.TrimSpace(legM.Group) {
			return SeatMarker{}, fmt.Errorf("seat_marker_conflict: %s and %s disagree", curPath, legPath)
		}
		return curM, nil
	}
	if curPresent {
		return verifySingleSeatMarkerFile(curPath, seatUser, seatHome)
	}
	return verifySingleSeatMarkerFile(legPath, seatUser, seatHome)
}
