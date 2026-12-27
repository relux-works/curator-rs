package seatfirewall

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

const (
	// DefaultSandboxProfileDir is the root-owned directory holding compiled
	// macOS Seatbelt SBPL profiles for OS-isolated seats.
	DefaultSandboxProfileDir = "/opt/curator/etc/sandbox"

	// SandboxExecBinary is the SIP-protected macOS Seatbelt launcher.
	SandboxExecBinary = "/usr/bin/sandbox-exec"

	// MacOSSeatbeltBackendName identifies the XNU MACF Seatbelt backend.
	MacOSSeatbeltBackendName = "macos-seatbelt-sbpl"
)

// ErrPFUserRulesDeadlock is returned whenever macOS PF `user`/`group` egress
// rules are requested or validated for loading. On macOS XNU (including
// xnu-12377 / macOS 26.5.1), any PF rule containing `user` or `group` forces
// pf_test() -> pf_socket_lookup() -> in_pcblookup_hash() -> IORWLockRead(tcbinfo.ipi_lock)
// under pf_lock, triggering a permanent AB-BA kernel deadlock against tcp_input
// during loopback simultaneous close.
var ErrPFUserRulesDeadlock = errors.New("seatfirewall: hard refusal: macOS PF user/group rules trigger XNU tcbinfo.ipi_lock AB-BA kernel deadlock; use MacOSSeatbeltBackend (macos-seatbelt-sbpl)")

var forbiddenUnixSocketRoots = map[string]bool{
	"/":                      true,
	"/tmp":                   true,
	"/private":               true,
	"/private/tmp":           true,
	"/var":                   true,
	"/private/var":           true,
	"/var/run":               true,
	"/private/var/run":       true,
	"/var/tmp":               true,
	"/private/var/tmp":       true,
	"/var/folders":           true,
	"/private/var/folders":   true,
	"/var/db":                true,
	"/private/var/db":        true,
	"/etc":                   true,
	"/private/etc":           true,
	"/opt":                   true,
	"/opt/curator":           true,
	"/opt/curator/run":       true,
	"/opt/curator/seats":     true,
	"/opt/curator/voxloom":   true,
	"/opt/curator/bin":       true,
	"/opt/curator/etc":       true,
	"/opt/haligward":         true,
	"/opt/haligward/run":     true,
	"/opt/haligward/seats":   true,
	"/opt/haligward/voxloom": true,
	"/opt/haligward/bin":     true,
	"/opt/haligward/etc":     true,
	"/users":                 true,
	"/users/shared":          true,
	"/system":                true,
	"/system/volumes":        true,
	"/system/volumes/data":   true,
	"/library":               true,
	"/applications":          true,
	"/volumes":               true,
	"/dev":                   true,
	"/bin":                   true,
	"/sbin":                  true,
	"/usr":                   true,
}

var forbiddenUnixSocketSubtrees = []string{
	"/var/run",
	"/private/var/run",
	"/var/tmp",
	"/private/var/tmp",
	"/var/folders",
	"/private/var/folders",
	"/var/db",
	"/private/var/db",
	"/system/volumes/data",
	"/dev",
	"/etc",
	"/private/etc",
	"/users/shared",
	"/opt/curator/etc",
	"/opt/curator/bin",
	"/opt/haligward/etc",
	"/opt/haligward/bin",
}

// allowedMachServicesBase is the minimal read-only Mach service allowlist
// required by macOS libc/dyld/user lookups under default-deny (deny mach-lookup).
var allowedMachServicesBase = []string{
	"com.apple.system.logger",
	"com.apple.system.notification_center",
	"com.apple.system.opendirectoryd.libinfo",
	"com.apple.system.opendirectoryd.membership",
	"com.apple.bsd.dirhelper",
}

// allowedMachServicesTLS adds macOS Security.framework trustd services ONLY
// for proxy-mode seats (never emitted or accepted for UnixSocketOnly seats,
// where trustd AIA/OCSP fetches would violate zero-network isolation).
var allowedMachServicesTLS = []string{
	"com.apple.trustd",
	"com.apple.trustd.agent",
}

var allowedMachServiceBaseSet = func() map[string]bool {
	m := make(map[string]bool, len(allowedMachServicesBase))
	for _, svc := range allowedMachServicesBase {
		m[svc] = true
	}
	return m
}()

var allowedMachServiceSet = func() map[string]bool {
	m := make(map[string]bool, len(allowedMachServicesBase)+len(allowedMachServicesTLS))
	for _, svc := range allowedMachServicesBase {
		m[svc] = true
	}
	for _, svc := range allowedMachServicesTLS {
		m[svc] = true
	}
	return m
}()

// MacOSSeatbeltBackend compiles and mechanically validates per-seat macOS
// Seatbelt (SBPL) egress-isolation profiles enforced in-kernel at XNU MACF
// socket_check_connect/socket_check_bind — with ZERO PF user/group rules.
type MacOSSeatbeltBackend struct{}

// NewMacOSSeatbeltBackend returns the authoritative macOS Seatbelt backend.
func NewMacOSSeatbeltBackend() *MacOSSeatbeltBackend { return &MacOSSeatbeltBackend{} }

// Name returns the backend identifier.
func (*MacOSSeatbeltBackend) Name() string { return MacOSSeatbeltBackendName }

// SandboxProfilePath returns the root-owned SBPL profile path for a seat.
// dir, if specified, MUST be an absolute clean path so publication, validation,
// and sandbox-exec launch always reference the identical canonical profile.
func SandboxProfilePath(dir, seatName string) (string, error) {
	if !validSeatNameRE.MatchString(seatName) {
		return "", fmt.Errorf("seatfirewall: invalid seat name %q", seatName)
	}
	if dir == "" {
		dir = DefaultSandboxProfileDir
	} else {
		if !filepath.IsAbs(dir) {
			return "", fmt.Errorf("seatfirewall: sandbox_dir %q must be absolute", dir)
		}
		clean := filepath.Clean(dir)
		if clean != dir {
			return "", fmt.Errorf("seatfirewall: sandbox_dir %q must be clean canonical path", dir)
		}
		if _, err := encodeSBPLLiteral(dir); err != nil {
			return "", fmt.Errorf("seatfirewall: unsafe character in sandbox_dir %q", dir)
		}
		dir = clean
	}
	return filepath.Join(dir, seatName+".sb"), nil
}

// LegacyPFTeardownCommand returns the scoped command to purge any legacy PF
// sub-anchor left over from pre-DIR-101 runs (never global pfctl -F all or -d).
func LegacyPFTeardownCommand(seatName string) (string, error) {
	anchor, err := SubAnchorForSeat(seatName)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pfctl -a %q -F all", anchor), nil
}

// resolveExistingAncestors resolves symlinks along the deepest existing prefix
// of clean, then reattaches any not-yet-created suffix components.
func resolveExistingAncestors(clean string) string {
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	cur := clean
	var tail []string
	for cur != "/" && cur != "." {
		parent := filepath.Dir(cur)
		tail = append(tail, filepath.Base(cur))
		if parent == cur {
			break
		}
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, filepath.Clean(resolved))
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return clean
}

// verifyNoUnixDirSymlinks inspects every path component of clean with Lstat so
// existing symlinks, dangling symlinks, and symlink loops are hard-refused
// (allowing only macOS's root-level /tmp, /var, /etc -> /private/... aliases).
func verifyNoUnixDirSymlinks(clean string) error {
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := "/"
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("seatfirewall: inspecting component %q of unix_socket_dir %q: %w", cur, clean, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			low := strings.ToLower(part)
			if runtime.GOOS == "darwin" && i == 0 && (low == "tmp" || low == "var" || low == "etc") {
				continue
			}
			return fmt.Errorf("seatfirewall: refusing symlink component %q in unix_socket_dir %q", cur, clean)
		}
	}
	return nil
}

// encodeSBPLLiteral only quotes paths that need no SBPL escape sequences.
// Legacy directory paths may contain spaces. Endpoints exclude those too.
func encodeSBPLLiteral(s string) (string, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '(' || c == ')' || c == ';' {
			return "", fmt.Errorf("seatfirewall: unsafe character in SBPL literal %q", s)
		}
	}
	return fmt.Sprintf("%q", s), nil
}

// ValidateUnixSocketDir validates and canonicalizes a single AF_UNIX directory
// allowlisted in Seatbelt SBPL. Broad/system roots and dangerous subtrees
// (/var/run, /var/tmp, /var/folders, /var/db, /System/Volumes/Data, /dev) are
// hard-refused CASE-INSENSITIVELY to defeat macOS APFS case folding.
func ValidateUnixSocketDir(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("seatfirewall: empty unix_socket_dir")
	}
	if _, err := encodeSBPLLiteral(dir); err != nil {
		return "", fmt.Errorf("seatfirewall: unsafe character in unix_socket_dir %q", dir)
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("seatfirewall: unix_socket_dir %q must be absolute", dir)
	}
	clean := filepath.Clean(dir)
	if clean != dir {
		return "", fmt.Errorf("seatfirewall: unix_socket_dir %q must be clean canonical path", dir)
	}
	if err := verifyNoUnixDirSymlinks(clean); err != nil {
		return "", err
	}
	expected := clean
	if runtime.GOOS == "darwin" {
		parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
		if len(parts) > 0 {
			firstLower := strings.ToLower(parts[0])
			if firstLower == "tmp" || firstLower == "var" || firstLower == "etc" {
				parts[0] = firstLower
				expected = "/private/" + strings.Join(parts, "/")
			} else if firstLower == "private" && parts[0] != "private" {
				return "", fmt.Errorf("seatfirewall: non-canonical system prefix case in unix_socket_dir %q", clean)
			}
		}
	}
	resolved := resolveExistingAncestors(clean)
	// Refuse any symlink redirection outside the standard Darwin /tmp|/var|/etc -> /private/... alias.
	if resolved != clean && resolved != expected {
		return "", fmt.Errorf("seatfirewall: refusing symlink redirection in unix_socket_dir %q -> %q", clean, resolved)
	}
	if err := checkUnixSocketRoot(expected); err != nil {
		return "", err
	}
	return expected, nil
}

func checkUnixSocketRoot(clean string) error {
	lower := strings.ToLower(clean)
	if forbiddenUnixSocketRoots[lower] {
		return fmt.Errorf("seatfirewall: refusing overly broad unix_socket_dir %q", clean)
	}
	for _, sub := range forbiddenUnixSocketSubtrees {
		if lower == sub || strings.HasPrefix(lower, sub+"/") {
			return fmt.Errorf("seatfirewall: refusing forbidden system unix_socket_dir %q", clean)
		}
	}
	return nil
}

// ValidateUnixSocketEndpoint validates a client socket including its leaf.
// The socket may be absent while its external owner is starting up.
func ValidateUnixSocketEndpoint(path string) (string, error) {
	if len(path) > MaxUnixSocketPathBytes {
		return "", fmt.Errorf("seatfirewall: unix_socket_path_too_long: %d bytes (max %d)", len(path), MaxUnixSocketPathBytes)
	}
	parent, name := filepath.Split(path)
	if strings.TrimSpace(path) != path || strings.Contains(path, " ") || name == "" || parent == "/" {
		return "", fmt.Errorf("seatfirewall: invalid unix_socket_endpoint %q", path)
	}
	// The directory validator checks clean absolute syntax, SBPL characters,
	// every existing component (including the final name), and system roots.
	canon, err := ValidateUnixSocketDir(path)
	if err != nil {
		return "", fmt.Errorf("seatfirewall: invalid unix_socket_endpoint: %w", err)
	}
	if len(canon) > MaxUnixSocketPathBytes {
		return "", fmt.Errorf("seatfirewall: unix_socket_path_too_long: canonical path is %d bytes (max %d)", len(canon), MaxUnixSocketPathBytes)
	}
	if canon != path {
		if err := verifyNoUnixDirSymlinks(canon); err != nil {
			return "", err
		}
	}
	if err := checkUnixSocketRoot(filepath.Dir(canon)); err != nil {
		return "", fmt.Errorf("seatfirewall: invalid unix_socket_endpoint parent: %w", err)
	}
	return canon, nil
}

// ResolveProxyLoopbackFamily normalizes Policy.ProxyLoopbackFamily and
// Policy.AllowLoopbackIPv6 into "ipv4", "ipv6", or "both".
func ResolveProxyLoopbackFamily(p Policy) (string, error) {
	fam := strings.ToLower(strings.TrimSpace(p.ProxyLoopbackFamily))
	switch fam {
	case "":
		if p.AllowLoopbackIPv6 {
			return "both", nil
		}
		return "ipv4", nil
	case "ipv4", "ipv6", "both":
		return fam, nil
	default:
		return "", fmt.Errorf("seatfirewall: invalid proxy loopback family %q (want ipv4, ipv6, or both)", p.ProxyLoopbackFamily)
	}
}

// protectedSeatParentDirs are shared parent roots containing per-seat
// subdirectories. SBPL denies file-write* and file-read-data across these
// roots and re-enables ONLY the seat's own validated UnixSocketDirs beneath
// them, closing cross-seat rename/hardlink/read attacks even under group IPC.
var protectedSeatParentDirs = []string{
	"/opt/curator/run",
	"/opt/curator/voxloom",
	"/opt/curator/seats",
	"/opt/haligward/run",
	"/opt/haligward/voxloom",
	"/opt/haligward/seats",
}

func isUnderProtectedSeatRoot(canon string) bool {
	lower := strings.ToLower(canon)
	for _, root := range protectedSeatParentDirs {
		if strings.HasPrefix(lower, root+"/") {
			return true
		}
	}
	return false
}

type socketPolicy struct {
	dirs, endpoints, deniedParents []string
}

// ValidateProtectedRootOwnership enforces exact seat/execution ownership for any
// path residing under protected /opt/curator or /opt/haligward shared roots.
// Used both during pure zero-write seat preflight and during Seatbelt profile
// compilation for UnixSocketDirs and UnixSocketEndpoints.
func ValidateProtectedRootOwnership(field, rawPath, seatName, execution string) error {
	seatLow := strings.ToLower(strings.TrimSpace(seatName))
	execLow := strings.ToLower(strings.TrimSpace(execution))
	if execLow != "" && seatLow != "" && execLow != seatLow && execLow != seatLow+"-lead" {
		return fmt.Errorf("seatfirewall: execution %q does not belong to seat %q", execution, seatName)
	}
	clean := filepath.Clean(strings.TrimSpace(rawPath))
	if clean == "" || clean == "." {
		return nil
	}
	low := strings.ToLower(clean)
	for _, firmlinkRoot := range []string{"/system/volumes/data", "/private/opt"} {
		if low == firmlinkRoot || strings.HasPrefix(low, firmlinkRoot+"/") {
			return fmt.Errorf("seatfirewall: %s %q cannot use APFS/system alias prefix %s", field, clean, firmlinkRoot)
		}
	}
	for _, installRoot := range []string{"/", "/opt", "/opt/curator", "/opt/haligward"} {
		if low == installRoot {
			return fmt.Errorf("seatfirewall: %s %q cannot target shared installation root %s", field, clean, installRoot)
		}
	}
	for _, forbiddenRoot := range []string{"/opt/curator/bin", "/opt/curator/etc", "/opt/haligward/bin", "/opt/haligward/etc"} {
		if low == forbiddenRoot || strings.HasPrefix(low, forbiddenRoot+"/") {
			return fmt.Errorf("seatfirewall: %s %q cannot reside under protected root %s", field, clean, forbiddenRoot)
		}
	}
	for _, seatsRoot := range []string{"/opt/curator/seats", "/opt/haligward/seats"} {
		if low == seatsRoot {
			return fmt.Errorf("seatfirewall: %s %q cannot target shared seats root %s", field, clean, seatsRoot)
		}
		if strings.HasPrefix(low, seatsRoot+"/") {
			seg := strings.SplitN(strings.TrimPrefix(low, seatsRoot+"/"), "/", 2)[0]
			if seg != seatLow {
				return fmt.Errorf("seatfirewall: %s %q belongs to another seat under %s", field, clean, seatsRoot)
			}
			return nil
		}
	}
	for _, root := range []string{"/opt/curator/run", "/opt/curator/voxloom", "/opt/haligward/run", "/opt/haligward/voxloom"} {
		if low == root {
			return fmt.Errorf("seatfirewall: %s %q cannot target shared runtime root %s", field, clean, root)
		}
		if strings.HasPrefix(low, root+"/") {
			seg := strings.SplitN(strings.TrimPrefix(low, root+"/"), "/", 2)[0]
			allowed := seg == seatLow
			if !allowed {
				if execLow != "" {
					allowed = seg == execLow
				} else {
					allowed = seg == seatLow+"-lead"
				}
			}
			if !allowed {
				return fmt.Errorf("seatfirewall: %s %q belongs to another seat under %s", field, clean, root)
			}
			return nil
		}
	}
	return nil
}

func resolveSocketPolicy(p Policy) (*socketPolicy, error) {
	unixDirs := make([]string, 0, len(p.UnixSocketDirs))
	seen := make(map[string]bool, len(p.UnixSocketDirs))
	seatLow := strings.ToLower(p.SeatName)
	execLow := strings.ToLower(strings.TrimSpace(p.Execution))
	if execLow != "" && execLow != seatLow && execLow != seatLow+"-lead" {
		return nil, fmt.Errorf("seatfirewall: execution %q does not belong to seat %q", p.Execution, p.SeatName)
	}
	for _, raw := range p.UnixSocketDirs {
		canon, err := ValidateUnixSocketDir(raw)
		if err != nil {
			return nil, err
		}
		// Enforce exact seat/execution ownership under protected shared roots
		// even in standalone curator-firewall plan invocations (never accept
		// arbitrary <seat>-* prefixes that could collide with sibling seat names).
		if err := ValidateProtectedRootOwnership("unix_socket_dir", canon, p.SeatName, p.Execution); err != nil {
			return nil, err
		}
		if !seen[canon] {
			seen[canon] = true
			unixDirs = append(unixDirs, canon)
		}
	}
	slices.Sort(unixDirs)
	sockets := &socketPolicy{dirs: unixDirs, deniedParents: slices.Clone(protectedSeatParentDirs)}
	// Legacy admission compares the complete installed profile byte for byte.
	// Keep its original deny order when the endpoint field is absent.
	if p.UnixSocketEndpoints == nil {
		return sockets, nil
	}
	for _, raw := range p.UnixSocketEndpoints {
		endpoint, err := ValidateUnixSocketEndpoint(raw)
		if err != nil {
			return nil, err
		}
		parent := filepath.Dir(endpoint)
		if err := ValidateProtectedRootOwnership("unix_socket_endpoint", endpoint, p.SeatName, p.Execution); err != nil {
			return nil, err
		}
		if err := ValidateProtectedRootOwnership("unix_socket_endpoint parent", parent, p.SeatName, p.Execution); err != nil {
			return nil, err
		}
		lowerParent := strings.ToLower(parent)
		for _, dir := range unixDirs {
			// Any overlap with the endpoint also overlaps its parent.
			lowerDir := strings.ToLower(dir)
			if lowerParent == lowerDir || strings.HasPrefix(lowerParent, lowerDir+"/") || strings.HasPrefix(lowerDir, lowerParent+"/") {
				return nil, fmt.Errorf("seatfirewall: unix_socket_overlap: endpoint %q (parent %q) overlaps directory %q", endpoint, parent, dir)
			}
		}
		sockets.endpoints = append(sockets.endpoints, endpoint)
		sockets.deniedParents = append(sockets.deniedParents, parent)
	}
	slices.Sort(sockets.endpoints)
	sockets.endpoints = slices.Compact(sockets.endpoints)
	slices.Sort(sockets.deniedParents)
	sockets.deniedParents = slices.Compact(sockets.deniedParents)
	return sockets, nil
}

// Plan compiles a dry-run macOS Seatbelt SBPL egress-isolation profile and
// mechanically validates it before returning. Performs ZERO live mutations
// and emits ZERO PF user/group rules.
func (b *MacOSSeatbeltBackend) Plan(p Policy) (Plan, error) {
	if err := ValidatePolicy(p); err != nil {
		return Plan{}, err
	}
	family, err := ResolveProxyLoopbackFamily(p)
	if err != nil {
		return Plan{}, err
	}
	profilePath, err := SandboxProfilePath(DefaultSandboxProfileDir, p.SeatName)
	if err != nil {
		return Plan{}, err
	}
	sockets, err := resolveSocketPolicy(p)
	if err != nil {
		return Plan{}, err
	}

	var sb strings.Builder
	sb.WriteString("(version 1)\n")
	fmt.Fprintf(&sb, ";; curator-firewall macOS Seatbelt egress profile for seat %q (uid=%d)\n", p.SeatName, p.SeatUID)
	sb.WriteString(";; Enforced at XNU MACF socket_check_connect/bind -- zero PF user/group rules.\n")
	sb.WriteString("(allow default)\n")
	sb.WriteString("(deny network*)\n")
	sb.WriteString("(deny system-socket (require-not (socket-domain AF_UNIX)))\n")
	sb.WriteString("(deny job-creation)\n")
	sb.WriteString("(deny mach-register)\n")
	sb.WriteString("(deny appleevent-send)\n")
	sb.WriteString("(deny mach-lookup)\n")
	sb.WriteString("(allow mach-lookup\n")
	for _, svc := range allowedMachServicesBase {
		fmt.Fprintf(&sb, "  (global-name %q)\n", svc)
	}
	if !p.UnixSocketOnly {
		for _, svc := range allowedMachServicesTLS {
			fmt.Fprintf(&sb, "  (global-name %q)\n", svc)
		}
	}
	sb.WriteString(")\n")
	for _, root := range sockets.deniedParents {
		quoted, err := encodeSBPLLiteral(root)
		if err != nil {
			return Plan{}, err
		}
		fmt.Fprintf(&sb, "(deny file-write* (subpath %s))\n", quoted)
		fmt.Fprintf(&sb, "(deny file-read-data (subpath %s))\n", quoted)
	}
	for _, dir := range sockets.dirs {
		if isUnderProtectedSeatRoot(dir) {
			quoted, err := encodeSBPLLiteral(dir)
			if err != nil {
				return Plan{}, err
			}
			fmt.Fprintf(&sb, "(allow file-write* (subpath %s))\n", quoted)
			fmt.Fprintf(&sb, "(allow file-read-data (subpath %s))\n", quoted)
		}
	}
	if !p.UnixSocketOnly {
		if family == "ipv4" || family == "both" {
			fmt.Fprintf(&sb, "(allow network-outbound (remote tcp4 \"localhost:%d\"))\n", p.ProxyPort)
		}
		if family == "ipv6" || family == "both" {
			fmt.Fprintf(&sb, "(allow network-outbound (remote tcp6 \"localhost:%d\"))\n", p.ProxyPort)
		}
		if p.AllowLocalTCPListen {
			sb.WriteString("(allow network-bind (local tcp4 \"localhost:*\"))\n")
			sb.WriteString("(allow network-inbound (local tcp4 \"localhost:*\"))\n")
		}
	}
	for _, dir := range sockets.dirs {
		quoted, err := encodeSBPLLiteral(dir)
		if err != nil {
			return Plan{}, err
		}
		fmt.Fprintf(&sb, "(allow network-bind (local unix-socket (subpath %s)))\n", quoted)
		fmt.Fprintf(&sb, "(allow network-inbound (local unix-socket (subpath %s)))\n", quoted)
		fmt.Fprintf(&sb, "(allow network-outbound (remote unix-socket (subpath %s)))\n", quoted)
	}
	for _, endpoint := range sockets.endpoints {
		quoted, err := encodeSBPLLiteral(endpoint)
		if err != nil {
			return Plan{}, err
		}
		fmt.Fprintf(&sb, "(allow network-outbound (remote unix-socket (literal %s)))\n", quoted)
	}

	profile := sb.String()
	if err := b.ValidateProfileForPolicy(p, profile); err != nil {
		return Plan{}, fmt.Errorf("seatfirewall: internal SBPL validation failed: %w", err)
	}
	return Plan{
		Backend:  b.Name(),
		DryRun:   true,
		SeatName: p.SeatName,
		SeatUID:  p.SeatUID,
		Anchor:   profilePath,
		Rules:    profile,
		ApplyCommands: []string{
			fmt.Sprintf("sudo curator-seat up %s", p.SeatName),
		},
		TeardownCommand: fmt.Sprintf("sudo curator-seat down %s", p.SeatName),
		InspectCommand:  fmt.Sprintf("sudo curator-seat status %s", p.SeatName),
	}, nil
}

// ValidateRules mechanically parses an SBPL profile (SeatFirewall interface)
// without pinning a specific proxy port. Refuses any PF user/group rules,
// unknown SBPL directives, wildcard network allows, local TCP listen grants,
// or inverted rule ordering (fail-closed).
func (b *MacOSSeatbeltBackend) ValidateRules(seatUID uint32, profile string) error {
	return b.validateSBPL(seatUID, false, 0, "both", false, profile, nil)
}

// ValidateProfile mechanically validates an SBPL profile against an exact
// seat UID, expected loopback proxy port (0 = unix-socket-only, zero TCP
// allows), and IPv6 permission ("ipv4" when allowIPv6=false, "both" when true).
// Refuses local TCP listen rules (fail-closed); use ValidateProfileForPolicy
// or ValidateProfileFamilyWithOptions for opted-in local TCP listen profiles.
func (b *MacOSSeatbeltBackend) ValidateProfile(seatUID uint32, proxyPort uint16, allowIPv6 bool, profile string) error {
	family := "ipv4"
	if allowIPv6 {
		family = "both"
	}
	return b.ValidateProfileFamily(seatUID, proxyPort, family, profile)
}

// ValidateProfileFamily mechanically validates an SBPL profile against an exact
// seat UID, proxy port (0 = unix-socket-only), and exact loopback IP family
// ("ipv4", "ipv6", or "both"), failing closed on local TCP listen rules.
func (b *MacOSSeatbeltBackend) ValidateProfileFamily(seatUID uint32, proxyPort uint16, family string, profile string) error {
	return b.ValidateProfileFamilyWithOptions(seatUID, proxyPort, family, false, profile)
}

// ValidateProfileFamilyWithOptions mechanically validates an SBPL profile
// against exact seat UID, proxy port, loopback family, and explicit local TCP
// listen authorization (allowLocalTCPListen requires proxyPort > 0).
func (b *MacOSSeatbeltBackend) ValidateProfileFamilyWithOptions(seatUID uint32, proxyPort uint16, family string, allowLocalTCPListen bool, profile string) error {
	switch family {
	case "ipv4", "ipv6", "both":
	default:
		return fmt.Errorf("seatfirewall: invalid loopback family %q", family)
	}
	if allowLocalTCPListen && proxyPort == 0 {
		return errors.New("seatfirewall: allow_local_tcp_listen requires proxy_port > 0")
	}
	return b.validateSBPL(seatUID, true, proxyPort, family, allowLocalTCPListen, profile, nil)
}

// ValidateProfileForPolicy pins every AF_UNIX grant, parent deny, proxy port,
// loopback family, and local TCP listen permission in the profile to pol.
func ValidateProfileForPolicy(pol Policy, profile string) error {
	return NewMacOSSeatbeltBackend().ValidateProfileForPolicy(pol, profile)
}

// ValidateProfileForPolicy applies the same structural checks as ValidateRules
// with the policy's canonical paths, port, and local TCP listen constraints.
func (b *MacOSSeatbeltBackend) ValidateProfileForPolicy(pol Policy, profile string) error {
	if err := ValidatePolicy(pol); err != nil {
		return err
	}
	family, err := ResolveProxyLoopbackFamily(pol)
	if err != nil {
		return err
	}
	sockets, err := resolveSocketPolicy(pol)
	if err != nil {
		return err
	}
	port := pol.ProxyPort
	if pol.UnixSocketOnly {
		port = 0
	}
	return b.validateSBPL(pol.SeatUID, true, port, family, pol.AllowLocalTCPListen, profile, sockets)
}

type sbTokenKind int

const (
	sbLParen sbTokenKind = iota
	sbRParen
	sbAtom
	sbString
)

type sbToken struct {
	kind sbTokenKind
	val  string
}

type sbExpr struct {
	kind sbTokenKind
	val  string
	list []sbExpr
}

const (
	maxSBPLBytes = 65536
	maxSBPLDepth = 16
)

func tokenizeSBPL(src string) ([]sbToken, error) {
	if len(src) > maxSBPLBytes {
		return nil, fmt.Errorf("seatfirewall: SBPL profile exceeds %d byte limit", maxSBPLBytes)
	}
	// Reject NUL, CR, non-ASCII, and unsupported control bytes everywhere
	// (including inside comments) before tokenization.
	for i := 0; i < len(src); i++ {
		b := src[i]
		if b == '\n' || b == '\t' || (b >= 0x20 && b < 0x7f) {
			continue
		}
		return nil, fmt.Errorf("seatfirewall: forbidden byte 0x%02x in SBPL profile", b)
	}
	var out []sbToken
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case c == ';':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '(':
			out = append(out, sbToken{kind: sbLParen})
			i++
		case c == ')':
			out = append(out, sbToken{kind: sbRParen})
			i++
		case c == '"':
			i++
			start := i
			for i < len(src) && src[i] != '"' {
				if src[i] == '\\' {
					return nil, fmt.Errorf("seatfirewall: unsafe escape in SBPL string")
				}
				i++
			}
			if i >= len(src) {
				return nil, errors.New("seatfirewall: unterminated SBPL string literal")
			}
			out = append(out, sbToken{kind: sbString, val: src[start:i]})
			i++
		default:
			start := i
			for i < len(src) {
				b := src[i]
				if b == ' ' || b == '\t' || b == '\n' || b == '(' || b == ')' || b == '"' || b == ';' {
					break
				}
				i++
			}
			out = append(out, sbToken{kind: sbAtom, val: src[start:i]})
		}
	}
	return out, nil
}

func parseSBPL(src string) ([]sbExpr, error) {
	toks, err := tokenizeSBPL(src)
	if err != nil {
		return nil, err
	}
	var parseList func(pos, depth int) (sbExpr, int, error)
	parseList = func(pos, depth int) (sbExpr, int, error) {
		if depth > maxSBPLDepth {
			return sbExpr{}, pos, fmt.Errorf("seatfirewall: SBPL nesting depth exceeds %d", maxSBPLDepth)
		}
		pos++ // consume '('
		var items []sbExpr
		for pos < len(toks) {
			switch toks[pos].kind {
			case sbRParen:
				if len(items) == 0 {
					return sbExpr{}, pos, errors.New("seatfirewall: empty SBPL list ()")
				}
				return sbExpr{kind: sbLParen, list: items}, pos + 1, nil
			case sbLParen:
				child, next, err := parseList(pos, depth+1)
				if err != nil {
					return sbExpr{}, next, err
				}
				items = append(items, child)
				pos = next
			case sbAtom, sbString:
				items = append(items, sbExpr{kind: toks[pos].kind, val: toks[pos].val})
				pos++
			}
		}
		return sbExpr{}, pos, errors.New("seatfirewall: unclosed '(' in SBPL profile")
	}
	var forms []sbExpr
	for pos := 0; pos < len(toks); {
		if toks[pos].kind != sbLParen {
			return nil, fmt.Errorf("seatfirewall: unexpected top-level token %q in SBPL profile", toks[pos].val)
		}
		expr, next, err := parseList(pos, 1)
		if err != nil {
			return nil, err
		}
		forms = append(forms, expr)
		pos = next
	}
	return forms, nil
}

func isAtom(e sbExpr, want string) bool { return e.kind == sbAtom && e.val == want }

func parseLocalhostPort(raw string, checkPort bool, wantPort uint16) (uint16, error) {
	portStr, ok := strings.CutPrefix(raw, "localhost:")
	if !ok || portStr == "" || strings.TrimLeft(portStr, "0123456789") != "" {
		return 0, fmt.Errorf("seatfirewall: remote tcp target %q must be exact \"localhost:<port>\"", raw)
	}
	n, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("seatfirewall: invalid TCP port in %q", raw)
	}
	if checkPort && uint16(n) != wantPort {
		return 0, fmt.Errorf("seatfirewall: SBPL remote tcp port %d does not match expected proxy port %d", n, wantPort)
	}
	return uint16(n), nil
}

// Match each operation separately so dropping one of a directory's grants
// cannot be masked by another grant on the same path.
type socketGrant struct{ operation, filter, path string }

func (s *socketPolicy) expectedGrants() map[socketGrant]bool {
	grants := make(map[socketGrant]bool)
	for _, dir := range s.dirs {
		for _, op := range []string{"network-bind", "network-inbound", "network-outbound"} {
			grants[socketGrant{op, "subpath", dir}] = true
		}
		if isUnderProtectedSeatRoot(dir) {
			grants[socketGrant{"file-write*", "subpath", dir}] = true
			grants[socketGrant{"file-read-data", "subpath", dir}] = true
		}
	}
	for _, path := range s.endpoints {
		grants[socketGrant{"network-outbound", "literal", path}] = true
	}
	return grants
}

func (b *MacOSSeatbeltBackend) validateSBPL(seatUID uint32, checkPort bool, proxyPort uint16, family string, allowLocalTCPListen bool, profile string, sockets *socketPolicy) error {
	if seatUID == 0 || seatUID < MinSeatUID {
		return fmt.Errorf("seatfirewall: hard refusal: invalid seat UID %d (must be >= %d)", seatUID, MinSeatUID)
	}
	forms, err := parseSBPL(profile)
	if err != nil {
		return err
	}
	if len(forms) == 0 {
		return errors.New("seatfirewall: empty SBPL profile")
	}
	// Form 0 MUST be (version 1).
	if len(forms[0].list) != 2 || !isAtom(forms[0].list[0], "version") || !isAtom(forms[0].list[1], "1") {
		return errors.New("seatfirewall: SBPL profile must begin with (version 1)")
	}
	var (
		seenAllowDefault   bool
		seenDenyNetwork    bool
		seenDenySysSocket  bool
		seenDenyJobCreate  bool
		seenDenyMachReg    bool
		seenDenyAppleEvent bool
		seenDenyMachLookup bool
		seenAnyNetAllow    bool
		seenAnyMachAllow   bool
		seenAnyFileAllow   bool
		seenTCP4           bool
		seenTCP6           bool
		tcp4Port           uint16
		tcp6Port           uint16
		seenTCP4Bind       bool
		seenTCP4Inbound    bool
		seenTLSMachService bool
	)
	deniedParents := protectedSeatParentDirs
	var remaining map[socketGrant]bool
	if sockets != nil {
		deniedParents = sockets.deniedParents
		remaining = sockets.expectedGrants()
	}
	checkGrant := func(op, filter, path string) error {
		if sockets == nil {
			return nil
		}
		grant := socketGrant{op, filter, path}
		if !remaining[grant] {
			return fmt.Errorf("seatfirewall: unexpected or duplicate %s %s grant for %q", op, filter, path)
		}
		delete(remaining, grant)
		return nil
	}
	seenDenyFileWrite := make(map[string]bool, len(deniedParents))
	seenDenyFileRead := make(map[string]bool, len(deniedParents))
	allowedFileDirs := make(map[string]bool)
	allowedUnixDirs := make(map[string]bool)
	for _, form := range forms[1:] {
		items := form.list
		switch {
		case len(items) == 2 && isAtom(items[0], "allow") && isAtom(items[1], "default"):
			if seenDenyNetwork || seenDenySysSocket || seenDenyJobCreate || seenDenyMachReg || seenDenyAppleEvent || seenDenyMachLookup || len(seenDenyFileWrite) > 0 || len(seenDenyFileRead) > 0 || seenAllowDefault {
				return errors.New("seatfirewall: (allow default) must appear once before deny rules")
			}
			seenAllowDefault = true
		case len(items) == 2 && isAtom(items[0], "deny") && isAtom(items[1], "network*"):
			if seenAnyNetAllow {
				return errors.New("seatfirewall: (deny network*) must appear before network allow rules")
			}
			seenDenyNetwork = true
		case len(items) == 3 && isAtom(items[0], "deny") && isAtom(items[1], "system-socket") &&
			items[2].kind == sbLParen && len(items[2].list) == 2 &&
			isAtom(items[2].list[0], "require-not") &&
			items[2].list[1].kind == sbLParen && len(items[2].list[1].list) == 2 &&
			isAtom(items[2].list[1].list[0], "socket-domain") && isAtom(items[2].list[1].list[1], "AF_UNIX"):
			seenDenySysSocket = true
		case len(items) == 2 && isAtom(items[0], "deny") && isAtom(items[1], "job-creation"):
			seenDenyJobCreate = true
		case len(items) == 2 && isAtom(items[0], "deny") && isAtom(items[1], "mach-register"):
			seenDenyMachReg = true
		case len(items) == 2 && isAtom(items[0], "deny") && isAtom(items[1], "appleevent-send"):
			seenDenyAppleEvent = true
		case len(items) == 2 && isAtom(items[0], "deny") && isAtom(items[1], "mach-lookup"):
			if seenAnyMachAllow {
				return errors.New("seatfirewall: (deny mach-lookup) must appear before mach-lookup allow rules")
			}
			seenDenyMachLookup = true
		case len(items) >= 3 && isAtom(items[0], "allow") && isAtom(items[1], "mach-lookup"):
			if !seenDenyMachLookup {
				return errors.New("seatfirewall: (allow mach-lookup ...) must appear after (deny mach-lookup)")
			}
			machAllow := allowedMachServiceSet
			if checkPort && proxyPort == 0 {
				machAllow = allowedMachServiceBaseSet
			}
			for _, child := range items[2:] {
				if child.kind != sbLParen || len(child.list) != 2 || !isAtom(child.list[0], "global-name") || child.list[1].kind != sbString || !machAllow[child.list[1].val] {
					return fmt.Errorf("seatfirewall: unapproved (allow mach-lookup ...) entry")
				}
				if !allowedMachServiceBaseSet[child.list[1].val] {
					seenTLSMachService = true
				}
			}
			seenAnyMachAllow = true
		case len(items) == 3 && isAtom(items[0], "deny") &&
			(isAtom(items[1], "file-write*") || isAtom(items[1], "file-read-data")) &&
			items[2].kind == sbLParen && len(items[2].list) == 2 &&
			isAtom(items[2].list[0], "subpath") && items[2].list[1].kind == sbString:
			if seenAnyFileAllow {
				return errors.New("seatfirewall: cross-seat file deny rules must appear before file allow rules")
			}
			root := items[2].list[1].val
			if !slices.Contains(deniedParents, root) {
				return fmt.Errorf("seatfirewall: unrecognized cross-seat file deny root %q", root)
			}
			seen := seenDenyFileRead
			if isAtom(items[1], "file-write*") {
				seen = seenDenyFileWrite
			}
			if sockets != nil && seen[root] {
				return fmt.Errorf("seatfirewall: duplicate %s deny for %q", items[1].val, root)
			}
			seen[root] = true
		case len(items) == 3 && isAtom(items[0], "allow") &&
			(isAtom(items[1], "file-write*") || isAtom(items[1], "file-read-data")) &&
			items[2].kind == sbLParen && len(items[2].list) == 2 &&
			isAtom(items[2].list[0], "subpath") && items[2].list[1].kind == sbString:
			if len(seenDenyFileWrite) < len(deniedParents) || len(seenDenyFileRead) < len(deniedParents) {
				return errors.New("seatfirewall: cross-seat file allow rules must appear after all cross-seat file deny rules")
			}
			rawDir := items[2].list[1].val
			canon, err := ValidateUnixSocketDir(rawDir)
			if err != nil {
				return err
			}
			if canon != rawDir || !isUnderProtectedSeatRoot(canon) {
				return fmt.Errorf("seatfirewall: file allow subpath %q must be a canonical subdirectory of a protected seat root", rawDir)
			}
			if err := checkGrant(items[1].val, "subpath", canon); err != nil {
				return err
			}
			allowedFileDirs[canon] = true
			seenAnyFileAllow = true
		case len(items) == 3 && isAtom(items[0], "allow") && isAtom(items[1], "network-outbound") &&
			items[2].kind == sbLParen && len(items[2].list) == 3 && isAtom(items[2].list[0], "remote") &&
			(isAtom(items[2].list[1], "tcp4") || isAtom(items[2].list[1], "tcp6")) && items[2].list[2].kind == sbString:
			if !seenDenyNetwork {
				return errors.New("seatfirewall: network allow rule must appear after (deny network*)")
			}
			if checkPort && proxyPort == 0 {
				return errors.New("seatfirewall: unix-socket-only profile forbids remote tcp allow rules")
			}
			proto := items[2].list[1].val
			portVal, err := parseLocalhostPort(items[2].list[2].val, checkPort, proxyPort)
			if err != nil {
				return err
			}
			if proto == "tcp4" {
				if checkPort && family == "ipv6" {
					return errors.New("seatfirewall: unexpected remote tcp4 allow rule for IPv6-only loopback proxy")
				}
				if seenTCP4 {
					return errors.New("seatfirewall: duplicate remote tcp4 allow rule")
				}
				seenTCP4 = true
				tcp4Port = portVal
			} else {
				if checkPort && family == "ipv4" {
					return errors.New("seatfirewall: unexpected remote tcp6 allow rule when IPv6 loopback is disabled")
				}
				if seenTCP6 {
					return errors.New("seatfirewall: duplicate remote tcp6 allow rule")
				}
				seenTCP6 = true
				tcp6Port = portVal
			}
			if seenTCP4 && seenTCP6 && tcp4Port != tcp6Port {
				return fmt.Errorf("seatfirewall: mismatched remote tcp4 (%d) and tcp6 (%d) proxy ports", tcp4Port, tcp6Port)
			}
			seenAnyNetAllow = true
		case len(items) == 3 && isAtom(items[0], "allow") &&
			(isAtom(items[1], "network-bind") || isAtom(items[1], "network-inbound")) &&
			items[2].kind == sbLParen && len(items[2].list) == 3 &&
			isAtom(items[2].list[0], "local") && isAtom(items[2].list[1], "tcp4") &&
			items[2].list[2].kind == sbString && items[2].list[2].val == "localhost:*":
			if !seenDenyNetwork {
				return errors.New("seatfirewall: network allow rule must appear after (deny network*)")
			}
			if !allowLocalTCPListen {
				return fmt.Errorf("seatfirewall: unauthorized %s local tcp4 rule (allow_local_tcp_listen is disabled)", items[1].val)
			}
			if checkPort && proxyPort == 0 {
				return errors.New("seatfirewall: unix-socket-only profile forbids local tcp4 listen rules")
			}
			if isAtom(items[1], "network-bind") {
				if seenTCP4Bind {
					return errors.New("seatfirewall: duplicate local tcp4 network-bind allow rule")
				}
				seenTCP4Bind = true
			} else {
				if seenTCP4Inbound {
					return errors.New("seatfirewall: duplicate local tcp4 network-inbound allow rule")
				}
				seenTCP4Inbound = true
			}
			seenAnyNetAllow = true
		case len(items) == 3 && isAtom(items[0], "allow") &&
			(isAtom(items[1], "network-bind") || isAtom(items[1], "network-inbound") || isAtom(items[1], "network-outbound")) &&
			items[2].kind == sbLParen && len(items[2].list) == 3 &&
			isAtom(items[2].list[1], "unix-socket") &&
			items[2].list[2].kind == sbLParen && len(items[2].list[2].list) == 2 &&
			(isAtom(items[2].list[2].list[0], "subpath") || (sockets != nil && isAtom(items[2].list[2].list[0], "literal"))) &&
			items[2].list[2].list[1].kind == sbString:
			if !seenDenyNetwork {
				return errors.New("seatfirewall: unix-socket allow rule must appear after (deny network*)")
			}
			dirOp := items[1].val
			wantLoc := "local"
			if dirOp == "network-outbound" {
				wantLoc = "remote"
			}
			if !isAtom(items[2].list[0], wantLoc) {
				return fmt.Errorf("seatfirewall: %s unix-socket rule must use (%s unix-socket ...)", dirOp, wantLoc)
			}
			filter := items[2].list[2].list
			if err := checkGrant(dirOp, filter[0].val, filter[1].val); err != nil {
				return err
			}
			seenAnyNetAllow = true
			if isAtom(filter[0], "literal") {
				// Only an exact, prevalidated remote network-outbound grant
				// can match a literal. It never backs a file allow.
				continue
			}
			rawDir := filter[1].val
			canon, err := ValidateUnixSocketDir(rawDir)
			if err != nil {
				return err
			}
			if canon != rawDir {
				return fmt.Errorf("seatfirewall: unix-socket subpath %q is not canonical (want %q)", rawDir, canon)
			}
			allowedUnixDirs[canon] = true
		default:
			return fmt.Errorf("seatfirewall: forbidden or unrecognized SBPL form starting with %q", items[0].val)
		}
	}
	if !seenDenyNetwork {
		return errors.New("seatfirewall: SBPL profile missing required (deny network*)")
	}
	if !seenDenySysSocket {
		return errors.New("seatfirewall: SBPL profile missing required (deny system-socket (require-not (socket-domain AF_UNIX)))")
	}
	if !seenDenyJobCreate {
		return errors.New("seatfirewall: SBPL profile missing required (deny job-creation)")
	}
	if !seenDenyMachReg {
		return errors.New("seatfirewall: SBPL profile missing required (deny mach-register)")
	}
	if !seenDenyAppleEvent {
		return errors.New("seatfirewall: SBPL profile missing required (deny appleevent-send)")
	}
	if !seenDenyMachLookup {
		return errors.New("seatfirewall: SBPL profile missing required (deny mach-lookup)")
	}
	if sockets != nil && !seenAllowDefault {
		return errors.New("seatfirewall: SBPL profile missing required (allow default)")
	}
	for _, root := range deniedParents {
		if !seenDenyFileWrite[root] || !seenDenyFileRead[root] {
			return fmt.Errorf("seatfirewall: SBPL profile missing required cross-seat file isolation deny rules for %q", root)
		}
	}
	for grant := range remaining {
		return fmt.Errorf("seatfirewall: missing %s %s grant for %q", grant.operation, grant.filter, grant.path)
	}
	for dir := range allowedFileDirs {
		if !allowedUnixDirs[dir] {
			return fmt.Errorf("seatfirewall: SBPL file allow subpath %q is not backed by an allowlisted unix-socket directory", dir)
		}
	}
	if seenTLSMachService && !seenTCP4 && !seenTCP6 {
		return errors.New("seatfirewall: unix-socket-only profile forbids TLS trustd mach-lookup grants")
	}
	if checkPort && proxyPort > 0 {
		if (family == "ipv4" || family == "both") && !seenTCP4 {
			return fmt.Errorf("seatfirewall: SBPL profile missing required loopback tcp4 allow rule for port %d", proxyPort)
		}
		if (family == "ipv6" || family == "both") && !seenTCP6 {
			return fmt.Errorf("seatfirewall: SBPL profile missing required loopback tcp6 allow rule for port %d", proxyPort)
		}
	}
	if allowLocalTCPListen {
		if !seenTCP4Bind {
			return errors.New("seatfirewall: SBPL profile missing required (allow network-bind (local tcp4 \"localhost:*\")) rule")
		}
		if !seenTCP4Inbound {
			return errors.New("seatfirewall: SBPL profile missing required (allow network-inbound (local tcp4 \"localhost:*\")) rule")
		}
	}
	return nil
}
