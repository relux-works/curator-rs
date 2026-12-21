// Package seatfirewall defines the cross-platform per-seat egress firewall
// policy interface and dry-run macOS PF sub-anchor compiler/validator.
//
// This package intentionally performs ZERO live firewall mutations: it plans,
// compiles, and mechanically validates strictly per-UID seat rules so that
// operator traffic, host PF anchors, VPN utun routing, and sibling seats can
// never be affected.
package seatfirewall

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// MacOSAnchorPrefix is the direct-child macOS PF anchor prefix under
	// Apple's built-in com.apple/* hierarchy. Every seat gets its own isolated
	// direct child sub-anchor: com.apple/works.relux.curator-seat-<seat>.
	//
	// macOS /etc/pf.conf evaluates `anchor "com.apple/*"`, which matches ONLY
	// 1-level direct children (`com.apple/<name>`) and silently skips 2-level
	// grandchildren (`com.apple/<parent>/<child>`).
	MacOSAnchorPrefix       = "com.apple/works.relux.curator-seat"
	LegacyMacOSAnchorPrefix = "com.apple/works.relux.haligward-seat"

	// MaxMacOSPFAnchorChildLen is PF_ANCHOR_NAME_SIZE - 1 on macOS/OpenBSD
	// (63 bytes for the child anchor segment under "com.apple/").
	MaxMacOSPFAnchorChildLen = 63

	// MinSeatUID is the minimum macOS user UID eligible for seat firewalling.
	// System/daemon accounts (< 500) and root (0) are always hard-refused.
	MinSeatUID uint32 = 500

	// MaxUnixSocketPathBytes bounds both the original and canonical socket path.
	MaxUnixSocketPathBytes = 100
)

var validSeatNameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,28}$`)

// Policy describes the desired egress boundary for a single isolated seat UID.
type Policy struct {
	SeatName string `json:"seat_name"`
	// Execution optionally names the exact authorized execution ID for this seat
	// (e.g. "<seat>-lead") so standalone Plan enforces exact execution ownership
	// under /opt/curator/{run,voxloom} without accepting arbitrary <seat>-* prefixes.
	Execution string `json:"execution,omitempty"`
	SeatUID   uint32 `json:"seat_uid"`

	// OperatorUID and SudoUID identify the human operator accounts that MUST
	// NEVER match SeatUID (hard refusal prevents self-lockout).
	OperatorUID uint32 `json:"operator_uid,omitempty"`
	SudoUID     uint32 `json:"sudo_uid,omitempty"`

	// ProxyPort is the loopback TCP port of curator-proxy permitted for this
	// seat on lo0. When UnixSocketOnly is true, ProxyPort may be 0 and ALL
	// outbound TCP/UDP egress (including loopback TCP) is blocked while
	// AF_UNIX domain sockets remain accessible via filesystem/peercred ACLs.
	// PF cannot attribute ICMP/ICMPv6 to a UID; restricting raw sockets requires
	// separate OS seat privilege controls.
	ProxyPort      uint16 `json:"proxy_port,omitempty"`
	UnixSocketOnly bool   `json:"unix_socket_only,omitempty"`

	// AllowLoopbackIPv6 additionally permits loopback TCP to [::1]:ProxyPort
	// when ProxyLoopbackFamily is unset.
	AllowLoopbackIPv6 bool `json:"allow_loopback_ipv6,omitempty"`

	// ProxyLoopbackFamily pins the exact loopback IP family allowed for ProxyPort:
	// "" (defaults to "ipv4", or "both" if AllowLoopbackIPv6 is true),
	// "ipv4" (127.0.0.1 only), "ipv6" ([::1] only), or "both".
	ProxyLoopbackFamily string `json:"proxy_loopback_family,omitempty"`

	// UnixSocketDirs lists canonical absolute directories where the seat may
	// bind/accept/connect AF_UNIX sockets (Seatbelt SBPL backend). Broad roots
	// such as /, /tmp, /var/run, /opt/curator/run are hard-refused.
	UnixSocketDirs []string `json:"unix_socket_dirs,omitempty"`

	// UnixSocketEndpoints grants client-only access to exact AF_UNIX paths.
	UnixSocketEndpoints []string `json:"unix_socket_endpoints,omitempty"`

	// AllowLocalTCPListen explicitly opts an eligible seat (e.g. agy) into
	// macOS Seatbelt IPv4 local TCP bind+listen rules required for embedded
	// ephemeral loopback listeners. Default false (fail-closed); forbidden when
	// UnixSocketOnly is true.
	AllowLocalTCPListen bool `json:"allow_local_tcp_listen,omitempty"`
}

// Plan is the dry-run compilation output produced by a SeatFirewall backend.
type Plan struct {
	Backend         string   `json:"backend"`
	DryRun          bool     `json:"dry_run"`
	SeatName        string   `json:"seat_name"`
	SeatUID         uint32   `json:"seat_uid"`
	Anchor          string   `json:"anchor"`
	Rules           string   `json:"rules"`
	ApplyCommands   []string `json:"apply_commands"`
	TeardownCommand string   `json:"teardown_command"`
	InspectCommand  string   `json:"inspect_command"`
}

// SeatFirewall is the cross-platform policy compilation and validation port.
// macOS PF is implemented first; Linux nftables (meta skuid) plugs into this
// exact interface in a subsequent milestone.
type SeatFirewall interface {
	Name() string
	Plan(p Policy) (Plan, error)
	ValidateRules(seatUID uint32, rules string) error
}

// MacOSPFBackend compiles and mechanically validates per-seat macOS PF
// sub-anchor rules strictly scoped to a single seat UID.
type MacOSPFBackend struct{}

// NewMacOSPFBackend returns the dry-run macOS PF SeatFirewall implementation.
func NewMacOSPFBackend() *MacOSPFBackend { return &MacOSPFBackend{} }

// Name returns the backend identifier.
func (*MacOSPFBackend) Name() string { return "macos-pf-subanchor" }

// ValidatePolicy enforces all hard UID, seat-name, and port safety invariants.
func ValidatePolicy(p Policy) error {
	if !validSeatNameRE.MatchString(p.SeatName) {
		return fmt.Errorf("seatfirewall: invalid seat name %q (must match %s)", p.SeatName, validSeatNameRE.String())
	}
	if p.SeatUID == 0 {
		return errors.New("seatfirewall: hard refusal: root UID 0 is forbidden")
	}
	if p.SeatUID < MinSeatUID {
		return fmt.Errorf("seatfirewall: hard refusal: system UID %d < %d is forbidden", p.SeatUID, MinSeatUID)
	}
	if p.OperatorUID != 0 && p.SeatUID == p.OperatorUID {
		return fmt.Errorf("seatfirewall: hard refusal: seat UID %d matches operator UID", p.SeatUID)
	}
	if p.SudoUID != 0 && p.SeatUID == p.SudoUID {
		return fmt.Errorf("seatfirewall: hard refusal: seat UID %d matches SUDO_UID", p.SeatUID)
	}
	if !p.UnixSocketOnly && p.ProxyPort == 0 {
		return errors.New("seatfirewall: proxy_port must be > 0 unless unix_socket_only is true")
	}
	if p.UnixSocketOnly && p.AllowLocalTCPListen {
		return errors.New("seatfirewall: unix_socket_only forbids allow_local_tcp_listen")
	}
	return nil
}

func subAnchorWithPrefix(prefix, seatName string) (string, error) {
	if !validSeatNameRE.MatchString(seatName) {
		return "", fmt.Errorf("seatfirewall: invalid seat name %q", seatName)
	}
	anchor := prefix + "-" + seatName
	child, ok := strings.CutPrefix(anchor, "com.apple/")
	if !ok || strings.Contains(child, "/") {
		return "", fmt.Errorf("seatfirewall: invalid macOS PF anchor depth for %q (must be direct child of com.apple)", anchor)
	}
	if len(child) == 0 || len(child) > MaxMacOSPFAnchorChildLen {
		return "", fmt.Errorf("seatfirewall: macOS PF child anchor %q exceeds %d bytes", child, MaxMacOSPFAnchorChildLen)
	}
	return anchor, nil
}

// SubAnchorForSeat returns the isolated per-seat macOS PF direct child
// sub-anchor path (`com.apple/works.relux.curator-seat-<seat>`).
//
// macOS /etc/pf.conf evaluates `anchor "com.apple/*"`, which matches only
// 1-level direct children (`com.apple/<name>`), never 2-level grandchildren.
func SubAnchorForSeat(seatName string) (string, error) {
	return subAnchorWithPrefix(MacOSAnchorPrefix, seatName)
}

// LegacySubAnchorForSeat returns the pre-rename per-seat macOS PF direct child
// sub-anchor path (`com.apple/works.relux.haligward-seat-<seat>`) so legacy PF
// verification and purge never leave stale rules behind during migration.
func LegacySubAnchorForSeat(seatName string) (string, error) {
	return subAnchorWithPrefix(LegacyMacOSAnchorPrefix, seatName)
}

// AllSubAnchorsForSeat returns both current and legacy per-seat PF anchors.
func AllSubAnchorsForSeat(seatName string) ([]string, error) {
	cur, err := SubAnchorForSeat(seatName)
	if err != nil {
		return nil, err
	}
	leg, err := LegacySubAnchorForSeat(seatName)
	if err != nil {
		return nil, err
	}
	return []string{cur, leg}, nil
}

// Plan hard-refuses macOS PF user/group rules because XNU pf_socket_lookup()
// deadlocks on tcbinfo.ipi_lock vs so_lock during loopback simultaneous close.
// Callers MUST use MacOSSeatbeltBackend instead.
func (b *MacOSPFBackend) Plan(p Policy) (Plan, error) {
	if err := ValidatePolicy(p); err != nil {
		return Plan{}, err
	}
	return Plan{}, ErrPFUserRulesDeadlock
}

// ValidateRules hard-refuses any macOS PF ruleset containing `user` or `group`
// clauses to prevent XNU tcbinfo.ipi_lock kernel deadlocks.
func (*MacOSPFBackend) ValidateRules(seatUID uint32, rules string) error {
	if seatUID == 0 || seatUID < MinSeatUID {
		return fmt.Errorf("seatfirewall: hard refusal: invalid seat UID %d (must be >= %d)", seatUID, MinSeatUID)
	}
	return rejectPFUserOrGroupRules(rules)
}

// ValidateLoadedRules hard-refuses any macOS PF ruleset containing `user` or
// `group` clauses.
func (b *MacOSPFBackend) ValidateLoadedRules(seatUID uint32, _ uint16, rules string) error {
	return b.ValidateRules(seatUID, rules)
}

func rejectPFUserOrGroupRules(rules string) error {
	for idx, raw := range strings.Split(rules, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = strings.TrimSpace(line[:hash])
		}
		for _, tok := range strings.Fields(line) {
			lt := strings.ToLower(tok)
			if lt == "user" || lt == "group" {
				return fmt.Errorf("line %d: %w", idx+1, ErrPFUserRulesDeadlock)
			}
		}
	}
	return ErrPFUserRulesDeadlock
}
