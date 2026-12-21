// Package seatprobe implements the zero-side-effect Step-0 OS-isolation and
// credential probe harness for unprivileged macOS seat experiments.
package seatprobe

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

const DefaultIPCGroup = "curator-ipc"

var validPOSIXIdent = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)

// ValidateUserName enforces the strict unprivileged seat username contract
// (^[a-z][a-z0-9_-]{1,31}$) and hard-refuses reserved system accounts.
func ValidateUserName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("seatprobe: --user is required")
	}
	if reservedSeatUsers[strings.ToLower(trimmed)] {
		return fmt.Errorf("seatprobe: reserved/system user %q is forbidden for seat experiments", trimmed)
	}
	if !validSeatUserRe.MatchString(trimmed) {
		return fmt.Errorf("seatprobe: invalid user name %q (must match ^[a-z][a-z0-9_-]{1,31}$)", trimmed)
	}
	return nil
}

// ValidateGroupName enforces a strict macOS group name.
func ValidateGroupName(group string) error {
	trimmed := strings.TrimSpace(group)
	if trimmed == "" {
		return nil
	}
	if !validPOSIXIdent.MatchString(trimmed) {
		return fmt.Errorf("seatprobe: invalid group name %q", trimmed)
	}
	return nil
}

// PlanOptions configures read-only macOS user creation/removal plan rendering.
type PlanOptions struct {
	Seat      string
	User      string
	Home      string
	SeatsRoot string
	Group     string
}

// PlanResult holds deterministic copy-paste macOS commands for creating,
// verifying, and tearing down an unprivileged test seat account.
type PlanResult struct {
	User           string   `json:"user"`
	Home           string   `json:"home"`
	Group          string   `json:"group,omitempty"`
	CreateCommands []string `json:"create_commands"`
	VerifyCommands []string `json:"verify_commands"`
	RemoveCommands []string `json:"remove_commands"`
}

// BuildPlan validates opts and generates read-only copy-paste macOS commands.
// It performs zero OS mutations.
func BuildPlan(opts PlanOptions) (PlanResult, error) {
	_, user, home := NormalizeSeatIdentity(opts.Seat, opts.User, opts.Home, opts.SeatsRoot)
	if err := ValidateUserName(user); err != nil {
		return PlanResult{}, err
	}
	group := strings.TrimSpace(opts.Group)
	if group == "" {
		group = DefaultIPCGroup
	}
	if err := ValidateGroupName(group); err != nil {
		return PlanResult{}, err
	}
	if err := ValidateSeatHome(home, ""); err != nil {
		return PlanResult{}, err
	}
	seatsParent := filepath.Dir(home)

	createCmds := []string{
		fmt.Sprintf("sudo dseditgroup -o create %s 2>/dev/null || true", group),
		fmt.Sprintf("sudo mkdir -p %s && sudo chmod 0755 %s", seatsParent, seatsParent),
		fmt.Sprintf("sudo mkdir -p %s && sudo chown root:%s %s && sudo chmod 2770 %s", DefaultRunDir, group, DefaultRunDir, DefaultRunDir),
		fmt.Sprintf("sudo sysadminctl -addUser %s -fullName %q -home %s -shell /bin/zsh -password -", user, "Curator Seat "+user, home),
		fmt.Sprintf("sudo dscl . -create /Users/%s IsHidden 1", user),
		fmt.Sprintf("sudo mkdir -p %s", home),
		fmt.Sprintf("sudo chown -R %s:staff %s", user, home),
		fmt.Sprintf("sudo chmod 0700 %s", home),
		fmt.Sprintf("sudo dseditgroup -o edit -a %s -t user %s", user, group),
		fmt.Sprintf("sudo dseditgroup -o edit -a \"$(id -un)\" -t user %s", group),
	}

	verifyCmds := []string{
		fmt.Sprintf("curator-seat check-isolation --user %s --home %s", user, home),
		fmt.Sprintf("curator-seat probe --user %s --home %s --dry-run", user, home),
		fmt.Sprintf("curator-seat probe --user %s --home %s", user, home),
	}

	removeCmds := []string{
		fmt.Sprintf("sudo sysadminctl -deleteUser %s", user),
		fmt.Sprintf("sudo rm -rf %s", home),
		fmt.Sprintf("# Optional: remove shared IPC group when no seats remain:\n# sudo dseditgroup -o delete %s", group),
	}

	return PlanResult{
		User:           user,
		Home:           home,
		Group:          group,
		CreateCommands: createCmds,
		VerifyCommands: verifyCmds,
		RemoveCommands: removeCmds,
	}, nil
}

// RenderPlan formats PlanResult as a concise human-readable runbook.
func RenderPlan(res PlanResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Curator Step-0 Seat Plan (user=%s home=%s group=%s)\n", res.User, res.Home, res.Group)
	b.WriteString("# Read-only plan: no OS accounts, directories, or Keychains were modified.\n\n")
	b.WriteString("## 1. Create Unprivileged Seat User & Shifted Home (0700)\n")
	for _, cmd := range res.CreateCommands {
		b.WriteString(cmd + "\n")
	}
	b.WriteString("\n## 2. Verify OS Isolation & Run Credential Probes\n")
	for _, cmd := range res.VerifyCommands {
		b.WriteString(cmd + "\n")
	}
	b.WriteString("\n## 3. Clean Removal\n")
	for _, cmd := range res.RemoveCommands {
		b.WriteString(cmd + "\n")
	}
	return b.String()
}
