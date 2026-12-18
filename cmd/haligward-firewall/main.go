// Command haligward-firewall compiles and mechanically validates dry-run
// per-seat macOS Seatbelt (SBPL) egress-isolation profiles. It performs ZERO
// live kernel/PF mutations and NEVER emits PF user/group rules.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/relux-works/haligward/internal/seatfirewall"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "plan":
		return cmdPlan(args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "haligward-firewall: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage (DRY-RUN ONLY — macOS Seatbelt SBPL; ZERO PF user/group rules):
  haligward-firewall plan     --seat <name> --uid <uid> [--proxy-port <port> | --unix-only] [--family ipv4|ipv6|both | --ipv6] [--allow-local-tcp-listen] [--unix-dir <path>]... [--json]
  haligward-firewall validate --uid <uid> --rules <path> [--proxy-port <port> | --unix-only] [--family ipv4|ipv6|both | --ipv6] [--allow-local-tcp-listen]
`)
}

func cmdPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seat := fs.String("seat", "", "seat name")
	uid := fs.Uint64("uid", 0, "seat OS UID (>= 500, never root or operator)")
	proxyPort := fs.Uint("proxy-port", 0, "loopback TCP port of haligward-proxy")
	unixOnly := fs.Bool("unix-only", false, "deny all TCP/UDP including loopback TCP")
	allowIPv6 := fs.Bool("ipv6", false, "also allow [::1]:proxy-port loopback TCP (shorthand for --family both)")
	family := fs.String("family", "", "exact loopback IP family: ipv4, ipv6, or both")
	allowLocalTCPListen := fs.Bool("allow-local-tcp-listen", false, "explicitly allow IPv4 local TCP bind+inbound for eligible harnesses (e.g. agy); forbidden with --unix-only")
	var unixDirs stringSliceFlag
	fs.Var(&unixDirs, "unix-dir", "allowlisted canonical AF_UNIX socket directory (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON plan")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *uid > math.MaxUint32 {
		fmt.Fprintln(stderr, "haligward-firewall: --uid must be <= 4294967295")
		return 2
	}
	if *proxyPort > 65535 {
		fmt.Fprintln(stderr, "haligward-firewall: --proxy-port must be <= 65535")
		return 2
	}
	if *unixOnly && (*family != "" || *allowIPv6) {
		fmt.Fprintln(stderr, "haligward-firewall: --family/--ipv6 cannot be combined with --unix-only")
		return 2
	}
	if *unixOnly && *allowLocalTCPListen {
		fmt.Fprintln(stderr, "haligward-firewall: --allow-local-tcp-listen cannot be combined with --unix-only")
		return 2
	}

	var sudoUID uint32
	if raw := os.Getenv("SUDO_UID"); raw != "" {
		if parsed, err := strconv.ParseUint(raw, 10, 32); err == nil {
			sudoUID = uint32(parsed)
		}
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	plan, err := fw.Plan(seatfirewall.Policy{
		SeatName:            *seat,
		SeatUID:             uint32(*uid),
		OperatorUID:         uint32(os.Getuid()),
		SudoUID:             sudoUID,
		ProxyPort:           uint16(*proxyPort),
		UnixSocketOnly:      *unixOnly,
		AllowLoopbackIPv6:   *allowIPv6,
		ProxyLoopbackFamily: *family,
		UnixSocketDirs:      unixDirs,
		AllowLocalTCPListen: *allowLocalTCPListen,
	})
	if err != nil {
		fmt.Fprintf(stderr, "haligward-firewall: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(plan)
		return 0
	}
	fmt.Fprintf(stdout, "Backend:  %s (DRY-RUN ONLY — ZERO PF USER/GROUP RULES)\n", plan.Backend)
	fmt.Fprintf(stdout, "Profile:  %s\n", plan.Anchor)
	fmt.Fprintf(stdout, "Teardown: %s\n", plan.TeardownCommand)
	fmt.Fprintf(stdout, "Inspect:  %s\n\n", plan.InspectCommand)
	fmt.Fprint(stdout, plan.Rules)
	return 0
}

func cmdValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	uid := fs.Uint64("uid", 0, "expected seat OS UID")
	rulesPath := fs.String("rules", "", "path to SBPL profile file to validate")
	proxyPort := fs.Uint("proxy-port", 0, "optional expected loopback proxy port")
	unixOnly := fs.Bool("unix-only", false, "forbid all TCP allow rules")
	allowIPv6 := fs.Bool("ipv6", false, "allow [::1]:proxy-port TCP rule (shorthand for --family both)")
	family := fs.String("family", "", "exact loopback IP family: ipv4, ipv6, or both")
	allowLocalTCPListen := fs.Bool("allow-local-tcp-listen", false, "explicitly expect IPv4 local TCP bind+inbound rules (requires --proxy-port)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *uid > math.MaxUint32 {
		fmt.Fprintln(stderr, "haligward-firewall: --uid must be <= 4294967295")
		return 2
	}
	if *proxyPort > 65535 {
		fmt.Fprintln(stderr, "haligward-firewall: --proxy-port must be <= 65535")
		return 2
	}
	if *unixOnly && (*family != "" || *allowIPv6) {
		fmt.Fprintln(stderr, "haligward-firewall: --family/--ipv6 cannot be combined with --unix-only")
		return 2
	}
	if *unixOnly && *proxyPort > 0 {
		fmt.Fprintln(stderr, "haligward-firewall: --unix-only cannot be combined with --proxy-port")
		return 2
	}
	if *unixOnly && *allowLocalTCPListen {
		fmt.Fprintln(stderr, "haligward-firewall: --allow-local-tcp-listen cannot be combined with --unix-only")
		return 2
	}
	if (*family != "" || *allowIPv6 || *allowLocalTCPListen) && *proxyPort == 0 {
		fmt.Fprintln(stderr, "haligward-firewall: --family/--ipv6/--allow-local-tcp-listen requires --proxy-port")
		return 2
	}
	if *rulesPath == "" {
		fmt.Fprintln(stderr, "haligward-firewall: --rules is required")
		return 2
	}
	const maxRulesBytes = 65536
	f, err := os.Open(*rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "haligward-firewall: read rules: %v\n", err)
		return 1
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxRulesBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "haligward-firewall: read rules: %v\n", err)
		return 1
	}
	if len(raw) > maxRulesBytes {
		fmt.Fprintf(stderr, "haligward-firewall: INVALID: rules file exceeds %d byte limit\n", maxRulesBytes)
		return 1
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	if *unixOnly || *proxyPort > 0 {
		fam, ferr := seatfirewall.ResolveProxyLoopbackFamily(seatfirewall.Policy{
			AllowLoopbackIPv6:   *allowIPv6,
			ProxyLoopbackFamily: *family,
		})
		if ferr != nil {
			fmt.Fprintf(stderr, "haligward-firewall: %v\n", ferr)
			return 2
		}
		err = fw.ValidateProfileFamilyWithOptions(uint32(*uid), uint16(*proxyPort), fam, *allowLocalTCPListen, string(raw))
	} else {
		err = fw.ValidateRules(uint32(*uid), string(raw))
	}
	if err != nil {
		fmt.Fprintf(stderr, "haligward-firewall: INVALID: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "OK: Seatbelt SBPL egress profile mechanically validated for uid %d (zero PF user/group rules)\n", *uid)
	return 0
}
