// Command curator-firewall compiles and mechanically validates dry-run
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
	"syscall"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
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
		fmt.Fprintf(stderr, "curator-firewall: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage (DRY-RUN ONLY — macOS Seatbelt SBPL; ZERO PF user/group rules):
  curator-firewall plan     --seat <name> --uid <uid> [--proxy-port <port> | --unix-only] [--family ipv4|ipv6|both | --ipv6] [--allow-local-tcp-listen] [--unix-dir <path>]... [--unix-endpoint <path>]... [--json]
  curator-firewall validate --uid <uid> --rules <path> [--seat <name>] [--proxy-port <port> | --unix-only] [--family ipv4|ipv6|both | --ipv6] [--allow-local-tcp-listen] [--unix-dir <path>]... [--unix-endpoint <path>]...
`)
}

func cmdPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seat := fs.String("seat", "", "seat name")
	uid := fs.Uint64("uid", 0, "seat OS UID (>= 500, never root or operator)")
	proxyPort := fs.Uint("proxy-port", 0, "loopback TCP port of curator-proxy")
	unixOnly := fs.Bool("unix-only", false, "deny all TCP/UDP including loopback TCP")
	allowIPv6 := fs.Bool("ipv6", false, "also allow [::1]:proxy-port loopback TCP (shorthand for --family both)")
	family := fs.String("family", "", "exact loopback IP family: ipv4, ipv6, or both")
	allowLocalTCPListen := fs.Bool("allow-local-tcp-listen", false, "explicitly allow IPv4 local TCP bind+inbound for eligible harnesses (e.g. agy); forbidden with --unix-only")
	var unixDirs, unixEndpoints stringSliceFlag
	fs.Var(&unixDirs, "unix-dir", "allowlisted canonical AF_UNIX socket directory (repeatable)")
	fs.Var(&unixEndpoints, "unix-endpoint", "allowlisted canonical AF_UNIX client socket endpoint (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON plan")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "curator-firewall: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if *uid > math.MaxUint32 {
		fmt.Fprintln(stderr, "curator-firewall: --uid must be <= 4294967295")
		return 2
	}
	if *proxyPort > 65535 {
		fmt.Fprintln(stderr, "curator-firewall: --proxy-port must be <= 65535")
		return 2
	}
	if *unixOnly && *proxyPort > 0 {
		fmt.Fprintln(stderr, "curator-firewall: --unix-only cannot be combined with --proxy-port")
		return 2
	}
	if *unixOnly && (*family != "" || *allowIPv6) {
		fmt.Fprintln(stderr, "curator-firewall: --family/--ipv6 cannot be combined with --unix-only")
		return 2
	}
	if *unixOnly && *allowLocalTCPListen {
		fmt.Fprintln(stderr, "curator-firewall: --allow-local-tcp-listen cannot be combined with --unix-only")
		return 2
	}

	var sudoUID uint32
	if raw := strings.TrimSpace(os.Getenv("SUDO_UID")); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			fmt.Fprintf(stderr, "curator-firewall: malformed SUDO_UID %q\n", raw)
			return 2
		}
		sudoUID = uint32(parsed)
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	pol := seatfirewall.Policy{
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
	}
	if len(unixEndpoints) > 0 {
		pol.UnixSocketEndpoints = unixEndpoints
	}
	plan, err := fw.Plan(pol)
	if err != nil {
		fmt.Fprintf(stderr, "curator-firewall: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(plan); err != nil {
			fmt.Fprintf(stderr, "curator-firewall: encode plan: %v\n", err)
			return 1
		}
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
	seat := fs.String("seat", "", "optional expected seat name (enables full policy grant verification)")
	uid := fs.Uint64("uid", 0, "expected seat OS UID")
	rulesPath := fs.String("rules", "", "path to SBPL profile file to validate")
	proxyPort := fs.Uint("proxy-port", 0, "optional expected loopback proxy port")
	unixOnly := fs.Bool("unix-only", false, "forbid all TCP allow rules")
	allowIPv6 := fs.Bool("ipv6", false, "allow [::1]:proxy-port TCP rule (shorthand for --family both)")
	family := fs.String("family", "", "exact loopback IP family: ipv4, ipv6, or both")
	allowLocalTCPListen := fs.Bool("allow-local-tcp-listen", false, "explicitly expect IPv4 local TCP bind+inbound rules (requires --proxy-port)")
	var unixDirs, unixEndpoints stringSliceFlag
	fs.Var(&unixDirs, "unix-dir", "expected canonical AF_UNIX socket directory (requires --seat)")
	fs.Var(&unixEndpoints, "unix-endpoint", "expected canonical AF_UNIX client socket endpoint (requires --seat)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "curator-firewall: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if *uid > math.MaxUint32 {
		fmt.Fprintln(stderr, "curator-firewall: --uid must be <= 4294967295")
		return 2
	}
	if *proxyPort > 65535 {
		fmt.Fprintln(stderr, "curator-firewall: --proxy-port must be <= 65535")
		return 2
	}
	if *unixOnly && (*family != "" || *allowIPv6) {
		fmt.Fprintln(stderr, "curator-firewall: --family/--ipv6 cannot be combined with --unix-only")
		return 2
	}
	if *unixOnly && *proxyPort > 0 {
		fmt.Fprintln(stderr, "curator-firewall: --unix-only cannot be combined with --proxy-port")
		return 2
	}
	if *unixOnly && *allowLocalTCPListen {
		fmt.Fprintln(stderr, "curator-firewall: --allow-local-tcp-listen cannot be combined with --unix-only")
		return 2
	}
	if (*family != "" || *allowIPv6 || *allowLocalTCPListen) && *proxyPort == 0 {
		fmt.Fprintln(stderr, "curator-firewall: --family/--ipv6/--allow-local-tcp-listen requires --proxy-port")
		return 2
	}
	if (len(unixDirs) > 0 || len(unixEndpoints) > 0) && strings.TrimSpace(*seat) == "" {
		fmt.Fprintln(stderr, "curator-firewall: --unix-dir/--unix-endpoint requires --seat")
		return 2
	}
	if *rulesPath == "" {
		fmt.Fprintln(stderr, "curator-firewall: --rules is required")
		return 2
	}
	const maxRulesBytes = 65536
	f, err := os.OpenFile(*rulesPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		fmt.Fprintf(stderr, "curator-firewall: read rules: %v\n", err)
		return 1
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		fmt.Fprintf(stderr, "curator-firewall: stat rules: %v\n", err)
		return 1
	}
	if !info.Mode().IsRegular() {
		fmt.Fprintln(stderr, "curator-firewall: INVALID: rules path must be a regular file")
		return 1
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRulesBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "curator-firewall: read rules: %v\n", err)
		return 1
	}
	if len(raw) > maxRulesBytes {
		fmt.Fprintf(stderr, "curator-firewall: INVALID: rules file exceeds %d byte limit\n", maxRulesBytes)
		return 1
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	if strings.TrimSpace(*seat) != "" {
		pol := seatfirewall.Policy{
			SeatName:            strings.TrimSpace(*seat),
			SeatUID:             uint32(*uid),
			ProxyPort:           uint16(*proxyPort),
			UnixSocketOnly:      *unixOnly,
			AllowLoopbackIPv6:   *allowIPv6,
			ProxyLoopbackFamily: *family,
			UnixSocketDirs:      unixDirs,
			AllowLocalTCPListen: *allowLocalTCPListen,
		}
		if len(unixEndpoints) > 0 {
			pol.UnixSocketEndpoints = unixEndpoints
		}
		err = fw.ValidateProfileForPolicy(pol, string(raw))
	} else if *unixOnly || *proxyPort > 0 {
		fam, ferr := seatfirewall.ResolveProxyLoopbackFamily(seatfirewall.Policy{
			AllowLoopbackIPv6:   *allowIPv6,
			ProxyLoopbackFamily: *family,
		})
		if ferr != nil {
			fmt.Fprintf(stderr, "curator-firewall: %v\n", ferr)
			return 2
		}
		err = fw.ValidateProfileFamilyWithOptions(uint32(*uid), uint16(*proxyPort), fam, *allowLocalTCPListen, string(raw))
	} else {
		err = fw.ValidateRules(uint32(*uid), string(raw))
	}
	if err != nil {
		fmt.Fprintf(stderr, "curator-firewall: INVALID: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "OK: Seatbelt SBPL egress profile mechanically validated for uid %d (zero PF user/group rules)\n", *uid)
	return 0
}
