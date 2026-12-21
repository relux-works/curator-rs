// Package gitops shells out to system git for clone, fetch, ref resolution,
// and snapshot extraction (Spec §8.2). Snapshots are extracted from the
// object database so their bytes never depend on the acquiring machine's git
// configuration or the repository's attributes (environments §1.2).
//
// Declared git URLs reach clone as untrusted input. Restricting the
// transport protocols blocks remote-helper URLs such as ext::sh -c ... which
// would otherwise execute arbitrary commands during installation.
package gitops

import (
	"bufio"
	"bytes"
	"fmt"
	"github.com/relux-works/curator-rs/internal/identity"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AllowedProtocols is the GIT_ALLOW_PROTOCOL value for every network
// operation.
const AllowedProtocols = "file:git:http:https:ssh"

// maxSnapshotFileBytes bounds one extracted file (decompression bomb guard).
var maxSnapshotFileBytes int64 = 512 << 20

// ResolvedRef is a reference resolved to a commit.
type ResolvedRef struct {
	Kind   string
	Ref    string
	Commit string
}

func run(dir string, args ...string) (string, error) {
	return runWithEnv(dir, append(os.Environ(), "GIT_ALLOW_PROTOCOL="+AllowedProtocols), args...)
}

// draftAllowedEnv is the explicit allow-list of ambient names honoured on
// the draft literal-URL lane (repository-transport §5: environment
// overrides remain NOT imported). Every other ambient name is dropped by
// construction, so no GIT_* override (GIT_SSH*, GIT_PROXY_COMMAND,
// GIT_EXEC_PATH, GIT_DIR, GIT_SSL_*, GIT_CURL_*, GIT_TRACE*, GIT_HTTP_*,
// GIT_CONFIG*, GIT_TEMPLATE_DIR, GIT_NAMESPACE,
// GIT_ALTERNATE_OBJECT_DIRECTORIES, …) and no proxy name (http_proxy,
// https_proxy, all_proxy, no_proxy in any case) can reach git. Matching is
// case-insensitive so a differently-cased spelling cannot survive on
// Windows, where process environment names are case-insensitive.
//
// Honoured, and why: PATH (tooling; the ssh binary below resolves through
// it — the draft lane's tooling bound, unlike the resolved lane's pinned
// tooling); HOME/USERPROFILE (only so OpenSSH finds its compiled-in
// default known_hosts and default identity files); TMPDIR/TMP/TEMP (temp
// files); TZ (dates); SYSTEMROOT/WINDIR/COMSPEC/PATHEXT/SYSTEMDRIVE
// (Windows process essentials); SSH_AUTH_SOCK (agent credentials);
// GIT_ASKPASS (the only HTTPS credential channel on this lane: it supplies
// credentials, it cannot redirect the endpoint). LOCALAPPDATA/APPDATA are
// deliberately absent: git-for-windows needs them only for credential
// helpers and caches, which this lane disables, so no entry requires them.
// SSH_ASKPASS is absent: BatchMode below disables every prompt, so it is
// inert. XDG_CONFIG_HOME is absent: the pinned GIT_CONFIG_GLOBAL below
// already overrides it. Locale is pinned, not honoured (see below).
var draftAllowedEnv = []string{
	"PATH",
	"HOME",
	"USERPROFILE",
	"TMPDIR",
	"TMP",
	"TEMP",
	"TZ",
	"SYSTEMROOT",
	"WINDIR",
	"COMSPEC",
	"PATHEXT",
	"SYSTEMDRIVE",
	"SSH_AUTH_SOCK",
	"GIT_ASKPASS",
}

// isDraftAllowedEnv reports whether an ambient name is honoured on the
// draft lane. Case-insensitive for the Windows spelling.
func isDraftAllowedEnv(name string) bool {
	for _, allowed := range draftAllowedEnv {
		if strings.EqualFold(name, allowed) {
			return true
		}
	}
	return false
}

// draftSSHOptions is the curator-owned ssh hardening for the draft lane,
// mirroring the resolved lane's ExactSSHCommand core where it applies
// without pinned paths: no user or system ssh configuration is read
// (-F empty below), no proxy or forwarding, no prompts, host-key
// validation never disabled. Identities and known_hosts are deliberately
// NOT pinned: the compiled-in defaults (~/.ssh/known_hosts, default
// identity files) plus the agent stay in force.
// Bound connection setup like the resolved transport; otherwise Apple's
// Network.framework-backed ssh may wait indefinitely on an unreachable host.
var draftSSHOptions = []string{
	"BatchMode=yes",
	"ConnectTimeout=15",
	"StrictHostKeyChecking=yes",
	"ProxyCommand=none",
	"ProxyJump=none",
	"PermitLocalCommand=no",
	"ForwardAgent=no",
	"ClearAllForwardings=yes",
	"RequestTTY=no",
	"CanonicalizeHostname=no",
	"UpdateHostKeys=no",
	"ConnectionAttempts=1",
}

// draftSSHCommand renders the curator-owned ssh command for GIT_SSH_COMMAND
// with the empty ssh config path shell-quoted. GIT_SSH_COMMAND (not a
// GIT_SSH wrapper file) is used so no extra executable is materialized and
// git-for-windows' bundled sh/ssh resolve through the honoured PATH; the
// single-quoted POSIX form is honoured by that sh on every platform.
func draftSSHCommand(emptyConfig string) string {
	var out strings.Builder
	out.WriteString("ssh -F ")
	out.WriteString(shellQuote(emptyConfig))
	for _, option := range draftSSHOptions {
		out.WriteString(" -o ")
		out.WriteString(option)
	}
	return out.String()
}

// shellQuote quotes one word for POSIX sh (and git-for-windows' bundled
// sh): single quotes with embedded quotes escaped. Fixed option words need
// no quoting; only the temp path is quoted.
func shellQuote(word string) string {
	return "'" + strings.ReplaceAll(word, "'", "'\\''") + "'"
}

// isolatedGitConfigArgs pins transport security per git invocation, before
// the subcommand (git -c key=value clone/fetch/remote …). credential.helper
// is already implied empty by the pinned empty user/system configuration
// for a fresh clone, and http.sslVerify already defaults true, but the -c
// pins also hold against a repo-local .git/config on the fetch path, which
// the empty user/system pins do not cover. http.followRedirects is pinned
// false so a redirect to an unlisted host never leaves the lane. Proxy
// configuration is deliberately NOT pinned here: proxies are refused by the
// allow-list (environment) plus the empty user/system configuration, and
// the lane documents that it does not honour proxy environment; a repo-local
// http.proxy in a curator-owned checkout is outside the user-configuration
// threat model.
var isolatedGitConfigArgs = []string{
	"-c", "http.sslVerify=true",
	"-c", "http.followRedirects=false",
	"-c", "credential.helper=",
}

// withIsolatedConfigArgs prepends the transport pins before one git
// subcommand's arguments.
func withIsolatedConfigArgs(args []string) []string {
	out := make([]string, 0, len(args)+len(isolatedGitConfigArgs))
	out = append(out, isolatedGitConfigArgs...)
	out = append(out, args...)
	return out
}

// isolatedGitEnv builds the environment for the draft literal-URL lane
// from the explicit allow-list plus pinned isolation. User and system git
// configuration files are pointed at a fresh empty file (created per call
// so no path is shared or reused), config selection from the environment is
// absent by construction, interactive prompts stay disabled, the protocol
// comes from the lane (GIT_PROTOCOL_FROM_USER=0), and ssh runs the
// curator-owned command with a fresh empty ssh config (host aliases,
// ProxyCommand, IdentityFile and every other ~/.ssh/config entry are not
// read). The caller must run exactly the returned cleanup.
func isolatedGitEnv() (env []string, cleanup func(), err error) {
	emptyGit, err := os.CreateTemp("", "curator-gitconfig-*")
	if err != nil {
		return nil, nil, fmt.Errorf("isolating git configuration: %w", err)
	}
	emptyGitName := emptyGit.Name()
	if err := emptyGit.Close(); err != nil {
		_ = os.Remove(emptyGitName)
		return nil, nil, fmt.Errorf("isolating git configuration: %w", err)
	}
	emptySSH, err := os.CreateTemp("", "curator-sshconfig-*")
	if err != nil {
		_ = os.Remove(emptyGitName)
		return nil, nil, fmt.Errorf("isolating ssh configuration: %w", err)
	}
	emptySSHName := emptySSH.Name()
	if err := emptySSH.Close(); err != nil {
		_ = os.Remove(emptyGitName)
		_ = os.Remove(emptySSHName)
		return nil, nil, fmt.Errorf("isolating ssh configuration: %w", err)
	}
	cleanup = func() {
		_ = os.Remove(emptyGitName)
		_ = os.Remove(emptySSHName)
	}
	ambient := os.Environ()
	env = make([]string, 0, len(ambient)+16)
	for _, entry := range ambient {
		name := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			name = entry[:index]
		}
		if !isDraftAllowedEnv(name) {
			continue
		}
		env = append(env, entry)
	}
	env = append(env,
		"LANG=C",
		"LC_ALL=C",
		"GIT_CONFIG_GLOBAL="+emptyGitName,
		"GIT_CONFIG_SYSTEM="+emptyGitName,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ALLOW_PROTOCOL="+AllowedProtocols,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_SSH_COMMAND="+draftSSHCommand(emptySSHName),
	)
	return env, cleanup, nil
}

// processError preserves the execution cause without adding process status to
// nonempty Git output: draft transport classification consumes that output as
// a closed diagnostic grammar. Empty output instead reports the process cause.
type processError struct {
	cause  error
	detail string
}

func (e *processError) Error() string {
	if e.detail != "" {
		return e.detail
	}
	return e.cause.Error()
}

func (e *processError) Unwrap() error { return e.cause }

// gitCommand enables Windows long paths before Git reads repository metadata.
// Local core.longpaths alone can take effect too late for object access, so
// clone, subsequent commands and streamed object readers share this option.
func gitCommand(args ...string) *exec.Cmd {
	return exec.Command("git", append([]string{"-c", "core.longpaths=true"}, args...)...) // #nosec G204 -- fixed binary; callers build validated arguments
}

// runWithEnv runs one git invocation with an explicit environment.
func runWithEnv(dir string, env []string, args ...string) (string, error) {
	cmd := gitCommand(args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("git %s failed: %w", strings.Join(args, " "), &processError{cause: err, detail: detail})
	}
	return strings.TrimSpace(stdout.String()), nil
}

// Clone clones a remote URL into destination. It refuses suspicious URLs
// (empty or dash-prefixed) and passes the URL positionally after "--".
func Clone(remoteURL, destination string) error {
	return cloneWith(remoteURL, destination, run)
}

// CloneIsolated is the draft literal-URL lane's clone: identical to Clone
// except the invocation runs on the allow-list environment with pinned
// transport (no user or system git configuration — no
// insteadOf/pushInsteadOf, url rewriting, helpers, includes, or
// core.sshCommand from configuration files — no ambient GIT_* override,
// no proxy environment, and the curator-owned ssh command with an empty ssh
// config), independent of HOME.
func CloneIsolated(remoteURL, destination string) error {
	return cloneWith(remoteURL, destination, func(dir string, args ...string) (string, error) {
		env, cleanup, err := isolatedGitEnv()
		if err != nil {
			return "", err
		}
		defer cleanup()
		return runWithEnv(dir, env, withIsolatedConfigArgs(args)...)
	})
}

func cloneWith(remoteURL, destination string, runFn func(dir string, args ...string) (string, error)) error {
	trimmed := strings.TrimSpace(remoteURL)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("refusing to clone suspicious git URL: %q", remoteURL)
	}
	if _, err := os.Stat(destination); err == nil {
		return fmt.Errorf("clone destination already exists: %s", destination)
	}
	if err := CheckCloneDestination(destination); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	// gitCommand supplies the early process option; retain the local setting
	// for later repository consumers outside this package too.
	if _, err := runFn("", "clone", "--config", "core.longpaths=true", "--", trimmed, destination); err != nil {
		_ = os.RemoveAll(destination)
		return fmt.Errorf("git clone failed for %s -> %s: %w", remoteURL, destination, err)
	}
	return nil
}

// EnsureRepo verifies dir is a git repository.
func EnsureRepo(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return fmt.Errorf("not a git repository: %s", dir)
	}
	return nil
}

// Resolve resolves a ref of the given kind to a commit (Spec §8.2): tag via
// refs/tags/<v>^{commit}, revision via <v>^{commit}, branch preferring
// refs/remotes/origin/<v> and falling back to a local head.
func Resolve(repo, kind, value string) (ResolvedRef, error) {
	if err := EnsureRepo(repo); err != nil {
		return ResolvedRef{}, err
	}
	var commit string
	var err error
	switch kind {
	case "tag":
		commit, err = revParse(repo, "refs/tags/"+value+"^{commit}")
	case "revision":
		commit, err = revParse(repo, value+"^{commit}")
	case "branch":
		commit, err = revParse(repo, "refs/remotes/origin/"+value)
		if err != nil {
			commit, err = revParse(repo, "refs/heads/"+value)
		}
	default:
		return ResolvedRef{}, fmt.Errorf("unknown ref kind: %s", kind)
	}
	if err != nil {
		return ResolvedRef{}, err
	}
	return ResolvedRef{Kind: kind, Ref: value, Commit: commit}, nil
}

func revParse(repo, spec string) (string, error) {
	out, err := run(repo, "rev-parse", "--verify", spec)
	if err != nil {
		return "", fmt.Errorf("could not resolve %s in %s: %w", spec, repo, err)
	}
	if out == "" {
		return "", fmt.Errorf("could not resolve %s in %s", spec, repo)
	}
	return out, nil
}

// HasRemote reports whether repo declares at least one remote. Absence
// and failure are distinct: a successful empty enumeration reports
// (false, nil) and Fetch treats it as a no-op, while a failed enumeration
// reports (false, err) and Fetch propagates the error instead of
// succeeding with a stale tree.
func HasRemote(repo string) (bool, error) {
	return hasRemoteWith(repo, run)
}

func hasRemoteWith(repo string, runFn func(dir string, args ...string) (string, error)) (bool, error) {
	out, err := runFn(repo, "remote")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) != "", nil
}

// Fetch updates a repository: all remotes, tags, prune. A repository
// with no remotes (for example an origin-less configured checkout) is a
// successful no-op: there is nothing to refresh and no network to touch.
// The origin-less skip happens only after a successful empty remote
// enumeration; a failed enumeration fails the fetch.
func Fetch(repo string) error {
	return fetchWith(repo, run)
}

// FetchIsolated is the draft literal-URL lane's fetch: identical to Fetch
// except the invocation runs on the allow-list environment with pinned
// transport, like CloneIsolated, independent of HOME.
func FetchIsolated(repo string) error {
	env, cleanup, err := isolatedGitEnv()
	if err != nil {
		return err
	}
	defer cleanup()
	return fetchWith(repo, func(dir string, args ...string) (string, error) {
		return runWithEnv(dir, env, withIsolatedConfigArgs(args)...)
	})
}

// FetchURLIsolated refreshes one repository from an explicitly resolved
// endpoint. It never consults the checkout's configured remotes, so an
// explicit draft refresh follows the current machine endpoint plan rather
// than a possibly stale origin URL. Heads and tags are mapped into the same
// local refs used by Resolve.
func FetchURLIsolated(repo, remoteURL string) error {
	args, err := fetchURLArgs(repo, remoteURL)
	if err != nil {
		return err
	}
	env, cleanup, err := isolatedGitEnv()
	if err != nil {
		return err
	}
	defer cleanup()
	_, err = runWithEnv(repo, env, withIsolatedConfigArgs(args)...)
	return err
}

// FetchURL refreshes one repository from an explicitly resolved endpoint
// like FetchURLIsolated, but over the operator's configured transport, the
// one Clone uses: ambient git and ssh configuration under the network
// protocol allowlist. It never consults or rewrites the checkout's configured
// remotes, so a cache whose stored origin is stale, or names a transport this
// machine cannot authenticate, still refreshes from the endpoint the caller
// asked for.
func FetchURL(repo, remoteURL string) error {
	if err := ValidateFetchEndpoint(remoteURL); err != nil {
		return err
	}
	args, err := fetchURLArgs(repo, lowerURLScheme(remoteURL))
	if err != nil {
		return err
	}
	_, err = run(repo, args...)
	return err
}

// fetchSchemes are the URL schemes of the descriptor contract, matched case
// insensitively.
var fetchSchemes = map[string]bool{"https": true, "http": true, "git": true, "ssh": true}

// scpSchemeHosts are hosts a scp-like address without a user may not name:
// `https:path` is an opaque scheme spelling, not an SSH host.
var scpSchemeHosts = map[string]bool{"http": true, "https": true, "ssh": true, "git": true, "file": true, "ftp": true, "ftps": true, "ext": true, "fd": true}

const maxFetchEndpoint = 4096

var errFetchEndpoint = fmt.Errorf("refusing to fetch from a git endpoint that carries credentials or a malformed authority")

// ValidateFetchEndpoint admits exactly the network sources the identity parser
// reads whose git destination is the host their identity binding names,
// minus the ones that carry credentials. Everything else refuses before any
// git call, with a fixed error that never contains the endpoint:
//   - identity.Parse must accept the endpoint as a network source, so a
//     non-empty port, an IPv6 host, a non-portable identity or a percent
//     escape refuses. The URL checks below also refuse an empty port, every
//     bracketed authority and every URL that does not parse, which the
//     identity parser lets through or reads as a scp address;
//   - the host git contacts must equal the host of the canonical binding. A
//     URL form must parse as a URL, without the identity parser's scp
//     fallback, and its authority is the destination; a scp-like form uses
//     git's own split;
//   - user information appears only on ssh and scp-like forms, as a user name
//     that is non-empty, has no ':' and does not start with '-', and on a
//     scp-like form it equals the identity parser's user;
//   - where git reads a leading letter and ':' as a drive (Git for Windows), a
//     scp-like form with a one-letter host and no user refuses;
//   - the URL scheme is https, http, git or ssh, in any case, with no `x::`
//     remote-helper transport, opaque `scheme:` spelling, query or fragment;
//   - the endpoint is valid UTF-8 without control characters, whitespace or
//     backslash, does not start with '-' and is at most 4096 bytes.
func ValidateFetchEndpoint(endpoint string) error {
	if endpoint == "" || len(endpoint) > maxFetchEndpoint || !utf8.ValidString(endpoint) ||
		strings.HasPrefix(endpoint, "-") || strings.ContainsAny(endpoint, "?#%\\") {
		return errFetchEndpoint
	}
	for _, character := range endpoint {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return errFetchEndpoint
		}
	}
	canonical, err := identity.Parse(endpoint)
	if err != nil || canonical == "" {
		return errFetchEndpoint
	}
	boundHost, _, _ := strings.Cut(canonical, "/")
	host, ok := fetchDestination(endpoint)
	if !ok || strings.ToLower(host) != boundHost {
		return errFetchEndpoint
	}
	return nil
}

// fetchDestination returns the host git contacts for endpoint, after checking
// its scheme and user information. ok is false for a spelling outside the
// descriptor contract.
func fetchDestination(endpoint string) (host string, ok bool) {
	if scheme, rest, found := strings.Cut(endpoint, "://"); found {
		if !fetchSchemes[strings.ToLower(scheme)] {
			return "", false
		}
		// The identity parser refuses a port but not an empty one
		// (`https://h:/p`); no ':' in the host covers both, and bracketed
		// hosts with them.
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Host == "" || parsed.Opaque != "" || strings.ContainsAny(parsed.Host, ":[]") {
			return "", false
		}
		if parsed.User != nil {
			authority, _, _ := strings.Cut(rest, "/")
			user := authority[:strings.LastIndex(authority, "@")]
			_, hasPassword := parsed.User.Password()
			if !strings.EqualFold(scheme, "ssh") || hasPassword || !validFetchUser(user) || parsed.User.Username() != user {
				return "", false
			}
		}
		return parsed.Hostname(), true
	}
	user, host, path, ok := gitSCPSplit(endpoint)
	if !ok || path == "" || strings.HasPrefix(path, ":") || (user != "" && !validFetchUser(user)) {
		return "", false
	}
	// git's user must be the identity parser's: `user:secret@h:path` makes git
	// contact host `user`, and a bracketed scp host is not one the parser reads.
	identityUser, identityHost, identityOK := identity.SCPUserHost(endpoint)
	if !identityOK || identityUser != user || !strings.EqualFold(identityHost, host) {
		return "", false
	}
	if user == "" && scpSchemeHosts[strings.ToLower(host)] {
		return "", false
	}
	if user == "" && gitReadsDrivePrefix && len(host) == 1 && isASCIILetter(host[0]) {
		return "", false
	}
	return host, true
}

// gitReadsDrivePrefix reports whether git reads an address that starts with
// one letter and ':' as a local drive path. Git for Windows does (connect.c
// url_is_local_not_ssh, has_dos_drive_prefix), so there `c:org/repo.git`
// names a directory while the identity parser binds host `c`. A user in
// front (`git@c:org/repo.git`) keeps it a scp address on every platform.
var gitReadsDrivePrefix = runtime.GOOS == "windows"

func isASCIILetter(character byte) bool {
	return ('a' <= character && character <= 'z') || ('A' <= character && character <= 'Z')
}

// gitSCPSplit splits a scp-like address the way git's connect.c does. The
// host may be bracketed, introduced by a leading '[' or by "@[" (host_end).
// The path starts after the first ':' that follows that bracket, and the
// user is everything before the host part's last '@', which is how ssh
// splits the user@host argument git hands it. A spelling git cannot use (no
// ':' after the bracket, as with "@[" in a path) does not split.
func gitSCPSplit(endpoint string) (user, host, path string, ok bool) {
	start := 0
	if at := strings.Index(endpoint, "@["); at >= 0 {
		start = at + 1
	}
	end := 0
	if start < len(endpoint) && endpoint[start] == '[' {
		if closing := strings.Index(endpoint[start+1:], "]"); closing >= 0 {
			end = start + 1 + closing
		}
	}
	colon := strings.Index(endpoint[end:], ":")
	if colon < 0 {
		return "", "", "", false
	}
	colon += end
	hostPart := endpoint[:colon]
	if at := strings.LastIndex(hostPart, "@"); at >= 0 {
		return hostPart[:at], hostPart[at+1:], endpoint[colon+1:], true
	}
	return "", hostPart, endpoint[colon+1:], true
}

func validFetchUser(user string) bool {
	return user != "" && !strings.HasPrefix(user, "-") && !strings.ContainsAny(user, ":/")
}

// lowerURLScheme lowercases a URL endpoint's scheme for git's argv only: the
// descriptor contract matches schemes in any case, git does not, and the
// identity binding compares the caller's own spelling.
func lowerURLScheme(endpoint string) string {
	if scheme, rest, found := strings.Cut(endpoint, "://"); found {
		return strings.ToLower(scheme) + "://" + rest
	}
	return endpoint
}

// fetchURLArgs validates an explicit fetch endpoint and maps its heads and
// tags into the same local refs Resolve reads.
func fetchURLArgs(repo, remoteURL string) ([]string, error) {
	trimmed := strings.TrimSpace(remoteURL)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return nil, fmt.Errorf("refusing to fetch from suspicious git URL")
	}
	if err := EnsureRepo(repo); err != nil {
		return nil, err
	}
	return []string{
		"fetch", "--force", "--prune", "--no-write-fetch-head", "--", trimmed,
		"+refs/heads/*:refs/remotes/origin/*",
		"+refs/tags/*:refs/tags/*",
	}, nil
}

// FetchCommitIsolated requests one locked object ID from the repository's
// origin. It does not fetch tags or branches, so callers cannot accidentally
// advance a symbolic reference while replaying a lock.
func FetchCommitIsolated(repo, commit string) error {
	if err := validateLockedCommit(commit); err != nil {
		return err
	}
	env, cleanup, err := isolatedGitEnv()
	if err != nil {
		return err
	}
	defer cleanup()
	if err := EnsureRepo(repo); err != nil {
		return err
	}
	_, err = runWithEnv(repo, env, withIsolatedConfigArgs([]string{"fetch", "--no-tags", "--no-write-fetch-head", "origin", commit})...)
	return err
}

// RepositoryObjectFormat returns the storage object format declared by a
// Git repository. Locked replay uses it to bind object IDs to the repository
// that supplied them; checking hex width alone does not establish that bind.
func RepositoryObjectFormat(repo string) (string, error) {
	if err := EnsureRepo(repo); err != nil {
		return "", err
	}
	output, err := run(repo, "rev-parse", "--show-object-format")
	if err != nil {
		return "", err
	}
	format := strings.TrimSpace(output)
	if format != "sha1" && format != "sha256" {
		return "", fmt.Errorf("unsupported Git object format %q", format)
	}
	return format, nil
}

// FetchCommitFromURLIsolated initializes a private object database when
// needed, then requests only the given locked object ID from remoteURL. The
// repository path is retained so subsequent frozen reads can authenticate the
// same object without consulting a tag or branch.
func FetchCommitFromURLIsolated(repo, remoteURL, commit string) error {
	if err := validateLockedCommit(commit); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(remoteURL)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("refusing to fetch from suspicious git URL")
	}
	created := false
	if _, err := os.Lstat(repo); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// A missing exact-commit cache has the same metadata layout as a
		// clone. Admit it before parents or isolated configuration are written.
		if err := CheckCloneDestination(repo); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(repo), 0o755); err != nil {
			return err
		}
		created = true
	}
	env, cleanup, err := isolatedGitEnv()
	if err != nil {
		return err
	}
	defer cleanup()
	if created {
		if _, err := runWithEnv("", env, withIsolatedConfigArgs([]string{"init", "--quiet", repo})...); err != nil {
			_ = os.RemoveAll(repo)
			return err
		}
	} else if err := EnsureRepo(repo); err != nil {
		return err
	}
	_, err = runWithEnv(repo, env, withIsolatedConfigArgs([]string{"fetch", "--no-tags", "--no-write-fetch-head", trimmed, commit})...)
	return err
}

func validateLockedCommit(commit string) error {
	if len(commit) != 40 && len(commit) != 64 {
		return fmt.Errorf("refusing non-full locked Git object ID")
	}
	for _, character := range commit {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return fmt.Errorf("refusing non-canonical locked Git object ID")
		}
	}
	return nil
}

func fetchWith(repo string, runFn func(dir string, args ...string) (string, error)) error {
	if err := EnsureRepo(repo); err != nil {
		return err
	}
	has, err := hasRemoteWith(repo, runFn)
	if err != nil {
		return err
	}
	if !has {
		return nil
	}
	_, err = runFn(repo, "fetch", "--all", "--tags", "--prune")
	return err
}

// Extract materializes the tree of a commit into destination from the git
// object database (Spec core §6.2, §6.5; environments §1.2).
//
// Every regular-file entry of the commit's tree is written with exactly its
// committed blob bytes. Entries are listed with "git ls-tree -r -l -z" and
// blob bytes are read with "git cat-file --batch", which returns raw objects
// and never applies core.autocrlf, text/eol attributes, clean/smudge filters,
// or export-subst; the snapshot is therefore a function of the commit alone.
// The former "git archive" path did apply those conversions and so produced
// machine-dependent bytes.
//
// Refused: symbolic links (mode 120000), gitlinks/submodules (160000), any
// non-blob entry, empty or escaping paths and ".git" components, two tree
// paths that map to one platform path (case-insensitive collisions on such
// filesystems), entries that already exist under destination, and blobs
// larger than maxSnapshotFileBytes. Every refusal that needs no blob bytes
// is decided from the listing before cat-file starts, so a refused
// extraction writes nothing; a failure while streaming removes what this
// call wrote. Mode 100755 is preserved as 0o755; every other regular file is
// written 0o644.
func Extract(repo, commit, destination string) error {
	if err := EnsureRepo(repo); err != nil {
		return err
	}
	if strings.TrimSpace(commit) == "" || strings.HasPrefix(commit, "-") {
		return fmt.Errorf("refusing suspicious commit operand: %q", commit)
	}
	tree, err := revParse(repo, commit+"^{tree}")
	if err != nil {
		return err
	}
	entries, err := listTree(repo, tree)
	if err != nil {
		return err
	}
	return extractEntries(repo, entries, destination)
}

func extractEntries(repo string, entries []treeEntry, destination string) error {
	destRoot, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	created := false
	if info, err := os.Lstat(destRoot); os.IsNotExist(err) {
		created = true
	} else if err != nil {
		return err
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("snapshot destination is not a regular directory")
	}
	if err := os.MkdirAll(destRoot, 0o755); err != nil {
		return err
	}
	plan, err := planWrites(destRoot, entries)
	if err != nil {
		if created {
			_ = os.RemoveAll(destRoot)
		}
		return err
	}
	if err := writeBlobs(repo, plan); err != nil {
		if created {
			_ = os.RemoveAll(destRoot)
		} else {
			for _, entry := range plan {
				_ = os.Remove(entry.target)
			}
		}
		return err
	}
	return nil
}

// treeEntry is one "git ls-tree -r -l -z" record plus its planned target.
type treeEntry struct {
	mode   string
	kind   string
	oid    string
	size   int64
	path   string
	target string
}

// UnsupportedLinkError identifies a Git symbolic-link path that cannot be
// materialized as an immutable regular-file snapshot. Callers that apply a
// narrower source selection can refine this refusal when the link intersects
// the selected package path, without weakening snapshot extraction.
type UnsupportedLinkError struct {
	Path string
}

func (e *UnsupportedLinkError) Error() string {
	return fmt.Sprintf("links in git snapshots are unsupported: %q", e.Path)
}

// listTree lists the recursive contents of tree and refuses every entry that
// is not a regular blob. Output framing (verified on git 2.50):
// "<mode> <type> <oid> <size>\t<path>\0" per entry under -l -z, the size
// space-padded, "-" for non-blobs and "BAD" for an object the repository
// cannot read; paths unquoted.
func listTree(repo, tree string) ([]treeEntry, error) {
	cmd := gitCommand("-C", repo, "ls-tree", "-r", "-l", "-z", "--full-tree", tree)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git ls-tree failed in %s: %s", repo, strings.TrimSpace(stderr.String()))
	}
	return parseTreeListing(repo, stdout.Bytes())
}

func parseTreeListing(repo string, raw []byte) ([]treeEntry, error) {
	var entries []treeEntry
	for _, record := range bytes.Split(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		meta, path, ok := bytes.Cut(record, []byte{'\t'})
		if !ok {
			return nil, fmt.Errorf("malformed ls-tree record in %s: %q", repo, record)
		}
		fields := strings.Fields(string(meta))
		if len(fields) != 4 {
			return nil, fmt.Errorf("malformed ls-tree record in %s: %q", repo, record)
		}
		entry := treeEntry{mode: fields[0], kind: fields[1], oid: fields[2], path: string(path)}
		switch {
		case entry.mode == "120000":
			return nil, &UnsupportedLinkError{Path: entry.path}
		case entry.mode == "160000" || entry.kind == "commit":
			return nil, fmt.Errorf("unsupported entry type in git snapshot (submodule): %q", entry.path)
		case entry.kind != "blob" || (entry.mode != "100644" && entry.mode != "100755"):
			return nil, fmt.Errorf("unsupported entry type in git snapshot: %s %s %q", entry.mode, entry.kind, entry.path)
		}
		if fields[3] == "BAD" {
			return nil, fmt.Errorf("missing or unreadable object in git snapshot: %s %q", entry.oid, entry.path)
		}
		size, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil || size < 0 {
			return nil, fmt.Errorf("malformed ls-tree record in %s: %q", repo, record)
		}
		entry.size = size
		entries = append(entries, entry)
	}
	return entries, nil
}

// safeTarget maps a tree path to a destination path, rejecting empty names,
// absolute paths, escapes, and ".git" components (git's own verify_path
// refuses that name, case-insensitively).
func safeTarget(destRoot, name string) (string, error) {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsRune(name, '\\') {
		return "", fmt.Errorf("unsafe path in git snapshot: %q", name)
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == "." || component == ".." || strings.EqualFold(component, ".git") {
			return "", fmt.Errorf("unsafe path in git snapshot: %q", name)
		}
	}
	target := filepath.Join(destRoot, filepath.FromSlash(name))
	rel, err := filepath.Rel(destRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe path in git snapshot: %q", name)
	}
	return target, nil
}

// planWrites decides every refusal that needs no blob bytes before cat-file
// starts: path safety, the size bound from the listing, two tree paths that
// map to one platform path, and entries already present under destRoot.
//
// Tree paths differing only in case map to one platform path on
// case-insensitive filesystems. When two planned targets fold to the same
// key the destination filesystem is probed once; on a case-sensitive
// filesystem the distinct paths coexist, on a case-insensitive one the pair
// is refused (Spec core §2, §6.2). The fold is compared per path component:
// two entries whose directory prefixes fold together (Dir/x.txt + dir/y.txt),
// or a file that folds onto a planned directory (Dir/x.txt + dir), collide on
// a case-folding destination even though their full paths differ, so every
// ancestor prefix of every planned target is tracked folded alongside the
// folded full paths and any such collision is refused with the same
// diagnostic. Any other folding a filesystem applies is caught by the
// existence check writeBlobs repeats before each file.
func planWrites(destRoot string, entries []treeEntry) ([]treeEntry, error) {
	plan := make([]treeEntry, 0, len(entries))
	exact := map[string]bool{}
	folded := map[string]bool{}
	foldedDirs := map[string]string{}
	caseInsensitive, probed := false, false
	foldedDest := func() (bool, error) {
		if !probed {
			var err error
			caseInsensitive, err = destinationFoldsCase(destRoot)
			if err != nil {
				return false, err
			}
			probed = true
		}
		return caseInsensitive, nil
	}
	for _, entry := range entries {
		target, err := safeTarget(destRoot, entry.path)
		if err != nil {
			return nil, err
		}
		if entry.size > maxSnapshotFileBytes {
			return nil, fmt.Errorf("file too large in git snapshot: %q", entry.path)
		}
		if exact[target] {
			return nil, fmt.Errorf("duplicate path in git snapshot: %q", entry.path)
		}
		exact[target] = true
		key := strings.ToLower(target)
		if folded[key] {
			insensitive, err := foldedDest()
			if err != nil {
				return nil, err
			}
			if insensitive {
				return nil, fmt.Errorf("duplicate platform path in git snapshot: %q", entry.path)
			}
		}
		folded[key] = true
		// A file that folds onto a planned directory prefix with a different
		// spelling collides on a case-folding destination. An exact file over
		// an exact planned prefix cannot come from a committed tree; it stays
		// admitted here and is refused while streaming, as before.
		if first, ok := foldedDirs[key]; ok && first != target {
			insensitive, err := foldedDest()
			if err != nil {
				return nil, err
			}
			if insensitive {
				return nil, fmt.Errorf("duplicate platform path in git snapshot: %q", entry.path)
			}
		}
		components := strings.Split(entry.path, "/")
		prefix := ""
		for _, component := range components[:len(components)-1] {
			if prefix == "" {
				prefix = component
			} else {
				prefix += "/" + component
			}
			prefixTarget := filepath.Join(destRoot, filepath.FromSlash(prefix))
			if info, err := os.Lstat(prefixTarget); err == nil {
				if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					return nil, fmt.Errorf("snapshot destination traverses a link or non-directory: %q", prefix)
				}
			} else if !os.IsNotExist(err) {
				return nil, err
			}

			prefixKey := strings.ToLower(prefixTarget)
			if first, ok := foldedDirs[prefixKey]; ok {
				// The same directory shared by many entries is admitted;
				// only a differently-spelled prefix that folds onto it
				// collides. The first spelling is kept, so further
				// spellings on a case-sensitive destination keep admitting
				// against it exactly as their full paths do.
				if first != prefixTarget {
					insensitive, err := foldedDest()
					if err != nil {
						return nil, err
					}
					if insensitive {
						return nil, fmt.Errorf("duplicate platform path in git snapshot: %q", entry.path)
					}
				}
				continue
			}
			// A directory prefix that folds onto a planned file collides,
			// the reverse order of the file-over-prefix check above.
			if folded[prefixKey] {
				insensitive, err := foldedDest()
				if err != nil {
					return nil, err
				}
				if insensitive {
					return nil, fmt.Errorf("duplicate platform path in git snapshot: %q", entry.path)
				}
			}
			foldedDirs[prefixKey] = prefixTarget
		}
		if _, err := os.Lstat(target); err == nil {
			return nil, fmt.Errorf("duplicate platform path in git snapshot: %q", entry.path)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		entry.target = target
		plan = append(plan, entry)
	}
	return plan, nil
}

// destinationFoldsCase reports whether destRoot's filesystem maps two names
// differing only in case to one file, by creating and removing a probe file.
func destinationFoldsCase(destRoot string) (bool, error) {
	probe, err := os.CreateTemp(destRoot, ".curator-case-probe-*a")
	if err != nil {
		return false, err
	}
	name := probe.Name()
	_ = probe.Close()
	defer func() { _ = os.Remove(name) }()
	_, err = os.Lstat(strings.TrimSuffix(name, "a") + "A")
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// drainBound bounds the bytes discarded from a terminated cat-file child.
const drainBound = 64 << 20

// writeBlobs streams every planned entry's blob through one
// "git cat-file --batch" process and writes it to its target. Batch framing
// (verified on git 2.50): "<oid> blob <size>\n<bytes>\n" per requested
// object; a missing object answers "<oid> missing\n". cat-file reads raw
// objects: --filters and --textconv are deliberately not passed.
//
// A mid-stream error (framing, I/O, a size that disagrees with the listing)
// must not leave git blocked on a full stdout pipe: the child is terminated
// deterministically -- stdin closed, process killed, stdout drained to
// io.Discard within drainBound -- before Wait, and the partial target is
// removed. No path reaches Wait with undrained stdout.
func writeBlobs(repo string, entries []treeEntry) error {
	if len(entries) == 0 {
		return nil
	}
	cmd := gitCommand("-C", repo, "cat-file", "--batch")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("git cat-file --batch failed in %s: %w", repo, err)
	}
	go func() {
		defer func() { _ = stdin.Close() }()
		for _, entry := range entries {
			if _, err := io.WriteString(stdin, entry.oid+"\n"); err != nil {
				return
			}
		}
	}()
	reader := bufio.NewReader(stdout)
	abort := func(partial string, err error) error {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_, _ = io.Copy(io.Discard, io.LimitReader(reader, drainBound))
		_ = cmd.Wait()
		if partial != "" {
			_ = os.Remove(partial)
		}
		return err
	}
	for _, entry := range entries {
		header, err := reader.ReadString('\n')
		if err != nil {
			return abort("", fmt.Errorf("git cat-file --batch failed in %s: %v %s", repo, err, strings.TrimSpace(stderr.String())))
		}
		fields := strings.Fields(header)
		if len(fields) != 3 || fields[0] != entry.oid || fields[1] != "blob" {
			return abort("", fmt.Errorf("unexpected git cat-file --batch response for %q: %q", entry.path, strings.TrimSpace(header)))
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size != entry.size {
			return abort("", fmt.Errorf("unexpected git cat-file --batch response for %q: %q (listed size %d)", entry.path, strings.TrimSpace(header), entry.size))
		}
		if err := os.MkdirAll(filepath.Dir(entry.target), 0o755); err != nil {
			return abort("", err)
		}
		// The planned existence check is repeated here so a folding the
		// plan's probe did not model still refuses rather than replaces.
		if _, err := os.Lstat(entry.target); err == nil {
			return abort("", fmt.Errorf("duplicate platform path in git snapshot: %q", entry.path))
		} else if !os.IsNotExist(err) {
			return abort("", err)
		}
		mode := os.FileMode(0o644)
		if entry.mode == "100755" {
			mode = 0o755
		}
		file, err := os.OpenFile(entry.target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode) // #nosec G304 -- target is escape-checked by planWrites
		if err != nil {
			return abort("", err)
		}
		if _, err := io.CopyN(file, reader, size); err != nil {
			_ = file.Close()
			return abort(entry.target, fmt.Errorf("reading blob %s for %q: %w", entry.oid, entry.path, err))
		}
		if err := file.Close(); err != nil {
			return abort(entry.target, err)
		}
		// Trailing LF after the object bytes.
		if b, err := reader.ReadByte(); err != nil || b != '\n' {
			return abort(entry.target, fmt.Errorf("unexpected git cat-file --batch framing after %q", entry.path))
		}
	}
	_ = stdin.Close()
	// Every requested object has been consumed; the child has nothing left
	// to write, so Wait cannot block on the pipe.
	_, _ = io.Copy(io.Discard, io.LimitReader(reader, drainBound))
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("git cat-file --batch failed in %s: %v %s", repo, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// HasSubmodules reports whether a snapshot declares submodules, which are
// unsupported (Spec §8.2).
func HasSubmodules(snapshot string) bool {
	_, err := os.Stat(filepath.Join(snapshot, ".gitmodules"))
	return err == nil
}
