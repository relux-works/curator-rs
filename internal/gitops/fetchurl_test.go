package gitops

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/identity"
)

// FetchURL refuses an empty or option-shaped endpoint before running git, and
// the arguments it builds name the endpoint as a positional with the same
// head and tag refspecs as FetchURLIsolated: no configuration override, and
// so no credential helper, is added to the operator's transport.
func TestFetchURLArgs(t *testing.T) {
	repo := t.TempDir()
	for _, url := range []string{"", "   ", "--upload-pack=touch /tmp/x", "-c"} {
		if err := FetchURL(repo, url); err == nil || !strings.HasPrefix(err.Error(), "refusing to fetch") {
			t.Fatalf("FetchURL(%q) err = %v, want a refusal", url, err)
		}
	}
	if _, err := fetchURLArgs(repo, "git@example.com:team/profiles.git"); err == nil {
		t.Fatal("a directory that is not a repository was accepted")
	}
	if _, err := run(repo, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	args, err := fetchURLArgs(repo, " git@example.com:team/profiles.git ")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"fetch", "--force", "--prune", "--no-write-fetch-head", "--", "git@example.com:team/profiles.git",
		"+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*"}
	if !slices.Equal(args, want) {
		t.Fatalf("args = %q, want %q", args, want)
	}
	for _, arg := range args {
		if arg == "-c" || strings.Contains(arg, "credential") {
			t.Fatalf("args carry a configuration override: %q", args)
		}
	}
}

// FetchURL admits the descriptor contract's network endpoints and refuses,
// before git runs and without echoing the input, the ones that carry
// credentials, a malformed authority, or a destination other than the
// identity binding's host. A fake git on PATH records every invocation: each
// refused case leaves the marker empty and keeps the canary out of the error,
// and each admitted case reaches git. Refused: remote-helper transports of
// every spelling, passwords and user information outside ssh and scp,
// percent-encoding, whitespace and newlines, empty and extra-slash
// authorities, queries, fragments, opaque and option-shaped spellings, file
// and local forms, a scheme-named scp host without a user, every explicit port
// and bracketed host (the identity parser rejects non-empty ports and IPv6
// hosts; FetchURL's URL checks refuse empty ports and every bracketed or
// unparseable URL authority), paths the identity parser rejects
// (`a@b:secret@h:p`, `h:org/r@x:y`), ssh URL users that are not URL user
// information (`ssh://foo[bar]@h/p`, where the identity parser falls back to
// binding host `ssh` while git contacts `h`), an empty user or one starting
// with '-', scp addresses where git's split and the identity parser disagree
// on the user or host, and a closed "@[...]" bracket in a scp path, which git
// itself cannot use ("no path specified"). Admitted: https, http,
// git:// and ssh in any scheme case, '@', Unicode, an unmatched '[' and inner
// '-' in a path, single-character and explicit-user scheme-named scp hosts,
// trailing-dot and IDN hosts, and an inner '-' in a user.
func TestFetchURLAdmitsTheDescriptorContract(t *testing.T) {
	const c = "canary-secret-7f3a"
	refused := []string{
		"", " ", "-" + c, "--upload-pack=" + c,
		"https::https://user:" + c + "@example.invalid/team/repo.git",
		"http::https://example.invalid/" + c + ".git",
		"ext::sh -c " + c, "fd::7", "file::/tmp/" + c, "x::" + c, "1::" + c, "a_b::" + c,
		"https://user:" + c + "@example.invalid/team/repo.git",
		"https://" + c + "@example.invalid/team/repo.git",
		"https://user%3A" + c + "@example.invalid/team/repo.git",
		"http://user:" + c + "@example.invalid/team/repo.git",
		"git://user:" + c + "@example.invalid/team/repo.git",
		"git://" + c + "@example.invalid/team/repo.git",
		"file:///tmp/" + c + ".git",
		"ftp://example.invalid/" + c + ".git",
		"ssh://git:" + c + "@example.invalid/team/repo.git",
		"ssh://git:" + c + "@[::1]/team/repo.git",
		"git:" + c + "@example.invalid:team/repo.git",
		"user:" + c + "@[::1]:team/repo.git",
		"https:opaque-" + c,
		"https:///user:" + c + "@example.invalid/team/repo.git",
		"https:////user:" + c + "@example.invalid/team/repo.git",
		"https://example.invalid/team/repo.git?password=" + c,
		"https://example.invalid/team/repo.git?access_token=" + c,
		"https://example.invalid/team/repo.git?next=https://user:" + c + "@example.invalid/",
		"https://example.invalid/team/repo.git#" + c,
		"https://example.invalid/team/%2F" + c,
		"https://example.invalid/team\\" + c,
		" https://example.invalid/" + c + ".git",
		"https://example.invalid/" + c + ".git ",
		"https://example.invalid/team/repo.git\n" + c,
		"https://exa_mple.invalid/" + c + ".git",
		"https://example.invalid",
		"https://example.invalid/",
		"https://example.invalid:0/" + c + ".git",
		"https://example.invalid:65536/" + c + ".git",
		"https://example.invalid:99999/" + c + ".git",
		"https://example.invalid:/" + c + ".git",
		"https://[.]/" + c + ".git",
		"https://[:::]/" + c + ".git",
		"https://[abcd]/" + c + ".git",
		"https://[127.0.0.1]/" + c + ".git",
		"ssh://git@[abcd]/" + c + ".git",
		"git@[127.0.0.1]:" + c + ".git",
		"[:::]:" + c + ".git",
		"user:" + c + "@example.invalid:org/repo.git",
		"x:" + c + "@example.invalid:22:org/repo.git",
		"git:" + c + "@example.invalid:22:org/repo.git",
		"git@example.invalid:org/r@[" + c + "].git",
		"example.invalid:org/r@[" + c + "].git",
		"git@[::1]:team/repo.git",
		"https://[::1]:/" + c + ".git",
		"ssh://git@[::1]:/" + c + ".git",
		"https://[::ffff:127.0.0.1]/" + c + ".git",
		"https://[::ffff:7f00:1]/" + c + ".git",
		"https://example.invalid:8443/" + c + ".git",
		"https://example.invalid:1/" + c + ".git",
		"https://example.invalid:65535/" + c + ".git",
		"https://[::1]/" + c + ".git",
		"https://[2001:db8::1]:8443/" + c + ".git",
		"ssh://git@example.invalid:2222/" + c + ".git",
		"ssh://git@[::1]/" + c + ".git",
		"a@b:" + c + "@example.invalid:org/repo.git",
		"example.invalid:org/r@x:" + c,
		"ssh://foo[bar]@example.invalid/" + c + ".git",
		"ssh://foo]bar@example.invalid/" + c + ".git",
		"ssh://foo[bar@example.invalid/" + c + ".git",
		"ssh://юзер@example.invalid/" + c + ".git",
		"ssh://-oProxyCommand=" + c + "@example.invalid/team/repo.git",
		"-oProxyCommand=" + c + "@example.invalid:team/repo.git",
		"git@-oProxyCommand=" + c + ":team/repo.git",
		"ssh://@example.invalid/" + c + ".git",
		"ssh:" + c,
		"https:" + c,
		"C:/" + c,
		"C:\\" + c,
		"/tmp/" + c + ".git",
		"./" + c,
	}
	admitted := []string{
		"https://example.invalid/team/repo.git",
		"HTTPS://example.invalid/team/repo.git",
		"http://example.invalid/team/repo.git",
		"git://example.invalid/team/repo.git",
		"SSH://git@example.invalid/team/repo.git",
		"https://example.invalid/team/r@name.git",
		"https://example.invalid/team/репо.git",
		"https://example.invalid/team/repo!name.git",
		"https://example.invalid/-team/repo.git",
		"https://example.invalid//team/repo.git",
		"https://example.invalid/team/repo.git/",
		"https://example.invalid./team/repo.git",
		"https://xn--bcher-kva.example/team/repo.git",
		"ssh://git@example.invalid/team/repo.git",
		"ssh://example.invalid/team/repo.git",
		"ssh://foo;bar@example.invalid/team/repo.git",
		"ssh://foo@bar@example.invalid/team/repo.git",
		"git@example.invalid:team/repo.git",
		"git@ssh:team/repo.git",
		"foo[bar]@example.invalid:org/repo.git",
		"git@example.invalid:org/r@name.git",
		"github-work:team/repo.git",
		"git@github-work:Org/nested/repo.git",
		"c:team/repo.git",
		"git@c:team/repo.git",
		"example.invalid:/srv/team/repo.git",
		"example.invalid:-team/repo.git",
		"example.invalid:org/r@[x.git",
		"ssh://a@-x@example.invalid/team/repo.git",
		"git-x@example.invalid:team/repo.git",
	}
	// Where git reads a leading letter and ':' as a drive, the one-letter scp
	// host spellings refuse instead.
	admitted = slices.DeleteFunc(admitted, func(url string) bool {
		if readsAsDrive(url) {
			refused = append(refused, url)
			return true
		}
		return false
	})
	for _, url := range refused {
		if err := ValidateFetchEndpoint(url); err != errFetchEndpoint {
			t.Errorf("ValidateFetchEndpoint(%q) = %v, want the fixed refusal", url, err)
		}
	}
	for _, url := range admitted {
		if err := ValidateFetchEndpoint(url); err != nil {
			t.Errorf("ValidateFetchEndpoint(%q) refused an admitted endpoint: %v", url, err)
		}
	}
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "git-ran")
	fakeTool(t, bin, "git")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GIT_MARKER", marker)
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, url := range refused {
		err := FetchURL(repo, url)
		if err == nil || !strings.HasPrefix(err.Error(), "refusing to fetch") || strings.Contains(err.Error(), c) {
			t.Errorf("FetchURL(%q) err = %v, want an input-free refusal", url, err)
		}
		if _, statErr := os.Stat(marker); statErr == nil {
			t.Fatalf("FetchURL(%q) ran git before refusing", url)
		}
	}
	for _, url := range admitted {
		_ = os.Remove(marker)
		if err := FetchURL(repo, url); err != nil && strings.HasPrefix(err.Error(), "refusing to fetch") {
			t.Fatalf("FetchURL(%q) refused an admitted endpoint: %v", url, err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("FetchURL(%q) did not reach git", url)
		}
	}
}

// destinationRows is the argv-agreement table of scp, ssh and https
// spellings, with SECRET standing for a planted secret. admit is the predicate's
// verdict: an admitted row is an identity-parsed network source whose git
// destination is the binding's host; every other row refuses.
var destinationRows = []struct {
	endpoint string
	admit    bool
}{
	{"[::1]:", false}, {"[v]:", false}, {"git@[::1]:", false}, {"git@[v]:", false},
	{"alice:SECRET@h:p", false}, {"a@b:SECRET@h:p", false}, {"ssh://a@b:SECRET@h/p", false},
	{"u[:SECRET@h:p", false}, {"[foo:SECRET]@h:p", false}, {"a@b@h:p", false},
	{"ssh://a@b@h/p", true}, {"a@b@c@h:p", false}, {"ssh://a@b@c@h/p", true},
	{"user:SECRET@h:org/repo.git", false}, {"x:SECRET@h:22:p", false}, {"git:SECRET@h:22:p", false},
	{"ssh://user:SECRET@h/p", false}, {"git@h:org/r@name.git", true}, {"h:org/r@x:y", false},
	{"h:p@x:y", false}, {"h:p@[x]:y", false}, {"git@h:p@[x]:y", false},
	{"foo[bar]@h:org/repo.git", true}, {"foo[bar@h:p", true}, {"foo]bar@h:p", true},
	{"foo[bar]x@h:p", true}, {"ssh://foo[bar]@h/p", false}, {"ssh://foo]bar@h/p", false},
	{"ssh://foo[bar@h/p", false}, {"ssh://foo[bar]@ssh/p", false}, {"git@[h]:p", false}, {"[h]:p", false},
	{"git@h[x]:p", false}, {"git@h]x:p", false}, {"h:org/r[x].git", true},
	{"h:org/r]x.git", true}, {"git@h:org/r@[x].git", false}, {"h:org/r@[x].git", false},
	{"h:org/r@[x", true}, {"h:org/r@[x:y", false}, {"git@h:org/r@[x:y", false},
	{"foo@[bar]@h:p", false}, {"foo@[bar@h:p", false}, {"@[x]:p", false}, {"@[x:p", false},
	{"git@[::1]:p", false}, {"[::1]:p", false}, {"ssh://git@[::1]/p", false},
	{"ssh://[::1]/p", false}, {"юзер@h:p", true}, {"ssh://юзер@h/p", false},
	{"u%40x@h:p", false}, {"ssh://u%40x@h/p", false}, {"@h:p", false}, {"ssh://@h/p", false},
	{"ssh://-oProxyCommand=x@h/p", false}, {"-oProxyCommand=x@h:p", false},
	{"git@-oProxyCommand=x:p", false}, {"ssh://git@-oProxyCommand=x/p", false},
	{"ssh://-oProxyCommand=x/p", false}, {"ssh://a@-oProxyCommand=x@h/p", true},
	{"HTTPS://h/Org/Repo.git", true}, {"Http://h/Org/Repo.git", true},
	{"SSH://git@H/Org/Repo.git", true}, {"ssh://h/p", true}, {"h:p", true},
	{"ssh://u@H/p", true}, {"u@H:p", true}, {"ssh://foo;bar@h/p", true},
	{"https://[::1]:/SECRET.git", false}, {"ssh://git@[::1]:/SECRET.git", false},
	{"https://[::1]/p", false},
	{"https://[v]:/SECRET.git", false}, {"ssh://git@[v]:/SECRET.git", false},
	{"https://[v]/p", false}, {"ssh://git@[v]/p", false}, {"git@[v]:p", false}, {"[v]:p", false},
	{"https://[::ffff:127.0.0.1]:/SECRET.git", false}, {"ssh://git@[::ffff:127.0.0.1]:/SECRET.git", false},
	{"https://[::ffff:127.0.0.1]/p", false}, {"ssh://git@[::ffff:127.0.0.1]/p", false},
	{"git@[::ffff:127.0.0.1]:p", false}, {"[::ffff:127.0.0.1]:p", false},
	{"https://[::ffff:7f00:1]:/SECRET.git", false}, {"ssh://git@[::ffff:7f00:1]:/SECRET.git", false},
	{"https://[::ffff:7f00:1]/p", false}, {"ssh://git@[::ffff:7f00:1]/p", false},
	{"git@[::ffff:7f00:1]:p", false}, {"[::ffff:7f00:1]:p", false},
	{"ssh://git@[2001:db8::1]:1/p", false}, {"ssh://[::1]:65535/p", false},
	{"https://[2001:db8::1]:8443/p", false}, {"https://h:1/p", false}, {"https://h:65535/p", false},
}

// Every admitted row of the agreement table reaches the host its identity
// binding names. For ssh and scp-like rows, a recording ssh on GIT_SSH
// captures the destination argument of a real git fetch: its host equals the
// host of identity.Parse's canonical binding, its user equals the identity
// parser's user, and no argument carries the planted secret. For https rows,
// whose destination is the URL authority, the parsed hostname equals the
// binding host; git is not run for them. Every refused row refuses with the
// fixed, input-free error, and the recording ssh never runs. The table is
// finite: it shows agreement for these spellings, not for every byte string.
func TestFetchURLSSHDestinationMatchesIdentity(t *testing.T) {
	const secret = "planted-secret-91c2"
	log := filepath.Join(t.TempDir(), "ssh.log")
	t.Setenv("GIT_SSH", fakeTool(t, t.TempDir(), "ssh"))
	t.Setenv("GIT_SSH_COMMAND", "")
	if err := os.Unsetenv("GIT_SSH_COMMAND"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SSH_VARIANT", "ssh")
	t.Setenv("SSH_LOG", log)
	repo := t.TempDir()
	if _, err := run(repo, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	admitted := 0
	for _, row := range destinationRows {
		endpoint := strings.ReplaceAll(row.endpoint, "SECRET", secret)
		_ = os.Remove(log)
		if !row.admit || readsAsDrive(endpoint) {
			err := ValidateFetchEndpoint(endpoint)
			if err != errFetchEndpoint {
				t.Errorf("%q: ValidateFetchEndpoint = %v, want the fixed refusal", endpoint, err)
				continue
			}
			if err := FetchURL(repo, endpoint); err == nil || strings.Contains(err.Error(), secret) {
				t.Errorf("%q: FetchURL err = %v, want an input-free refusal", endpoint, err)
			}
			if _, err := os.Stat(log); err == nil {
				t.Errorf("%q: ssh ran for a refused endpoint", endpoint)
			}
			continue
		}
		admitted++
		if err := ValidateFetchEndpoint(endpoint); err != nil {
			t.Errorf("%q refused: %v", endpoint, err)
			continue
		}
		wantUser, wantHost := identityUserHost(t, endpoint)
		if scheme, _, _ := strings.Cut(strings.ToLower(endpoint), "://"); scheme == "https" || scheme == "http" {
			parsed, err := url.Parse(endpoint)
			if err != nil || strings.ToLower(parsed.Hostname()) != wantHost {
				t.Errorf("%q: URL authority host does not equal binding host %q", endpoint, wantHost)
			}
			continue
		}
		_ = FetchURL(repo, endpoint)
		recorded, err := os.ReadFile(log)
		if err != nil {
			t.Errorf("%q: git did not run ssh: %v", endpoint, err)
			continue
		}
		args := strings.Split(strings.TrimSpace(string(recorded)), "\n")
		destination := ""
		for i, arg := range args {
			if strings.HasPrefix(arg, "git-upload-pack ") && i > 0 {
				destination = args[i-1]
			}
		}
		at := strings.LastIndex(destination, "@")
		gotUser, gotHost := "", destination
		if at >= 0 {
			gotUser, gotHost = destination[:at], destination[at+1:]
		}
		if gotUser != wantUser || strings.ToLower(gotHost) != wantHost {
			t.Errorf("%q: git contacted user %q host %q, the identity binding names user %q host %q", endpoint, gotUser, gotHost, wantUser, wantHost)
		}
		if strings.Contains(string(recorded), secret) {
			t.Errorf("%q: the ssh argv carries the secret", endpoint)
		}
	}
	if admitted == 0 || admitted == len(destinationRows) {
		t.Fatalf("admitted %d of %d rows; the table needs both verdicts", admitted, len(destinationRows))
	}
}

// identityUserHost is the user the identity parser reads and the host of the
// canonical binding identity.Parse returns.
func identityUserHost(t *testing.T, endpoint string) (string, string) {
	t.Helper()
	canonical, err := identity.Parse(endpoint)
	if err != nil || canonical == "" {
		t.Fatalf("%q: identity.Parse = %q, %v", endpoint, canonical, err)
	}
	host, _, _ := strings.Cut(canonical, "/")
	if strings.Contains(endpoint, "://") {
		parsed, err := url.Parse(endpoint)
		if err != nil {
			t.Fatalf("%q: %v", endpoint, err)
		}
		return parsed.User.Username(), host
	}
	user, _, ok := identity.SCPUserHost(endpoint)
	if !ok {
		t.Fatalf("%q: not a scp-like address the identity parser reads", endpoint)
	}
	return user, host
}

// readsAsDrive reports whether git on this platform reads endpoint as a
// local drive path: one letter and ':' at the start, where
// gitReadsDrivePrefix holds.
func readsAsDrive(endpoint string) bool {
	return gitReadsDrivePrefix && len(endpoint) >= 2 && isASCIILetter(endpoint[0]) && endpoint[1] == ':'
}

// Where git reads a leading letter and ':' as a drive (Git for Windows), a
// scp address with a one-letter host and no user refuses, because git would
// fetch a local directory while the identity binds host c. A user in front,
// an ssh URL and a digit host are not drive paths there and are admitted, and
// with the rule off the same spellings are admitted again, so the refusal
// comes from this rule and not from the rest of the predicate. Both settings
// run on every platform; the platform default is runtime.GOOS == "windows".
func TestFetchURLRefusesADrivePrefixWhereGitReadsOne(t *testing.T) {
	drives := []string{"c:org/repo.git", "Z:org/repo.git", "h:p", "h:org/r@[x"}
	scp := []string{"git@c:org/repo.git", "ssh://c/org/repo.git", "1:org/repo.git", "example.invalid:org/repo.git"}
	saved := gitReadsDrivePrefix
	t.Cleanup(func() { gitReadsDrivePrefix = saved })
	gitReadsDrivePrefix = true
	for _, endpoint := range drives {
		if err := ValidateFetchEndpoint(endpoint); err != errFetchEndpoint {
			t.Errorf("drive prefix read: ValidateFetchEndpoint(%q) = %v, want the fixed refusal", endpoint, err)
		}
	}
	for _, endpoint := range scp {
		if err := ValidateFetchEndpoint(endpoint); err != nil {
			t.Errorf("drive prefix read: ValidateFetchEndpoint(%q) = %v, want admitted", endpoint, err)
		}
	}
	gitReadsDrivePrefix = false
	for _, endpoint := range append(drives, scp...) {
		if err := ValidateFetchEndpoint(endpoint); err != nil {
			t.Errorf("no drive prefix: ValidateFetchEndpoint(%q) = %v, want admitted", endpoint, err)
		}
	}
}
