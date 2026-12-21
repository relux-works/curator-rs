// Package identity computes the canonical source identity of git artifacts
// and matches identities against the machine allowlist (Spec §8.2).
//
// The canonical identity is "host/path" with the transport removed, the host
// lowercased, a trailing ".git" stripped, and the path kept case sensitive.
// SSH and HTTPS URLs of one repository yield one identity. Local filesystem
// sources carry no identity: the allowlist gates network fetches only.
package identity

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/curator-rs/internal/identifiers"
)

var urlSchemes = map[string]bool{"ssh": true, "git": true, "http": true, "https": true}

// scp-style remote: [user@]host:path (no scheme). The host part must look
// like a hostname, which keeps Windows drive paths (C:\x) and plain local
// paths out.
var scpRE = regexp.MustCompile(`^(?:[^@/\s]+@)?([A-Za-z0-9][A-Za-z0-9.-]*):([^\\]+)$`)
var hostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// driveRE matches a Windows drive-letter path in either spelling. `C:/x` is
// already local by the single-letter-host rule below, but `C:\x` never reaches
// it: scpRE forbids a backslash in the path part, so the fallback saw a colon,
// found no host, and rejected an ordinary local checkout as a malformed
// network source. A single letter is never a hostname, so both spellings carry
// no network identity on any platform.
var driveRE = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// ValidHost reports whether host matches the portable host grammar of a
// network source, [A-Za-z0-9][A-Za-z0-9.-]*; a single character is a host.
func ValidHost(host string) bool { return hostRE.MatchString(host) }

// IsDrivePath reports whether value is a Windows drive-letter path in either
// spelling (`C:/x` or `C:\x`), which carries no network identity.
func IsDrivePath(value string) bool { return driveRE.MatchString(value) }

// SCPUserHost returns the user (without its '@') and host the identity parser
// reads from a scp-like address, [user@]host:path. ok is false when value is
// not a scp-like address it accepts.
func SCPUserHost(value string) (user, host string, ok bool) {
	match := scpRE.FindStringSubmatch(value)
	if match == nil || strings.Contains(value, "://") {
		return "", "", false
	}
	// The match spans the whole value, so whatever precedes host:path is the
	// optional user group, "user@" or empty.
	prefix := value[:len(value)-len(match[1])-1-len(match[2])]
	return strings.TrimSuffix(prefix, "@"), match[1], true
}

// Canonical returns the canonical "host/path" identity, or "" for local
// sources and unrecognized forms.
func Canonical(rawURL string) string {
	identity, _ := Parse(rawURL)
	return identity
}

// Parse returns the canonical identity, an empty identity for a local source,
// or an error for a malformed network source. Invalid network forms must not
// silently bypass the network allowlist as if they were local.
func Parse(rawURL string) (string, error) {
	value := strings.TrimSpace(rawURL)
	if value == "" {
		return "", nil
	}
	if strings.Contains(value, "%") {
		return "", fmt.Errorf("network source must not contain percent escapes")
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" &&
		!urlSchemes[strings.ToLower(parsed.Scheme)] && strings.Contains(value, "://") {
		if strings.EqualFold(parsed.Scheme, "file") {
			return "", nil
		}
		return "", fmt.Errorf("unsupported network source scheme %q", parsed.Scheme)
	}
	var host, repoPath string
	if parsed, err := url.Parse(value); err == nil && urlSchemes[strings.ToLower(parsed.Scheme)] && parsed.Host != "" {
		if parsed.Port() != "" {
			return "", fmt.Errorf("network source must not contain an explicit port")
		}
		if parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", fmt.Errorf("network source must not contain a query or fragment")
		}
		if parsed.User != nil {
			if _, hasPassword := parsed.User.Password(); hasPassword {
				return "", fmt.Errorf("network source must not contain a password")
			}
		}
		host = strings.ToLower(parsed.Hostname())
		repoPath = parsed.Path
	} else if strings.HasPrefix(strings.ToLower(value), "file:") ||
		strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") ||
		strings.HasPrefix(value, "../") || strings.HasPrefix(value, "~") ||
		driveRE.MatchString(value) {
		return "", nil
	} else {
		match := scpRE.FindStringSubmatch(value)
		if match == nil {
			if strings.Contains(value, "://") || strings.Contains(value, "@") || strings.Contains(value, ":") {
				return "", fmt.Errorf("malformed or unsupported network source")
			}
			return "", nil
		}
		host = strings.ToLower(match[1])
		repoPath = match[2]
		// A one-character host is a hostname, not a drive: core §6.1's host
		// grammar is [A-Za-z0-9][A-Za-z0-9.-]*, which admits a single
		// character, and manager-config-v2 $defs/overlay classifies
		// `c:example/x` as git on exactly that grammar. The Windows drive
		// spellings never reach here -- driveRE above returns them local
		// for both `C:/x` and `C:\x` -- so a one-character host here is a
		// remote whose path does not start with a slash or a backslash.
	}
	if !hostRE.MatchString(host) {
		return "", fmt.Errorf("network source host is not portable ASCII")
	}
	repoPath = strings.Trim(repoPath, "/")
	repoPath = strings.TrimSuffix(repoPath, ".git")
	repoPath = strings.TrimRight(repoPath, "/")
	if host == "" || repoPath == "" || !canonicalRepositoryPath(repoPath) {
		return "", fmt.Errorf("network source repository path is not portable")
	}
	canonical := host + "/" + repoPath
	if utf8.RuneCountInString(canonical) > 4096 {
		return "", fmt.Errorf("canonical network source identity exceeds 4096 characters")
	}
	return canonical, nil
}

// ValidCanonical reports whether an already canonical host/path source
// identity has the protocol shape accepted in signed registry records.
func ValidCanonical(value string) bool {
	host, repoPath, present := strings.Cut(value, "/")
	return present && host == strings.ToLower(host) && hostRE.MatchString(host) && canonicalRepositoryPath(repoPath)
}

func canonicalRepositoryPath(value string) bool {
	if !identifiers.PortablePath(value) || strings.ContainsAny(value, "%?#") {
		return false
	}
	for _, character := range value {
		if unicode.IsSpace(character) {
			return false
		}
	}
	return true
}

// MatchesPrefix reports a segment-aware prefix match: "h/skills" matches
// "h/skills/x" and never "h/skills-evil".
func MatchesPrefix(identity, prefix string) bool {
	trimmed := strings.TrimRight(strings.TrimSpace(prefix), "/")
	if trimmed == "" {
		return false
	}
	return identity == trimmed || strings.HasPrefix(identity, trimmed+"/")
}

// Allowed checks an identity against the machine allowlist. An empty
// allowlist allows every source; an empty identity is a local source, which
// involves no network operation and passes.
func Allowed(identity string, allowedPrefixes []string) bool {
	if len(allowedPrefixes) == 0 {
		return true
	}
	if identity == "" {
		return true
	}
	for _, prefix := range allowedPrefixes {
		if MatchesPrefix(identity, prefix) {
			return true
		}
	}
	return false
}
