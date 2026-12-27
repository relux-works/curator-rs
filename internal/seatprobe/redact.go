package seatprobe

import (
	"regexp"
	"strings"
)

const RedactedPlaceholder = "[REDACTED]"

var (
	rePEMBlock = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----(?:.*?-----END (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|[^\r\n]*)`)
	reAuthHdr  = regexp.MustCompile(`(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWT      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reKnownKey = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_-])(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|gl(?:pat|oas|rt)-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{16,}|xox[baprs]-[0-9A-Za-z-]{16,}|1//0[A-Za-z0-9_-]{32,})\b`)
	reJSONKV   = regexp.MustCompile(`(?i)("?(?:access_token|refresh_token|id_token|api_key|apikey|client_secret|oauth_token|session_token|cookie|set-cookie|password|authorization|token)"?\s*:\s*")([^"\r\n]{4,})(")`)
	reEnvKV    = regexp.MustCompile(`(?i)\b((?:[A-Z0-9_]*(?:TOKEN|API_KEY|APIKEY|SECRET|PASSWORD|COOKIE))|(?:Cookie|Set-Cookie|Authorization))(\s*[:=]\s*)([^\s"',;\r\n]{6,})`)
)

// RedactSecrets scrubs bearer tokens, API keys, refresh tokens, JWTs, cookies,
// and PEM private key blocks before writing output to stdout or artifacts.
func RedactSecrets(input string) string {
	if input == "" {
		return ""
	}
	out := rePEMBlock.ReplaceAllString(input, RedactedPlaceholder)
	out = reAuthHdr.ReplaceAllString(out, "${1} "+RedactedPlaceholder)
	out = reJWT.ReplaceAllString(out, RedactedPlaceholder)
	out = reKnownKey.ReplaceAllStringFunc(out, func(m string) string {
		if len(m) > 0 && !isKnownKeyStart(m[0]) {
			return m[:1] + RedactedPlaceholder
		}
		return RedactedPlaceholder
	})
	out = reJSONKV.ReplaceAllString(out, "${1}"+RedactedPlaceholder+"${3}")
	out = reEnvKV.ReplaceAllString(out, "${1}${2}"+RedactedPlaceholder)
	return out
}

func isKnownKeyStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

type keychainMarker struct {
	needle string
	label  string
}

var keychainMarkers = []keychainMarker{
	{"errsecinteractionnotallowed", "errSecInteractionNotAllowed"},
	{"-25308", "OSStatus(-25308)"},
	{"user interaction is not allowed", "errSecInteractionNotAllowed"},
	{"safe storage", "Safe Storage"},
	{"securitysession", "SecuritySession"},
	{"seckeychain", "SecKeychain"},
	{"keychain", "keychain"},
	{"no gui session", "no_gui_session"},
}

// DetectKeychainBlocks scans combined CLI output for macOS Keychain / GUI
// SecuritySession refusal signatures.
func DetectKeychainBlocks(output string) []string {
	if strings.TrimSpace(output) == "" {
		return nil
	}
	lower := strings.ToLower(output)
	seen := map[string]bool{}
	var found []string
	for _, m := range keychainMarkers {
		if strings.Contains(lower, m.needle) && !seen[m.label] {
			seen[m.label] = true
			found = append(found, m.label)
		}
	}
	return found
}

// ClassifyCredentialStorage summarizes the observed credential storage mode
// ("blocked", "file-backed", "keychain", "env", or "unauthenticated") from
// probe results without making assumptions about vendor internals.
func ClassifyCredentialStorage(authExit int, combinedOutput string, foundFiles []string, foundEnvVars []string, keychainSignals []string) string {
	if len(keychainSignals) > 0 && authExit != 0 {
		return "blocked"
	}
	lower := strings.ToLower(combinedOutput)
	unauthHint := strings.Contains(lower, "not logged in") ||
		strings.Contains(lower, "unauthenticated") ||
		strings.Contains(lower, "please login") ||
		strings.Contains(lower, "please log in") ||
		strings.Contains(lower, "no credentials") ||
		strings.Contains(lower, "login required") ||
		strings.Contains(lower, "authentication required")

	if len(foundEnvVars) > 0 {
		return "env"
	}
	if len(foundFiles) > 0 && !unauthHint {
		return "file-backed"
	}
	if len(keychainSignals) > 0 {
		if authExit == 0 && !unauthHint {
			return "keychain"
		}
		return "blocked"
	}
	if authExit == 0 && !unauthHint {
		if strings.Contains(lower, "keychain") {
			return "keychain"
		}
		return "file-backed"
	}
	return "unauthenticated"
}

// TruncateExcerpt redacts secrets and trims output to a concise bounded preview.
func TruncateExcerpt(raw string, maxChars int) string {
	cleaned := strings.TrimSpace(RedactSecrets(raw))
	if maxChars <= 0 {
		maxChars = 600
	}
	if len(cleaned) <= maxChars {
		return cleaned
	}
	return cleaned[:maxChars] + "...[truncated]"
}
