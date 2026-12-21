package seatprobe

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	zeroSecretEnvBegin       = "# >>> curator-seat ZERO-SECRET >>>"
	zeroSecretEnvEnd         = "# <<< curator-seat ZERO-SECRET <<<"
	legacyZeroSecretEnvBegin = "# >>> haligward-seat ZERO-SECRET >>>"
	legacyZeroSecretEnvEnd   = "# <<< haligward-seat ZERO-SECRET <<<"
)

// ZeroSecretOptions configures zero-secret seat provisioning:
//   - ZERO private keys or real access tokens in seat home,
//   - ONLY read-only public signing key (*.pub, 0444),
//   - SSH_AUTH_SOCK=/opt/curator/run/<seat>/sign.sock,
//   - .gitconfig with insteadOf https://, http.proxy, http.sslCAInfo, dummy
//     credential helper (hwproxy_dummy_git), gpg.format=ssh, commit.gpgsign=true,
//   - dummy env vars (GH_TOKEN=hwproxy_dummy_gh, GITLAB_TOKEN=hwproxy_dummy_gl,
//     AXILOOM_TOKEN=hwproxy_dummy_axiloom).
type ZeroSecretOptions struct {
	SeatName      string
	SeatUser      string
	SeatHome      string
	ProxyURL      string
	CABundlePath  string
	SignSocket    string
	SigningPubKey string // single "ssh-ed25519 AAAA... comment" line (read-only public key ONLY!)
	GitHosts      []string
	GitUserName   string
	GitUserEmail  string
	Apply         bool
	GetEUID       func() int
}

// ZeroSecretReport summarizes planned or applied zero-secret provisioning steps.
type ZeroSecretReport struct {
	Applied       bool            `json:"applied"`
	OK            bool            `json:"ok"`
	Seat          string          `json:"seat"`
	User          string          `json:"user"`
	Home          string          `json:"home"`
	PubKeyPath    string          `json:"pub_key_path,omitempty"`
	GitConfigPath string          `json:"git_config_path"`
	ZshenvPath    string          `json:"zshenv_path"`
	SignSocket    string          `json:"sign_socket"`
	Steps         []LifecycleStep `json:"steps"`
	Error         string          `json:"error,omitempty"`
}

// ProvisionZeroSecret dry-runs or applies zero-secret seat files and removes
// any legacy on-seat SSH private keys.
func ProvisionZeroSecret(opts ZeroSecretOptions) (ZeroSecretReport, error) {
	seatHome := filepath.Clean(strings.TrimSpace(opts.SeatHome))
	seatUser := strings.TrimSpace(opts.SeatUser)
	if seatHome == "" || seatHome == "." || seatUser == "" {
		return ZeroSecretReport{}, errors.New("seatprobe: zero-secret provisioning requires seat_user and seat_home")
	}
	seatName := strings.TrimSpace(opts.SeatName)
	if seatName == "" {
		seatName = strings.TrimPrefix(seatUser, DefaultUserPrefix)
	}
	signSock := strings.TrimSpace(opts.SignSocket)
	if signSock == "" {
		signSock = filepath.Join(DefaultRunDir, seatName, "sign.sock")
	}
	gitHosts := opts.GitHosts
	if len(gitHosts) == 0 {
		gitHosts = []string{"github.com"}
	}
	gitName := strings.TrimSpace(opts.GitUserName)
	if gitName == "" {
		gitName = seatUser
	}
	gitEmail := strings.TrimSpace(opts.GitUserEmail)
	if gitEmail == "" {
		gitEmail = seatUser + "@curator.local"
	}
	pubKey := strings.TrimSpace(opts.SigningPubKey)
	if pubKey != "" && (strings.Contains(pubKey, "PRIVATE KEY") || !strings.HasPrefix(pubKey, "ssh-")) {
		return ZeroSecretReport{}, errors.New("seatprobe: signing_pub_key must be a public ssh-* key line (never a private key)")
	}

	sshDir := filepath.Join(seatHome, ".ssh")
	pubPath := filepath.Join(sshDir, "curator_signing.pub")
	allowedSignersPath := filepath.Join(sshDir, "allowed_signers")
	gitCfgPath := filepath.Join(seatHome, ".gitconfig")
	zshenvPath := filepath.Join(seatHome, ".zshenv")

	rep := ZeroSecretReport{
		Applied:       opts.Apply,
		OK:            true,
		Seat:          seatName,
		User:          seatUser,
		Home:          seatHome,
		PubKeyPath:    pubPath,
		GitConfigPath: gitCfgPath,
		ZshenvPath:    zshenvPath,
		SignSocket:    signSock,
		Steps:         []LifecycleStep{},
	}

	if !opts.Apply {
		rep.Steps = append(rep.Steps,
			LifecycleStep{Name: "remove_legacy_private_keys", Status: "planned", Detail: fmt.Sprintf("remove any private keys under %s", sshDir)},
			LifecycleStep{Name: "write_readonly_pubkey", Status: "planned", Detail: fmt.Sprintf("write %s (0444) + %s", pubPath, allowedSignersPath)},
			LifecycleStep{Name: "write_gitconfig", Status: "planned", Detail: fmt.Sprintf("write %s (insteadOf https://, dummy credential helper hwproxy_dummy_git, gpg.format=ssh, commit.gpgsign=true)", gitCfgPath)},
			LifecycleStep{Name: "write_zero_secret_env", Status: "planned", Detail: fmt.Sprintf("upsert %s (SSH_AUTH_SOCK=%s, GH_TOKEN/GITLAB_TOKEN/AXILOOM_TOKEN dummy macros)", zshenvPath, signSock)},
		)
		return rep, nil
	}

	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	seatUID, seatGID := lookupSeatUIDGID(seatUser)

	// 1. Ensure .ssh exists and purge any legacy on-seat SSH private keys!
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	removed := purgeLegacySeatPrivateKeys(sshDir)
	rep.Steps = append(rep.Steps, LifecycleStep{
		Name:   "remove_legacy_private_keys",
		Status: "applied",
		Detail: fmt.Sprintf("removed %d legacy private key file(s)", removed),
	})

	// 2. Write ONLY read-only signing *.pub (0444) + allowed_signers (0644).
	if pubKey != "" {
		_ = os.Chmod(pubPath, 0o600) // make writable if overwriting existing 0444 file
		if err := os.WriteFile(pubPath, []byte(pubKey+"\n"), 0o444); err != nil {
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
		_ = os.Chmod(pubPath, 0o444)
		allowedLine := fmt.Sprintf("%s %s\n", gitEmail, pubKey)
		if err := os.WriteFile(allowedSignersPath, []byte(allowedLine), 0o644); err != nil {
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:   "write_readonly_pubkey",
			Status: "applied",
			Detail: fmt.Sprintf("%s (mode 0444, zero private keys)", pubPath),
		})
	} else {
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:   "write_readonly_pubkey",
			Status: "skipped",
			Detail: "no signing_pub_key supplied",
		})
	}

	// 3. Write zero-secret .gitconfig (insteadOf https://, proxy, CA, dummy cred helper, SSH signing).
	gitCfgContent := renderZeroSecretGitConfig(gitName, gitEmail, pubPath, allowedSignersPath, opts.ProxyURL, opts.CABundlePath, gitHosts)
	if err := os.WriteFile(gitCfgPath, []byte(gitCfgContent), 0o644); err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	rep.Steps = append(rep.Steps, LifecycleStep{
		Name:   "write_gitconfig",
		Status: "applied",
		Detail: gitCfgPath,
	})

	// 4. Upsert zero-secret dummy env block into .zshenv (descriptor-safe O_NOFOLLOW|O_NONBLOCK + atomic Renameat).
	if err := upsertZeroSecretZshenvOwned(zshenvPath, signSock, opts.ProxyURL, opts.CABundlePath, seatUID, seatGID, euidFn() == 0 && seatUID > 0); err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	rep.Steps = append(rep.Steps, LifecycleStep{
		Name:   "write_zero_secret_env",
		Status: "applied",
		Detail: zshenvPath,
	})

	if euidFn() == 0 && seatUID > 0 {
		for _, p := range []string{sshDir, allowedSignersPath, gitCfgPath} {
			_ = os.Chown(p, seatUID, seatGID)
		}
		// Keep signing public key root-owned 0444 (or seat-readable 0444) so seat cannot alter its pin.
		if _, err := os.Stat(pubPath); err == nil {
			_ = os.Chown(pubPath, 0, 0)
			_ = os.Chmod(pubPath, 0o444)
		}
	}

	return rep, nil
}

func renderZeroSecretGitConfig(gitName, gitEmail, pubPath, allowedSignersPath, proxyURL, caBundlePath string, gitHosts []string) string {
	var b strings.Builder
	b.WriteString("# Managed by curator-seat (zero-secret mode: zero private keys or real tokens)\n")
	b.WriteString("[user]\n")
	fmt.Fprintf(&b, "\tname = %s\n", gitName)
	fmt.Fprintf(&b, "\temail = %s\n", gitEmail)
	fmt.Fprintf(&b, "\tsigningkey = %s\n", pubPath)
	b.WriteString("[gpg]\n\tformat = ssh\n")
	b.WriteString("[gpg \"ssh\"]\n")
	fmt.Fprintf(&b, "\tallowedSignersFile = %s\n", allowedSignersPath)
	b.WriteString("[commit]\n\tgpgsign = true\n")
	if strings.TrimSpace(proxyURL) != "" || strings.TrimSpace(caBundlePath) != "" {
		b.WriteString("[http]\n")
		if p := strings.TrimSpace(proxyURL); p != "" {
			fmt.Fprintf(&b, "\tproxy = %s\n", p)
		}
		if ca := strings.TrimSpace(caBundlePath); ca != "" {
			fmt.Fprintf(&b, "\tsslCAInfo = %s\n", ca)
		}
	}
	b.WriteString("[credential]\n")
	b.WriteString("\thelper =\n")
	b.WriteString("\thelper = !f() { echo username=x-access-token; echo password=hwproxy_dummy_git; }; f\n")
	seen := map[string]bool{}
	for _, rawHost := range gitHosts {
		h := strings.ToLower(strings.TrimSpace(rawHost))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		fmt.Fprintf(&b, "[url \"https://%s/\"]\n", h)
		fmt.Fprintf(&b, "\tinsteadOf = git@%s:\n", h)
		fmt.Fprintf(&b, "\tinsteadOf = ssh://git@%s/\n", h)
	}
	return b.String()
}

func upsertZeroSecretZshenv(zshenvPath, signSock, proxyURL, caBundlePath string) error {
	return upsertZeroSecretZshenvOwned(zshenvPath, signSock, proxyURL, caBundlePath, 0, 0, false)
}

func upsertZeroSecretZshenvOwned(zshenvPath, signSock, proxyURL, caBundlePath string, seatUID, seatGID int, asRoot bool) error {
	clean := filepath.Clean(zshenvPath)
	if filepath.Base(clean) != ".zshenv" {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("unexpected zshenv target %q", zshenvPath), nil)
	}
	var block strings.Builder
	block.WriteString(zeroSecretEnvBegin + "\n")
	fmt.Fprintf(&block, "export SSH_AUTH_SOCK=%q\n", signSock)
	block.WriteString("export GH_TOKEN=\"hwproxy_dummy_gh\"\n")
	block.WriteString("export GITLAB_TOKEN=\"hwproxy_dummy_gl\"\n")
	block.WriteString("export AXILOOM_TOKEN=\"hwproxy_dummy_axiloom\"\n")
	if p := strings.TrimSpace(proxyURL); p != "" {
		fmt.Fprintf(&block, "export HTTPS_PROXY=%q\n", p)
		fmt.Fprintf(&block, "export HTTP_PROXY=%q\n", p)
		fmt.Fprintf(&block, "export https_proxy=%q\n", p)
		fmt.Fprintf(&block, "export http_proxy=%q\n", p)
		block.WriteString("export NO_PROXY=\"localhost,127.0.0.1,::1\"\n")
		block.WriteString("export no_proxy=\"localhost,127.0.0.1,::1\"\n")
	}
	if ca := strings.TrimSpace(caBundlePath); ca != "" {
		fmt.Fprintf(&block, "export SSL_CERT_FILE=%q\n", ca)
		fmt.Fprintf(&block, "export NODE_EXTRA_CA_CERTS=%q\n", ca)
		fmt.Fprintf(&block, "export REQUESTS_CA_BUNDLE=%q\n", ca)
		fmt.Fprintf(&block, "export CURL_CA_BUNDLE=%q\n", ca)
		fmt.Fprintf(&block, "export GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=%q\n", ca)
	}
	block.WriteString(zeroSecretEnvEnd + "\n")

	_, _, err := updateSeatZshenvAt(filepath.Dir(clean), seatUID, seatGID, asRoot, func(existing string, _ bool) (string, bool, error) {
		updated, err := replaceManagedZshenvBlock(existing, zeroSecretEnvBegin, zeroSecretEnvEnd, legacyZeroSecretEnvBegin, legacyZeroSecretEnvEnd, block.String())
		if err != nil {
			return "", false, err
		}
		return updated, true, nil
	})
	return err
}

// RemoveZeroSecretZshenv atomically removes any current or legacy ZERO-SECRET
// managed block from <seatHome>/.zshenv when zero-secret configuration is disabled (P0-4 / P1-14).
func RemoveZeroSecretZshenv(seatHome string, seatUID, seatGID int, asRoot bool) error {
	_, _, err := updateSeatZshenvAt(seatHome, seatUID, seatGID, asRoot, func(existing string, existed bool) (string, bool, error) {
		if !existed {
			return "", false, nil
		}
		updated, err := replaceManagedZshenvBlock(existing, zeroSecretEnvBegin, zeroSecretEnvEnd, legacyZeroSecretEnvBegin, legacyZeroSecretEnvEnd, "")
		if err != nil {
			return "", false, err
		}
		if updated == existing {
			return "", false, nil
		}
		return updated, true, nil
	})
	return err
}

func purgeLegacySeatPrivateKeys(sshDir string) int {
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, ent := range entries {
		if ent.IsDir() || strings.HasSuffix(ent.Name(), ".pub") {
			continue
		}
		full := filepath.Join(sshDir, ent.Name())
		raw, rerr := os.ReadFile(full)
		if rerr != nil {
			continue
		}
		if containsPrivateKeyPEM(raw) {
			if os.Remove(full) == nil {
				removed++
			}
		}
	}
	return removed
}

func lookupSeatUIDGID(username string) (int, int) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid
}

// SecretFinding describes one prohibited private key or real secret discovered
// inside a seat home directory. It NEVER includes secret bytes.
type SecretFinding struct {
	RelPath string `json:"rel_path"`
	Kind    string `json:"kind"`
}

// ScanSeatForSecrets walks seatHome and reports any private key material or
// real upstream access tokens. Dummy HWPROXY / hwproxy_dummy_* macros and
// read-only *.pub files are permitted.
func ScanSeatForSecrets(seatHome string) ([]SecretFinding, error) {
	root := filepath.Clean(seatHome)
	var findings []SecretFinding
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() == 0 || info.Size() > 512*1024 {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		for _, kind := range detectRealSecrets(raw) {
			findings = append(findings, SecretFinding{RelPath: filepath.ToSlash(rel), Kind: kind})
		}
		return nil
	})
	return findings, err
}

func containsPrivateKeyPEM(raw []byte) bool {
	markers := [][]byte{
		[]byte("-----BEGIN OPENSSH PRIVATE KEY-----"),
		[]byte("-----BEGIN RSA PRIVATE KEY-----"),
		[]byte("-----BEGIN EC PRIVATE KEY-----"),
		[]byte("-----BEGIN PRIVATE KEY-----"),
		[]byte("-----BEGIN DSA PRIVATE KEY-----"),
		[]byte("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
	}
	for _, m := range markers {
		if bytes.Contains(raw, m) {
			return true
		}
	}
	return false
}

func detectRealSecrets(raw []byte) []string {
	var kinds []string
	add := func(k string) {
		for _, existing := range kinds {
			if existing == k {
				return
			}
		}
		kinds = append(kinds, k)
	}
	if containsPrivateKeyPEM(raw) {
		add("private_key_pem")
	}
	s := string(raw)
	for _, rule := range []struct {
		prefix  string
		kind    string
		exclude string
	}{
		{"ghp_", "github_real_token", ""},
		{"gho_", "github_real_token", ""},
		{"ghu_", "github_real_token", ""},
		{"ghs_", "github_real_token", ""},
		{"ghr_", "github_real_token", ""},
		{"github_pat_", "github_real_token", ""},
		{"glpat-", "gitlab_real_token", ""},
		{"gloas-", "gitlab_real_token", ""},
		{"glrt-", "gitlab_real_token", ""},
		{"sk-ant-oat01-", "provider_oauth_token", "sk-ant-oat01-HWPROXY-"},
		{"sk-ant-api03-", "provider_api_key", ""},
		{"ya29.", "google_oauth_token", "ya29.HWPROXY_"},
		{"1//", "google_refresh_token", "1//HWPROXY_REFRESH_"},
		{"sk-proj-", "provider_api_key", ""},
		{"sk-svcacct-", "provider_api_key", ""},
	} {
		if hasNonExcludedPrefix(s, rule.prefix, rule.exclude) {
			add(rule.kind)
		}
	}
	// Check JWTs ("eyJ... . eyJ... . ..."): allow ONLY synthetic hwproxy-dummy-seat JWTs!
	if hasRealNonDummyJWT(s) {
		add("real_jwt_token")
	}
	return kinds
}

func hasNonExcludedPrefix(s, prefix, exclude string) bool {
	idx := 0
	for {
		pos := strings.Index(s[idx:], prefix)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		if exclude == "" || !strings.HasPrefix(s[abs:], exclude) {
			// Require at least 8 token-like chars after prefix to avoid false positives on prose.
			tail := s[abs+len(prefix):]
			if leadingTokenChars(tail) >= 8 {
				return true
			}
		}
		idx = abs + len(prefix)
	}
}

func leadingTokenChars(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			n++
		} else {
			break
		}
	}
	return n
}

func hasRealNonDummyJWT(s string) bool {
	idx := 0
	for {
		pos := strings.Index(s[idx:], "eyJ")
		if pos < 0 {
			return false
		}
		abs := idx + pos
		end := abs
		for end < len(s) {
			c := s[end]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
				end++
			} else {
				break
			}
		}
		cand := s[abs:end]
		parts := strings.Split(cand, ".")
		if len(parts) == 3 && len(parts[0]) >= 10 && len(parts[1]) >= 10 && len(parts[2]) >= 8 {
			if pay, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				if !bytes.Contains(pay, []byte("hwproxy-dummy-seat")) {
					return true
				}
			}
		}
		idx = end
		if idx <= abs {
			idx = abs + 3
		}
	}
}
