package seatprobe

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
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
	asRoot := euidFn() == 0
	seatUID, seatGID, lerr := lookupSeatUIDGID(seatUser)
	if lerr != nil {
		if asRoot {
			rep.OK = false
			rep.Error = fmt.Sprintf("resolve seat user %q: %v", seatUser, lerr)
			return rep, errors.New(rep.Error)
		}
		seatUID, seatGID = 0, 0
	}
	if asRoot && seatUID <= 0 {
		err := fmt.Errorf("refusing zero-secret provisioning for invalid seat uid %d (%s)", seatUID, seatUser)
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}

	// Pin seatHome via O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK so root never follows symlinks.
	homeFD, herr := openPinnedSeatHomeFD(seatHome)
	if herr != nil {
		rep.OK = false
		rep.Error = herr.Error()
		return rep, herr
	}
	defer unix.Close(homeFD)

	// 1. Ensure .ssh exists via pinned dirfd and purge any legacy on-seat SSH private keys!
	sshFD, serr := openOrCreateSeatSubdirAt(homeFD, ".ssh", 0o700, seatUID, seatGID, asRoot)
	if serr != nil {
		rep.OK = false
		rep.Error = serr.Error()
		return rep, serr
	}
	defer unix.Close(sshFD)

	removed, perr := purgeLegacySeatPrivateKeysAt(sshFD)
	if perr != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("remove_legacy_private_keys failed: %v", perr)
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:   "remove_legacy_private_keys",
			Status: "failed",
			Detail: perr.Error(),
		})
		return rep, perr
	}
	rep.Steps = append(rep.Steps, LifecycleStep{
		Name:   "remove_legacy_private_keys",
		Status: "applied",
		Detail: fmt.Sprintf("removed %d legacy private key file(s)", removed),
	})

	// 2. Write ONLY read-only signing *.pub (0444, root:wheel when root) + allowed_signers (0644).
	if pubKey != "" {
		if err := atomicWriteFileAt(sshFD, filepath.Base(pubPath), []byte(pubKey+"\n"), 0o444, 0, 0, asRoot); err != nil {
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
		allowedLine := fmt.Sprintf("%s %s\n", gitEmail, pubKey)
		if err := atomicWriteFileAt(sshFD, filepath.Base(allowedSignersPath), []byte(allowedLine), 0o644, seatUID, seatGID, asRoot); err != nil {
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
	if err := atomicWriteFileAt(homeFD, ".gitconfig", []byte(gitCfgContent), 0o644, seatUID, seatGID, asRoot); err != nil {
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
	if err := upsertZeroSecretZshenvOwned(zshenvPath, signSock, opts.ProxyURL, opts.CABundlePath, seatUID, seatGID, asRoot); err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	rep.Steps = append(rep.Steps, LifecycleStep{
		Name:   "write_zero_secret_env",
		Status: "applied",
		Detail: zshenvPath,
	})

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

func purgeLegacySeatPrivateKeysAt(sshFD int) (int, error) {
	dupFD, err := unix.Dup(sshFD)
	if err != nil {
		return 0, fmt.Errorf("dup .ssh dirfd: %w", err)
	}
	unix.CloseOnExec(dupFD)
	dirFile := os.NewFile(uintptr(dupFD), ".ssh")
	defer dirFile.Close()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return 0, fmt.Errorf("reading .ssh entries: %w", err)
	}
	removed := 0
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 || strings.HasSuffix(name, ".pub") {
			continue
		}
		fd, oerr := unix.Openat(sshFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, os.ErrNotExist) || errors.Is(oerr, syscall.ENOENT) {
				continue
			}
			if errors.Is(oerr, syscall.ELOOP) {
				continue
			}
			return removed, fmt.Errorf("opening .ssh/%s for key cleanup: %w", name, oerr)
		}
		f := os.NewFile(uintptr(fd), name)
		var st syscall.Stat_t
		if ferr := syscall.Fstat(fd, &st); ferr != nil {
			_ = f.Close()
			return removed, fmt.Errorf("stat .ssh/%s for key cleanup: %w", name, ferr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			_ = f.Close()
			continue
		}
		hasKey, rerr := readerContainsPrivateKeyPEM(f, 64<<20)
		_ = f.Close()
		if rerr != nil {
			return removed, fmt.Errorf("reading .ssh/%s for key cleanup: %w", name, rerr)
		}
		if hasKey {
			if uerr := unix.Unlinkat(sshFD, name, 0); uerr != nil && !errors.Is(uerr, syscall.ENOENT) {
				return removed, fmt.Errorf("removing legacy private key .ssh/%s: %w", name, uerr)
			}
			removed++
		}
	}
	return removed, nil
}

// readerContainsPrivateKeyPEM streams r in bounded chunks with overlap to EOF
// (failing closed if maxBytes is exceeded) so private key headers beyond a
// small prefix are never missed during legacy key cleanup.
func readerContainsPrivateKeyPEM(r io.Reader, maxBytes int64) (bool, error) {
	const (
		chunkSize = 64 * 1024
		overlap   = 128
	)
	buf := make([]byte, chunkSize)
	var tail []byte
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if maxBytes > 0 && total > maxBytes {
				return false, fmt.Errorf("file exceeds %d byte private-key inspection limit", maxBytes)
			}
			window := make([]byte, 0, len(tail)+n)
			window = append(window, tail...)
			window = append(window, buf[:n]...)
			if containsPrivateKeyPEM(window) {
				return true, nil
			}
			if len(window) > overlap {
				tail = append(tail[:0], window[len(window)-overlap:]...)
			} else {
				tail = append(tail[:0], window...)
			}
		}
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

func lookupSeatUIDGID(username string) (int, int, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}
	return uid, gid, nil
}

// SecretFinding describes one prohibited private key or real secret discovered
// inside a seat home directory. It NEVER includes secret bytes.
type SecretFinding struct {
	RelPath string `json:"rel_path"`
	Kind    string `json:"kind"`
}

const (
	secretScanDirectMaxBytes = 512 * 1024
	secretScanChunkBytes     = 64 * 1024
	secretScanOverlapBytes   = 4 * 1024
)

// ScanSeatForSecrets walks seatHome and reports any private key material or
// real upstream access tokens. Dummy HWPROXY / hwproxy_dummy_* macros and
// read-only *.pub files are permitted. Read/stat errors other than transient
// ENOENT fail closed so callers never report a clean scan on incomplete coverage.
func ScanSeatForSecrets(seatHome string) ([]SecretFinding, error) {
	root := filepath.Clean(seatHome)
	rootInfo, lerr := os.Lstat(root)
	if lerr != nil {
		return nil, lerr
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("seat home %q must not be a symlink", root)
	}
	if !rootInfo.IsDir() {
		return nil, fmt.Errorf("seat home %q is not a directory", root)
	}
	// Bind traversal and file reads to one validated kernel directory descriptor (os.OpenRoot)
	// and verify inode identity against os.Lstat so a root swap to a symlink fails closed.
	rootHandle, oerr := os.OpenRoot(root)
	if oerr != nil {
		return nil, oerr
	}
	defer rootHandle.Close()
	fdInfo, serr := rootHandle.Lstat(".")
	if serr != nil {
		return nil, serr
	}
	if !os.SameFile(rootInfo, fdInfo) || !fdInfo.IsDir() || fdInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("seat home %q identity changed during open", root)
	}
	var findings []SecretFinding
	err := fs.WalkDir(rootHandle.FS(), ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if p != "." && errors.Is(werr, os.ErrNotExist) {
				return nil
			}
			return werr
		}
		if p == "." {
			if !d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("seat home %q is not a directory", root)
			}
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == "node_modules" {
				return filepath.SkipDir
			}
			// Keep scanning .git/config while skipping heavy Git object/ref stores.
			if name == "objects" || name == "logs" || name == "refs" || name == "hooks" {
				if filepath.Base(filepath.Dir(p)) == ".git" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		f, ferr := rootHandle.Open(p)
		if ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
				return nil
			}
			return ferr
		}
		defer f.Close()
		info, ierr := f.Stat()
		if ierr != nil {
			return ierr
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil
		}
		var detected []string
		if info.Size() <= secretScanDirectMaxBytes {
			raw, rerr := io.ReadAll(io.LimitReader(f, secretScanDirectMaxBytes+1))
			if rerr != nil {
				return rerr
			}
			if int64(len(raw)) > secretScanDirectMaxBytes {
				if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
					return seekErr
				}
				var lserr error
				detected, lserr = scanLargeFileForSecrets(f)
				if lserr != nil {
					return lserr
				}
			} else {
				detected = detectRealSecrets(raw)
			}
		} else {
			var lserr error
			detected, lserr = scanLargeFileForSecrets(f)
			if lserr != nil {
				return lserr
			}
		}
		for _, kind := range detected {
			findings = append(findings, SecretFinding{RelPath: filepath.ToSlash(p), Kind: kind})
		}
		return nil
	})
	return findings, err
}

type byteRange struct {
	start int64
	end   int64
}

const (
	maxRetainedJSONRanges = 65536
	maxStreamingJWTBytes  = 64 * 1024
	maxJSONScalarBytes    = 4 * 1024 * 1024
)

const maxJSONContainerDepth = 1024

var (
	errJSONScalarBudgetExceeded = errors.New("json scalar exceeded scanner budget")
	errJSONDepthBudgetExceeded  = errors.New("json container depth exceeded scanner budget")
)

func isJSONValueStarter(b byte) bool {
	return b == '{' || b == '[' || b == '"' || b == '-' || (b >= '0' && b <= '9')
}

type jsonScalarCapReader struct {
	r        io.Reader
	maxBytes int
	inStr    bool
	escaped  bool
	tokBytes int
	err      error
}

func (c *jsonScalarCapReader) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.r.Read(p)
	for i := 0; i < n; i++ {
		b := p[i]
		if !c.inStr {
			if b == '"' {
				c.inStr = true
				c.escaped = false
				c.tokBytes = 0
				continue
			}
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '{' || b == '}' || b == '[' || b == ']' || b == ':' || b == ',' {
				c.tokBytes = 0
				continue
			}
			c.tokBytes++
			if c.tokBytes > c.maxBytes {
				c.err = errJSONScalarBudgetExceeded
				return i, c.err
			}
			continue
		}
		if c.escaped {
			c.escaped = false
			c.tokBytes++
		} else if b == '\\' {
			c.escaped = true
			c.tokBytes++
		} else if b == '"' {
			c.inStr = false
			c.tokBytes = 0
		} else {
			c.tokBytes++
		}
		if c.tokBytes > c.maxBytes {
			c.err = errJSONScalarBudgetExceeded
			return i, c.err
		}
	}
	if err != nil && err != io.EOF && c.err == nil {
		c.err = err
	}
	return n, err
}

func maskByteRanges(buf []byte, bufStart int64, ranges []byteRange) []byte {
	if len(buf) == 0 || len(ranges) == 0 {
		return buf
	}
	bufEnd := bufStart + int64(len(buf))
	startIdx := sort.Search(len(ranges), func(i int) bool { return ranges[i].end > bufStart })
	var out []byte
	for i := startIdx; i < len(ranges); i++ {
		r := ranges[i]
		if r.start >= bufEnd {
			break
		}
		if out == nil {
			out = append([]byte(nil), buf...)
		}
		lo := r.start - bufStart
		if lo < 0 {
			lo = 0
		}
		hi := r.end - bufStart
		if hi > int64(len(out)) {
			hi = int64(len(out))
		}
		for j := lo; j < hi; j++ {
			if out[j] != '\n' {
				out[j] = ' '
			}
		}
	}
	if out == nil {
		return buf
	}
	return out
}

func scanLargeFileForSecrets(f *os.File) ([]string, error) {
	var kinds []string
	seen := make(map[string]bool)
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			kinds = append(kinds, k)
		}
	}

	// Stream JSON / JSONL documents directly via encoding/json.Decoder with UseNumber()
	// so arbitrarily large JSON objects or JSONL streams preserve full RFC 8259 semantics
	// (\u002f, \/, nested JSON, >float64 numbers) without chunk-boundary artifacts.
	jsonComplete, jsonHasRefresh, jerr := scanJSONStreamForGoogleRefresh(f)
	if jerr != nil {
		return nil, jerr
	}
	if jsonHasRefresh {
		add("google_refresh_token")
	}
	var validJSONRanges []byteRange
	if !jsonComplete && !jsonHasRefresh {
		// Mixed text + JSON logs (e.g. plain-text headers followed by >64 KiB JSON lines):
		// stream each JSON-starting line independently via untilNewlineReader and record
		// cleanly decoded JSON byte ranges so raw chunk rescanning never overrides decoded semantics.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		var merr error
		var mixedHasRefresh bool
		mixedHasRefresh, validJSONRanges, merr = scanMixedLogJSONForGoogleRefresh(f)
		if merr != nil {
			return nil, merr
		}
		if mixedHasRefresh {
			add("google_refresh_token")
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	buf := make([]byte, secretScanChunkBytes)
	var overlap []byte
	var pendingLong googleRefreshLongPending
	var pendingJWT jwtStreamPending
	firstChunk := true
	var fileOff int64
	for {
		n, rerr := f.Read(buf)
		atEOF := rerr == io.EOF
		if rerr != nil && !atEOF {
			return nil, rerr
		}
		chunkStart := fileOff
		fileOff += int64(n)
		if pendingLong.active {
			maskedChunk := maskByteRanges(buf[:n], chunkStart, validJSONRanges)
			if advanceGoogleRefreshLongPending(&pendingLong, maskedChunk, atEOF) {
				add("google_refresh_token")
			}
		}
		if pendingJWT.active && advanceJWTStreamPending(&pendingJWT, buf[:n], atEOF) {
			add("real_jwt_token")
		}
		if n > 0 || (atEOF && len(overlap) > 0) {
			window := make([]byte, len(overlap)+n)
			copy(window, overlap)
			copy(window[len(overlap):], buf[:n])
			winStart := chunkStart - int64(len(overlap))
			for _, k := range detectRealSecretsChunk(window, false, firstChunk, atEOF, nil, &pendingJWT) {
				add(k)
			}
			if !jsonComplete {
				googleWin := maskByteRanges(window, winStart, validJSONRanges)
				if hasGoogleRefreshTokenBytes(googleWin, firstChunk, atEOF, &pendingLong) {
					add("google_refresh_token")
				}
			}
			firstChunk = false
			if len(window) > secretScanOverlapBytes {
				overlap = append(overlap[:0], window[len(window)-secretScanOverlapBytes:]...)
			} else {
				overlap = append(overlap[:0], window...)
			}
		}
		if atEOF {
			break
		}
	}
	return kinds, nil
}

type errTrackingReader struct {
	r   io.Reader
	err error
}

func (e *errTrackingReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF && e.err == nil {
		e.err = err
	}
	return n, err
}

type untilNewlineReader struct {
	br       *bufio.Reader
	pending  []byte
	done     bool
	hitNL    bool
	consumed int64
	err      error
}

func (u *untilNewlineReader) Read(p []byte) (int, error) {
	for len(u.pending) == 0 {
		if u.done {
			return 0, io.EOF
		}
		slice, err := u.br.ReadSlice('\n')
		u.consumed += int64(len(slice))
		if len(slice) > 0 {
			if slice[len(slice)-1] == '\n' {
				u.hitNL = true
				u.done = true
				slice = slice[:len(slice)-1]
			}
			u.pending = append(u.pending[:0], slice...)
		}
		if err == io.EOF {
			u.done = true
			if len(u.pending) == 0 {
				return 0, io.EOF
			}
		} else if err != nil && err != bufio.ErrBufferFull {
			u.err = err
			u.done = true
			return 0, err
		}
	}
	n := copy(p, u.pending)
	u.pending = u.pending[n:]
	return n, nil
}

func (u *untilNewlineReader) drainLine() error {
	if u.err != nil {
		return u.err
	}
	if u.hitNL {
		return nil
	}
	for {
		slice, err := u.br.ReadSlice('\n')
		u.consumed += int64(len(slice))
		if len(slice) > 0 && slice[len(slice)-1] == '\n' {
			u.hitNL = true
			return nil
		}
		if err == io.EOF {
			return nil
		}
		if err != nil && err != bufio.ErrBufferFull {
			return err
		}
	}
}

func scanMixedLogJSONForGoogleRefresh(r io.Reader) (bool, []byteRange, error) {
	br := bufio.NewReaderSize(r, secretScanChunkBytes)
	var off int64
	var validRanges []byteRange
	for {
		lineStart := off
		var first byte
		var hasFirst bool
		for {
			b, err := br.ReadByte()
			if err == io.EOF {
				return false, validRanges, nil
			}
			if err != nil {
				return false, validRanges, err
			}
			off++
			if b == ' ' || b == '\t' || b == '\r' {
				continue
			}
			if b == '\n' {
				break
			}
			first = b
			hasFirst = true
			if uerr := br.UnreadByte(); uerr != nil {
				return false, validRanges, uerr
			}
			off--
			break
		}
		if !hasFirst {
			continue
		}
		lr := &untilNewlineReader{br: br}
		lineCleanJSON := false
		if isJSONValueStarter(first) {
			capR := &jsonScalarCapReader{r: lr, maxBytes: maxJSONScalarBytes}
			dec := json.NewDecoder(capR)
			dec.UseNumber()
			toks := 0
			depth := 0
			for {
				tok, err := dec.Token()
				if err == io.EOF {
					lineCleanJSON = lr.err == nil && capR.err == nil && toks > 0 && depth == 0
					break
				}
				if err != nil {
					if capR.err != nil {
						return false, validRanges, capR.err
					}
					if lr.err != nil {
						return false, validRanges, lr.err
					}
					break
				}
				toks++
				if d, ok := tok.(json.Delim); ok {
					switch d {
					case '{', '[':
						depth++
						if depth > maxJSONContainerDepth {
							return false, validRanges, errJSONDepthBudgetExceeded
						}
					case '}', ']':
						depth--
					}
					continue
				}
				str, ok := tok.(string)
				if !ok || len(str) < 35 {
					continue
				}
				if checkDecodedJSONStringForGoogleRefresh(str, 0) {
					return true, validRanges, nil
				}
			}
		}
		if err := lr.drainLine(); err != nil {
			return false, validRanges, err
		}
		off += lr.consumed
		if lineCleanJSON {
			if n := len(validRanges); n > 0 && validRanges[n-1].end == lineStart {
				validRanges[n-1].end = off
			} else if n < maxRetainedJSONRanges {
				validRanges = append(validRanges, byteRange{start: lineStart, end: off})
			} else {
				return false, validRanges, fmt.Errorf("mixed log exceeded %d disjoint JSON ranges", maxRetainedJSONRanges)
			}
		}
	}
}

type googleRefreshLongPending struct {
	active bool
	tail   []byte
}

func advanceGoogleRefreshLongPending(p *googleRefreshLongPending, chunk []byte, atEOF bool) bool {
	i := 0
	if len(p.tail) == 0 {
		for i < len(chunk) && isGoogleRefreshChar(chunk[i]) {
			i++
		}
	}
	for i < len(chunk) && len(p.tail) < 7 {
		p.tail = append(p.tail, chunk[i])
		i++
	}
	if len(p.tail) >= 7 || atEOF {
		matched := isGoogleRefreshTrailingBoundary(string(p.tail), 0, true)
		p.active = false
		p.tail = nil
		return matched
	}
	return false
}

// scanJSONStreamForGoogleRefresh streams one JSON value or a JSONL sequence of JSON
// container values from r. Returns (complete, found, ioErr): complete is true only when
// the entire stream consisted of valid JSON containers parsed cleanly to io.EOF.
func scanJSONStreamForGoogleRefresh(r io.Reader) (bool, bool, error) {
	er := &errTrackingReader{r: r}
	br := bufio.NewReaderSize(er, secretScanChunkBytes)
	// Skip leading JSON whitespace incrementally without any fixed prefix cap.
	var first byte
	for {
		b, err := br.ReadByte()
		if err == io.EOF {
			if er.err != nil {
				return false, false, er.err
			}
			return false, false, nil
		}
		if err != nil {
			return false, false, err
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		first = b
		if uerr := br.UnreadByte(); uerr != nil {
			return false, false, uerr
		}
		break
	}
	if !isJSONValueStarter(first) {
		return false, false, nil
	}
	capR := &jsonScalarCapReader{r: br, maxBytes: maxJSONScalarBytes}
	dec := json.NewDecoder(capR)
	dec.UseNumber()
	found := false
	toks := 0
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if capR.err != nil {
				return false, found, capR.err
			}
			if er.err != nil {
				return false, found, er.err
			}
			return toks > 0 && depth == 0, found, nil
		}
		if err != nil {
			if capR.err != nil {
				return false, found, capR.err
			}
			if er.err != nil {
				return false, found, er.err
			}
			return false, found, nil
		}
		toks++
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > maxJSONContainerDepth {
					return false, found, errJSONDepthBudgetExceeded
				}
			case '}', ']':
				depth--
			}
			continue
		}
		str, ok := tok.(string)
		if !ok || len(str) < 35 || found {
			continue
		}
		if checkDecodedJSONStringForGoogleRefresh(str, 0) {
			found = true
		}
	}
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
	return detectRealSecretsChunk(raw, true, true, true, nil, nil)
}

func detectRealSecretsChunk(raw []byte, checkGoogleRefresh bool, atBOF bool, atEOF bool, pendingLong *googleRefreshLongPending, pendingJWT *jwtStreamPending) []string {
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
		{"sk-proj-", "provider_api_key", ""},
		{"sk-svcacct-", "provider_api_key", ""},
	} {
		if hasNonExcludedPrefix(s, rule.prefix, rule.exclude) {
			add(rule.kind)
		}
	}
	if checkGoogleRefresh && hasGoogleRefreshTokenBytes(raw, atBOF, atEOF, pendingLong) {
		add("google_refresh_token")
	}
	// Check JWTs ("eyJ... . eyJ... . ..."): allow ONLY synthetic hwproxy-dummy-seat JWTs!
	if hasRealNonDummyJWTStream(s, atEOF, pendingJWT) {
		add("real_jwt_token")
	}
	return kinds
}

const maxJSONSecretDepth = 3

func hasGoogleRefreshTokenBytes(raw []byte, atBOF bool, atEOF bool, pendingLong *googleRefreshLongPending) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if atBOF && atEOF && looksLikeJSONContainer(trimmed) && json.Valid(trimmed) {
		ok, found := hasGoogleRefreshTokenInJSON(trimmed, 0)
		if ok {
			return found
		}
		return found || hasGoogleRefreshTokenText(string(raw), true, atBOF, atEOF, pendingLong)
	}
	// Handle JSONL or mixed text/JSON lines so escaped solidus (1\/\/) and
	// trailing escaped slashes (\/) are evaluated with full JSON semantics.
	if bytes.IndexByte(raw, '\n') >= 0 {
		lines := bytes.Split(raw, []byte{'\n'})
		for i, line := range lines {
			lineAtBOF := atBOF || i > 0
			lineAtEOF := atEOF || i < len(lines)-1
			lt := bytes.TrimSpace(line)
			if len(lt) == 0 {
				continue
			}
			if lineAtBOF && lineAtEOF && looksLikeJSONContainer(lt) && json.Valid(lt) {
				ok, found := hasGoogleRefreshTokenInJSON(lt, 0)
				if found {
					return true
				}
				if ok {
					continue
				}
			}
			var linePending *googleRefreshLongPending
			if !lineAtEOF {
				linePending = pendingLong
			}
			if hasGoogleRefreshTokenText(string(line), true, lineAtBOF, lineAtEOF, linePending) {
				return true
			}
		}
		return false
	}
	return hasGoogleRefreshTokenText(string(raw), true, atBOF, atEOF, pendingLong)
}

func looksLikeJSONContainer(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	return (b[0] == '{' && b[len(b)-1] == '}') ||
		(b[0] == '[' && b[len(b)-1] == ']') ||
		(b[0] == '"' && b[len(b)-1] == '"')
}

func checkDecodedJSONStringForGoogleRefresh(str string, depth int) bool {
	if depth < maxJSONSecretDepth {
		tb := bytes.TrimSpace([]byte(str))
		if looksLikeJSONContainer(tb) && json.Valid(tb) {
			ok, found := hasGoogleRefreshTokenInJSON(tb, depth+1)
			if found {
				return true
			}
			if ok {
				return false
			}
		}
	}
	// Decoded JSON strings already resolved JSON escapes (\n, \/, \u002f); do not
	// re-interpret literal backslashes (e.g. "C:\\n1//..." -> `C:\n1//...`).
	return hasGoogleRefreshTokenText(str, false, true, true, nil)
}

// hasGoogleRefreshTokenInJSON decodes all string tokens using UseNumber() so valid JSON
// numbers outside float64 range (e.g. 1e400) never abort inspection early.
// Returns (completedCleanly, found).
func hasGoogleRefreshTokenInJSON(raw []byte, depth int) (bool, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return true, false
		}
		if err != nil {
			return false, false
		}
		str, ok := tok.(string)
		if !ok || len(str) < 35 {
			continue
		}
		if checkDecodedJSONStringForGoogleRefresh(str, depth) {
			return true, true
		}
	}
}

func hasGoogleRefreshTokenText(s string, rawEscapes bool, atBOF bool, atEOF bool, pendingLong *googleRefreshLongPending) bool {
	if hasGoogleRefreshTokenWithPrefix(s, "1//", rawEscapes, atBOF, atEOF, pendingLong) {
		return true
	}
	if rawEscapes {
		for _, pfx := range []string{`1\/\/`, `1\u002f\u002f`, `1\u002F\u002F`, `1\u002f\u002F`, `1\u002F\u002f`} {
			if hasGoogleRefreshTokenWithPrefix(s, pfx, true, atBOF, atEOF, pendingLong) {
				return true
			}
		}
	}
	return false
}

func hasGoogleRefreshTokenWithPrefix(s, prefix string, rawEscapes bool, atBOF bool, atEOF bool, pendingLong *googleRefreshLongPending) bool {
	const (
		excludeHWProxy = "HWPROXY_REFRESH_"
		excludeCurator = "CURATOR_PROXY_"
		// Real Google OAuth2 refresh tokens start with `1//0` followed by >= 32
		// URL-safe base64 chars `[A-Za-z0-9_-]` (total >= 33 chars after `1//`).
		minLenAfterPrefix = 33
	)
	idx := 0
	for {
		pos := strings.Index(s[idx:], prefix)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		tailStart := abs + len(prefix)
		tokLen := leadingGoogleRefreshChars(s[tailStart:])
		end := tailStart + tokLen
		// When scanning a non-final streaming chunk, defer any candidate whose trailing
		// boundary could depend on bytes in the next chunk (e.g. /nested, \/nested, \u002f, \u002ejson, .json).
		if !atEOF && end+7 > len(s) {
			if len(s)-abs <= secretScanOverlapBytes-16 {
				return false
			}
			// Candidate is longer than overlap: keep trailing-boundary evaluation pending
			// across the chunk boundary instead of accepting before seeing what follows.
			if pendingLong != nil &&
				tokLen >= minLenAfterPrefix &&
				s[tailStart] == '0' &&
				isGoogleRefreshLeadingBoundary(s, abs, rawEscapes, atBOF) &&
				!strings.HasPrefix(s[tailStart:], excludeHWProxy) &&
				!strings.HasPrefix(s[tailStart:], excludeCurator) {
				pendingLong.active = true
				pendingLong.tail = append(pendingLong.tail[:0], s[end:]...)
			}
			return false
		}
		if tokLen >= minLenAfterPrefix &&
			s[tailStart] == '0' &&
			isGoogleRefreshLeadingBoundary(s, abs, rawEscapes, atBOF) &&
			isGoogleRefreshTrailingBoundary(s, end, rawEscapes) &&
			!strings.HasPrefix(s[tailStart:], excludeHWProxy) &&
			!strings.HasPrefix(s[tailStart:], excludeCurator) {
			return true
		}
		idx = tailStart
	}
}

func isGoogleRefreshChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func leadingGoogleRefreshChars(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if isGoogleRefreshChar(s[i]) {
			n++
		} else {
			break
		}
	}
	return n
}

func isGoogleRefreshLeadingBoundary(s string, pos int, rawEscapes bool, atBOF bool) bool {
	if pos == 0 {
		return atBOF
	}
	c := s[pos-1]
	if rawEscapes && (c == 'n' || c == 'r' || c == 't' || c == 'f') {
		// Allow raw JSON-escaped whitespace (\n, \r, \t, \f) before a token when preceded
		// by an odd run of backslashes so escaped backslashes (\\n) stay literal.
		slashes := 0
		for i := pos - 2; i >= 0 && s[i] == '\\'; i-- {
			slashes++
		}
		return slashes%2 == 1
	}
	// Reject base64, identifier, path-prefix, IP/domain, and backslash characters while
	// admitting all non-base64 delimiters (`=`, quotes, whitespace, `|`, `\f`, `:`, etc.).
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '_' || c == '-' || c == '.' || c == '\\' {
		return false
	}
	return true
}

func isGoogleRefreshTrailingBoundary(s string, end int, rawEscapes bool) bool {
	if end >= len(s) {
		return true
	}
	c := s[end]
	if c == '/' {
		return false
	}
	// Treat JSON-escaped solidus (\/ or \u002f) and escaped dot (\u002e<alnum>) identically
	// to literal `/` and `.<alnum>` when scanning raw text.
	if rawEscapes && c == '\\' {
		if end+1 < len(s) && s[end+1] == '/' {
			return false
		}
		if end+6 <= len(s) && strings.EqualFold(s[end:end+6], `\u002f`) {
			return false
		}
		if end+7 <= len(s) && strings.EqualFold(s[end:end+6], `\u002e`) && isASCIIAlnum(s[end+6]) {
			return false
		}
	}
	if c == '.' && end+1 < len(s) && isASCIIAlnum(s[end+1]) {
		return false
	}
	return true
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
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

type jwtStreamPending struct {
	active bool
	buf    []byte
}

func isJWTChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
}

func advanceJWTStreamPending(p *jwtStreamPending, chunk []byte, atEOF bool) bool {
	i := 0
	for i < len(chunk) && isJWTChar(chunk[i]) {
		if len(p.buf) < maxStreamingJWTBytes {
			p.buf = append(p.buf, chunk[i])
		} else {
			// Exceeded streaming JWT buffer: fail closed if header+payload prefix is a non-dummy JWT.
			matched := hasRealNonDummyJWTPrefix(string(p.buf))
			p.active = false
			p.buf = nil
			return matched
		}
		i++
	}
	if i < len(chunk) || atEOF {
		matched := hasRealNonDummyJWT(string(p.buf))
		p.active = false
		p.buf = nil
		return matched
	}
	return false
}

func hasRealNonDummyJWTPrefix(cand string) bool {
	parts := strings.SplitN(cand, ".", 3)
	hdrPart := parts[0]
	if len(hdrPart) < 10 {
		return false
	}
	// Check prefix of encoded header (works even when the header itself overflows 64 KiB
	// before reaching the first '.' separator).
	sampleLen := len(hdrPart)
	if sampleLen > 64 {
		sampleLen = 64
	}
	sampleLen -= sampleLen % 4
	if sampleLen < 8 {
		return false
	}
	hdr, err := base64.RawURLEncoding.DecodeString(hdrPart[:sampleLen])
	if err != nil || !bytes.HasPrefix(hdr, []byte("{")) {
		return false
	}
	// Allow synthetic hwproxy dummy JWT only when the complete payload segment ended at the
	// second '.' separator; otherwise treat indeterminate >64 KiB JWT overflow fail-closed.
	if len(parts) == 3 && len(parts[1]) >= 10 {
		if pay, perr := base64.RawURLEncoding.DecodeString(parts[1]); perr == nil && bytes.Contains(pay, []byte("hwproxy-dummy-seat")) {
			return false
		}
	}
	return true
}

func hasRealNonDummyJWT(s string) bool {
	return hasRealNonDummyJWTStream(s, true, nil)
}

func hasRealNonDummyJWTStream(s string, atEOF bool, pending *jwtStreamPending) bool {
	idx := 0
	for {
		pos := strings.Index(s[idx:], "eyJ")
		if pos < 0 {
			return false
		}
		abs := idx + pos
		end := abs
		for end < len(s) && isJWTChar(s[end]) {
			end++
		}
		cand := s[abs:end]
		if len(cand) > maxStreamingJWTBytes {
			if hasRealNonDummyJWTPrefix(cand[:maxStreamingJWTBytes]) {
				return true
			}
			idx = end
			if idx <= abs {
				idx = abs + 3
			}
			continue
		}
		if !atEOF && end == len(s) && pending != nil && len(cand) > secretScanOverlapBytes-16 {
			pending.active = true
			pending.buf = append(pending.buf[:0], cand...)
			return false
		}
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
