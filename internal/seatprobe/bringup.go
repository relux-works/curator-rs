package seatprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"golang.org/x/sys/unix"
)

var sandboxExecBinary = seatfirewall.SandboxExecBinary

type seatEngine struct {
	manifestAccess
	runner            Runner
	timeout           time.Duration
	groups            func(string) ([]uint32, error)
	sandboxCheck      func(int) (bool, bool, error)
	peerIdentity      func(context.Context, string, uint32) (int, error)
	listUIDPIDs       func(uint32) ([]int, error)
	processInfo       func(int) (ProcessIdentity, error)
	defaultKernelHook bool
}

func newSeatEngine(
	safety *SafetyContext,
	euid int,
	r Runner,
	timeout time.Duration,
	groups func(string) ([]uint32, error),
	sandboxCheck func(int) (bool, bool, error),
	peerIdentity func(context.Context, string, uint32) (int, error),
	listUIDPIDs func(uint32) ([]int, error),
	processInfo func(int) (ProcessIdentity, error),
) seatEngine {
	if r == nil {
		r = OSRunner{}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if groups == nil {
		groups = seatGroups
	}
	defaultHook := sandboxCheck == nil
	if sandboxCheck == nil {
		sandboxCheck = checkProcessSandboxed
	}
	if peerIdentity == nil {
		peerIdentity = socketPeerIdentity
	}
	if listUIDPIDs == nil {
		listUIDPIDs = listProcessesByUID
	}
	if processInfo == nil {
		processInfo = queryProcessIdentity
	}
	return seatEngine{
		manifestAccess:    newManifestAccess(euid, safety),
		runner:            r,
		timeout:           timeout,
		groups:            groups,
		sandboxCheck:      sandboxCheck,
		peerIdentity:      peerIdentity,
		listUIDPIDs:       listUIDPIDs,
		processInfo:       processInfo,
		defaultKernelHook: defaultHook,
	}
}

func seatGroups(name string) ([]uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, id := range ids {
		n, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

func (e seatEngine) credential(m registeredManifest, needGroups bool) (*ExecCredential, error) {
	acct, err := ValidateSafety(m.cfg.User, m.cfg.Home, e.safety)
	if err != nil {
		return nil, err
	}
	if !acct.Exists {
		return nil, seatUserNotFoundError(m.cfg.User, m.path)
	}
	invalidID := acct.UID < MinSeatUID || acct.GID <= 0 || acct.GID == 80 || uint64(acct.UID) >= 1<<32-1 || uint64(acct.GID) >= 1<<32-1
	privileged := acct.UID == e.operator || acct.UID == e.euid || acct.UID == e.sudo || acct.UID == int(m.owner)
	if invalidID || privileged {
		return nil, fmt.Errorf("unsafe seat identity uid=%d gid=%d (must be distinct from operator, sudo and manifest owner)", acct.UID, acct.GID)
	}
	cred := &ExecCredential{UID: uint32(acct.UID), GID: uint32(acct.GID)}
	if !needGroups {
		return cred, nil
	}
	groups, err := e.groups(m.cfg.User)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if g == 0 || g == 80 {
			return nil, fmt.Errorf("refusing privileged supplementary gid %d", g)
		}
	}
	cred.Groups = groups
	return cred, nil
}

func checkZeroSymlinks(ctx context.Context, root string) error {
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink refused: %s", path)
		}
		return nil
	})
}

// checkSeatSymlinks verifies zero symlinks along all control, metadata, and
// workspace paths under seat home without unbounded walks over vendored build
// trees (e.g. node_modules or target).
func checkSeatSymlinks(ctx context.Context, cfg SeatConfig) error {
	rt := cfg.Runtime
	if info, err := os.Lstat(cfg.Home); err != nil {
		return err
	} else if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("symlink refused: %s", cfg.Home)
	}
	entries, err := os.ReadDir(cfg.Home)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink refused: %s", filepath.Join(cfg.Home, entry.Name()))
		}
	}
	for _, sub := range []string{".curator", ".ssh"} {
		p := filepath.Join(cfg.Home, sub)
		if info, err := os.Lstat(p); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink refused: %s", p)
			}
			if info.IsDir() {
				if err := checkZeroSymlinks(ctx, p); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, target := range []string{rt.Workspace, rt.SanctuaryHome, sessionDir(*rt), rt.PlanFile, MarkerPath(cfg.Home), LegacyMarkerPath(cfg.Home)} {
		if target == "" || !isUnderDir(target, cfg.Home) {
			continue
		}
		rel, err := filepath.Rel(cfg.Home, target)
		if err != nil || rel == "." {
			continue
		}
		cur := cfg.Home
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			info, err := os.Lstat(cur)
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink refused: %s", cur)
			}
		}
	}
	return nil
}

func checkNode(path string, kind os.FileMode, uid uint32, forbidden os.FileMode, executable bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	mode := info.Mode()
	owner := effectiveOwnerUID(path, *info.Sys().(*syscall.Stat_t))
	unsafeExecutable := executable && (mode.Perm()&0111 == 0 || mode&(os.ModeSetuid|os.ModeSetgid) != 0)
	if mode.Type() != kind || owner != uid || mode.Perm()&forbidden != 0 || unsafeExecutable {
		return fmt.Errorf("unsafe type, owner or mode for %s", path)
	}
	return nil
}

func (e seatEngine) checkBinaries(ctx context.Context, rt SeatRuntimeConfig) error {
	d, err := openDirChain(rt.SharedBinDir, false, 0, e.trusts)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := checkNode(rt.SharedBinDir, os.ModeDir, 0, 0022, false); err != nil {
		return err
	}
	if err := checkZeroSymlinks(ctx, rt.SharedBinDir); err != nil {
		return err
	}
	for _, bin := range []string{"curator-host", "curator"} {
		if err := checkNode(filepath.Join(rt.SharedBinDir, bin), 0, 0, 0022, true); err != nil {
			return err
		}
	}
	return nil
}

func checkSandboxBinary() error {
	return checkNode(sandboxExecBinary, 0, 0, 0022, true)
}

func isIPv6ListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

func proxyLoopbackFamily(addr string) string {
	if isIPv6ListenAddr(addr) {
		return "ipv6"
	}
	return "ipv4"
}

func checkCrossSeatUnixDir(canon string, cfg SeatConfig) error {
	rt := cfg.Runtime
	lower := strings.ToLower(canon)
	allowedSeat := strings.ToLower(cfg.Seat)
	allowedExec := strings.ToLower(rt.Execution)
	// Under /opt/curator/seats/, ONLY the seat's own directory is ever allowed
	// (never rt.Execution, which could differ from cfg.Seat).
	seatsLow := strings.ToLower(filepath.Clean(DefaultSeatsRoot))
	if strings.HasPrefix(lower, seatsLow+"/") {
		seg := strings.SplitN(strings.TrimPrefix(lower, seatsLow+"/"), "/", 2)[0]
		if seg != allowedSeat {
			return fmt.Errorf("seatprobe: unix_socket_dir %q belongs to another seat under %s", canon, DefaultSeatsRoot)
		}
		return nil
	}
	for _, root := range []string{DefaultRunDir, DefaultVoxloomDir} {
		rlow := strings.ToLower(filepath.Clean(root))
		if !strings.HasPrefix(lower, rlow+"/") {
			continue
		}
		seg := strings.SplitN(strings.TrimPrefix(lower, rlow+"/"), "/", 2)[0]
		execAllowed := allowedExec != "" && (allowedExec == allowedSeat || allowedExec == allowedSeat+"-lead")
		if seg != allowedSeat && (!execAllowed || seg != allowedExec) {
			return fmt.Errorf("seatprobe: unix_socket_dir %q belongs to another seat under %s", canon, root)
		}
	}
	return nil
}

func seatClaimedExecSegments(cfg SeatConfig, dirs []string) map[string]string {
	claimed := make(map[string]string)
	add := func(seg, src string) {
		seg = strings.ToLower(strings.TrimSpace(seg))
		if seg == "" {
			return
		}
		if _, exists := claimed[seg]; !exists {
			claimed[seg] = src
		}
	}
	if cfg.Seat != "" {
		add(cfg.Seat, cfg.Seat)
	}
	if cfg.Runtime != nil && cfg.Runtime.Execution != "" {
		add(cfg.Runtime.Execution, cfg.Runtime.Execution)
	}
	for _, dir := range dirs {
		lower := strings.ToLower(filepath.Clean(dir))
		for _, root := range []string{DefaultRunDir, DefaultVoxloomDir} {
			rlow := strings.ToLower(filepath.Clean(root))
			if strings.HasPrefix(lower, rlow+"/") {
				seg := strings.SplitN(strings.TrimPrefix(lower, rlow+"/"), "/", 2)[0]
				add(seg, dir)
			}
		}
	}
	return claimed
}

func pathsOverlapCaseInsensitive(a, b string) bool {
	al := strings.ToLower(filepath.Clean(a))
	bl := strings.ToLower(filepath.Clean(b))
	return al == bl || strings.HasPrefix(al, bl+"/") || strings.HasPrefix(bl, al+"/")
}

func hardenSharedRunDirSticky(dirPath string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	d, err := openPathDir(dirPath, false, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	info, err := d.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || effectiveOwnerUID(dirPath, *st) != 0 {
		return nil
	}
	mode := info.Mode()
	if mode.Perm()&0o020 != 0 && mode&os.ModeSticky == 0 {
		return d.Chmod(mode | os.ModeSticky)
	}
	return nil
}

func ensureSeatTmpDir(home string, uid, gid uint32) error {
	homeDir, err := openPathDir(home, false, 0)
	if err != nil {
		return err
	}
	defer homeDir.Close()
	fd := int(homeDir.Fd())
	var st unix.Stat_t
	err = unix.Fstatat(fd, ".tmp", &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		if merr := unix.Mkdirat(fd, ".tmp", 0700); merr != nil && !errors.Is(merr, syscall.EEXIST) {
			return merr
		}
		tmpFd, oerr := unix.Openat(fd, ".tmp", dirFlags, 0)
		if oerr != nil {
			return oerr
		}
		f := os.NewFile(uintptr(tmpFd), filepath.Join(home, ".tmp"))
		defer f.Close()
		if cerr := chownPrivateFile(f, int(uid)); cerr != nil {
			return cerr
		}
		if os.Geteuid() == 0 {
			if cerr := f.Chown(int(uid), int(gid)); cerr != nil {
				return cerr
			}
		}
		return f.Chmod(0700)
	}
	if err != nil {
		return err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("unsafe seat .tmp entry in %s", home)
	}
	return checkNode(filepath.Join(home, ".tmp"), os.ModeDir, uid, 0077, false)
}

func seatResolvedUnixPolicy(cfg SeatConfig, registryDir, claimsDir string, a manifestAccess) (ResolvedSeatPolicy, error) {
	dirs := DefaultEffectiveDirs(EffectiveDirs{
		RegistryDir: fallback(registryDir, DefaultRegistryDir),
		ClaimsDir:   claimsDir,
	})
	pol, err := resolveSeatPolicy(cfg, dirs, nil)
	if err != nil {
		return ResolvedSeatPolicy{}, err
	}
	for _, canon := range pol.SeatUnixSocketDirs {
		if err := checkCrossSeatUnixDir(canon, cfg); err != nil {
			return ResolvedSeatPolicy{}, err
		}
	}
	if err := checkPolicyCrossSeatCollisions(pol, dirs, a, true); err != nil {
		return ResolvedSeatPolicy{}, err
	}
	return pol, nil
}

func seatUnixSocketDirs(cfg SeatConfig, registryDir string, a manifestAccess) ([]string, error) {
	pol, err := seatResolvedUnixPolicy(cfg, registryDir, "", a)
	if err != nil {
		return nil, err
	}
	return pol.SeatUnixSocketDirs, nil
}

func sessionDir(rt SeatRuntimeConfig) string {
	return filepath.Join(rt.SanctuaryHome, "sessions", rt.Execution)
}

func checkSeatFiles(ctx context.Context, cfg SeatConfig, uid uint32) error {
	rt := cfg.Runtime
	if err := checkNode(cfg.Home, os.ModeDir, uid, 0077, false); err != nil {
		return err
	}
	if _, err := VerifySeatMarker(cfg.User, cfg.Home); err != nil {
		return err
	}
	if err := checkSeatSymlinks(ctx, cfg); err != nil {
		return err
	}
	if !isUnderDir(rt.Workspace, cfg.Home) || rt.Workspace == cfg.Home {
		return errors.New("workspace must be inside seat home")
	}
	if err := checkNode(rt.Workspace, os.ModeDir, uid, 0022, false); err != nil {
		return err
	}
	if rt.Adapter == "json-fixture" {
		if !isUnderDir(rt.PlanFile, sessionDir(*rt)) {
			return errors.New("fixture plan must be inside execution session")
		}
		return checkNode(rt.PlanFile, 0, uid, 0077, false)
	}
	return nil
}

func (e seatEngine) proxy(ctx context.Context, seat string, rt SeatRuntimeConfig, uid uint32, client *http.Client) ProxyCheckResult {
	return e.proxyForOperator(ctx, seat, rt, uid, -1, DefaultRunDir, client)
}

func (e seatEngine) proxyWithRunDir(ctx context.Context, seat string, rt SeatRuntimeConfig, uid uint32, allowedRunDir string, client *http.Client) ProxyCheckResult {
	return e.proxyForOperator(ctx, seat, rt, uid, -1, allowedRunDir, client)
}

func authorizedRunDirForRegistry(regDir string) string {
	clean := filepath.Clean(fallback(regDir, DefaultRegistryDir))
	if clean == filepath.Clean(DefaultRegistryDir) {
		return DefaultRunDir
	}
	return filepath.Join(filepath.Dir(filepath.Dir(clean)), "run")
}

func (e seatEngine) proxyForOperator(ctx context.Context, seat string, rt SeatRuntimeConfig, uid uint32, allowedOperatorUID int, allowedRunDir string, client *http.Client) ProxyCheckResult {
	r := ProxyCheckResult{ReadyFile: rt.ProxyReadyFile}
	raw, err := proxyMetadataForOperator(rt.ProxyReadyFile, e.manifestAccess, int(uid), allowedOperatorUID, allowedRunDir)
	if err == nil {
		r.ListenAddr, r.Port, err = readyAddress(raw, seat)
	}
	if err == nil && rt.ProxyPort != 0 && r.Port != rt.ProxyPort {
		err = fmt.Errorf("proxy port %d differs from manifest port %d", r.Port, rt.ProxyPort)
	}
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	c := http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if client != nil && client.Transport != nil {
		if t, ok := client.Transport.(*http.Transport); ok {
			tr := t.Clone()
			tr.Proxy = nil
			tr.DisableKeepAlives = true
			c.Transport = tr
		} else {
			c.Transport = client.Transport
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.ListenAddr+"/healthz", nil)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	resp, err := c.Do(req)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	r.Healthy = err == nil && len(body) <= 4096 && resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok"
	if !r.Healthy {
		r.Detail = fmt.Sprintf("invalid /healthz response (HTTP %d)", resp.StatusCode)
	}
	return r
}

func sanctuarySpec(cfg SeatConfig, cred *ExecCredential, args ...string) ExecSpec {
	rt := cfg.Runtime
	if cred == nil {
		// Non-root operator read-only status must keep the operator environment
		// instead of pointing HOME into the seat's private 0700 home.
		return ExecSpec{
			Binary: filepath.Join(rt.SharedBinDir, "curator-host"),
			Args:   args,
			Dir:    neutralSeatExecDir,
		}
	}
	tmpDir := "/tmp"
	if seatTmp := filepath.Join(cfg.Home, ".tmp"); checkNode(seatTmp, os.ModeDir, cred.UID, 0077, false) == nil {
		tmpDir = seatTmp
	}
	env := []string{
		"HOME=" + cfg.Home, "USER=" + cfg.User, "LOGNAME=" + cfg.User,
		"PATH=" + rt.SharedBinDir + ":/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
		"TMPDIR=" + tmpDir,
	}
	if !cfg.IsV2() {
		env = append(env, "AXILOOM_HOME="+rt.AxiloomHome, "AXILOOM_HOST="+rt.AxiloomHost)
	}
	return ExecSpec{
		Binary: filepath.Join(rt.SharedBinDir, "curator-host"),
		Args:   args, Credential: cred, Dir: rt.Workspace,
		Env: env,
	}
}

func startSpec(cfg SeatConfig, cred *ExecCredential) ExecSpec {
	rt := cfg.Runtime
	args := []string{
		"start", "--detach", "--home", rt.SanctuaryHome, "--execution", rt.Execution,
		"--workspace", rt.Workspace, "--curator-bin", filepath.Join(rt.SharedBinDir, "curator"),
		"--socket", rt.Socket, "--socket-group", rt.SocketGroup, "--socket-mode", rt.SocketMode,
		"--adapter", rt.Adapter,
	}
	if rt.Adapter == "json-fixture" {
		args = append(args, "--plan", rt.PlanFile)
	}
	args = append(args, "--mode", rt.Mode, "--resume-stopped=true")
	for _, opt := range [][2]string{{"--vendor", rt.Vendor}, {"--model", rt.Model}, {"--reasoning", rt.Reasoning}, {"--supervisor", rt.Supervisor}} {
		if opt[1] != "" {
			args = append(args, opt[0], opt[1])
		}
	}
	return sanctuarySpec(cfg, cred, args...)
}

func seatProxyEnv(cfg SeatConfig, proxyListenAddr string) []string {
	var env []string
	if strings.TrimSpace(proxyListenAddr) != "" {
		proxyURL := "http://" + strings.TrimSpace(proxyListenAddr)
		env = append(env,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"NO_PROXY=127.0.0.1,localhost,::1",
		)
	}
	if cfg.ZeroSecret != nil && strings.TrimSpace(cfg.ZeroSecret.CABundlePath) != "" {
		ca := strings.TrimSpace(cfg.ZeroSecret.CABundlePath)
		env = append(env,
			"SSL_CERT_FILE="+ca,
			"CURL_CA_BUNDLE="+ca,
			"NODE_EXTRA_CA_CERTS="+ca,
			"GIT_SSL_CAINFO="+ca,
			"REQUESTS_CA_BUNDLE="+ca,
		)
	}
	return env
}

func startSpecWithProxy(cfg SeatConfig, cred *ExecCredential, proxyListenAddr string) ExecSpec {
	return startSpecWithResolvedEnv(cfg, cred, proxyListenAddr, nil)
}

func startSpecWithResolvedEnv(cfg SeatConfig, cred *ExecCredential, proxyListenAddr string, resolvedEnv map[string]string) ExecSpec {
	spec := startSpec(cfg, cred)
	if cred == nil {
		return spec
	}
	if len(resolvedEnv) > 0 {
		keys := make([]string, 0, len(resolvedEnv))
		for k := range resolvedEnv {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			spec.Env = append(spec.Env, k+"="+resolvedEnv[k])
		}
		return spec
	}
	spec.Env = append(spec.Env, seatProxyEnv(cfg, proxyListenAddr)...)
	return spec
}

func sandboxValidateSpec(cred *ExecCredential, profilePath string) ExecSpec {
	return ExecSpec{
		Binary:     sandboxExecBinary,
		Args:       []string{"-f", profilePath, "/usr/bin/true"},
		Credential: cred,
		Dir:        neutralSeatExecDir,
		Env:        []string{"PATH=/usr/bin:/bin"},
	}
}

func sandboxStartSpec(cfg SeatConfig, cred *ExecCredential, profilePath, proxyListenAddr string, rp ResolvedResourcePolicy) ExecSpec {
	return sandboxStartSpecWithResolvedEnv(cfg, cred, profilePath, proxyListenAddr, rp, nil)
}

func sandboxStartSpecWithResolvedEnv(cfg SeatConfig, cred *ExecCredential, profilePath, proxyListenAddr string, rp ResolvedResourcePolicy, resolvedEnv map[string]string) ExecSpec {
	inner := startSpecWithResolvedEnv(cfg, cred, proxyListenAddr, resolvedEnv)
	args := make([]string, 0, len(inner.Args)+3)
	args = append(args, "-f", profilePath, inner.Binary)
	args = append(args, inner.Args...)
	inner.Binary = sandboxExecBinary
	inner.Args = args
	return wrapWithResourcePolicy(inner, rp)
}

func (e seatEngine) run(ctx context.Context, spec ExecSpec) (ExecResult, error) {
	c, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	if err := c.Err(); err != nil {
		return ExecResult{}, err
	}
	r := e.runner.Run(c, spec)
	if c.Err() != nil {
		return r, c.Err()
	}
	if r.TimedOut {
		return r, context.DeadlineExceeded
	}
	if r.ExitCode != 0 || r.Err != nil {
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" && r.Err != nil {
			msg = r.Err.Error()
		}
		return r, fmt.Errorf("%s %s exited %d: %s", filepath.Base(spec.Binary), spec.Args[0], r.ExitCode, TruncateExcerpt(msg, 300))
	}
	return r, nil
}

func (e seatEngine) step(ctx context.Context, steps *[]LifecycleStep, name string, spec ExecSpec, dry bool) (ExecResult, error) {
	s := LifecycleStep{Name: name, Command: append([]string{spec.Binary}, spec.Args...), Status: "planned", Detail: spec.Dir}
	var r ExecResult
	var err error
	if !dry {
		r, err = e.run(ctx, spec)
		s.Status = "applied"
		if err != nil {
			s.Status = "failed"
			s.Detail = err.Error()
		}
	}
	*steps = append(*steps, s)
	return r, err
}

func pfSpec(args ...string) ExecSpec { return ExecSpec{Binary: "/sbin/pfctl", Args: args} }

func pfTokenPresent(output, token string) bool {
	if token == "" {
		return false
	}
	for i := 0; i < len(output); {
		idx := strings.Index(output[i:], token)
		if idx < 0 {
			return false
		}
		start := i + idx
		end := start + len(token)
		leftOK := start == 0 || output[start-1] < '0' || output[start-1] > '9'
		rightOK := end == len(output) || output[end] < '0' || output[end] > '9'
		if leftOK && rightOK {
			return true
		}
		i = start + 1
	}
	return false
}

func (e seatEngine) pfTokenLive(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	r, err := e.run(ctx, pfSpec("-s", "References"))
	if err != nil {
		return false, err
	}
	return pfTokenPresent(r.Stdout+"\n"+r.Stderr, token), nil
}

func countPFRules(stdout string) int {
	n := 0
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			n++
		}
	}
	return n
}

// verifyLegacyPFClean enforces DIR-101: zero PF user/group rules may remain in
// EITHER the current Curator or legacy Haligward PF sub-anchor, AND zero stale
// seat token files may remain in either PF token directory (P1-10).
func (e seatEngine) verifyLegacyPFClean(ctx context.Context, seat, tokenDir, legacyTokenDir string, pf *PFCheckResult) error {
	anchors := []string{pf.Anchor}
	if leg, err := seatfirewall.LegacySubAnchorForSeat(seat); err == nil && leg != pf.Anchor {
		anchors = append(anchors, leg)
	}
	for _, anchor := range anchors {
		r, err := e.run(ctx, pfSpec("-a", anchor, "-sr"))
		if err != nil {
			pf.Status = "failed"
			pf.Detail = err.Error()
			return err
		}
		if n := countPFRules(r.Stdout); n > 0 {
			pf.Status = "legacy_pf_present"
			pf.RuleCount = n
			pf.Detail = fmt.Sprintf("legacy PF anchor %s still has %d rule(s) (XNU tcbinfo.ipi_lock deadlock hazard); run: sudo curator-seat down %s", anchor, n, seat)
			return errors.New(pf.Detail)
		}
	}
	tokenName := seat + ".token"
	var tokenDirs []string
	if strings.TrimSpace(tokenDir) != "" {
		tokenDirs = append(tokenDirs, tokenDir)
	}
	if strings.TrimSpace(legacyTokenDir) != "" && (len(tokenDirs) == 0 || filepath.Clean(legacyTokenDir) != filepath.Clean(tokenDirs[0])) {
		tokenDirs = append(tokenDirs, legacyTokenDir)
	}
	for _, td := range tokenDirs {
		dir, err := lockLegacyPFDir(ctx, td)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			pf.Status = "failed"
			pf.Detail = err.Error()
			return err
		}
		token, terr := readPFToken(dir, tokenName)
		dir.Close()
		if terr != nil {
			pf.Status = "failed"
			pf.Detail = terr.Error()
			return terr
		}
		if token != "" {
			pf.Status = "legacy_pf_present"
			pf.Detail = fmt.Sprintf("legacy PF token %s/%s still present; run: sudo curator-seat down %s", td, tokenName, seat)
			return errors.New(pf.Detail)
		}
	}
	pf.RuleCount = 0
	if pf.Status != "purged" {
		pf.Status = "clean"
	}
	if pf.Detail == "" {
		pf.Detail = "no legacy PF user/group rules"
	}
	return nil
}

// openSandboxDir opens (and optionally creates) the root-owned 0755 Seatbelt
// profile directory. Lifecycle locking uses a separate root-private 0700 dir
// so unprivileged seat UIDs cannot acquire LOCK_SH to DoS root transitions.
func openSandboxDir(ctx context.Context, path string, create bool) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, err := openDirChain(path, create, 0755, func(uid uint32) bool { return uid == 0 })
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err == nil && (effectiveOwnerUID(path, *info.Sys().(*syscall.Stat_t)) != 0 || info.Mode().Perm()&0022 != 0) {
		err = fmt.Errorf("unsafe sandbox profile directory %s", path)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// openSeatLockDir opens (and optionally creates) the stable root-private 0700
// lock and launch-state directory (independent of --sandbox-dir overrides).
func openSeatLockDir(ctx context.Context, lockDir string, create bool) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := fallback(lockDir, DefaultLockDir)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("seat lock directory %q must be a clean absolute path", path)
	}
	d, err := openDirChain(path, create, 0700, func(uid uint32) bool { return uid == 0 })
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err == nil && (effectiveOwnerUID(path, *info.Sys().(*syscall.Stat_t)) != 0 || info.Mode().Perm() != 0700) {
		err = fmt.Errorf("unsafe seat lock directory %s", path)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

type seatLifecycleLock struct {
	dir  *os.File
	file *os.File
}

func (l *seatLifecycleLock) Close() {
	if l == nil {
		return
	}
	if l.file != nil {
		_ = l.file.Close()
	}
	if l.dir != nil {
		_ = l.dir.Close()
	}
}

// lockSeatLifecycle acquires a root-private 0600 per-seat flock inside the
// stable 0700 lock directory before any probe, stop, start, profile write, or
// legacy PF purge, with a bounded wait derived from timeout.
func lockSeatLifecycle(ctx context.Context, lockDir, seat string, timeout time.Duration) (*seatLifecycleLock, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	lockCtx, cancel := context.WithTimeout(ctx, min(timeout, 15*time.Second))
	defer cancel()
	dir, err := openSeatLockDir(lockCtx, lockDir, true)
	if err != nil {
		return nil, err
	}
	name := seat + ".lock"
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		dir.Close()
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		f.Close()
		dir.Close()
		return nil, err
	}
	fullPath := filepath.Join(dir.Name(), name)
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || effectiveOwnerUID(fullPath, st) != 0 || st.Nlink != 1 {
		f.Close()
		dir.Close()
		return nil, fmt.Errorf("unsafe seat lock file %s", fullPath)
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		dir.Close()
		return nil, err
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return &seatLifecycleLock{dir: dir, file: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			dir.Close()
			return nil, err
		}
		select {
		case <-lockCtx.Done():
			f.Close()
			dir.Close()
			return nil, fmt.Errorf("timed out waiting for seat lifecycle lock %s: %w", seat, lockCtx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// lockSeatAdmissionShared acquires a shared flock on the root-private per-seat
// lifecycle lock when present so root workload launches serialize cleanly with
// concurrent up/down transitions without blocking sibling launches.
func lockSeatAdmissionShared(ctx context.Context, lockDir, seat string, timeout time.Duration) (*seatLifecycleLock, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	lockCtx, cancel := context.WithTimeout(ctx, min(timeout, 15*time.Second))
	defer cancel()
	dir, err := openSeatLockDir(lockCtx, lockDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	name := seat + ".lock"
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		dir.Close()
		return nil, nil
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		f.Close()
		dir.Close()
		return nil, err
	}
	fullPath := filepath.Join(dir.Name(), name)
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || effectiveOwnerUID(fullPath, st) != 0 || st.Nlink != 1 {
		f.Close()
		dir.Close()
		return nil, fmt.Errorf("unsafe seat lock file %s", fullPath)
	}
	for {
		err = unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)
		if err == nil {
			return &seatLifecycleLock{dir: dir, file: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			dir.Close()
			return nil, err
		}
		select {
		case <-lockCtx.Done():
			f.Close()
			dir.Close()
			return nil, fmt.Errorf("timed out waiting for seat admission lock %s: %w", seat, lockCtx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

type seatLaunchState struct {
	Seat                   string   `json:"seat"`
	UID                    uint32   `json:"uid"`
	RegistryDir            string   `json:"registry_dir,omitempty"`
	OpsDir                 string   `json:"ops_dir,omitempty"`
	ClaimsDir              string   `json:"claims_dir,omitempty"`
	ManifestPath           string   `json:"manifest_path,omitempty"`
	ProfilePath            string   `json:"profile_path,omitempty"`
	ProfileSHA256          string   `json:"profile_sha256"`
	HostPID                int      `json:"host_pid"`
	HostStartSec           uint64   `json:"host_start_sec"`
	HostStartUsec          uint64   `json:"host_start_usec"`
	RunnerPID              int      `json:"runner_pid,omitempty"`
	RunnerStartSec         uint64   `json:"runner_start_sec,omitempty"`
	RunnerStartUsec        uint64   `json:"runner_start_usec,omitempty"`
	ProxyPort              uint16   `json:"proxy_port"`
	ProxyFamily            string   `json:"proxy_family"`
	AllowLocalTCPListen    bool     `json:"allow_local_tcp_listen,omitempty"`
	UnixSocketDirs         []string `json:"unix_socket_dirs,omitempty"`
	UnixSocketEndpoints    []string `json:"unix_socket_endpoints,omitempty"`
	ActivationGeneration   string   `json:"activation_generation,omitempty"`
	LaunchAttempted        bool     `json:"launch_attempted,omitempty"`
	ActiveGenerationDigest string   `json:"active_generation_digest,omitempty"`
	Verified               bool     `json:"verified,omitempty"`
}

type admittedSeatProcess struct {
	PID           int    `json:"pid"`
	StartSec      uint64 `json:"start_sec"`
	StartUsec     uint64 `json:"start_usec"`
	ProfileSHA256 string `json:"profile_sha256"`
}

func lockSeatAdmittedFile(ctx context.Context, lockDirPath, seat string, create bool) (*seatLifecycleLock, error) {
	lockCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dir, err := openSeatLockDir(lockCtx, lockDirPath, create)
	if err != nil {
		return nil, err
	}
	name := seat + ".admitted.lock"
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if create {
		flags = unix.O_CREAT | unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC
	}
	fd, err := unix.Openat(int(dir.Fd()), name, flags, 0600)
	if err != nil {
		dir.Close()
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		f.Close()
		dir.Close()
		return nil, err
	}
	fullPath := filepath.Join(dir.Name(), name)
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || effectiveOwnerUID(fullPath, st) != 0 || st.Nlink != 1 {
		f.Close()
		dir.Close()
		return nil, fmt.Errorf("unsafe admitted lock file %s", fullPath)
	}
	if create {
		if err := f.Chmod(0600); err != nil {
			f.Close()
			dir.Close()
			return nil, err
		}
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return &seatLifecycleLock{dir: dir, file: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			dir.Close()
			return nil, err
		}
		select {
		case <-lockCtx.Done():
			f.Close()
			dir.Close()
			return nil, lockCtx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func readAdmittedProcesses(lockDir *os.File, seat string) ([]admittedSeatProcess, error) {
	name := seat + ".admitted.json"
	fullPath := filepath.Join(lockDir.Name(), name)
	raw, _, err := readMetadata(lockDir, name, func(st syscall.Stat_t) error {
		if effectiveOwnerUID(fullPath, st) != 0 || st.Mode&07777 != 0600 || st.Nlink != 1 {
			return fmt.Errorf("unsafe admitted process state %s", fullPath)
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []admittedSeatProcess
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("invalid admitted process state %s: %w", fullPath, err)
	}
	return list, nil
}

func writeAdmittedProcesses(lockDir *os.File, seat string, list []admittedSeatProcess) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return publishPrivate(lockDir, seat+".admitted.json", append(raw, '\n'), 0, true)
}

func removeAdmittedProcesses(lockDir *os.File, seat string) error {
	if lockDir == nil {
		return nil
	}
	lck, lerr := lockSeatAdmittedFile(context.Background(), lockDir.Name(), seat, false)
	if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
		return lerr
	}
	if lck != nil {
		defer lck.Close()
	}
	name := seat + ".admitted.json"
	var st unix.Stat_t
	err := unix.Fstatat(int(lockDir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("unsafe admitted process state %s", filepath.Join(lockDir.Name(), name))
	}
	if err := unix.Unlinkat(int(lockDir.Fd()), name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return lockDir.Sync()
}

func readLiveAdmittedRoots(lockDir *os.File, seat, expectedSHA string, infoFn func(int) (ProcessIdentity, error)) ([]int, error) {
	if lockDir == nil || expectedSHA == "" {
		return nil, nil
	}
	list, err := readAdmittedProcesses(lockDir, seat)
	if err != nil {
		return nil, err
	}
	var live []int
	for _, entry := range list {
		if entry.PID <= 0 || entry.ProfileSHA256 != expectedSHA {
			continue
		}
		id, ierr := infoFn(entry.PID)
		if errors.Is(ierr, os.ErrNotExist) {
			continue
		}
		if ierr != nil {
			return nil, ierr
		}
		if id.StartSec == entry.StartSec && id.StartUsec == entry.StartUsec {
			live = append(live, entry.PID)
		}
	}
	return live, nil
}

func registerAdmittedProcess(ctx context.Context, lockDirPath, seat string, pid int, profileSHA string, infoFn func(int) (ProcessIdentity, error)) (func(), error) {
	return registerAdmittedProcessMode(ctx, lockDirPath, seat, pid, profileSHA, nil, false, infoFn)
}

func registerAdmittedProcessMode(ctx context.Context, lockDirPath, seat string, pid int, profileSHA string, expected *ProcessIdentity, strictLive bool, infoFn func(int) (ProcessIdentity, error)) (func(), error) {
	if pid <= 0 || strings.TrimSpace(lockDirPath) == "" || profileSHA == "" {
		if strictLive {
			return func() {}, errors.New("seatprobe: strict detached registration requires valid pid, lock dir, and profile digest")
		}
		return func() {}, nil
	}
	if infoFn == nil {
		infoFn = queryProcessIdentity
	}
	id, err := infoFn(pid)
	if errors.Is(err, os.ErrNotExist) {
		if strictLive {
			return func() {}, fmt.Errorf("seatprobe: detached daemon pid %d disappeared before admission registration", pid)
		}
		// On macOS XNU, proc_pidinfo(PROC_PIDTBSDINFO) returns ESRCH even for
		// an unreaped fast-exiting zombie child before cmd.Wait(). Because the
		// caller has not reaped pid yet (zero PID reuse) and ESRCH confirms
		// exit, treat this as a benign no-op so short commands preserve exit/stdout.
		return func() {}, nil
	}
	if err != nil {
		return func() {}, err
	}
	if expected != nil && (id.UID != expected.UID || id.StartSec != expected.StartSec || id.StartUsec != expected.StartUsec) {
		return func() {}, fmt.Errorf("seatprobe: detached daemon pid %d identity changed before registration", pid)
	}
	lck, err := lockSeatAdmittedFile(ctx, lockDirPath, seat, true)
	if err != nil {
		return func() {}, err
	}
	existing, rerr := readAdmittedProcesses(lck.dir, seat)
	if rerr != nil {
		lck.Close()
		return func() {}, rerr
	}
	kept := make([]admittedSeatProcess, 0, len(existing)+1)
	for _, e := range existing {
		if e.PID == pid {
			continue
		}
		if cur, cerr := infoFn(e.PID); cerr == nil && cur.StartSec == e.StartSec && cur.StartUsec == e.StartUsec {
			kept = append(kept, e)
		}
	}
	rec := admittedSeatProcess{PID: pid, StartSec: id.StartSec, StartUsec: id.StartUsec, ProfileSHA256: profileSHA}
	kept = append(kept, rec)
	werr := writeAdmittedProcesses(lck.dir, seat, kept)
	lck.Close()
	if werr != nil {
		return func() {}, werr
	}
	unregister := func() {
		ulck, uerr := lockSeatAdmittedFile(context.Background(), lockDirPath, seat, false)
		if uerr != nil {
			return
		}
		defer ulck.Close()
		// Idempotent unregister: if seat.admitted.json was already deleted by
		// down/remove, do NOT recreate an empty file!
		var existSt unix.Stat_t
		if err := unix.Fstatat(int(ulck.dir.Fd()), seat+".admitted.json", &existSt, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, os.ErrNotExist) {
			return
		}
		cur, cerr := readAdmittedProcesses(ulck.dir, seat)
		if cerr != nil {
			return
		}
		filtered := make([]admittedSeatProcess, 0, len(cur))
		removedAny := false
		for _, e := range cur {
			if e.PID == rec.PID && e.StartSec == rec.StartSec && e.StartUsec == rec.StartUsec {
				removedAny = true
				continue
			}
			filtered = append(filtered, e)
		}
		if !removedAny {
			return
		}
		_ = writeAdmittedProcesses(ulck.dir, seat, filtered)
	}
	return unregister, nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeSeatLaunchState(lockDir *os.File, st seatLaunchState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return publishPrivate(lockDir, st.Seat+".state.json", append(raw, '\n'), 0, true)
}

func readSeatLaunchState(lockDir *os.File, seat string) (seatLaunchState, error) {
	name := seat + ".state.json"
	fullPath := filepath.Join(lockDir.Name(), name)
	raw, _, err := readMetadata(lockDir, name, func(st syscall.Stat_t) error {
		if effectiveOwnerUID(fullPath, st) != 0 || st.Mode&07777 != 0600 || st.Nlink != 1 {
			return fmt.Errorf("unsafe seat launch state %s", fullPath)
		}
		return nil
	})
	if err != nil {
		return seatLaunchState{}, err
	}
	var st seatLaunchState
	if err := json.Unmarshal(raw, &st); err != nil {
		return seatLaunchState{}, fmt.Errorf("invalid seat launch state %s: %w", fullPath, err)
	}
	return st, nil
}

func removeSeatLaunchState(lockDir *os.File, seat string) error {
	if lockDir == nil {
		return nil
	}
	name := seat + ".state.json"
	var st unix.Stat_t
	err := unix.Fstatat(int(lockDir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("unsafe seat launch state %s", filepath.Join(lockDir.Name(), name))
	}
	if err := unix.Unlinkat(int(lockDir.Fd()), name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return lockDir.Sync()
}

// seatDirBinding persists root-private EffectiveDirs (registry/ops/claims)
// under <LockDir>/<seat>.dirs.json independently of ephemeral seatLaunchState
// so teardown (which deletes <seat>.state.json) never breaks custom-directory
// claim or operation-record discovery across standalone SeatUp and admission.
type seatDirBinding struct {
	Seat        string `json:"seat"`
	RegistryDir string `json:"registry_dir,omitempty"`
	OpsDir      string `json:"ops_dir,omitempty"`
	ClaimsDir   string `json:"claims_dir,omitempty"`
}

func writeSeatDirBinding(lockDir *os.File, b seatDirBinding) error {
	if lockDir == nil {
		return nil
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return publishPrivate(lockDir, b.Seat+".dirs.json", append(raw, '\n'), 0, true)
}

func readSeatDirBinding(lockDir *os.File, seat string) (seatDirBinding, bool, error) {
	if lockDir == nil {
		return seatDirBinding{}, false, nil
	}
	name := seat + ".dirs.json"
	fullPath := filepath.Join(lockDir.Name(), name)
	raw, _, err := readMetadata(lockDir, name, func(st syscall.Stat_t) error {
		if effectiveOwnerUID(fullPath, st) != 0 || st.Mode&07777 != 0600 || st.Nlink != 1 {
			return fmt.Errorf("unsafe seat directory binding %s", fullPath)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return seatDirBinding{}, false, nil
		}
		return seatDirBinding{}, false, err
	}
	var b seatDirBinding
	if err := json.Unmarshal(raw, &b); err != nil {
		return seatDirBinding{}, false, fmt.Errorf("invalid seat directory binding %s: %w", fullPath, err)
	}
	if b.Seat != seat {
		return seatDirBinding{}, false, fmt.Errorf("seat directory binding %s targets %q, want %q", fullPath, b.Seat, seat)
	}
	return b, true, nil
}

func removeSeatDirBinding(lockDir *os.File, seat string) error {
	if lockDir == nil {
		return nil
	}
	name := seat + ".dirs.json"
	var st unix.Stat_t
	err := unix.Fstatat(int(lockDir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("unsafe seat directory binding %s", filepath.Join(lockDir.Name(), name))
	}
	if err := unix.Unlinkat(int(lockDir.Fd()), name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return lockDir.Sync()
}

func readSandboxProfile(dir *os.File, seat string) ([]byte, error) {
	name := seat + ".sb"
	fullPath := filepath.Join(dir.Name(), name)
	raw, _, err := readMetadata(dir, name, func(st syscall.Stat_t) error {
		if effectiveOwnerUID(fullPath, st) != 0 || st.Mode&0022 != 0 || st.Nlink != 1 {
			return fmt.Errorf("unsafe sandbox profile %s", fullPath)
		}
		return nil
	})
	return raw, err
}

func publishSandboxProfile(dir *os.File, seat, rules string) error {
	return publishFileMode(dir, seat+".sb", []byte(rules), 0, 0644, true)
}

func removeSandboxProfile(dir *os.File, seat string) (bool, error) {
	name := seat + ".sb"
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return false, fmt.Errorf("unsafe sandbox profile %s", filepath.Join(dir.Name(), name))
	}
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, dir.Sync()
}

// SeatSandboxAdmission holds a validated Seatbelt launch profile, proxy/CA
// environment, and (when root) the shared per-seat admission lock preventing
// concurrent up/down teardown or profile replacement until Close() is called.
type SeatSandboxAdmission struct {
	ProfilePath   string
	ProfileSHA256 string
	ProxyEnv      []string
	seat          string
	seatUID       uint32
	lockDir       string
	euid          int
	lock          *seatLifecycleLock
}

// Close releases any held shared admission lock. Safe to call multiple times or on nil.
func (a *SeatSandboxAdmission) Close() {
	if a == nil || a.lock == nil {
		return
	}
	a.lock.Close()
	a.lock = nil
}

// RegisterPID records an independently admitted process tree root (e.g. an
// interactive login/probe/plugin spawned outside Sanctuary) in root-private
// launch state so status/up full-UID lineage verification recognizes it under
// the exact validated profile digest. Returns a cleanup func to remove on exit.
func (a *SeatSandboxAdmission) RegisterPID(ctx context.Context, pid int) (func(), error) {
	if a == nil || a.euid != 0 || a.lockDir == "" || a.ProfileSHA256 == "" || pid <= 0 {
		return func() {}, nil
	}
	return registerAdmittedProcess(ctx, a.lockDir, a.seat, pid, a.ProfileSHA256, queryProcessIdentity)
}

// WaitUntilSandboxed waits briefly while the shared admission lock is held for
// a descendant process running as seatUID under rootPID to enter kernel
// Seatbelt enforcement (proving /usr/bin/sandbox-exec has already consumed
// ProfilePath before releasing the shared lock on long-lived interactive runs).
// Returns true if no root lock is held, rootPID already exited, or kernel
// Seatbelt enforcement was observed on a seatUID descendant; false on timeout.
func (a *SeatSandboxAdmission) WaitUntilSandboxed(ctx context.Context, rootPID int, maxWait time.Duration) bool {
	if a == nil || a.euid != 0 || a.lock == nil || rootPID <= 0 || a.seatUID == 0 {
		return true
	}
	if maxWait <= 0 {
		maxWait = 2 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		if _, err := queryProcessIdentity(rootPID); errors.Is(err, os.ErrNotExist) {
			return true
		}
		if pids, err := listProcessesByUID(a.seatUID); err == nil {
			for _, pid := range pids {
				if _, ok, derr := isDescendantOrSame(pid, rootPID, queryProcessIdentity); derr == nil && ok {
					if sb, nr, cerr := checkProcessSandboxed(pid); cerr == nil && sb && nr {
						return true
					}
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := queryProcessIdentity(rootPID); errors.Is(err, os.ErrNotExist) {
		return true
	}
	return false
}

// RegisterDetachedPID records an already-authenticated live detached daemon PID
// in root-private launch state, rejecting disappearance or start-time drift.
func (a *SeatSandboxAdmission) RegisterDetachedPID(ctx context.Context, pid int, expected ProcessIdentity) (func(), error) {
	if a == nil || a.euid != 0 || a.lock == nil || a.lockDir == "" || a.ProfileSHA256 == "" || pid <= 0 {
		return func() {}, errors.New("seat sandbox admission unavailable for detached daemon registration")
	}
	return registerAdmittedProcessMode(ctx, a.lockDir, a.seat, pid, a.ProfileSHA256, &expected, true, queryProcessIdentity)
}

// WaitUntilLiveSandboxed verifies that a detached daemon PID is authenticated
// via host.sock kernel LOCAL_PEERCRED/LOCAL_PEERPID, still live, owned by the
// expected seat UID, and confined under kernel Seatbelt. Requires an active
// root admission lock and rejects exited, unauthenticated, or mismatched PIDs.
func (a *SeatSandboxAdmission) WaitUntilLiveSandboxed(ctx context.Context, socketPath string, pid int, maxWait time.Duration) (ProcessIdentity, error) {
	if a == nil || a.euid != 0 || a.lock == nil || a.seatUID == 0 {
		return ProcessIdentity{}, errors.New("seat sandbox admission unavailable for detached daemon verification")
	}
	if pid <= 0 {
		return ProcessIdentity{}, fmt.Errorf("invalid detached daemon pid %d", pid)
	}
	if strings.TrimSpace(socketPath) == "" {
		return ProcessIdentity{}, errors.New("missing host socket path for detached daemon verification")
	}
	if maxWait <= 0 {
		maxWait = 2 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	var lastPeerErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ProcessIdentity{}, ctx.Err()
		}
		id, err := queryProcessIdentity(pid)
		if errors.Is(err, os.ErrNotExist) {
			return ProcessIdentity{}, fmt.Errorf("detached daemon pid %d exited before Seatbelt verification", pid)
		}
		if err == nil && !pidMatchesUID(id, a.seatUID) {
			return ProcessIdentity{}, fmt.Errorf("detached daemon pid %d belongs to uid=%d (want %d)", pid, id.UID, a.seatUID)
		}
		peerPID, perr := socketPeerIdentity(ctx, socketPath, a.seatUID)
		if perr != nil {
			lastPeerErr = perr
		} else if peerPID != pid {
			return ProcessIdentity{}, fmt.Errorf("authenticated host.sock LOCAL_PEERPID=%d differs from launched host_pid=%d", peerPID, pid)
		} else if err == nil {
			if sb, nr, cerr := checkProcessSandboxed(pid); cerr == nil && sb && nr {
				return id, nil
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if lastPeerErr != nil {
		return ProcessIdentity{}, fmt.Errorf("detached daemon pid %d failed host.sock authentication: %w", pid, lastPeerErr)
	}
	return ProcessIdentity{}, fmt.Errorf("detached daemon pid %d timed out waiting for Seatbelt confinement verification", pid)
}

// KillSeatDescendants freezes and terminates any live seatUID descendant
// processes under rootPID while rootPID is stopped, closing fork/reparenting
// races before releasing LOCK_SH on aborted interactive admission. Only signals
// rootPID itself after confirming it is either owned by a.seatUID or a direct
// child wrapper of this process.
func (a *SeatSandboxAdmission) KillSeatDescendants(rootPID int) {
	if a == nil || a.euid != 0 || rootPID <= 0 || a.seatUID == 0 {
		return
	}
	id, ierr := queryProcessIdentity(rootPID)
	if ierr != nil {
		return
	}
	isSeatOwned := pidMatchesUID(id, a.seatUID)
	isOwnWrapper := id.PPID == os.Getpid()
	if !isSeatOwned && !isOwnWrapper {
		return
	}
	// Freeze the verified seat process or direct launcher wrapper so it cannot
	// spawn or exit/reparent children while we sweep its descendant tree.
	_ = syscall.Kill(rootPID, syscall.SIGSTOP)
	for pass := 0; pass < 3; pass++ {
		pids, err := listProcessesByUID(a.seatUID)
		if err != nil || len(pids) == 0 {
			break
		}
		var found []int
		for _, pid := range pids {
			if _, ok, derr := isDescendantOrSame(pid, rootPID, queryProcessIdentity); derr == nil && ok {
				found = append(found, pid)
			}
		}
		if len(found) == 0 {
			break
		}
		for _, pid := range found {
			_ = syscall.Kill(pid, syscall.SIGSTOP)
		}
		for _, pid := range found {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// AcquireSeatSandboxLaunch validates and returns a SeatSandboxAdmission holding
// the root shared admission lock (LOCK_SH) through profile consumption. Callers
// MUST defer adm.Close().
func AcquireSeatSandboxLaunch(seat string, seatUID uint32, sandboxDir, registryDir string) (*SeatSandboxAdmission, error) {
	return acquireSeatSandboxLaunchWithLock(seat, seatUID, sandboxDir, registryDir, os.Geteuid(), DefaultLockDir, nil)
}

// ResolveSeatSandboxLaunch validates and returns a seat's compiled Seatbelt
// profile path plus verified proxy/CA environment variables for callers that
// only need the validated tuple. Prefer AcquireSeatSandboxLaunch when holding
// the admission lock across subprocess execution.
func ResolveSeatSandboxLaunch(seat string, seatUID uint32, sandboxDir, registryDir string) (string, []string, error) {
	adm, err := acquireSeatSandboxLaunchWithLock(seat, seatUID, sandboxDir, registryDir, os.Geteuid(), DefaultLockDir, nil)
	if err != nil {
		return "", nil, err
	}
	if adm == nil {
		return "", nil, nil
	}
	defer adm.Close()
	return adm.ProfilePath, adm.ProxyEnv, nil
}

func resolveSeatSandboxLaunchWithLock(seat string, seatUID uint32, sandboxDir, registryDir string, euid int, lockDir string, httpClient *http.Client) (string, []string, error) {
	adm, err := acquireSeatSandboxLaunchWithLock(seat, seatUID, sandboxDir, registryDir, euid, lockDir, httpClient)
	if err != nil {
		return "", nil, err
	}
	if adm == nil {
		return "", nil, nil
	}
	defer adm.Close()
	return adm.ProfilePath, adm.ProxyEnv, nil
}

func acquireSeatSandboxLaunchWithLock(seat string, seatUID uint32, sandboxDir, registryDir string, euid int, lockDir string, httpClient *http.Client) (*SeatSandboxAdmission, error) {
	allowedOpUID := -1
	if euid >= MinSeatUID {
		allowedOpUID = euid
	}
	return acquireSeatSandboxLaunchCore(seat, seatUID, sandboxDir, registryDir, "", euid, lockDir, nil, false, allowedOpUID, httpClient)
}

// acquireSeatSandboxLaunchLocked performs full Seatbelt profile validation and
// admission while the caller ALREADY holds Level-1 <seat>.lock (LOCK_EX), avoiding
// recursive flock during Apply's lock-held verification (HW-SEAT2-007).
func acquireSeatSandboxLaunchLocked(seat string, seatUID uint32, sandboxDir, registryDir, claimsDir string, euid int, lockDir string, lockDirFile *os.File, allowedOperatorUID int, httpClient *http.Client) (*SeatSandboxAdmission, error) {
	return acquireSeatSandboxLaunchCore(seat, seatUID, sandboxDir, registryDir, claimsDir, euid, lockDir, lockDirFile, true, allowedOperatorUID, httpClient)
}

func acquireSeatSandboxLaunchCore(seat string, seatUID uint32, sandboxDir, registryDir, claimsDir string, euid int, lockDir string, lockDirFile *os.File, alreadyLocked bool, allowedOperatorUID int, httpClient *http.Client) (*SeatSandboxAdmission, error) {
	if runtime.GOOS != "darwin" {
		return &SeatSandboxAdmission{}, nil
	}
	if err := ValidateSeatName(seat); err != nil {
		return nil, err
	}
	var admitLock *seatLifecycleLock
	var recordedState seatLaunchState
	var dirBinding seatDirBinding
	hasRecordedState := false
	readLockFiles := func(dir *os.File) error {
		if dir == nil {
			return nil
		}
		st, stErr := readSeatLaunchState(dir, seat)
		if stErr == nil {
			recordedState = st
			hasRecordedState = true
		} else if !errors.Is(stErr, os.ErrNotExist) {
			return fmt.Errorf("seatprobe: reading launch state for %q: %w", seat, stErr)
		}
		b, hasB, bErr := readSeatDirBinding(dir, seat)
		if bErr != nil {
			return fmt.Errorf("seatprobe: reading directory binding for %q: %w", seat, bErr)
		}
		if hasB {
			dirBinding = b
		}
		return nil
	}
	if alreadyLocked {
		if err := readLockFiles(lockDirFile); err != nil {
			return nil, err
		}
	} else if euid == 0 && strings.TrimSpace(lockDir) != "" {
		var lerr error
		admitLock, lerr = lockSeatAdmissionShared(context.Background(), lockDir, seat, 15*time.Second)
		if lerr != nil {
			return nil, fmt.Errorf("seatprobe: acquiring admission lock for %q: %w", seat, lerr)
		}
		if admitLock != nil {
			if err := readLockFiles(admitLock.dir); err != nil {
				admitLock.Close()
				return nil, err
			}
		}
	}
	fail := func(err error) (*SeatSandboxAdmission, error) {
		if admitLock != nil {
			admitLock.Close()
		}
		return nil, err
	}
	// Bind admission to the activated sandbox directory and registry directory
	// recorded in root-private launch state when present so custom --registry-dir
	// or --sandbox-dir activations can never fall back to unregistered mode.
	sbDir := strings.TrimSpace(sandboxDir)
	regDir := strings.TrimSpace(registryDir)
	if hasRecordedState {
		if recordedState.ProfilePath != "" {
			recSBDir := filepath.Clean(filepath.Dir(recordedState.ProfilePath))
			if sbDir == "" {
				sbDir = recSBDir
			} else if filepath.Clean(sbDir) != recSBDir {
				return fail(fmt.Errorf("seatprobe: requested sandbox dir %q differs from activated %q for seat %q", sbDir, recSBDir, seat))
			}
		}
		if recordedState.RegistryDir != "" {
			recRegDir := filepath.Clean(recordedState.RegistryDir)
			if regDir == "" {
				regDir = recRegDir
			} else if filepath.Clean(regDir) != recRegDir {
				return fail(fmt.Errorf("seatprobe: requested registry dir %q differs from activated %q for seat %q", regDir, recRegDir, seat))
			}
		}
	}
	sbDir = fallback(sbDir, DefaultSandboxDir)
	regDir = fallback(regDir, DefaultRegistryDir)
	profilePath, err := seatfirewall.SandboxProfilePath(sbDir, seat)
	if err != nil {
		return fail(err)
	}
	if err := checkSandboxBinary(); err != nil {
		return fail(err)
	}
	dir, err := openSandboxDir(context.Background(), sbDir, false)
	if err != nil {
		return fail(fmt.Errorf("seatprobe: seat %q requires validated Seatbelt profile %s (run: sudo curator-seat up %s): %w", seat, profilePath, seat, err))
	}
	raw, err := readSandboxProfile(dir, seat)
	dir.Close()
	if err != nil {
		return fail(fmt.Errorf("seatprobe: seat %q requires validated Seatbelt profile %s (run: sudo curator-seat up %s): %w", seat, profilePath, seat, err))
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	rawSHA := sha256Hex(string(raw))
	if hasRecordedState && recordedState.ProfileSHA256 != "" && rawSHA != recordedState.ProfileSHA256 {
		return fail(fmt.Errorf("seatprobe: on-disk Seatbelt profile %s digest differs from activated launch state for seat %q", profilePath, seat))
	}
	// If registered in registryDir (or activated from an explicit standalone
	// ManifestPath recorded in launch state), require exact authorized policy
	// parity (port, loopback family, unix_socket_dirs, and v2 endpoints) and verified
	// proxy health. Permit the unregistered fallback ONLY on confirmed os.ErrNotExist;
	// propagate EACCES, symlink, permission, and decode errors fail-closed.
	e := newSeatEngine(nil, euid, nil, 0, nil, nil, nil, nil, nil)
	var (
		manifests []registeredManifest
		merr      error
	)
	if hasRecordedState && recordedState.ManifestPath != "" {
		if strings.TrimSpace(registryDir) != "" {
			return fail(fmt.Errorf("seatprobe: seat %q was activated from standalone manifest %s, not registry %q", seat, recordedState.ManifestPath, registryDir))
		}
		manifests, merr = resolveTargetManifests("", false, recordedState.ManifestPath, "", "", e.manifestAccess)
	} else {
		manifests, merr = resolveTargetManifests(seat, false, "", regDir, "", e.manifestAccess)
	}
	if hasRecordedState && recordedState.UID != 0 && seatUID != 0 && recordedState.UID != seatUID {
		return fail(fmt.Errorf("seatprobe: requested seat UID %d differs from activated UID %d for seat %q", seatUID, recordedState.UID, seat))
	}
	if merr != nil {
		if errors.Is(merr, os.ErrNotExist) {
			if hasRecordedState && (recordedState.RegistryDir != "" || recordedState.ManifestPath != "") {
				return fail(fmt.Errorf("seatprobe: activated manifest missing for seat %q: %w", seat, merr))
			}
			if err := fw.ValidateRules(seatUID, string(raw)); err != nil {
				return fail(fmt.Errorf("seatprobe: invalid Seatbelt profile %s: %w", profilePath, err))
			}
			return &SeatSandboxAdmission{
				ProfilePath:   profilePath,
				ProfileSHA256: rawSHA,
				seat:          seat,
				seatUID:       seatUID,
				lockDir:       lockDir,
				euid:          euid,
				lock:          admitLock,
			}, nil
		}
		return fail(fmt.Errorf("seatprobe: loading registered manifest for %q: %w", seat, merr))
	}
	cfg := manifests[0].cfg
	boundClaimsDir := fallback(recordedState.ClaimsDir, dirBinding.ClaimsDir)
	boundOpsDir := fallback(recordedState.OpsDir, dirBinding.OpsDir)
	if dirBinding.RegistryDir != "" && regDir != "" && filepath.Clean(dirBinding.RegistryDir) != filepath.Clean(regDir) {
		boundClaimsDir = recordedState.ClaimsDir
		boundOpsDir = recordedState.OpsDir
	}
	if claim, cexists, cerr := readEffectivePendingClaim(cfg.Seat, regDir, claimsDir, "", boundClaimsDir, boundOpsDir); cerr != nil {
		return fail(fmt.Errorf("seatprobe: reading pending claim for %q: %w", cfg.Seat, cerr))
	} else if cexists && claim.PendingRetirement {
		return fail(newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
			fmt.Sprintf("seat %q has pending retirement (operation %s); complete proxy-remove and remove before admitting", cfg.Seat, claim.OperationID), nil))
	} else if cexists && claim.RevokingLocalTCPListen && cfg.AllowLocalTCPListen {
		return fail(newSeatError(ErrCodeLocalTCPListenRevocationPending, ErrorKindUsage,
			fmt.Sprintf("seat %q has pending allow_local_tcp_listen revocation (operation %s); complete apply convergence before admitting", cfg.Seat, claim.OperationID), nil))
	}
	rt := *cfg.Runtime
	effOpUID := allowedOperatorUID
	if cfg.IsV2() && effOpUID <= 0 {
		opsDir := DefaultOpsDir
		if regDir != "" && filepath.Clean(regDir) != DefaultRegistryDir {
			opsDir = filepath.Join(filepath.Dir(filepath.Clean(regDir)), ".ops")
		}
		effOpUID = resolveEffectiveOperatorUIDForAdmission(cfg, opsDir, allowedOperatorUID, euid, nil, nil)
	}
	proxyRes := e.proxyForOperator(context.Background(), cfg.Seat, rt, seatUID, effOpUID, authorizedRunDirForRegistry(regDir), httpClient)
	if !proxyRes.Healthy {
		detail := proxyRes.Detail
		if detail == "" {
			detail = "proxy /healthz check failed"
		}
		return fail(fmt.Errorf("seatprobe: proxy unhealthy for registered seat %q: %s", seat, detail))
	}
	expectedPort := proxyRes.Port
	if expectedPort == 0 {
		return fail(fmt.Errorf("seatprobe: cannot resolve authorized proxy port for registered seat %q", seat))
	}
	listenAddr := proxyRes.ListenAddr
	if listenAddr == "" {
		listenAddr = fmt.Sprintf("127.0.0.1:%d", expectedPort)
	}
	family := proxyLoopbackFamily(listenAddr)
	resPol, uerr := seatResolvedUnixPolicy(cfg, regDir, claimsDir, e.manifestAccess)
	if uerr != nil {
		return fail(uerr)
	}
	fwPol := seatFirewallPolicy(cfg, rt, seatUID, uint32(e.operator), uint32(max(0, e.sudo)), expectedPort, family, resPol.SeatUnixSocketDirs, resPol.ExternalUnixEndpoints)
	if verr := fw.ValidateProfileForPolicy(fwPol, string(raw)); verr != nil {
		return fail(fmt.Errorf("seatprobe: invalid Seatbelt profile %s: %w", profilePath, verr))
	}
	plan, perr := fw.Plan(fwPol)
	if perr != nil {
		return fail(perr)
	}
	if string(raw) != plan.Rules {
		return fail(fmt.Errorf("seatprobe: Seatbelt profile %s drifted from authorized policy for seat %q (run: sudo curator-seat down %s && sudo curator-seat up %s)", profilePath, seat, seat, seat))
	}
	proxyEnvSlice := seatProxyEnv(cfg, listenAddr)
	if cfg.IsV2() {
		if v2Env, verr := resolveV2EnvFromReadyFileWithContext(resPol, effOpUID, euid, int(seatUID)); verr == nil && len(v2Env) > 0 {
			proxyEnvSlice = formatSortedEnvMap(v2Env)
		} else if verr != nil {
			return fail(fmt.Errorf("seatprobe: resolving unified v2 admission environment for %q: %w", seat, verr))
		}
	}
	return &SeatSandboxAdmission{
		ProfilePath:   profilePath,
		ProfileSHA256: rawSHA,
		ProxyEnv:      proxyEnvSlice,
		seat:          seat,
		seatUID:       seatUID,
		lockDir:       lockDir,
		euid:          euid,
		lock:          admitLock,
	}, nil
}

func formatSortedEnvMap(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+m[k])
	}
	return out
}

func resolveEffectiveOperatorUIDForAdmission(cfg SeatConfig, opsDir string, allowedOperatorUID, euid int, lookupByName func(string) UserAccount, lookupByID LookupUserByIDFunc) int {
	if allowedOperatorUID >= MinSeatUID {
		return allowedOperatorUID
	}
	if euid >= MinSeatUID {
		return euid
	}
	if lookupByName == nil {
		lookupByName = defaultLookupUser
	}
	if u, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SUDO_UID"))); err == nil && u >= MinSeatUID {
		return u
	}
	if su := strings.TrimSpace(os.Getenv("SUDO_USER")); su != "" {
		if acct := lookupByName(su); acct.Exists && acct.UID >= MinSeatUID {
			return acct.UID
		}
	}
	if cfg.Proxy != nil && strings.TrimSpace(cfg.Proxy.OperatorUser) != "" {
		if acct := lookupByName(strings.TrimSpace(cfg.Proxy.OperatorUser)); acct.Exists && acct.UID >= MinSeatUID {
			return acct.UID
		}
	}
	if euid == 0 && strings.TrimSpace(opsDir) != "" {
		if opRec, ok, oerr := readOpRecord(opsDir, cfg.Seat); oerr == nil && ok {
			if liveOp, rerr := ReconcilePersistedOperatorAgainstOS(opRec.Operator, lookupByName, lookupByID); rerr == nil {
				return liveOp.UID
			}
		}
	}
	return allowedOperatorUID
}

func resolveV2EnvFromReadyFile(pol ResolvedSeatPolicy, allowedOperatorUID, seatUID int) (map[string]string, error) {
	return resolveV2EnvFromReadyFileWithContext(pol, allowedOperatorUID, os.Geteuid(), seatUID)
}

func resolveV2EnvFromReadyFileWithContext(pol ResolvedSeatPolicy, allowedOperatorUID, euid, seatUID int) (map[string]string, error) {
	opUID := resolveEffectiveOperatorUIDForAdmission(pol.Config, pol.Dirs.OpsDir, allowedOperatorUID, euid, nil, nil)
	receipt, err := readProxyReadyReceipt(pol.Runtime.ProxyReadyFile, opUID, seatUID)
	if err != nil {
		return nil, err
	}
	profileEnv := make(map[string]map[string]string, len(receipt.Profiles))
	for name, prof := range receipt.Profiles {
		if len(prof.SeatEnv) > 0 {
			profileEnv[name] = prof.SeatEnv
		}
	}
	seatProxyDir := filepath.Join(pol.Config.Home, seatProxyArtifactsRelDir)
	return ResolveSeatEnvV2(pol, seatProxyDir, receipt.CapabilityEnv, profileEnv)
}

func liveSeatPIDs(hostPID, runnerPID int) []int {
	var pids []int
	if hostPID > 0 {
		pids = append(pids, hostPID)
	}
	if runnerPID > 0 && runnerPID != hostPID {
		pids = append(pids, runnerPID)
	}
	return pids
}

func pidMatchesUID(id ProcessIdentity, seatUID uint32) bool {
	return id.UID == seatUID || id.RUID == seatUID || id.SVUID == seatUID
}

var errTargetPIDExited = fmt.Errorf("target process exited: %w", os.ErrNotExist)

// isDescendantOrSame verifies via kernel PPID ancestry (up to 16 hops) that
// pid is ancestorPID or a live descendant of ancestorPID, returning pid's
// kernel ProcessIdentity. Target exit returns errTargetPIDExited; an exited
// intermediate ancestor returns (first, false, nil) so callers never mistake
// a broken ancestor chain for target exit.
func isDescendantOrSame(pid, ancestorPID int, infoFn func(int) (ProcessIdentity, error)) (ProcessIdentity, bool, error) {
	if pid <= 0 || ancestorPID <= 0 {
		return ProcessIdentity{}, false, fmt.Errorf("invalid pid=%d ancestor=%d", pid, ancestorPID)
	}
	first, err := infoFn(pid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ProcessIdentity{}, false, errTargetPIDExited
		}
		return ProcessIdentity{}, false, err
	}
	if pid == ancestorPID {
		return first, true, nil
	}
	cur := first
	for hop := 0; hop < 16; hop++ {
		if cur.PPID == ancestorPID {
			return first, true, nil
		}
		if cur.PPID <= 1 || cur.PPID == cur.PID {
			return first, false, nil
		}
		next, nerr := infoFn(cur.PPID)
		if nerr != nil {
			if errors.Is(nerr, os.ErrNotExist) {
				// Intermediate ancestor exited while target child was observed
				// alive: ancestry is unproven (do NOT return os.ErrNotExist).
				return first, false, nil
			}
			return first, false, nerr
		}
		cur = next
	}
	return first, false, nil
}

// ensureZeroSeatPIDs enforces that ZERO live processes exist under seatUID
// before fresh profile activation or legacy PF purge on down (closing both
// unsandboxed orphans and obsolete-profile survivors).
func (e seatEngine) ensureZeroSeatPIDs(seat string, seatUID uint32) error {
	pids, err := e.listUIDPIDs(seatUID)
	if err != nil {
		return fmt.Errorf("enumerating processes for seat %s (uid=%d): %w", seat, seatUID, err)
	}
	if len(pids) > 0 {
		return fmt.Errorf("seat %s (uid=%d) still has %d live process(es) %v; refusing legacy PF purge or fresh profile activation until all uid %d processes exit", seat, seatUID, len(pids), pids, seatUID)
	}
	return nil
}

// ensureSeatPIDsBelongToLaunch verifies EVERY live process owned by seatUID is
// a sandboxed descendant of the authenticated hostPID or a live root-admitted
// process root matching the exact active Seatbelt profile digest.
func (e seatEngine) ensureSeatPIDsBelongToLaunch(seat string, seatUID uint32, hostPID int, admittedRoots []int) ([]int, error) {
	pids, err := e.listUIDPIDs(seatUID)
	if err != nil {
		return nil, fmt.Errorf("enumerating processes for seat %s (uid=%d): %w", seat, seatUID, err)
	}
	roots := make([]int, 0, 1+len(admittedRoots))
	if hostPID > 0 {
		roots = append(roots, hostPID)
	}
	for _, ar := range admittedRoots {
		if ar > 0 && !slices.Contains(roots, ar) {
			roots = append(roots, ar)
		}
	}
	verified := make([]int, 0, len(pids))
	var bad []string
	for _, pid := range pids {
		var (
			id      ProcessIdentity
			matched bool
			exited  bool
		)
		for _, root := range roots {
			curID, ok, derr := isDescendantOrSame(pid, root, e.processInfo)
			if errors.Is(derr, errTargetPIDExited) {
				exited = true
				break
			}
			if derr != nil {
				return nil, fmt.Errorf("verifying lineage of uid=%d pid=%d: %w", seatUID, pid, derr)
			}
			id = curID
			if ok {
				matched = true
				break
			}
		}
		if exited {
			continue
		}
		if !pidMatchesUID(id, seatUID) {
			continue
		}
		if !matched {
			// Recheck whether the child itself exited; any surviving process
			// without proven ancestry MUST fail closed.
			aliveID, aerr := e.processInfo(pid)
			if errors.Is(aerr, os.ErrNotExist) {
				continue
			}
			if aerr != nil {
				return nil, fmt.Errorf("rechecking lineage of uid=%d pid=%d: %w", seatUID, pid, aerr)
			}
			if !pidMatchesUID(aliveID, seatUID) {
				continue
			}
			bad = append(bad, fmt.Sprintf("pid=%d(not-descendant-of-host-%d)", pid, hostPID))
			continue
		}
		sb, nr, cerr := e.sandboxCheck(pid)
		if errors.Is(cerr, os.ErrNotExist) {
			continue
		}
		if cerr != nil {
			return nil, fmt.Errorf("checking Seatbelt on uid=%d pid=%d: %w", seatUID, pid, cerr)
		}
		if !sb || !nr {
			bad = append(bad, fmt.Sprintf("pid=%d(unsandboxed)", pid))
			continue
		}
		verified = append(verified, pid)
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("seat %s (uid=%d) has unverified/orphan live process(es): %s", seat, seatUID, strings.Join(bad, ", "))
	}
	return verified, nil
}

// seatFirewallPolicy constructs the single authoritative seatfirewall.Policy
// shared across SeatAdmission, SeatUp, SeatStatus, and v2 Apply.
func seatFirewallPolicy(
	cfg SeatConfig,
	rt SeatRuntimeConfig,
	seatUID, operatorUID, sudoUID uint32,
	proxyPort uint16,
	family string,
	unixDirs, unixEndpoints []string,
) seatfirewall.Policy {
	return seatfirewall.Policy{
		SeatName:            cfg.Seat,
		Execution:           rt.Execution,
		SeatUID:             seatUID,
		OperatorUID:         operatorUID,
		SudoUID:             sudoUID,
		ProxyPort:           proxyPort,
		ProxyLoopbackFamily: family,
		UnixSocketDirs:      unixDirs,
		UnixSocketEndpoints: unixEndpoints,
		AllowLocalTCPListen: cfg.AllowLocalTCPListen,
	}
}

func (e seatEngine) inspectSandbox(
	ctx context.Context,
	sb *SandboxCheckResult,
	sandboxDir string,
	lockDirPath string,
	lockDir *os.File,
	seat string,
	seatUID uint32,
	expectedPort uint16,
	expectedFamily string,
	expectedPlan string,
	expectedUnixDirs []string,
	expectedPolicy *seatfirewall.Policy,
	hostPID, runnerPID int,
	requireLivePID, isRoot bool,
) (unverifiedNonRoot bool, err error) {
	sb.Backend = seatfirewall.MacOSSeatbeltBackendName
	sb.AllowedLoopbackPort = expectedPort
	sb.AllowedUnixSocketDirs = expectedUnixDirs
	if expectedPolicy != nil {
		sb.AllowLocalTCPListen = expectedPolicy.AllowLocalTCPListen
		sb.AllowedUnixSocketEndpoints = expectedPolicy.UnixSocketEndpoints
	}
	if sb.ProfilePath == "" {
		if p, perr := seatfirewall.SandboxProfilePath(sandboxDir, seat); perr == nil {
			sb.ProfilePath = p
		}
	}
	dir, err := openSandboxDir(ctx, sandboxDir, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			sb.Status = "missing"
			sb.Detail = "sandbox profile directory absent"
			return false, err
		}
		sb.Status = "failed"
		sb.Detail = err.Error()
		return false, err
	}
	defer dir.Close()
	raw, err := readSandboxProfile(dir, seat)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			sb.Status = "missing"
			sb.Detail = "sandbox profile missing"
			return false, err
		}
		sb.Status = "failed"
		sb.Detail = err.Error()
		return false, err
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	if expectedPolicy != nil {
		err = fw.ValidateProfileForPolicy(*expectedPolicy, string(raw))
	} else if expectedPort > 0 {
		err = fw.ValidateProfileFamily(seatUID, expectedPort, expectedFamily, string(raw))
	} else {
		err = fw.ValidateRules(seatUID, string(raw))
	}
	if err != nil {
		sb.Status = "failed"
		sb.Detail = err.Error()
		return false, err
	}
	if expectedPlan != "" && string(raw) != expectedPlan {
		sb.Status = "failed"
		sb.Detail = "on-disk Seatbelt profile differs from compiled policy (port/family/unix_socket_dirs drift); restart required"
		return false, errors.New(sb.Detail)
	}

	pids := liveSeatPIDs(hostPID, runnerPID)
	if len(pids) == 0 {
		if requireLivePID {
			sb.Status = "failed"
			sb.Detail = "cannot verify kernel Seatbelt enforcement: no authenticated host_pid or runner_pid"
			return false, errors.New(sb.Detail)
		}
		sb.Status = "planned"
		sb.Detail = "profile valid on disk; no live process"
		return false, nil
	}
	if isRoot {
		if hostPID <= 0 {
			sb.Status = "failed"
			sb.Detail = "cannot verify kernel Seatbelt enforcement: missing authenticated host_pid"
			return false, errors.New(sb.Detail)
		}
		hostID, idErr := e.processInfo(hostPID)
		if idErr != nil {
			sb.Status = "failed"
			sb.Detail = fmt.Sprintf("verifying host_pid=%d kernel identity: %v", hostPID, idErr)
			return false, errors.New(sb.Detail)
		}
		if !pidMatchesUID(hostID, seatUID) {
			sb.Status = "failed"
			sb.Detail = fmt.Sprintf("host_pid=%d belongs to uid=%d (want seat uid=%d)", hostPID, hostID.UID, seatUID)
			return false, errors.New(sb.Detail)
		}
		if lockDir == nil {
			ld, lerr := openSeatLockDir(ctx, lockDirPath, false)
			if lerr != nil {
				sb.Status = "failed"
				sb.Detail = fmt.Sprintf("opening root-private launch state: %v", lerr)
				return false, errors.New(sb.Detail)
			}
			defer ld.Close()
			lockDir = ld
		}
		st, stErr := readSeatLaunchState(lockDir, seat)
		if stErr != nil {
			sb.Status = "failed"
			sb.Detail = fmt.Sprintf("missing or invalid root-private launch state (%v); run: sudo curator-seat down %s && sudo curator-seat up %s", stErr, seat, seat)
			return false, errors.New(sb.Detail)
		}
		if st.Seat != seat || st.UID != seatUID || st.HostPID != hostPID || st.HostStartSec != hostID.StartSec || st.HostStartUsec != hostID.StartUsec {
			sb.Status = "failed"
			sb.Detail = fmt.Sprintf("live host_pid=%d identity does not match recorded Seatbelt launch state (pid=%d); restart required", hostPID, st.HostPID)
			return false, errors.New(sb.Detail)
		}
		if st.ProfilePath != "" && sb.ProfilePath != "" && filepath.Clean(st.ProfilePath) != filepath.Clean(sb.ProfilePath) {
			sb.Status = "failed"
			sb.Detail = fmt.Sprintf("recorded Seatbelt profile path %s differs from inspected %s; restart required", st.ProfilePath, sb.ProfilePath)
			return false, errors.New(sb.Detail)
		}
		if expectedPlan != "" && st.ProfileSHA256 != sha256Hex(expectedPlan) {
			sb.Status = "failed"
			sb.Detail = "running Sanctuary host was launched under a different Seatbelt profile digest than current policy; restart required"
			return false, errors.New(sb.Detail)
		}
		if expectedPolicy != nil && st.AllowLocalTCPListen != expectedPolicy.AllowLocalTCPListen {
			sb.Status = "failed"
			sb.Detail = fmt.Sprintf("running Sanctuary host allow_local_tcp_listen=%t differs from current policy (%t); restart required", st.AllowLocalTCPListen, expectedPolicy.AllowLocalTCPListen)
			return false, errors.New(sb.Detail)
		}
		if runnerPID > 0 && runnerPID != hostPID {
			runID, isDesc, ridErr := isDescendantOrSame(runnerPID, hostPID, e.processInfo)
			if ridErr != nil {
				sb.Status = "failed"
				sb.Detail = fmt.Sprintf("verifying runner_pid=%d lineage: %v", runnerPID, ridErr)
				return false, errors.New(sb.Detail)
			}
			if !pidMatchesUID(runID, seatUID) || !isDesc {
				sb.Status = "failed"
				sb.Detail = fmt.Sprintf("runner_pid=%d (uid=%d ppid=%d) is not a verified seat descendant of host_pid=%d", runnerPID, runID.UID, runID.PPID, hostPID)
				return false, errors.New(sb.Detail)
			}
			if st.RunnerPID > 0 && st.RunnerPID == runnerPID && (st.RunnerStartSec != runID.StartSec || st.RunnerStartUsec != runID.StartUsec) {
				sb.Status = "failed"
				sb.Detail = fmt.Sprintf("runner_pid=%d start identity mismatch (possible PID reuse)", runnerPID)
				return false, errors.New(sb.Detail)
			}
		}
		admittedRoots, aErr := readLiveAdmittedRoots(lockDir, seat, st.ProfileSHA256, e.processInfo)
		if aErr != nil {
			sb.Status = "failed"
			sb.Detail = fmt.Sprintf("verifying admitted seat processes: %v", aErr)
			return false, errors.New(sb.Detail)
		}
		uidPIDs, uErr := e.ensureSeatPIDsBelongToLaunch(seat, seatUID, hostPID, admittedRoots)
		if uErr != nil {
			sb.Status = "unsandboxed"
			sb.Detail = uErr.Error()
			return false, uErr
		}
		for _, upid := range uidPIDs {
			if !slices.Contains(pids, upid) {
				pids = append(pids, upid)
			}
		}
	}

	allSandboxed, allRestricted := true, true
	for _, pid := range pids {
		sandboxed, netRestricted, cerr := e.sandboxCheck(pid)
		if cerr != nil {
			if errors.Is(cerr, os.ErrPermission) && !isRoot {
				sb.Status = "unverified_non_root"
				sb.Detail = "profile matches policy on disk; requires root (sudo) for cross-UID kernel sandbox_check(pid)"
				return true, nil
			}
			sb.Status = "failed"
			sb.Detail = cerr.Error()
			return false, cerr
		}
		if !sandboxed {
			allSandboxed = false
		}
		if !netRestricted {
			allRestricted = false
		}
		if !sandboxed || !netRestricted {
			sb.ProcessSandboxed = sandboxed
			sb.NetworkRestricted = netRestricted
			sb.Status = "unsandboxed"
			sb.Detail = fmt.Sprintf("seat process pid=%d is NOT network-sandboxed in kernel (sandboxed=%t network_restricted=%t); run: sudo curator-seat down %s && sudo curator-seat up %s", pid, sandboxed, netRestricted, seat, seat)
			return false, errors.New(sb.Detail)
		}
	}
	sb.ProcessSandboxed = allSandboxed
	sb.NetworkRestricted = allRestricted
	sb.Status = "active"
	sb.Detail = fmt.Sprintf("kernel Seatbelt enforced on pid(s) %v", pids)
	return false, nil
}

func socketState(rt SeatRuntimeConfig, expectedUID uint32) (SanctuaryCheckResult, error) {
	r := SanctuaryCheckResult{Execution: rt.Execution, Socket: rt.Socket}
	info, err := os.Lstat(rt.Socket)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if info.Mode().Type() != os.ModeSocket {
		return r, fmt.Errorf("expected Unix socket at %s", rt.Socket)
	}
	if expectedUID > 0 {
		owner := effectiveOwnerUID(rt.Socket, *info.Sys().(*syscall.Stat_t))
		if owner != expectedUID {
			return r, fmt.Errorf("host socket %s owned by uid %d (want %d)", rt.Socket, owner, expectedUID)
		}
	}
	r.SocketExists = true
	return r, nil
}

var errStatusExit = errors.New("Sanctuary status returned a nonzero exit code")

func socketInode(path string) (dev uint64, ino uint64, ok bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	if info.Mode().Type() != os.ModeSocket {
		return 0, 0, false, fmt.Errorf("expected Unix socket at %s", path)
	}
	st, okSys := info.Sys().(*syscall.Stat_t)
	if !okSys {
		return 0, 0, false, fmt.Errorf("missing stat_t for socket %s", path)
	}
	return uint64(st.Dev), uint64(st.Ino), true, nil
}

func (e seatEngine) probe(ctx context.Context, cfg SeatConfig, cred *ExecCredential, seatUID uint32) (SanctuaryCheckResult, error) {
	rt := cfg.Runtime
	r, err := socketState(*rt, seatUID)
	if err != nil {
		r.Detail = err.Error()
		return r, err
	}
	// Bracket the status CLI RPC with socket inode + kernel LOCAL_PEERCRED/
	// LOCAL_PEERPID + (when root) process start timestamp before and after so
	// a listener swap across connections can never pair one host's JSON reply
	// with another host's authenticated PID. Do NOT fail before e.run so stale
	// dead sockets still surface errStatusExit for cleanup.
	var (
		devBefore, inoBefore uint64
		inoBeforeOK          bool
		peerBefore           int
		peerBeforeErr        error
		idBefore             ProcessIdentity
		idBeforeErr          error
	)
	if r.SocketExists {
		devBefore, inoBefore, inoBeforeOK, _ = socketInode(rt.Socket)
		peerBefore, peerBeforeErr = e.peerIdentity(ctx, rt.Socket, seatUID)
		if peerBeforeErr == nil && peerBefore > 0 && e.euid == 0 {
			idBefore, idBeforeErr = e.processInfo(peerBefore)
		}
	}
	spec := sanctuarySpec(cfg, cred, "status", "--socket", rt.Socket)
	raw, err := e.run(ctx, spec)
	if err != nil {
		if raw.ExitCode > 0 && !raw.TimedOut && ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", errStatusExit, err)
		}
		r.Detail = err.Error()
		return r, err
	}
	// If status exited 0 while host.sock was absent at pre-check, the socket
	// appeared concurrently mid-probe: fail closed instead of returning
	// (Alive=false, err=nil).
	if !r.SocketExists {
		r.Alive = false
		r.Detail = fmt.Sprintf("host socket %s was absent before status RPC succeeded; retry", rt.Socket)
		return r, errors.New(r.Detail)
	}
	var data struct {
		Code          string `json:"code"`
		HostPID       int    `json:"host_pid"`
		RunnerPID     int    `json:"runner_pid"`
		InputState    string `json:"input_state"`
		StopRequested bool   `json:"stop_requested"`
		State         *struct {
			HostPID       int    `json:"host_pid"`
			RunnerPID     int    `json:"runner_pid"`
			InputState    string `json:"input_state"`
			StopRequested bool   `json:"stop_requested"`
		} `json:"state"`
	}
	if strings.TrimSpace(raw.Stdout) != "" {
		if err = json.Unmarshal([]byte(raw.Stdout), &data); err != nil {
			r.Detail = err.Error()
			return r, err
		}
		if data.Code != "" && data.Code != "ok" {
			err = fmt.Errorf("Sanctuary status returned code %q", data.Code)
			r.Detail = err.Error()
			return r, err
		}
	}
	// Verify bracketed peer authentication & socket inode invariance across the
	// status RPC BEFORE consuming any PIDs or flags (even when stop_requested=true).
	if peerBeforeErr != nil {
		r.Alive = false
		r.Detail = peerBeforeErr.Error()
		return r, peerBeforeErr
	}
	if peerBefore <= 0 {
		r.Alive = false
		r.Detail = fmt.Sprintf("host socket %s returned invalid kernel LOCAL_PEERPID %d", rt.Socket, peerBefore)
		return r, errors.New(r.Detail)
	}
	devAfter, inoAfter, inoAfterOK, inoAfterErr := socketInode(rt.Socket)
	if inoAfterErr != nil || !inoBeforeOK || !inoAfterOK || devAfter != devBefore || inoAfter != inoBefore {
		r.Alive = false
		r.Detail = fmt.Sprintf("host socket %s inode changed during status RPC (before=%d:%d after=%d:%d)", rt.Socket, devBefore, inoBefore, devAfter, inoAfter)
		return r, errors.New(r.Detail)
	}
	peerAfter, peerAfterErr := e.peerIdentity(ctx, rt.Socket, seatUID)
	if peerAfterErr != nil {
		r.Alive = false
		r.Detail = peerAfterErr.Error()
		return r, peerAfterErr
	}
	if peerAfter != peerBefore {
		r.Alive = false
		r.Detail = fmt.Sprintf("host socket %s listener PID changed during status RPC (%d -> %d)", rt.Socket, peerBefore, peerAfter)
		return r, errors.New(r.Detail)
	}
	if e.euid == 0 {
		if idBeforeErr != nil {
			r.Alive = false
			r.Detail = fmt.Sprintf("verifying pre-RPC host_pid=%d identity: %v", peerBefore, idBeforeErr)
			return r, idBeforeErr
		}
		idAfter, idAfterErr := e.processInfo(peerAfter)
		if idAfterErr != nil {
			r.Alive = false
			r.Detail = fmt.Sprintf("verifying post-RPC host_pid=%d identity: %v", peerAfter, idAfterErr)
			return r, idAfterErr
		}
		if idAfter.StartSec != idBefore.StartSec || idAfter.StartUsec != idBefore.StartUsec {
			r.Alive = false
			r.Detail = fmt.Sprintf("host_pid=%d start identity changed during status RPC (possible PID reuse)", peerAfter)
			return r, errors.New(r.Detail)
		}
	}
	jsonHostPID := data.HostPID
	if data.State != nil && data.State.HostPID > 0 {
		jsonHostPID = data.State.HostPID
	}
	if jsonHostPID > 0 && jsonHostPID != peerBefore {
		r.Alive = false
		r.Detail = fmt.Sprintf("status JSON host_pid=%d differs from authenticated kernel LOCAL_PEERPID=%d", jsonHostPID, peerBefore)
		return r, errors.New(r.Detail)
	}
	r.HostPID = peerBefore
	r.InputState, r.StopRequested = data.InputState, data.StopRequested
	r.RunnerPID = data.RunnerPID
	if data.State != nil {
		if data.State.RunnerPID > 0 {
			r.RunnerPID = data.State.RunnerPID
		}
		if data.State.InputState != "" {
			r.InputState = data.State.InputState
		}
		if data.State.StopRequested {
			r.StopRequested = true
		}
	}
	r.Alive = !r.StopRequested
	if r.StopRequested {
		r.Detail = "stop_requested"
	}
	return r, nil
}

// A failed status RPC can also mean permission denied, timeout, or an
// incompatible server. Only an absent/refusing Unix endpoint permits cleanup.
func socketInactive(ctx context.Context, path string) error {
	c, err := (&net.Dialer{Timeout: 150 * time.Millisecond}).DialContext(ctx, "unix", path)
	if err == nil {
		c.Close()
		return fmt.Errorf("socket %s still accepts connections", path)
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func socketParent(rt SeatRuntimeConfig, uid uint32) (*os.File, error) {
	parentPath := filepath.Dir(rt.Socket)
	dir, err := openPathDir(parentPath, false, 0)
	if err != nil {
		return nil, err
	}
	info, err := dir.Stat()
	if err == nil {
		owner := effectiveOwnerUID(parentPath, *info.Sys().(*syscall.Stat_t))
		mode := info.Mode().Perm()
		if (owner != 0 && owner != uid) || (mode != 0700 && mode != 0770) {
			err = fmt.Errorf("unsafe socket directory %s", dir.Name())
		}
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func cleanupStale(rt SeatRuntimeConfig, uid uint32) error {
	socketDir, err := socketParent(rt, uid)
	if err != nil {
		return err
	}
	defer socketDir.Close()
	session, err := openPathDir(sessionDir(rt), false, 0)
	if err != nil {
		return err
	}
	defer session.Close()
	// Check host.lock with non-blocking flock BEFORE unlinking anything so we
	// never defeat a live starting/running Sanctuary instance's flock.
	var lockFile *os.File
	lockFd, lockErr := unix.Openat(int(session.Fd()), "host.lock", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if lockErr == nil {
		lockFile = os.NewFile(uintptr(lockFd), "host.lock")
		defer lockFile.Close()
		var lst syscall.Stat_t
		if err := syscall.Fstat(lockFd, &lst); err != nil {
			return err
		}
		if lst.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return errors.New("unsafe stale file host.lock")
		}
		if err := unix.Flock(lockFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return errors.New("Sanctuary host.lock is actively held; refusing stale cleanup")
			}
			return err
		}
	} else if !errors.Is(lockErr, os.ErrNotExist) {
		return lockErr
	}
	files := []struct {
		d    *os.File
		name string
		kind uint32
	}{
		{socketDir, filepath.Base(rt.Socket), unix.S_IFSOCK}, {session, "host.lock", unix.S_IFREG}, {session, "runner.sock", unix.S_IFSOCK},
	}
	// Validate every entry before unlinking any. unlinkat never follows a
	// replaced leaf, and pinned parents prevent redirection through a symlink.
	var present []int
	for i, item := range files {
		var st unix.Stat_t
		err := unix.Fstatat(int(item.d.Fd()), item.name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if uint32(st.Mode)&unix.S_IFMT != item.kind {
			return fmt.Errorf("unsafe stale file %s", item.name)
		}
		present = append(present, i)
	}
	for _, i := range present {
		item := files[i]
		if err := unix.Unlinkat(int(item.d.Fd()), item.name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Hold the root-owned legacy token directory lock (without ever creating it)
// during legacy PF token cleanup.
func lockLegacyPFDir(ctx context.Context, path string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, err := openDirChain(path, false, 0, func(uid uint32) bool { return uid == 0 })
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err == nil && (effectiveOwnerUID(path, *info.Sys().(*syscall.Stat_t)) != 0 || info.Mode().Perm() != 0700) {
		err = fmt.Errorf("unsafe PF token directory %s", path)
	}
	for err == nil {
		err = unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			break
		}
		select {
		case <-ctx.Done():
			d.Close()
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
			err = nil
		}
	}
	d.Close()
	return nil, err
}

var tokenDigits = regexp.MustCompile(`^[0-9]+$`)

func readPFToken(dir *os.File, name string) (string, error) {
	fullPath := filepath.Join(dir.Name(), name)
	raw, _, err := readMetadata(dir, name, func(st syscall.Stat_t) error {
		if effectiveOwnerUID(fullPath, st) != 0 || st.Mode&07777 != 0600 || st.Nlink != 1 {
			return fmt.Errorf("unsafe PF token %s", name)
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	token := strings.TrimSuffix(string(raw), "\n")
	if !tokenDigits.MatchString(token) {
		return "", fmt.Errorf("invalid PF token %s", name)
	}
	return token, nil
}

// purgeLegacyPF removes any legacy pre-DIR-101 PF sub-anchor rules (checking BOTH
// Curator and legacy Haligward anchor namespaces) and reference-counted PF enable
// tokens for this seat (P1-10). It NEVER loads PF rules, NEVER calls pfctl -E / -d /
// global -F all, and NEVER creates token directories.
func (e seatEngine) purgeLegacyPF(ctx context.Context, seat, anchor, tokenDir, legacyTokenDir string, steps *[]LifecycleStep, pf *PFCheckResult, dryRun bool) error {
	anchors := []string{anchor}
	if leg, err := seatfirewall.LegacySubAnchorForSeat(seat); err == nil && leg != anchor {
		anchors = append(anchors, leg)
	}
	if dryRun {
		*steps = append(*steps, LifecycleStep{
			Name:    "legacy_pf_purge",
			Status:  "planned",
			Command: []string{"/sbin/pfctl", "-a", anchor, "-F", "all"},
			Detail:  fmt.Sprintf("purge legacy PF sub-anchors (%s) and tokens if present (zero PF user rules loaded)", strings.Join(anchors, ", ")),
		})
		pf.Status = "planned"
		pf.Detail = "legacy PF sub-anchor purged if present; zero PF user rules loaded"
		return nil
	}
	purged := false
	for _, a := range anchors {
		cur, err := e.run(ctx, pfSpec("-a", a, "-sr"))
		if err != nil {
			pf.Status = "failed"
			pf.Detail = err.Error()
			return err
		}
		if countPFRules(cur.Stdout) > 0 {
			if _, err := e.step(ctx, steps, "legacy_pf_flush", pfSpec("-a", a, "-F", "all"), false); err != nil {
				pf.Status = "failed"
				pf.Detail = err.Error()
				return err
			}
			purged = true
		} else {
			*steps = append(*steps, LifecycleStep{Name: "legacy_pf_flush", Status: "skipped", Detail: fmt.Sprintf("legacy PF anchor %s already empty", a)})
		}
	}

	tokenName := seat + ".token"
	tokenDirs := []string{tokenDir}
	if legacyTokenDir != "" && filepath.Clean(legacyTokenDir) != filepath.Clean(tokenDir) {
		tokenDirs = append(tokenDirs, legacyTokenDir)
	}
	for _, td := range tokenDirs {
		dir, err := lockLegacyPFDir(ctx, td)
		if errors.Is(err, os.ErrNotExist) {
			// No legacy token directory exists — clean state.
			continue
		}
		if err != nil {
			pf.Status = "failed"
			pf.Detail = err.Error()
			return err
		}
		token, terr := readPFToken(dir, tokenName)
		if terr != nil {
			dir.Close()
			pf.Status = "failed"
			pf.Detail = terr.Error()
			return terr
		}
		if token != "" {
			if _, rerr := e.step(ctx, steps, "legacy_pf_release", pfSpec("-X", token), false); rerr != nil {
				// If the token is already absent in pfctl -s References (e.g.
				// after reboot or external pfctl -d), clean up the stale file.
				live, lErr := e.pfTokenLive(ctx, token)
				if lErr != nil || live {
					dir.Close()
					pf.Status = "failed"
					pf.Detail = rerr.Error()
					return rerr
				}
				(*steps)[len(*steps)-1].Status = "skipped"
				(*steps)[len(*steps)-1].Detail = "stale legacy PF token removed"
			}
			if uerr := unix.Unlinkat(int(dir.Fd()), tokenName, 0); uerr != nil && !errors.Is(uerr, os.ErrNotExist) {
				dir.Close()
				pf.Status = "failed"
				pf.Detail = uerr.Error()
				return uerr
			}
			if serr := dir.Sync(); serr != nil {
				dir.Close()
				pf.Status = "failed"
				pf.Detail = serr.Error()
				return serr
			}
			purged = true
		}
		dir.Close()
	}

	if purged {
		pf.Status = "purged"
		pf.Detail = "legacy PF sub-anchor/token purged"
	} else {
		pf.Status = "clean"
		pf.Detail = "no legacy PF user/group rules"
	}
	return nil
}

func verifyStandaloneManifestPreimage(m registeredManifest, op string) error {
	if m.path == "" || m.sourceSHA256 == "" {
		return newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
			fmt.Sprintf("standalone config preimage missing during %s", op), nil)
	}
	postRaw, rerr := os.ReadFile(m.path)
	if rerr != nil {
		return rerr
	}
	if sha256Hex(string(postRaw)) != m.sourceSHA256 {
		return newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
			fmt.Sprintf("standalone config %s changed concurrently during %s", m.path, op), nil)
	}
	return nil
}

func (e seatEngine) up(ctx context.Context, m registeredManifest, o SeatUpOptions, r *SeatUpResult) error {
	if o.DryRun {
		return e.upLocked(ctx, m, o, nil, r)
	}
	if e.defaultKernelHook {
		if err := sandboxVerifierAvailable(); err != nil {
			return err
		}
	}
	lockDirPath := fallback(o.LockDir, DefaultLockDir)
	lifeLock, err := lockSeatLifecycle(ctx, lockDirPath, m.cfg.Seat, e.timeout)
	if err != nil {
		r.Sandbox.Status = "failed"
		r.Sandbox.Detail = err.Error()
		return err
	}
	defer lifeLock.Close()

	// Post-lock authoritative manifest verification for BOTH registered and standalone
	// targets so concurrent edits cannot race with pre-lock resolution (HW-SEAT2-007).
	if o.ConfigPath == "" {
		regDir := fallback(o.RegistryDir, DefaultRegistryDir)
		reloaded, rerr := resolveTargetManifests(m.cfg.Seat, false, "", regDir, o.SharedBinDir, e.manifestAccess)
		if rerr != nil {
			return rerr
		}
		m = reloaded[0]
	} else {
		if err := verifyStandaloneManifestPreimage(m, "up"); err != nil {
			return err
		}
	}
	return e.upLocked(ctx, m, o, lifeLock, r)
}

func (e seatEngine) upLocked(ctx context.Context, m registeredManifest, o SeatUpOptions, lifeLock *seatLifecycleLock, r *SeatUpResult) error {
	cfg, rt := m.cfg, *m.cfg.Runtime
	var recordedClaimsDir, recordedOpsDir string
	if lifeLock != nil && lifeLock.dir != nil {
		if prevRec, prevErr := readSeatLaunchState(lifeLock.dir, cfg.Seat); prevErr == nil {
			recordedClaimsDir = prevRec.ClaimsDir
			recordedOpsDir = prevRec.OpsDir
		} else if !errors.Is(prevErr, os.ErrNotExist) {
			return fmt.Errorf("reading prior launch state for %q: %w", cfg.Seat, prevErr)
		}
		if b, hasB, bErr := readSeatDirBinding(lifeLock.dir, cfg.Seat); bErr != nil {
			return fmt.Errorf("reading directory binding for %q: %w", cfg.Seat, bErr)
		} else if hasB {
			effReg := fallback(o.RegistryDir, DefaultRegistryDir)
			if b.RegistryDir == "" || filepath.Clean(b.RegistryDir) == filepath.Clean(effReg) {
				recordedClaimsDir = fallback(recordedClaimsDir, b.ClaimsDir)
				recordedOpsDir = fallback(recordedOpsDir, b.OpsDir)
			}
		}
	}
	effDirs := DefaultEffectiveDirs(EffectiveDirs{RegistryDir: o.RegistryDir, ClaimsDir: o.ClaimsDir, OpsDir: o.OpsDir})
	if claim, cexists, cerr := readEffectivePendingClaim(cfg.Seat, o.RegistryDir, o.ClaimsDir, o.OpsDir, recordedClaimsDir, recordedOpsDir); cerr != nil {
		return cerr
	} else if cexists && claim.PendingRetirement {
		return newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
			fmt.Sprintf("seat %q has pending retirement (operation %s); complete proxy-remove and remove before activating", cfg.Seat, claim.OperationID), nil)
	} else if cexists && claim.RevokingLocalTCPListen && cfg.AllowLocalTCPListen {
		return newSeatError(ErrCodeLocalTCPListenRevocationPending, ErrorKindUsage,
			fmt.Sprintf("seat %q has pending allow_local_tcp_listen revocation (operation %s); complete apply convergence before reactivating", cfg.Seat, claim.OperationID), nil)
	}
	cred, err := e.credential(m, true)
	if err != nil {
		return err
	}
	r.UID = int(cred.UID)
	if !o.DryRun && e.defaultKernelHook {
		if err = sandboxVerifierAvailable(); err != nil {
			return err
		}
	}
	if err = e.checkBinaries(ctx, rt); err != nil {
		return err
	}
	if err = checkSandboxBinary(); err != nil {
		return err
	}
	rp, err := ValidateResourcePolicy(cfg.ResourcePolicy)
	if err != nil {
		return err
	}
	if err = checkResourcePolicyBinaries(rp); err != nil {
		return err
	}
	r.ResourcePolicy = &rp
	if err = checkSeatFiles(ctx, cfg, cred.UID); err != nil {
		if !o.DryRun || e.euid == 0 || !errors.Is(err, os.ErrPermission) {
			return err
		}
		r.Steps = append(r.Steps, LifecycleStep{Name: "seat_files", Status: "skipped", Detail: "private seat files require root to verify"})
	}
	allowedOpUID := o.AllowedOperatorUID
	if allowedOpUID <= 0 {
		allowedOpUID = -1
	}
	regDir := fallback(o.RegistryDir, DefaultRegistryDir)
	r.Proxy = e.proxyForOperator(ctx, cfg.Seat, rt, cred.UID, allowedOpUID, authorizedRunDirForRegistry(regDir), o.HTTPClient)
	if !r.Proxy.Healthy {
		return errors.New(r.Proxy.Detail)
	}
	resPol, err := seatResolvedUnixPolicy(cfg, regDir, o.ClaimsDir, e.manifestAccess)
	if err != nil {
		return err
	}
	unixDirs := resPol.SeatUnixSocketDirs
	unixEndpoints := resPol.ExternalUnixEndpoints
	family := proxyLoopbackFamily(r.Proxy.ListenAddr)
	sandboxDir := fallback(o.SandboxDir, DefaultSandboxDir)
	profilePath, err := seatfirewall.SandboxProfilePath(sandboxDir, cfg.Seat)
	if err != nil {
		return err
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	fwPol := seatFirewallPolicy(cfg, rt, cred.UID, uint32(e.operator), uint32(max(0, e.sudo)), r.Proxy.Port, family, unixDirs, unixEndpoints)
	policyPtr := &fwPol
	plan, err := fw.Plan(fwPol)
	if err != nil {
		return err
	}
	if err = fw.ValidateProfileForPolicy(fwPol, plan.Rules); err != nil {
		return err
	}
	anchor, err := seatfirewall.SubAnchorForSeat(cfg.Seat)
	if err != nil {
		return err
	}
	tokenDir := fallback(o.PFTokenDir, DefaultPFTokenDir)
	legacyTokenDir := o.LegacyPFTokenDir
	if legacyTokenDir == "" && filepath.Clean(tokenDir) == DefaultPFTokenDir {
		legacyTokenDir = LegacyPFTokenDir
	}
	r.Sandbox = SandboxCheckResult{
		Backend:                    fw.Name(),
		ProfilePath:                profilePath,
		Status:                     "planned",
		AllowedLoopbackPort:        r.Proxy.Port,
		AllowLocalTCPListen:        fwPol.AllowLocalTCPListen,
		AllowedUnixSocketDirs:      unixDirs,
		AllowedUnixSocketEndpoints: unixEndpoints,
	}
	r.PF = PFCheckResult{
		Anchor:    anchor,
		TokenFile: filepath.Join(tokenDir, cfg.Seat+".token"),
		Status:    "planned",
	}
	r.Sanctuary = SanctuaryCheckResult{Socket: rt.Socket, Execution: rt.Execution}
	resolvedEnv := o.ResolvedEnv
	if cfg.IsV2() && len(resolvedEnv) == 0 && !o.DryRun {
		if v2Env, verr := resolveV2EnvFromReadyFile(resPol, allowedOpUID, int(cred.UID)); verr == nil {
			resolvedEnv = v2Env
		} else {
			return fmt.Errorf("resolving unified v2 launch environment: %w", verr)
		}
	}
	validateSpec := sandboxValidateSpec(cred, profilePath)
	start := sandboxStartSpecWithResolvedEnv(cfg, cred, profilePath, r.Proxy.ListenAddr, rp, resolvedEnv)
	if o.DryRun {
		r.Steps = append(r.Steps, LifecycleStep{Name: "sandbox_profile", Status: "planned", Detail: profilePath})
		if _, err = e.step(ctx, &r.Steps, "sandbox_validate", validateSpec, true); err != nil {
			return err
		}
		if err = e.purgeLegacyPF(ctx, cfg.Seat, anchor, tokenDir, legacyTokenDir, &r.Steps, &r.PF, true); err != nil {
			return err
		}
		_, err = e.step(ctx, &r.Steps, "sanctuary_start", start, true)
		return err
	}

	lockDirPath := fallback(o.LockDir, DefaultLockDir)
	sbDir, err := openSandboxDir(ctx, sandboxDir, true)
	if err != nil {
		r.Sandbox.Status = "failed"
		r.Sandbox.Detail = err.Error()
		return err
	}
	defer sbDir.Close()

	if isUnderDir(rt.Socket, DefaultRunDir) || isUnderDir(rt.ProxyReadyFile, DefaultRunDir) {
		if err = hardenSharedRunDirSticky(DefaultRunDir); err != nil {
			return fmt.Errorf("hardening sticky bit on %s: %w", DefaultRunDir, err)
		}
	}
	if err = ensureSeatTmpDir(cfg.Home, cred.UID, cred.GID); err != nil {
		return err
	}
	// Refresh start spec now that <seatHome>/.tmp is provisioned so TMPDIR points inside seatHome.
	start = sandboxStartSpecWithResolvedEnv(cfg, cred, profilePath, r.Proxy.ListenAddr, rp, resolvedEnv)

	publishedProfile := false
	launchedNew := false
	rollbackNew := func(cause error) error {
		if !launchedNew {
			if publishedProfile {
				if _, rmErr := removeSandboxProfile(sbDir, cfg.Seat); rmErr != nil {
					return errors.Join(cause, fmt.Errorf("rollback sandbox profile removal failed: %w", rmErr))
				}
			}
			return cause
		}
		var dr SeatDownResult
		stopErr := e.stop(context.WithoutCancel(ctx), cfg, cred, &dr)
		var rmProfErr error
		if publishedProfile {
			_, rmProfErr = removeSandboxProfile(sbDir, cfg.Seat)
		}
		// Confirm the recorded host and all seat descendants have exited
		// BEFORE deleting root-private launch state.
		zeroErr := e.ensureZeroSeatPIDs(cfg.Seat, cred.UID)
		var errs []error
		errs = append(errs, cause)
		if stopErr != nil {
			errs = append(errs, fmt.Errorf("rollback stop failed (launch state preserved): %w", stopErr))
		}
		if rmProfErr != nil {
			errs = append(errs, fmt.Errorf("rollback sandbox profile removal failed (launch state preserved): %w", rmProfErr))
		}
		if zeroErr != nil {
			errs = append(errs, fmt.Errorf("rollback surviving seat process(es) (launch state preserved): %w", zeroErr))
		}
		if len(errs) > 1 {
			return errors.Join(errs...)
		}
		if remErr := removeSeatLaunchState(lifeLock.dir, cfg.Seat); remErr != nil {
			return errors.Join(cause, remErr)
		}
		return cause
	}

	var activeState *seatLaunchState
	var recordedGenerationDigest string
	r.Sanctuary, err = e.probe(ctx, cfg, cred, cred.UID)
	if err == nil && r.Sanctuary.Alive {
		if _, sbErr := e.inspectSandbox(ctx, &r.Sandbox, sandboxDir, lockDirPath, lifeLock.dir, cfg.Seat, cred.UID, r.Proxy.Port, family, plan.Rules, unixDirs, policyPtr, r.Sanctuary.HostPID, r.Sanctuary.RunnerPID, true, true); sbErr != nil {
			return fmt.Errorf("existing running Sanctuary host failed Seatbelt check (%w); legacy PF left untouched — run: sudo curator-seat down %s && sudo curator-seat up %s", sbErr, cfg.Seat, cfg.Seat)
		}
		if err = e.purgeLegacyPF(ctx, cfg.Seat, anchor, tokenDir, legacyTokenDir, &r.Steps, &r.PF, false); err != nil {
			return err
		}
		if curSt, stErr := readSeatLaunchState(lifeLock.dir, cfg.Seat); stErr == nil {
			// Preserve the ACTUAL recorded generation digest before any comparison (P1-12 / HW-SEAT2-007).
			recordedGenerationDigest = curSt.ActiveGenerationDigest
			activeState = &curSt
		}
		r.Steps = append(r.Steps, LifecycleStep{Name: "sanctuary_start", Status: "skipped", Detail: "already running under Seatbelt"})
	} else {
		if err == nil && r.Sanctuary.StopRequested {
			return errors.New("Sanctuary process is still listening with stop_requested=true; run down before up")
		}
		if err == nil {
			return errors.New("inconsistent Sanctuary probe result (alive=false without error)")
		}
		if !errors.Is(err, errStatusExit) {
			return err
		}
		// Require ZERO live processes under seatUID (and any previous recorded UID)
		// before fresh activation or legacy PF purge, and reconcile any prior
		// activated profile in a different --sandbox-dir before overwriting state.
		if uErr := e.ensureZeroSeatPIDs(cfg.Seat, cred.UID); uErr != nil {
			r.Sandbox.Status = "unsandboxed"
			r.Sandbox.Detail = uErr.Error()
			return fmt.Errorf("%w; legacy PF left untouched — run: sudo curator-seat down %s && sudo curator-seat up %s", uErr, cfg.Seat, cfg.Seat)
		}
		if prevSt, prevErr := readSeatLaunchState(lifeLock.dir, cfg.Seat); prevErr == nil {
			if prevSt.UID != 0 && prevSt.UID != cred.UID {
				if uErr := e.ensureZeroSeatPIDs(cfg.Seat, prevSt.UID); uErr != nil {
					r.Sandbox.Status = "unsandboxed"
					r.Sandbox.Detail = uErr.Error()
					return fmt.Errorf("%w; legacy PF left untouched — run: sudo curator-seat down %s && sudo curator-seat up %s", uErr, cfg.Seat, cfg.Seat)
				}
			}
			if prevSt.ProfilePath != "" {
				cleanPrev := filepath.Clean(prevSt.ProfilePath)
				if !filepath.IsAbs(cleanPrev) || filepath.Base(cleanPrev) != cfg.Seat+".sb" {
					return fmt.Errorf("invalid prior recorded Seatbelt profile path %q in launch state", prevSt.ProfilePath)
				}
				if cleanPrev != filepath.Clean(profilePath) {
					prevDir, pdErr := openSandboxDir(ctx, filepath.Dir(cleanPrev), false)
					if pdErr != nil && !errors.Is(pdErr, os.ErrNotExist) {
						return fmt.Errorf("reconciling prior sandbox dir %s: %w", filepath.Dir(cleanPrev), pdErr)
					}
					if prevDir != nil {
						_, rmErr := removeSandboxProfile(prevDir, cfg.Seat)
						prevDir.Close()
						if rmErr != nil {
							return fmt.Errorf("removing prior sandbox profile %s: %w", cleanPrev, rmErr)
						}
					}
					if _, lerr := os.Lstat(cleanPrev); !errors.Is(lerr, os.ErrNotExist) {
						return fmt.Errorf("prior sandbox profile %s still exists before reactivation", cleanPrev)
					}
				}
			}
		} else if !errors.Is(prevErr, os.ErrNotExist) {
			return prevErr
		}
		if err = socketInactive(ctx, rt.Socket); err != nil {
			return err
		}
		if err = cleanupStale(rt, cred.UID); err != nil {
			return err
		}
		if err = publishSandboxProfile(sbDir, cfg.Seat, plan.Rules); err != nil {
			r.Sandbox.Status = "failed"
			r.Sandbox.Detail = err.Error()
			if errors.Is(err, errPostRenameSync) {
				if _, rmErr := removeSandboxProfile(sbDir, cfg.Seat); rmErr != nil {
					return errors.Join(err, fmt.Errorf("cleaning up unsynced sandbox profile: %w", rmErr))
				}
			}
			return err
		}
		publishedProfile = true
		r.Steps = append(r.Steps, LifecycleStep{Name: "sandbox_profile", Status: "applied", Detail: profilePath})
		if _, err = e.step(ctx, &r.Steps, "sandbox_validate", validateSpec, false); err != nil {
			r.Sandbox.Status = "failed"
			r.Sandbox.Detail = err.Error()
			return rollbackNew(err)
		}

		recordedRegDir, recordedManifestPath := "", ""
		if o.ConfigPath == "" {
			recordedRegDir = regDir
		} else {
			absManifest, absErr := filepath.Abs(m.path)
			if absErr != nil {
				return rollbackNew(fmt.Errorf("resolving absolute manifest path %q: %w", m.path, absErr))
			}
			recordedManifestPath = filepath.Clean(absManifest)
		}
		genID, gerr := randomHexSecret(16)
		if gerr != nil {
			return rollbackNew(gerr)
		}
		preState := seatLaunchState{
			Seat:                   cfg.Seat,
			UID:                    cred.UID,
			RegistryDir:            recordedRegDir,
			OpsDir:                 strings.TrimSpace(o.OpsDir),
			ClaimsDir:              effDirs.ClaimsDir,
			ManifestPath:           recordedManifestPath,
			ProfilePath:            profilePath,
			ProfileSHA256:          sha256Hex(plan.Rules),
			ProxyPort:              r.Proxy.Port,
			ProxyFamily:            family,
			AllowLocalTCPListen:    fwPol.AllowLocalTCPListen,
			UnixSocketDirs:         unixDirs,
			UnixSocketEndpoints:    unixEndpoints,
			ActivationGeneration:   genID,
			LaunchAttempted:        true,
			ActiveGenerationDigest: o.ActiveGenerationDigest,
			Verified:               false,
		}
		// Persist LaunchAttempted BEFORE detached sanctuary_start so interrupted
		// startups can be deterministically identified and recovered (HW-SEAT2-007).
		if err = writeSeatLaunchState(lifeLock.dir, preState); err != nil {
			return rollbackNew(err)
		}

		// Mark launch attempted BEFORE invoking sanctuary_start so a detached
		// start that times out or errors still runs full stop + zero-PID rollback.
		launchedNew = true
		res, err := e.step(ctx, &r.Steps, "sanctuary_start", start, false)
		if err != nil {
			return rollbackNew(err)
		}
		var launched struct {
			HostPID int `json:"host_pid"`
		}
		if uerr := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &launched); uerr != nil {
			return rollbackNew(fmt.Errorf("decoding Sanctuary launch output: %w", uerr))
		}
		if launched.HostPID <= 0 {
			return rollbackNew(fmt.Errorf("Sanctuary launch output missing positive host_pid (got %d)", launched.HostPID))
		}
		waitLimit := min(e.timeout, 3*time.Second)
		waitCtx, cancel := context.WithTimeout(ctx, waitLimit)
		defer cancel()
		for {
			probed, pErr := e.probe(waitCtx, cfg, cred, cred.UID)
			if pErr == nil && probed.SocketExists && probed.Alive {
				probed.Detail = "started"
				r.Sanctuary = probed
				break
			}
			select {
			case <-waitCtx.Done():
				r.Sanctuary = probed
				if pErr != nil {
					return rollbackNew(fmt.Errorf("Sanctuary did not become ready on %s: %w", rt.Socket, pErr))
				}
				return rollbackNew(fmt.Errorf("Sanctuary did not become ready on %s", rt.Socket))
			case <-time.After(50 * time.Millisecond):
			}
		}
		if r.Sanctuary.HostPID != launched.HostPID {
			return rollbackNew(fmt.Errorf("authenticated host.sock LOCAL_PEERPID=%d differs from launched host_pid=%d", r.Sanctuary.HostPID, launched.HostPID))
		}
		hostID, idErr := e.processInfo(r.Sanctuary.HostPID)
		if idErr != nil {
			return rollbackNew(fmt.Errorf("recording Seatbelt launch identity for host_pid=%d: %w", r.Sanctuary.HostPID, idErr))
		}
		if !pidMatchesUID(hostID, cred.UID) {
			return rollbackNew(fmt.Errorf("launched host_pid=%d belongs to uid=%d (want %d)", r.Sanctuary.HostPID, hostID.UID, cred.UID))
		}
		st := preState
		st.HostPID = r.Sanctuary.HostPID
		st.HostStartSec = hostID.StartSec
		st.HostStartUsec = hostID.StartUsec
		if r.Sanctuary.RunnerPID > 0 && r.Sanctuary.RunnerPID != r.Sanctuary.HostPID {
			runID, isDesc, ridErr := isDescendantOrSame(r.Sanctuary.RunnerPID, r.Sanctuary.HostPID, e.processInfo)
			if ridErr != nil || !pidMatchesUID(runID, cred.UID) || !isDesc {
				return rollbackNew(fmt.Errorf("runner_pid=%d failed lineage verification against host_pid=%d: %v", r.Sanctuary.RunnerPID, r.Sanctuary.HostPID, ridErr))
			}
			st.RunnerPID = r.Sanctuary.RunnerPID
			st.RunnerStartSec = runID.StartSec
			st.RunnerStartUsec = runID.StartUsec
		}
		if err = writeSeatLaunchState(lifeLock.dir, st); err != nil {
			return rollbackNew(err)
		}
		activeState = &st
		// Verify live Seatbelt enforcement + full-UID lineage BEFORE purging legacy PF!
		if _, sbErr := e.inspectSandbox(ctx, &r.Sandbox, sandboxDir, lockDirPath, lifeLock.dir, cfg.Seat, cred.UID, r.Proxy.Port, family, plan.Rules, unixDirs, policyPtr, r.Sanctuary.HostPID, r.Sanctuary.RunnerPID, true, true); sbErr != nil {
			return rollbackNew(sbErr)
		}
		if err = e.purgeLegacyPF(ctx, cfg.Seat, anchor, tokenDir, legacyTokenDir, &r.Steps, &r.PF, false); err != nil {
			return rollbackNew(err)
		}
	}

	if o.Verify {
		v := &VerifyCheckResult{}
		r.Verify = v
		r.Sanctuary, err = e.probe(ctx, cfg, cred, cred.UID)
		v.HostSockAlive = err == nil && r.Sanctuary.SocketExists && r.Sanctuary.Alive
		if err == nil && !v.HostSockAlive {
			err = errors.New("Sanctuary host socket is missing")
		}
		_, sbErr := e.inspectSandbox(ctx, &r.Sandbox, sandboxDir, lockDirPath, lifeLock.dir, cfg.Seat, cred.UID, r.Proxy.Port, family, plan.Rules, unixDirs, policyPtr, r.Sanctuary.HostPID, r.Sanctuary.RunnerPID, true, true)
		v.SandboxEnforced = sbErr == nil
		pfErr := e.verifyLegacyPFClean(ctx, cfg.Seat, tokenDir, legacyTokenDir, &r.PF)
		v.LegacyPFClean = pfErr == nil
		homeErr, binErr, sbLinkErr := checkSeatSymlinks(ctx, cfg), checkZeroSymlinks(ctx, rt.SharedBinDir), checkZeroSymlinks(ctx, sandboxDir)
		v.ZeroSymlinksHome = homeErr == nil
		v.ZeroSymlinksShared = binErr == nil && sbLinkErr == nil
		if err = errors.Join(err, sbErr, pfErr, homeErr, binErr, sbLinkErr); err != nil {
			v.Detail = err.Error()
			return rollbackNew(err)
		}
		v.Passed = true
	}
	if o.VerifyLockedHook != nil {
		if verr := o.VerifyLockedHook(ctx); verr != nil {
			return rollbackNew(verr)
		}
	}
	if activeState != nil && !o.SkipVerifyPromote {
		// On seat-config/v2, bind Verified=true strictly to successful extended
		// verification (VerifyLockedHook) AND matching ACTUAL recorded ActiveGenerationDigest
		// (never overwriting the recorded digest before comparing; P1-12 / HW-SEAT2-007).
		actualGen := activeState.ActiveGenerationDigest
		if recordedGenerationDigest != "" {
			actualGen = recordedGenerationDigest
		}
		canPromote := !cfg.IsV2() || (o.VerifyLockedHook != nil && o.ActiveGenerationDigest != "" && actualGen == o.ActiveGenerationDigest)
		if canPromote {
			activeState.Verified = true
			if werr := writeSeatLaunchState(lifeLock.dir, *activeState); werr != nil {
				return rollbackNew(werr)
			}
		}
	}
	return nil
}

// SeatUp brings up the selected seats in registry order under macOS Seatbelt
// egress isolation (zero PF user/group rules) and records per-seat failures.
func SeatUp(ctx context.Context, opts SeatUpOptions) (SeatUpBatchResult, error) {
	b := SeatUpBatchResult{DryRun: opts.DryRun}
	euid := effectiveUID(opts.GetEUID)
	err := validateTarget(opts.Seat, opts.All, opts.ConfigPath)
	if err == nil && !opts.DryRun && euid != 0 {
		err = errors.New("seatprobe: up requires root (run via sudo curator-seat up ...)")
	}
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	e := newSeatEngine(opts.Safety, euid, opts.Runner, opts.Timeout, opts.LookupGroups, opts.SandboxCheck, opts.PeerIdentity, opts.ListUIDPIDs, opts.ProcessInfo)
	manifests, err := resolveTargetManifests(opts.Seat, opts.All, opts.ConfigPath, opts.RegistryDir, opts.SharedBinDir, e.manifestAccess)
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	b.OK = true
	progress := newProgressLogger(opts.Progress, "up")
	for _, m := range manifests {
		r := SeatUpResult{Seat: m.cfg.Seat, User: m.cfg.User, Home: m.cfg.Home, ManifestPath: m.path, DryRun: opts.DryRun}
		progress.printf("%s", r.Seat)
		err = e.up(ctx, m, opts, &r)
		r.OK = err == nil
		if err != nil {
			r.Error = err.Error()
			b.OK = false
		}
		b.Seats = append(b.Seats, r)
	}
	return b, nil
}

func (e seatEngine) stop(ctx context.Context, cfg SeatConfig, cred *ExecCredential, r *SeatDownResult) error {
	rt := *cfg.Runtime
	r.Sanctuary = SanctuaryCheckResult{Socket: rt.Socket, Execution: rt.Execution}
	spec := sanctuarySpec(cfg, cred, "stop", "--socket", rt.Socket)
	if r.DryRun {
		_, err := e.step(ctx, &r.Steps, "sanctuary_stop", spec, true)
		return err
	}
	var err error
	r.Sanctuary, err = socketState(rt, cred.UID)
	if err != nil {
		return err
	}
	if !r.Sanctuary.SocketExists {
		r.Steps = append(r.Steps, LifecycleStep{Name: "sanctuary_stop", Status: "skipped", Detail: "socket absent"})
		return nil
	}
	if err = e.checkBinaries(ctx, rt); err != nil {
		return err
	}
	if _, err = VerifySeatMarker(cfg.User, cfg.Home); err != nil {
		return err
	}
	parent, err := socketParent(rt, cred.UID)
	if err != nil {
		return err
	}
	parent.Close()
	result, err := e.step(ctx, &r.Steps, "sanctuary_stop", spec, false)
	if err != nil {
		msg := strings.ToLower(result.Stderr + " " + result.Stdout)
		if result.TimedOut || result.ExitCode <= 0 || ctx.Err() != nil {
			return err
		}
		if !strings.Contains(msg, "not running") && !strings.Contains(msg, "connection refused") && !strings.Contains(msg, "no such file") {
			return err
		}
		r.Steps[len(r.Steps)-1].Status = "skipped"
		r.Steps[len(r.Steps)-1].Detail = "not running"
	}
	stopWait := min(e.timeout, 10*time.Second)
	wait, cancel := context.WithTimeout(ctx, stopWait)
	defer cancel()
	for {
		status, probeErr := e.probe(wait, cfg, cred, cred.UID)
		if errors.Is(probeErr, errStatusExit) && wait.Err() == nil && socketInactive(wait, rt.Socket) == nil {
			if err = cleanupStale(rt, cred.UID); err != nil {
				return err
			}
			r.Sanctuary.SocketExists = false
			r.Sanctuary.Detail = "stopped"
			return nil
		}
		r.Sanctuary = status
		select {
		case <-wait.Done():
			return fmt.Errorf("unable to confirm Sanctuary stopped: %w", wait.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (e seatEngine) down(ctx context.Context, m registeredManifest, o SeatDownOptions, r *SeatDownResult) error {
	if o.DryRun {
		return e.downLocked(ctx, m, o, nil, r)
	}
	if e.defaultKernelHook {
		if err := sandboxVerifierAvailable(); err != nil {
			return err
		}
	}
	lockDirPath := fallback(o.LockDir, DefaultLockDir)
	lifeLock, err := lockSeatLifecycle(ctx, lockDirPath, m.cfg.Seat, e.timeout)
	if err != nil {
		r.Sandbox.Status = "failed"
		r.Sandbox.Detail = err.Error()
		return err
	}
	defer lifeLock.Close()

	// Post-lock authoritative manifest verification for BOTH registered and standalone targets (HW-SEAT2-007).
	if o.ConfigPath == "" {
		regDir := fallback(o.RegistryDir, DefaultRegistryDir)
		reloaded, rerr := resolveTargetManifests(m.cfg.Seat, false, "", regDir, o.SharedBinDir, e.manifestAccess)
		if rerr != nil {
			return rerr
		}
		m = reloaded[0]
	} else {
		if err := verifyStandaloneManifestPreimage(m, "down"); err != nil {
			return err
		}
	}
	return e.downLocked(ctx, m, o, lifeLock, r)
}

func (e seatEngine) downLocked(ctx context.Context, m registeredManifest, o SeatDownOptions, lifeLock *seatLifecycleLock, r *SeatDownResult) error {
	cred, err := e.credential(m, true)
	if err != nil {
		return err
	}
	r.UID = int(cred.UID)
	anchor, err := seatfirewall.SubAnchorForSeat(m.cfg.Seat)
	if err != nil {
		return err
	}
	sandboxDir := fallback(o.SandboxDir, DefaultSandboxDir)
	profilePath, err := seatfirewall.SandboxProfilePath(sandboxDir, m.cfg.Seat)
	if err != nil {
		return err
	}
	tokenDir := fallback(o.PFTokenDir, DefaultPFTokenDir)
	legacyTokenDir := o.LegacyPFTokenDir
	if legacyTokenDir == "" && filepath.Clean(tokenDir) == DefaultPFTokenDir {
		legacyTokenDir = LegacyPFTokenDir
	}
	r.Sandbox = SandboxCheckResult{
		Backend:     seatfirewall.MacOSSeatbeltBackendName,
		ProfilePath: profilePath,
		Status:      "planned",
	}
	r.PF = PFCheckResult{Anchor: anchor, TokenFile: filepath.Join(tokenDir, m.cfg.Seat+".token"), Status: "planned"}

	if o.DryRun {
		if err = e.stop(ctx, m.cfg, cred, r); err != nil {
			return err
		}
		r.Steps = append(r.Steps, LifecycleStep{Name: "sandbox_remove", Status: "planned", Detail: profilePath})
		return e.purgeLegacyPF(ctx, m.cfg.Seat, anchor, tokenDir, legacyTokenDir, &r.Steps, &r.PF, true)
	}

	if e.defaultKernelHook {
		if err = sandboxVerifierAvailable(); err != nil {
			return err
		}
	}

	// Validate legacy token files in BOTH current and legacy PF token directories
	// BEFORE stopping Sanctuary so malformed/symlink token files fail closed before any state mutation (P1-10).
	preCheckTokenDirs := []string{tokenDir}
	if legacyTokenDir != "" && filepath.Clean(legacyTokenDir) != filepath.Clean(tokenDir) {
		preCheckTokenDirs = append(preCheckTokenDirs, legacyTokenDir)
	}
	for _, td := range preCheckTokenDirs {
		if ldir, lerr := lockLegacyPFDir(ctx, td); lerr == nil {
			_, terr := readPFToken(ldir, m.cfg.Seat+".token")
			ldir.Close()
			if terr != nil {
				r.PF.Status = "failed"
				r.PF.Detail = terr.Error()
				return terr
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			r.PF.Status = "failed"
			r.PF.Detail = lerr.Error()
			return lerr
		}
	}

	// Read any recorded launch state BEFORE mutating profiles so teardown also
	// closes admission on the exact activated ProfilePath even if --sandbox-dir
	// differs from the directory used during up.
	var recordedProfilePath string
	recordedState, stErr := readSeatLaunchState(lifeLock.dir, m.cfg.Seat)
	if stErr != nil && !errors.Is(stErr, os.ErrNotExist) {
		r.Sandbox.Status = "failed"
		r.Sandbox.Detail = stErr.Error()
		return stErr
	}
	if stErr == nil && recordedState.ProfilePath != "" {
		cleanRecorded := filepath.Clean(recordedState.ProfilePath)
		if !filepath.IsAbs(cleanRecorded) || filepath.Base(cleanRecorded) != m.cfg.Seat+".sb" {
			err := fmt.Errorf("invalid recorded Seatbelt profile path %q in launch state", recordedState.ProfilePath)
			r.Sandbox.Status = "failed"
			r.Sandbox.Detail = err.Error()
			return err
		}
		recordedProfilePath = cleanRecorded
	}

	if err = e.stop(ctx, m.cfg, cred, r); err != nil {
		return err
	}

	// Close launch admission BEFORE counting seat PIDs: unlinking <seat>.sb
	// does not weaken already-running kernel Seatbelt contexts, and blocks any
	// concurrent login/probe/sanctuary/plugin launch from opening <seat>.sb
	// after ensureZeroSeatPIDs runs.
	removeDirs := []string{filepath.Clean(sandboxDir)}
	if recordedProfilePath != "" {
		recDir := filepath.Clean(filepath.Dir(recordedProfilePath))
		if !slices.Contains(removeDirs, recDir) {
			removeDirs = append(removeDirs, recDir)
		}
	}
	var removedPaths []string
	for _, dirPath := range removeDirs {
		sbDir, sbErr := openSandboxDir(ctx, dirPath, false)
		if errors.Is(sbErr, os.ErrNotExist) {
			continue
		}
		if sbErr != nil {
			r.Sandbox.Status = "failed"
			r.Sandbox.Detail = sbErr.Error()
			return sbErr
		}
		removed, rerr := removeSandboxProfile(sbDir, m.cfg.Seat)
		sbDir.Close()
		if rerr != nil {
			r.Sandbox.Status = "failed"
			r.Sandbox.Detail = rerr.Error()
			return rerr
		}
		if removed {
			removedPaths = append(removedPaths, filepath.Join(dirPath, m.cfg.Seat+".sb"))
		}
	}
	for _, p := range []string{profilePath, recordedProfilePath} {
		if p == "" {
			continue
		}
		if _, lerr := os.Lstat(p); !errors.Is(lerr, os.ErrNotExist) {
			err := fmt.Errorf("Seatbelt profile %s still present after teardown removal", p)
			r.Sandbox.Status = "failed"
			r.Sandbox.Detail = err.Error()
			return err
		}
	}
	r.Sandbox.Status = "removed"
	if len(removedPaths) > 0 {
		r.Sandbox.Detail = "sandbox profile removed"
		r.Steps = append(r.Steps, LifecycleStep{Name: "sandbox_remove", Status: "applied", Detail: strings.Join(removedPaths, ", ")})
	} else {
		r.Sandbox.Detail = "sandbox profile already absent"
		r.Steps = append(r.Steps, LifecycleStep{Name: "sandbox_remove", Status: "skipped", Detail: "profile absent"})
	}

	// Verify ZERO live processes remain under seatUID (and any previously
	// recorded launch UID if the seat account was recreated) AFTER closing
	// admission and BEFORE clearing launch state or purging legacy PF!
	if uErr := e.ensureZeroSeatPIDs(m.cfg.Seat, cred.UID); uErr != nil {
		r.PF.Status = "failed"
		r.PF.Detail = uErr.Error()
		return uErr
	}
	if stErr == nil && recordedState.UID != 0 && recordedState.UID != cred.UID {
		if uErr := e.ensureZeroSeatPIDs(m.cfg.Seat, recordedState.UID); uErr != nil {
			r.PF.Status = "failed"
			r.PF.Detail = uErr.Error()
			return uErr
		}
	}

	if err = removeSeatLaunchState(lifeLock.dir, m.cfg.Seat); err != nil {
		r.Sandbox.Status = "failed"
		r.Sandbox.Detail = err.Error()
		return err
	}
	if err = removeAdmittedProcesses(lifeLock.dir, m.cfg.Seat); err != nil {
		r.Sandbox.Status = "failed"
		r.Sandbox.Detail = err.Error()
		return err
	}

	return e.purgeLegacyPF(ctx, m.cfg.Seat, anchor, tokenDir, legacyTokenDir, &r.Steps, &r.PF, false)
}

// SeatDown stops each selected Sanctuary before removing its Seatbelt profile
// and purging any legacy PF anchor/token.
func SeatDown(ctx context.Context, opts SeatDownOptions) (SeatDownBatchResult, error) {
	b := SeatDownBatchResult{DryRun: opts.DryRun}
	euid := effectiveUID(opts.GetEUID)
	if !opts.DryRun && euid != 0 {
		b.Error = "seatprobe: down requires root (run via sudo curator-seat down ...)"
		return b, errors.New(b.Error)
	}
	e := newSeatEngine(opts.Safety, euid, opts.Runner, opts.Timeout, opts.LookupGroups, opts.SandboxCheck, nil, opts.ListUIDPIDs, nil)
	manifests, err := resolveTargetManifests(opts.Seat, opts.All, opts.ConfigPath, opts.RegistryDir, opts.SharedBinDir, e.manifestAccess)
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	b.OK = true
	progress := newProgressLogger(opts.Progress, "down")
	for _, m := range manifests {
		r := SeatDownResult{Seat: m.cfg.Seat, User: m.cfg.User, Home: m.cfg.Home, ManifestPath: m.path, DryRun: opts.DryRun}
		progress.printf("%s", r.Seat)
		err = e.down(ctx, m, opts, &r)
		r.OK = err == nil
		if err != nil {
			r.Error = err.Error()
			b.OK = false
		}
		b.Seats = append(b.Seats, r)
	}
	return b, nil
}

func (e seatEngine) status(ctx context.Context, m registeredManifest, opts SeatStatusOptions, r *SeatStatusResult) error {
	cfg, rt := m.cfg, *m.cfg.Runtime
	cred, err := e.credential(m, e.euid == 0)
	if err != nil {
		return err
	}
	r.UID = int(cred.UID)
	r.PF.Anchor, err = seatfirewall.SubAnchorForSeat(cfg.Seat)
	if err != nil {
		return err
	}
	sandboxDir := fallback(opts.SandboxDir, DefaultSandboxDir)
	profilePath, err := seatfirewall.SandboxProfilePath(sandboxDir, cfg.Seat)
	if err != nil {
		return err
	}
	r.Sandbox = SandboxCheckResult{
		Backend:     seatfirewall.MacOSSeatbeltBackendName,
		ProfilePath: profilePath,
	}
	allowedOpUID := opts.AllowedOperatorUID
	if allowedOpUID <= 0 {
		allowedOpUID = -1
	}
	r.Proxy = e.proxyForOperator(ctx, cfg.Seat, rt, cred.UID, allowedOpUID, authorizedRunDirForRegistry(opts.RegistryDir), opts.HTTPClient)
	seatUID := cred.UID
	var pfErr error
	if e.euid == 0 {
		statusTokDir := fallback(opts.PFTokenDir, DefaultPFTokenDir)
		statusLegTokDir := opts.LegacyPFTokenDir
		if statusLegTokDir == "" && filepath.Clean(statusTokDir) == DefaultPFTokenDir {
			statusLegTokDir = LegacyPFTokenDir
		}
		pfErr = e.verifyLegacyPFClean(ctx, cfg.Seat, statusTokDir, statusLegTokDir, &r.PF)
	} else {
		r.PF.Status = "skipped"
		r.PF.Detail = "requires root (sudo) to verify legacy PF anchor absence"
		r.PFUnverifiedNonRoot = true
		cred = nil
	}
	r.Sanctuary = SanctuaryCheckResult{Execution: rt.Execution, Socket: rt.Socket}
	if err = e.checkBinaries(ctx, rt); err == nil {
		r.Sanctuary, err = e.probe(ctx, cfg, cred, seatUID)
		if err == nil && !r.Sanctuary.SocketExists {
			r.Sanctuary.Alive = false
			err = errors.New("host socket absent")
		} else if err == nil && r.Sanctuary.StopRequested {
			err = errors.New("Sanctuary host has stop_requested=true")
		}
	}
	if err != nil {
		r.Sanctuary.Detail = err.Error()
	}
	expectedPort := r.Proxy.Port
	if expectedPort == 0 {
		expectedPort = rt.ProxyPort
	}
	family := proxyLoopbackFamily(r.Proxy.ListenAddr)
	regDir := fallback(opts.RegistryDir, DefaultRegistryDir)
	resPol, udirErr := seatResolvedUnixPolicy(cfg, regDir, opts.ClaimsDir, e.manifestAccess)
	var unixDirs []string
	var expectedPlan string
	var policyPtr *seatfirewall.Policy
	if udirErr == nil {
		unixDirs = resPol.SeatUnixSocketDirs
		if expectedPort > 0 {
			fwPol := seatFirewallPolicy(cfg, rt, seatUID, uint32(e.operator), uint32(max(0, e.sudo)), expectedPort, family, unixDirs, resPol.ExternalUnixEndpoints)
			policyPtr = &fwPol
			p, pErr := seatfirewall.NewMacOSSeatbeltBackend().Plan(fwPol)
			if pErr == nil {
				expectedPlan = p.Rules
			} else {
				udirErr = pErr
			}
		}
	}
	var unverifiedSB bool
	var sbErr error
	if udirErr != nil {
		r.Sandbox.Status = "failed"
		r.Sandbox.Detail = udirErr.Error()
		sbErr = udirErr
	} else {
		lockDirPath := fallback(opts.LockDir, DefaultLockDir)
		requireLive := r.Sanctuary.Alive || r.Sanctuary.StopRequested
		unverifiedSB, sbErr = e.inspectSandbox(ctx, &r.Sandbox, sandboxDir, lockDirPath, nil, cfg.Seat, seatUID, expectedPort, family, expectedPlan, unixDirs, policyPtr, r.Sanctuary.HostPID, r.Sanctuary.RunnerPID, requireLive, e.euid == 0)
		if r.Sanctuary.StopRequested && sbErr == nil && !unverifiedSB {
			r.Sandbox.Status = "stopping"
			r.Sandbox.Detail = "Sanctuary host has stop_requested=true; awaiting shutdown"
		}
	}
	r.SandboxUnverifiedNonRoot = unverifiedSB
	var proxyErr error
	if !r.Proxy.Healthy {
		proxyErr = errors.New(r.Proxy.Detail)
	}
	return errors.Join(proxyErr, err, sbErr, pfErr)
}

// SeatStatus reports the selected seats’ proxy, Sanctuary, Seatbelt sandbox,
// and legacy PF absence health.
func SeatStatus(ctx context.Context, opts SeatStatusOptions) (SeatStatusBatchResult, error) {
	var b SeatStatusBatchResult
	euid := effectiveUID(opts.GetEUID)
	e := newSeatEngine(opts.Safety, euid, opts.Runner, opts.Timeout, opts.LookupGroups, opts.SandboxCheck, opts.PeerIdentity, opts.ListUIDPIDs, opts.ProcessInfo)
	manifests, err := resolveTargetManifests(opts.Seat, opts.All, opts.ConfigPath, opts.RegistryDir, opts.SharedBinDir, e.manifestAccess)
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	b.OK = true
	for _, m := range manifests {
		r := SeatStatusResult{Seat: m.cfg.Seat, User: m.cfg.User, Home: m.cfg.Home, ManifestPath: m.path}
		err = e.status(ctx, m, opts, &r)
		r.OK = err == nil && r.Proxy.Healthy && r.Sanctuary.Alive &&
			(r.Sandbox.Status == "active" || r.SandboxUnverifiedNonRoot) &&
			(r.PF.Status == "clean" || r.PF.Status == "purged" || r.PFUnverifiedNonRoot)
		if err != nil {
			r.Error = err.Error()
		}
		b.OK = b.OK && r.OK
		b.Seats = append(b.Seats, r)
	}
	return b, nil
}

func renderResult(b *strings.Builder, seat string, ok bool, steps []LifecycleStep, detail string) {
	state := "failed"
	if ok {
		state = "ok"
	}
	fmt.Fprintf(b, "%s  %s\n", seat, state)
	for _, s := range steps {
		fmt.Fprintf(b, "  %s  %s", s.Name, s.Status)
		if len(s.Command) > 0 {
			fmt.Fprintf(b, "  %s", strings.Join(s.Command, " "))
		}
		if s.Detail != "" {
			fmt.Fprintf(b, "  (%s)", s.Detail)
		}
		b.WriteByte('\n')
	}
	if detail != "" {
		fmt.Fprintf(b, "  %s\n", detail)
	}
}

// RenderSeatUpBatch formats planned or executed bring-up steps.
func RenderSeatUpBatch(r SeatUpBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		renderResult(&b, s.Seat, s.OK, s.Steps, s.Error)
		if s.Proxy.ReadyFile != "" {
			fmt.Fprintf(&b, "  proxy %s  healthy=%t\n", s.Proxy.ListenAddr, s.Proxy.Healthy)
		}
		if s.ResourcePolicy != nil {
			fmt.Fprintf(&b, "  resource_policy %s\n", s.ResourcePolicy.Summary())
		}
		if s.Sandbox.ProfilePath != "" {
			fmt.Fprintf(&b, "  sandbox %s  %s  local_tcp_listen=%t  %s\n", s.Sandbox.ProfilePath, s.Sandbox.Status, s.Sandbox.AllowLocalTCPListen, s.Sandbox.Detail)
		}
		if s.Verify != nil {
			fmt.Fprintf(&b, "  verified=%t (sandbox=%t legacy_pf_clean=%t)\n", s.Verify.Passed, s.Verify.SandboxEnforced, s.Verify.LegacyPFClean)
		}
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}

// RenderSeatDownBatch formats planned or executed teardown steps.
func RenderSeatDownBatch(r SeatDownBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		renderResult(&b, s.Seat, s.OK, s.Steps, s.Error)
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}

// RenderSeatStatusBatch formats per-seat health and verification details.
func RenderSeatStatusBatch(r SeatStatusBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		renderResult(&b, s.Seat, s.OK, nil, s.Error)
		fmt.Fprintf(&b, "  proxy %s  healthy=%t\n", s.Proxy.ListenAddr, s.Proxy.Healthy)
		host := s.Sanctuary
		fmt.Fprintf(&b, "  sanctuary %s  alive=%t  host_pid=%d  runner_pid=%d  input_state=%s  stop_requested=%t\n",
			host.Socket, host.Alive, host.HostPID, host.RunnerPID, host.InputState, host.StopRequested)
		fmt.Fprintf(&b, "  sandbox %s  %s  sandboxed=%t  net_restricted=%t  local_tcp_listen=%t  %s\n",
			s.Sandbox.ProfilePath, s.Sandbox.Status, s.Sandbox.ProcessSandboxed, s.Sandbox.NetworkRestricted, s.Sandbox.AllowLocalTCPListen, s.Sandbox.Detail)
		fmt.Fprintf(&b, "  legacy_pf %s  %s  %s\n", s.PF.Anchor, s.PF.Status, s.PF.Detail)
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}

// RenderRegisterBatch formats manifest registration outcomes.
func RenderRegisterBatch(r RegisterBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		fmt.Fprintf(&b, "%s  %s  %s\n", s.Seat, s.Status, s.ManifestPath)
		if s.Error != "" {
			fmt.Fprintf(&b, "  %s\n", s.Error)
		}
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}
