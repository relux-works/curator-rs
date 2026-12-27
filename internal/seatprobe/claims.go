package seatprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"golang.org/x/sys/unix"
)

const (
	pendingClaimSchema = "seat-claim/v1"
	maxClaimFileBytes  = 65536
)

// PendingSeatClaim is the operator-readable, non-secret pending resource claim
// stored at <ClaimsDir>/<seat>.claim.json (0755 dir, 0644 file) so concurrent
// apply, register, SeatUp, and non-root proxy-apply share one authoritative view.
type PendingSeatClaim struct {
	SchemaVersion          string            `json:"schema_version"`
	OperationID            string            `json:"operation_id"`
	Seat                   string            `json:"seat"`
	OperatorUID            int               `json:"operator_uid"`
	ListenPort             uint16            `json:"listen_port"`
	ActiveListenPort       uint16            `json:"active_listen_port,omitempty"`
	ReservedProxyDir       string            `json:"reserved_proxy_dir"`
	ResolvedProxyReadyFile string            `json:"resolved_proxy_ready_file,omitempty"`
	ResolvedHostSocket     string            `json:"resolved_host_socket,omitempty"`
	UnixSocketDirs         []string          `json:"unix_socket_dirs,omitempty"`
	UnixSocketEndpoints    []string          `json:"unix_socket_endpoints,omitempty"`
	Execution              string            `json:"execution,omitempty"`
	SharedBins             map[string]string `json:"shared_bins,omitempty"`
	PendingRetirement      bool              `json:"pending_retirement,omitempty"`
	RevokingLocalTCPListen bool              `json:"revoking_local_tcp_listen,omitempty"`
}

func claimPath(claimsDir, seat string) string {
	return filepath.Join(fallback(claimsDir, DefaultClaimsDir), seat+".claim.json")
}

func readPendingClaim(claimsDir, seat string) (PendingSeatClaim, bool, error) {
	if err := ValidateSeatName(seat); err != nil {
		return PendingSeatClaim{}, false, err
	}
	p := claimPath(claimsDir, seat)
	if err := checkNoSymlinkAncestors(p); err != nil {
		return PendingSeatClaim{}, false, err
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PendingSeatClaim{}, false, nil
		}
		return PendingSeatClaim{}, false, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return PendingSeatClaim{}, false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return PendingSeatClaim{}, false, fmt.Errorf("unsafe claim file %s", p)
	}
	if st.Mode&0o022 != 0 {
		return PendingSeatClaim{}, false, fmt.Errorf("unsafe writable claim file %s", p)
	}
	if os.Geteuid() == 0 && effectiveOwnerUID(p, st) != 0 {
		return PendingSeatClaim{}, false, fmt.Errorf("untrusted non-root claim file %s (uid=%d)", p, st.Uid)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxClaimFileBytes+1))
	if err != nil {
		return PendingSeatClaim{}, false, err
	}
	if len(raw) > maxClaimFileBytes {
		return PendingSeatClaim{}, false, fmt.Errorf("claim file %s exceeds %d bytes", p, maxClaimFileBytes)
	}
	var c PendingSeatClaim
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return PendingSeatClaim{}, false, err
	}
	if c.SchemaVersion != pendingClaimSchema || c.Seat != seat {
		return PendingSeatClaim{}, false, fmt.Errorf("invalid claim file %s", p)
	}
	return c, true, nil
}

// readEffectivePendingClaim reconciles pending claims across both the caller/derived
// claims directory and any persisted custom EffectiveDirs.ClaimsDir recorded in the
// seat's operation record or root-private launch state so standalone activation or
// admission cannot miss an outstanding retirement or allow_local_tcp_listen revocation.
func readEffectivePendingClaim(seat, regDir, claimsDir, opsDir, recordedClaimsDir, recordedOpsDir string) (PendingSeatClaim, bool, error) {
	effDirs := DefaultEffectiveDirs(EffectiveDirs{
		RegistryDir: regDir,
		ClaimsDir:   claimsDir,
		OpsDir:      opsDir,
	})
	var claimDirs []string
	seenClaims := map[string]bool{}
	addClaimDir := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		c := filepath.Clean(d)
		if seenClaims[c] {
			return
		}
		seenClaims[c] = true
		claimDirs = append(claimDirs, c)
	}
	addClaimDir(effDirs.ClaimsDir)
	addClaimDir(recordedClaimsDir)

	var opsCandidates []struct {
		dir      string
		fallback bool
	}
	seenOps := map[string]bool{}
	addOpsDir := func(d string, fb bool) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		c := filepath.Clean(d)
		if seenOps[c] {
			return
		}
		seenOps[c] = true
		opsCandidates = append(opsCandidates, struct {
			dir      string
			fallback bool
		}{dir: c, fallback: fb})
	}
	if strings.TrimSpace(opsDir) != "" {
		addOpsDir(opsDir, false)
	}
	if strings.TrimSpace(recordedOpsDir) != "" {
		addOpsDir(recordedOpsDir, false)
	}
	if effDirs.RegistryDir != DefaultRegistryDir {
		addOpsDir(filepath.Join(filepath.Dir(effDirs.RegistryDir), ".ops"), true)
	}
	addOpsDir(DefaultOpsDir, true)

	for _, cand := range opsCandidates {
		opRec, hasOp, opErr := readOpRecord(cand.dir, seat)
		if opErr != nil {
			if errors.Is(opErr, os.ErrNotExist) {
				continue
			}
			if cand.fallback && errors.Is(opErr, os.ErrPermission) {
				continue
			}
			return PendingSeatClaim{}, false, fmt.Errorf("reconciling effective claims directory from %s: %w", cand.dir, opErr)
		}
		if !hasOp {
			continue
		}
		recReg := strings.TrimSpace(opRec.Dirs.RegistryDir)
		if recReg != "" && filepath.Clean(recReg) != effDirs.RegistryDir {
			continue
		}
		addClaimDir(opRec.Dirs.ClaimsDir)
	}

	var (
		found    PendingSeatClaim
		hasFound bool
	)
	for _, dir := range claimDirs {
		c, ok, err := readPendingClaim(dir, seat)
		if err != nil {
			return PendingSeatClaim{}, false, err
		}
		if !ok {
			continue
		}
		if c.PendingRetirement || c.RevokingLocalTCPListen {
			return c, true, nil
		}
		if !hasFound {
			found = c
			hasFound = true
		}
	}
	return found, hasFound, nil
}

func listPendingClaims(claimsDir string) ([]PendingSeatClaim, error) {
	dir := fallback(claimsDir, DefaultClaimsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []PendingSeatClaim
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".claim.json") {
			continue
		}
		seat := strings.TrimSuffix(name, ".claim.json")
		c, ok, cerr := readPendingClaim(dir, seat)
		if cerr != nil {
			return nil, fmt.Errorf("reading pending claim %s: %w", name, cerr)
		}
		if ok {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seat < out[j].Seat })
	return out, nil
}

func writePendingClaim(claimsDir string, claim PendingSeatClaim, asRoot bool) error {
	dir := fallback(claimsDir, DefaultClaimsDir)
	lowDir := strings.ToLower(canonicalizeDarwinPrefix(filepath.Clean(dir)))
	for _, bad := range []string{"/opt/curator/seats", "/opt/haligward/seats", "/opt/curator/run", "/opt/haligward/run", "/opt/curator/voxloom", "/opt/haligward/voxloom"} {
		if lowDir == bad || strings.HasPrefix(lowDir, bad+"/") {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("claims_dir %q cannot reside under protected seat/runtime root %s", dir, bad), nil)
		}
	}
	if err := checkNoSymlinkAncestors(dir); err != nil {
		return err
	}
	if info, lerr := os.Lstat(dir); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("claims_dir %q must be a real directory (not symlink/file)", dir), nil)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return lerr
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	if asRoot && os.Geteuid() == 0 {
		_ = os.Chown(dir, 0, 0)
	}
	claim.SchemaVersion = pendingClaimSchema
	raw, err := json.MarshalIndent(claim, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicWriteSeatFile(claimPath(dir, claim.Seat), raw, 0o644, 0, 0, asRoot)
}

func removePendingClaim(claimsDir, seat string) error {
	err := os.Remove(claimPath(claimsDir, seat))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func buildClaimFromPolicy(pol ResolvedSeatPolicy, opID OperatorIdentity, operationID string, pendingRetirement bool) PendingSeatClaim {
	bins := map[string]string{}
	if pol.Config.Tooling != nil {
		for _, b := range pol.Config.Tooling.SharedBins {
			if b.SHA256 != "" {
				bins[b.Name] = strings.ToLower(b.SHA256)
			}
		}
		for k, v := range pol.Config.Tooling.ApprovedPlatformDigests {
			if v != "" {
				bins[k] = strings.ToLower(v)
			}
		}
	}
	if len(bins) == 0 {
		bins = nil
	}
	return PendingSeatClaim{
		SchemaVersion:          pendingClaimSchema,
		OperationID:            operationID,
		Seat:                   pol.Config.Seat,
		OperatorUID:            opID.UID,
		ListenPort:             pol.EffectiveProxyPort,
		ReservedProxyDir:       pol.ReservedProxyDir,
		ResolvedProxyReadyFile: canonicalizeDarwinPrefix(filepath.Clean(pol.Runtime.ProxyReadyFile)),
		ResolvedHostSocket:     canonicalizeDarwinPrefix(filepath.Clean(pol.ResolvedHostSocket)),
		UnixSocketDirs:         append([]string(nil), pol.SeatUnixSocketDirs...),
		UnixSocketEndpoints:    append([]string(nil), pol.ExternalUnixEndpoints...),
		Execution:              pol.Runtime.Execution,
		SharedBins:             bins,
		PendingRetirement:      pendingRetirement,
	}
}

// lockRegistryDir acquires the single Level-2 exclusive lock at <registryDir>/.registry.lock
// shared across BOTH root (apply/register/remove) and non-root v1 operator register (R1:13).
func lockRegistryDir(ctx context.Context, registryDir string, a manifestAccess, create bool, owner int, timeout time.Duration) (*seatLifecycleLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	lockCtx, cancel := context.WithTimeout(ctx, min(timeout, 15*time.Second))
	defer cancel()

	dirPath := fallback(registryDir, DefaultRegistryDir)
	d, st, err := openPrivateDir(dirPath, a)
	if errors.Is(err, os.ErrNotExist) && create {
		parent := filepath.Dir(dirPath)
		system := isUnderDir(dirPath, "/opt/curator") || isUnderDir(dirPath, "/opt/haligward")
		p, perr := openDirChain(parent, !system || a.euid == 0, 0o755, a.trusts)
		if perr != nil {
			return nil, fmt.Errorf("opening registry parent %s: %w", parent, perr)
		}
		merr := unix.Mkdirat(int(p.Fd()), filepath.Base(dirPath), 0o700)
		created := merr == nil
		_ = p.Close()
		if !created && !errors.Is(merr, syscall.EEXIST) && !errors.Is(merr, os.ErrExist) {
			return nil, fmt.Errorf("creating registry dir %s: %w", dirPath, merr)
		}
		d, st, err = openPrivateDir(dirPath, a)
		if err != nil {
			return nil, fmt.Errorf("opening created registry dir %s: %w", dirPath, err)
		}
		if created {
			if cerr := d.Chmod(0o700); cerr != nil {
				d.Close()
				return nil, fmt.Errorf("chmod registry dir %s: %w", dirPath, cerr)
			}
			if a.euid == 0 && owner >= 0 && int(effectiveOwnerUID(dirPath, st)) != owner {
				if cerr := chownPrivateFile(d, owner); cerr != nil {
					d.Close()
					return nil, fmt.Errorf("chown registry dir %s: %w", dirPath, cerr)
				}
				st.Uid = uint32(owner)
			}
		}
	} else if err != nil {
		return nil, err
	}

	regOwner := int(effectiveOwnerUID(dirPath, st))
	const lockName = ".registry.lock"
	var fd int
	for attempt := 0; attempt < 5; attempt++ {
		fd, err = unix.Openat(int(d.Fd()), lockName, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EEXIST) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		d.Close()
		return nil, fmt.Errorf("opening registry lock %s: %w", filepath.Join(d.Name(), lockName), err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.Name(), lockName))
	var lst syscall.Stat_t
	if err := syscall.Fstat(fd, &lst); err != nil {
		f.Close()
		d.Close()
		return nil, err
	}
	fullPath := filepath.Join(d.Name(), lockName)
	fileUID := effectiveOwnerUID(fullPath, lst)
	if lst.Mode&syscall.S_IFMT != syscall.S_IFREG || lst.Nlink != 1 || (!a.trusts(fileUID) && int(fileUID) != regOwner) {
		f.Close()
		d.Close()
		return nil, fmt.Errorf("unsafe registry lock file %s", fullPath)
	}
	if a.euid == 0 && int(lst.Uid) != regOwner {
		_ = chownPrivateFile(f, regOwner)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		d.Close()
		return nil, err
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return &seatLifecycleLock{dir: d, file: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			d.Close()
			return nil, err
		}
		select {
		case <-lockCtx.Done():
			f.Close()
			d.Close()
			return nil, fmt.Errorf("timed out waiting for registry lock %s: %w", fullPath, lockCtx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// collectV1UnixSocketDirs collects the exact legacy seat-config/v1 UnixSocketDirs.
func collectV1UnixSocketDirs(cfg SeatConfig, rt SeatRuntimeConfig) []string {
	candidates := []string{
		cfg.Home,
		filepath.Dir(rt.Socket),
		filepath.Dir(rt.ProxyReadyFile),
	}
	if rt.Execution != "" {
		candidates = append(candidates, filepath.Join(DefaultVoxloomDir, rt.Execution))
	}
	if cfg.Seat != "" && cfg.Seat != rt.Execution {
		seatVox := filepath.Join(DefaultVoxloomDir, cfg.Seat)
		if info, err := os.Lstat(seatVox); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			candidates = append(candidates, seatVox)
		}
	}
	if cfg.ZeroSecret != nil && strings.TrimSpace(cfg.ZeroSecret.SignSocket) != "" {
		candidates = append(candidates, filepath.Dir(strings.TrimSpace(cfg.ZeroSecret.SignSocket)))
	}
	candidates = append(candidates, rt.UnixSocketDirs...)
	return candidates
}

type seatCollisionEntry struct {
	Seat        string
	IsV2        bool
	Port        uint16
	ActivePort  uint16
	ProxyDir    string
	Dirs        []string
	Endpoints   []string
	Execution   string
	SharedBins  map[string]string
	ClaimedSegs map[string]string
}

// seatCollisionExecSegments derives the exact equivalent execution-segment set
// for BOTH resolved manifests and pending claims using identical inputs (P1-02 / R1:16).
func seatCollisionExecSegments(seat, execution string, socketDirs []string, reservedProxyDir string) map[string]string {
	synCfg := SeatConfig{
		Seat:    seat,
		Runtime: &SeatRuntimeConfig{Execution: execution},
	}
	allDirs := make([]string, 0, len(socketDirs)+1)
	allDirs = append(allDirs, socketDirs...)
	if strings.TrimSpace(reservedProxyDir) != "" {
		allDirs = append(allDirs, reservedProxyDir)
	}
	return seatClaimedExecSegments(synCfg, allDirs)
}

func collisionEntryFromPolicy(pol ResolvedSeatPolicy) seatCollisionEntry {
	bins := map[string]string{}
	if pol.Config.Tooling != nil {
		for _, b := range pol.Config.Tooling.SharedBins {
			if b.SHA256 != "" {
				bins[b.Name] = strings.ToLower(b.SHA256)
			}
		}
		for k, v := range pol.Config.Tooling.ApprovedPlatformDigests {
			if v != "" {
				bins[k] = strings.ToLower(v)
			}
		}
	}
	return seatCollisionEntry{
		Seat:        pol.Config.Seat,
		IsV2:        pol.Config.IsV2(),
		Port:        pol.EffectiveProxyPort,
		ProxyDir:    pol.ReservedProxyDir,
		Dirs:        pol.SeatUnixSocketDirs,
		Endpoints:   pol.ExternalUnixEndpoints,
		Execution:   pol.Runtime.Execution,
		SharedBins:  bins,
		ClaimedSegs: seatCollisionExecSegments(pol.Config.Seat, pol.Runtime.Execution, pol.SeatUnixSocketDirs, pol.ReservedProxyDir),
	}
}

func collisionEntryFromClaim(c PendingSeatClaim) seatCollisionEntry {
	return seatCollisionEntry{
		Seat:        c.Seat,
		IsV2:        true,
		Port:        c.ListenPort,
		ActivePort:  c.ActiveListenPort,
		ProxyDir:    c.ReservedProxyDir,
		Dirs:        c.UnixSocketDirs,
		Endpoints:   c.UnixSocketEndpoints,
		Execution:   c.Execution,
		SharedBins:  c.SharedBins,
		ClaimedSegs: seatCollisionExecSegments(c.Seat, c.Execution, c.UnixSocketDirs, c.ReservedProxyDir),
	}
}

// compareSeatCollisionEntries checks the complete symmetric mixed v1/v2 collision matrix (R1:16):
// ports, dirs<->dirs, dirs<->endpoints, endpoints<->endpoints, proxyDir<->proxyDir,
// proxyDir<->dirs, proxyDir<->endpoints, claimedExecSegments, and shared_bins digest conflicts.
func compareSeatCollisionEntries(target, other seatCollisionEntry) error {
	if strings.EqualFold(target.Seat, other.Seat) {
		return nil
	}
	otherLow := strings.ToLower(other.Seat)
	if src, clash := target.ClaimedSegs[otherLow]; clash {
		return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
			fmt.Sprintf("execution/unix_socket_dir %q (%s) collides with registered seat %q", src, otherLow, other.Seat), nil)
	}
	for seg, src := range target.ClaimedSegs {
		if _, clash := other.ClaimedSegs[seg]; clash {
			return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
				fmt.Sprintf("execution/unix_socket_dir %q (%s) collides with registered seat %q", src, seg, other.Seat), nil)
		}
	}
	for _, tp := range []uint16{target.Port, target.ActivePort} {
		if tp == 0 {
			continue
		}
		for _, op := range []uint16{other.Port, other.ActivePort} {
			if op > 0 && tp == op {
				return newSeatError(ErrCodeProxyPortCollision, ErrorKindUsage,
					fmt.Sprintf("proxy listen_port %d collides with seat %q", tp, other.Seat), nil)
			}
		}
	}
	if target.ProxyDir != "" && other.ProxyDir != "" && pathsOverlapCaseInsensitive(target.ProxyDir, other.ProxyDir) {
		return newSeatError(ErrCodeRuntimeDirCollision, ErrorKindUsage,
			fmt.Sprintf("proxy dir %q collides with seat %q proxy dir %q", target.ProxyDir, other.Seat, other.ProxyDir), nil)
	}
	for _, d1 := range target.Dirs {
		for _, d2 := range other.Dirs {
			if pathsOverlapCaseInsensitive(d1, d2) {
				return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
					fmt.Sprintf("unix_socket_dir %q overlaps registered seat %q directory %q", d1, other.Seat, d2), nil)
			}
		}
		if other.ProxyDir != "" && pathsOverlapCaseInsensitive(d1, other.ProxyDir) {
			return newSeatError(ErrCodeRuntimeDirCollision, ErrorKindUsage,
				fmt.Sprintf("unix_socket_dir %q overlaps seat %q proxy dir %q", d1, other.Seat, other.ProxyDir), nil)
		}
		for _, ep := range other.Endpoints {
			if pathsOverlapCaseInsensitive(d1, ep) || pathsOverlapCaseInsensitive(d1, filepath.Dir(ep)) {
				return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
					fmt.Sprintf("unix_socket_dir %q overlaps seat %q endpoint %q", d1, other.Seat, ep), nil)
			}
		}
	}
	for _, d2 := range other.Dirs {
		if target.ProxyDir != "" && pathsOverlapCaseInsensitive(target.ProxyDir, d2) {
			return newSeatError(ErrCodeRuntimeDirCollision, ErrorKindUsage,
				fmt.Sprintf("proxy dir %q overlaps seat %q directory %q", target.ProxyDir, other.Seat, d2), nil)
		}
	}
	for _, ep1 := range target.Endpoints {
		for _, d2 := range other.Dirs {
			if pathsOverlapCaseInsensitive(ep1, d2) || pathsOverlapCaseInsensitive(filepath.Dir(ep1), d2) {
				return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
					fmt.Sprintf("unix_socket_endpoint %q overlaps seat %q directory %q", ep1, other.Seat, d2), nil)
			}
		}
		if other.ProxyDir != "" && (pathsOverlapCaseInsensitive(ep1, other.ProxyDir) || pathsOverlapCaseInsensitive(filepath.Dir(ep1), other.ProxyDir)) {
			return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
				fmt.Sprintf("unix_socket_endpoint %q overlaps seat %q proxy dir %q", ep1, other.Seat, other.ProxyDir), nil)
		}
		for _, ep2 := range other.Endpoints {
			if pathsOverlapCaseInsensitive(ep1, ep2) {
				return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
					fmt.Sprintf("unix_socket_endpoint %q collides with seat %q endpoint %q", ep1, other.Seat, ep2), nil)
			}
		}
	}
	for _, ep2 := range other.Endpoints {
		if target.ProxyDir != "" && (pathsOverlapCaseInsensitive(target.ProxyDir, ep2) || pathsOverlapCaseInsensitive(target.ProxyDir, filepath.Dir(ep2))) {
			return newSeatError(ErrCodeUnixSocketOverlap, ErrorKindUsage,
				fmt.Sprintf("proxy dir %q overlaps seat %q endpoint %q", target.ProxyDir, other.Seat, ep2), nil)
		}
	}
	for binName, wantSHA := range target.SharedBins {
		if otherSHA, ok := other.SharedBins[binName]; ok && otherSHA != wantSHA {
			return newSeatError(ErrCodeSharedBinConflict, ErrorKindUsage,
				fmt.Sprintf("shared binary %q sha256 %s conflicts with seat %q pin %s", binName, wantSHA, other.Seat, otherSHA), nil)
		}
	}
	return nil
}

type siblingRootBinding struct {
	RegistryDir string
	ClaimsDir   string
}

var siblingRegistryRootPairs = [][2]siblingRootBinding{
	{
		{RegistryDir: DefaultRegistryDir, ClaimsDir: DefaultClaimsDir},
		{RegistryDir: "/opt/haligward/etc/seats", ClaimsDir: "/opt/haligward/etc/claims"},
	},
}

func siblingRegistryBinding(regDir string) (siblingRootBinding, bool) {
	clean := filepath.Clean(fallback(regDir, DefaultRegistryDir))
	for _, pair := range siblingRegistryRootPairs {
		if strings.EqualFold(clean, filepath.Clean(pair[0].RegistryDir)) {
			return pair[1], true
		}
		if strings.EqualFold(clean, filepath.Clean(pair[1].RegistryDir)) {
			return pair[0], true
		}
	}
	return siblingRootBinding{}, false
}

// inspectSiblingSameSeat checks the paired migration root (e.g. /opt/haligward/etc/{seats,claims}
// when operating under /opt/curator/etc) for same-seat pending claims or manifests so
// pending retirement, local-TCP revocation, and v2 root ownership cannot be bypassed across roots (P0-2).
func inspectSiblingSameSeat(seat string, dirs EffectiveDirs, a manifestAccess) (PendingSeatClaim, bool, SeatConfig, bool, error) {
	regDir := fallback(dirs.RegistryDir, DefaultRegistryDir)
	sib, ok := siblingRegistryBinding(regDir)
	if !ok {
		return PendingSeatClaim{}, false, SeatConfig{}, false, nil
	}
	sibClaim, hasSibClaim, cerr := readPendingClaim(sib.ClaimsDir, seat)
	if cerr != nil {
		return PendingSeatClaim{}, false, SeatConfig{}, false, fmt.Errorf("reading sibling claim for %s: %w", seat, cerr)
	}
	var sibMan SeatConfig
	hasSibMan := false
	d, _, derr := openPrivateDir(sib.RegistryDir, a)
	if derr == nil {
		raw, _, rerr := readMetadata(d, seat+".json", nil)
		_ = d.Close()
		if rerr == nil {
			cfg, perr := decodeConfig(raw)
			if perr != nil {
				return PendingSeatClaim{}, false, SeatConfig{}, false, fmt.Errorf("decoding sibling manifest for %s: %w", seat, perr)
			}
			sibMan = cfg
			hasSibMan = true
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return PendingSeatClaim{}, false, SeatConfig{}, false, fmt.Errorf("reading sibling manifest for %s: %w", seat, rerr)
		}
	} else if !errors.Is(derr, os.ErrNotExist) && !(a.euid != 0 && errors.Is(derr, os.ErrPermission)) {
		return PendingSeatClaim{}, false, SeatConfig{}, false, fmt.Errorf("opening sibling registry %s: %w", sib.RegistryDir, derr)
	}
	return sibClaim, hasSibClaim, sibMan, hasSibMan, nil
}

// lockRegistryDirsCoordinated acquires the Level-2 registry lock for primary
// registryDir plus any existing sibling migration registry (e.g. /opt/curator/etc/seats
// and /opt/haligward/etc/seats) in deterministic lexicographical order (0 AB-BA).
// After creating/locking primary when sibling was absent, re-checks sibling existence
// and re-acquires the complete sorted lock set if sibling appeared concurrently, closing
// the dual-root first-publication creation race (P0-2).
func lockRegistryDirsCoordinated(ctx context.Context, regDir string, a manifestAccess, createPrimary bool, owner int, timeout time.Duration) (func(), error) {
	primary := filepath.Clean(fallback(regDir, DefaultRegistryDir))
	sib, hasSib := siblingRegistryBinding(primary)
	sibDir := ""
	if hasSib {
		sibDir = filepath.Clean(sib.RegistryDir)
		if strings.EqualFold(sibDir, primary) {
			hasSib = false
		}
	}

	type lockTarget struct {
		dir    string
		create bool
	}
	for attempt := 0; attempt < 4; attempt++ {
		targets := []lockTarget{{dir: primary, create: createPrimary}}
		sibLocked := false
		if hasSib {
			if _, serr := os.Lstat(sibDir); serr == nil {
				targets = append(targets, lockTarget{dir: sibDir, create: false})
				sibLocked = true
			} else if !errors.Is(serr, os.ErrNotExist) {
				return nil, fmt.Errorf("inspecting sibling registry %s: %w", sibDir, serr)
			}
		}
		sort.Slice(targets, func(i, j int) bool {
			return strings.ToLower(targets[i].dir) < strings.ToLower(targets[j].dir)
		})
		var held []*seatLifecycleLock
		releaseAll := func() {
			for i := len(held) - 1; i >= 0; i-- {
				held[i].Close()
			}
		}
		var lockErr error
		for _, t := range targets {
			lk, err := lockRegistryDir(ctx, t.dir, a, t.create, owner, timeout)
			if err != nil {
				if !t.create && errors.Is(err, os.ErrNotExist) {
					sibLocked = false
					continue
				}
				lockErr = err
				break
			}
			held = append(held, lk)
		}
		if lockErr != nil {
			releaseAll()
			return nil, lockErr
		}
		// Double-check sibling existence AFTER primary exists & is locked so concurrent
		// first-publications targeting opposite roots MUST serialize on the sorted lock set.
		if hasSib && !sibLocked {
			if _, serr := os.Lstat(sibDir); serr == nil {
				releaseAll()
				continue
			} else if !errors.Is(serr, os.ErrNotExist) {
				releaseAll()
				return nil, fmt.Errorf("re-checking sibling registry %s: %w", sibDir, serr)
			}
		}
		return releaseAll, nil
	}
	return nil, fmt.Errorf("seatprobe: failed to converge coordinated registry locks for %s after concurrent sibling creation", primary)
}

// collectPeerCollisionEntries reads all registered sibling manifests (if accessible)
// plus all operator-readable pending claims under dirs.ClaimsDir and any paired
// migration root (e.g. /opt/haligward/etc/{seats,claims} alongside /opt/curator/etc).
func collectPeerCollisionEntries(targetSeat string, dirs EffectiveDirs, a manifestAccess, strictRegistry bool) ([]seatCollisionEntry, error) {
	var peers []seatCollisionEntry
	allowedSeat := strings.ToLower(targetSeat)

	scanRoot := func(regDir, claimsDir string, rootDirs EffectiveDirs) error {
		d, _, err := openPrivateDir(regDir, a)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && strictRegistry {
				return fmt.Errorf("seatprobe: opening seat registry %s: %w", regDir, err)
			}
		} else {
			defer d.Close()
			entries, rerr := d.ReadDir(-1)
			if rerr != nil && strictRegistry {
				return fmt.Errorf("seatprobe: reading seat registry %s: %w", regDir, rerr)
			}
			for _, entry := range entries {
				if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
					continue
				}
				otherSeat := strings.TrimSuffix(entry.Name(), ".json")
				if strings.ToLower(otherSeat) == allowedSeat {
					continue
				}
				fullPath := filepath.Join(d.Name(), entry.Name())
				raw, _, merr := readMetadata(d, entry.Name(), func(st syscall.Stat_t) error {
					uid := effectiveOwnerUID(fullPath, st)
					if st.Mode&0o077 != 0 || st.Nlink != 1 || !a.trusts(uid) {
						return fmt.Errorf("unsafe manifest owner, links, or permissions in %s", fullPath)
					}
					return nil
				})
				if merr != nil {
					if strictRegistry {
						return fmt.Errorf("seatprobe: verifying registry sibling %s: %w", fullPath, merr)
					}
					continue
				}
				otherCfg, derr := decodeConfig(raw)
				if derr != nil {
					if strictRegistry {
						return fmt.Errorf("seatprobe: decoding registry sibling %s: %w", fullPath, derr)
					}
					continue
				}
				otherCfg = otherCfg.WithDefaults()
				if otherCfg.Seat == "" {
					otherCfg.Seat = otherSeat
				}
				if !otherCfg.IsV2() && (otherCfg.Runtime == nil || otherCfg.Runtime.Execution == "") {
					tmpRT := resolveRuntimeDefaults(otherCfg, "")
					lead := otherCfg.Seat + "-lead"
					if info, lerr := os.Lstat(filepath.Join(tmpRT.SanctuaryHome, "sessions", lead)); lerr == nil && info.IsDir() {
						var partial SeatRuntimeConfig
						if otherCfg.Runtime != nil {
							partial = *otherCfg.Runtime
						}
						partial.Execution = lead
						otherCfg.Runtime = &partial
					}
				}
				otherPol, perr := resolveSeatPolicy(otherCfg, rootDirs, nil)
				if perr != nil {
					// Fall back gracefully for legacy partial v1 manifests in registry.
					if !otherCfg.IsV2() {
						otherRT := resolveRuntimeDefaults(otherCfg, "")
						otherCfg.Runtime = &otherRT
						rawDirs := collectV1UnixSocketDirs(otherCfg, otherRT)
						var canonDirs []string
						for _, od := range rawDirs {
							if strings.TrimSpace(od) == "" {
								continue
							}
							if c, cerr := seatfirewall.ValidateUnixSocketDir(od); cerr == nil {
								canonDirs = append(canonDirs, c)
							} else {
								canonDirs = append(canonDirs, filepath.Clean(od))
							}
						}
						peers = append(peers, seatCollisionEntry{
							Seat:        otherSeat,
							IsV2:        false,
							Port:        otherRT.ProxyPort,
							ProxyDir:    canonicalizeDarwinPrefix(filepath.Dir(otherRT.ProxyReadyFile)),
							Dirs:        canonDirs,
							Execution:   otherRT.Execution,
							ClaimedSegs: seatClaimedExecSegments(otherCfg, canonDirs),
						})
						continue
					}
					if strictRegistry {
						return fmt.Errorf("seatprobe: resolving registry sibling %s: %w", fullPath, perr)
					}
					continue
				}
				peers = append(peers, collisionEntryFromPolicy(otherPol))
			}
		}

		// Include all operator-readable pending claims (both for new seats not yet in registry
		// and for in-flight updates/retirements).
		claims, cerr := listPendingClaims(claimsDir)
		if cerr != nil {
			return cerr
		}
		for _, c := range claims {
			if strings.ToLower(c.Seat) == allowedSeat {
				continue
			}
			peers = append(peers, collisionEntryFromClaim(c))
		}
		return nil
	}

	regDir := fallback(dirs.RegistryDir, DefaultRegistryDir)
	if err := scanRoot(regDir, dirs.ClaimsDir, dirs); err != nil {
		return nil, err
	}
	if sib, ok := siblingRegistryBinding(regDir); ok {
		sibDirs := dirs
		sibDirs.RegistryDir = sib.RegistryDir
		sibDirs.ClaimsDir = sib.ClaimsDir
		if err := scanRoot(sib.RegistryDir, sib.ClaimsDir, sibDirs); err != nil {
			return nil, err
		}
	}
	return peers, nil
}

// checkPolicyCrossSeatCollisions validates target against ALL registered sibling seats
// and ALL pending claims using the complete symmetric mixed v1/v2 collision matrix.
func checkPolicyCrossSeatCollisions(target ResolvedSeatPolicy, dirs EffectiveDirs, a manifestAccess, strictRegistry bool) error {
	peers, err := collectPeerCollisionEntries(target.Config.Seat, dirs, a, strictRegistry)
	if err != nil {
		return err
	}
	tEntry := collisionEntryFromPolicy(target)
	for _, p := range peers {
		if err := compareSeatCollisionEntries(tEntry, p); err != nil {
			return err
		}
	}
	return nil
}

// checkReadOnlyCrossSeatCollisions runs best-effort registry scan + full claims scan
// for non-root operator commands (proxy-apply) and pure preflight.
func checkReadOnlyCrossSeatCollisions(target ResolvedSeatPolicy, dirs EffectiveDirs) error {
	a := newManifestAccess(os.Geteuid(), nil)
	return checkPolicyCrossSeatCollisions(target, dirs, a, false)
}

// registerLocked publishes a seat manifest under Level-2 <registryDir>/.registry.lock
// (NEVER acquiring Level-1 <seat>.lock so Apply can call it while holding <seat>.lock!),
// validates cross-seat collisions inside the lock, and verifies the written manifest digest.
func registerLocked(ctx context.Context, pol ResolvedSeatPolicy, dirs EffectiveDirs, opts RegisterOptions, a manifestAccess) (status string, sha256Hex string, err error) {
	cfg := pol.Config
	if cfg.IsV2() && a.euid != 0 {
		return "", "", newSeatError(ErrCodeV2RequiresRoot, ErrorKindUsage,
			"registering a seat-config/v2 manifest requires root (use sudo curator-seat apply)", nil)
	}
	regDir := fallback(dirs.RegistryDir, DefaultRegistryDir)
	owner := a.euid
	if a.euid == 0 && !opts.RootOnly && a.sudo >= MinSeatUID {
		owner = a.sudo
	}
	if !opts.DryRun {
		releaseLocks, lerr := lockRegistryDirsCoordinated(ctx, regDir, a, true, owner, 15*time.Second)
		if lerr != nil {
			return "", "", lerr
		}
		defer releaseLocks()
	}

	// Non-root v1 register MUST fail closed if a v2 manifest or pending claim exists
	// in EITHER the primary or paired sibling root (R1:13, R1:28, P0-2).
	if a.euid != 0 {
		if claim, exists, cerr := readPendingClaim(dirs.ClaimsDir, cfg.Seat); cerr != nil {
			return "", "", newSeatError(ErrCodeV2RequiresRoot, ErrorKindUsage,
				fmt.Sprintf("checking pending claim for %s failed: %v", cfg.Seat, cerr), cerr)
		} else if exists {
			return "", "", newSeatError(ErrCodeV2RequiresRoot, ErrorKindUsage,
				fmt.Sprintf("seat %q has an active v2 pending claim (operation %s); non-root v1 register is refused", cfg.Seat, claim.OperationID), nil)
		}
		if d, _, derr := openPrivateDir(regDir, a); derr == nil {
			rawExisting, _, rerr := readMetadata(d, cfg.Seat+".json", nil)
			_ = d.Close()
			if rerr == nil {
				if prevCfg, perr := decodeConfig(rawExisting); perr == nil && prevCfg.IsV2() {
					return "", "", newSeatError(ErrCodeV2RequiresRoot, ErrorKindUsage,
						fmt.Sprintf("seat %q is managed as seat-config/v2; non-root v1 register is refused", cfg.Seat), nil)
				}
			}
		}
		if sibClaim, hasSibClaim, sibMan, hasSibMan, serr := inspectSiblingSameSeat(cfg.Seat, dirs, a); serr != nil {
			return "", "", newSeatError(ErrCodeV2RequiresRoot, ErrorKindUsage,
				fmt.Sprintf("checking sibling root state for %s failed: %v", cfg.Seat, serr), serr)
		} else if hasSibClaim {
			return "", "", newSeatError(ErrCodeV2RequiresRoot, ErrorKindUsage,
				fmt.Sprintf("seat %q has an active sibling pending claim (operation %s); non-root v1 register is refused", cfg.Seat, sibClaim.OperationID), nil)
		} else if hasSibMan && sibMan.IsV2() {
			return "", "", newSeatError(ErrCodeV2RequiresRoot, ErrorKindUsage,
				fmt.Sprintf("seat %q is managed as seat-config/v2 in sibling root; non-root v1 register is refused", cfg.Seat), nil)
		}
	}

	if err := checkPolicyCrossSeatCollisions(pol, dirs, a, true); err != nil {
		return "", "", err
	}

	if opts.DryRun {
		return "planned", "", nil
	}

	raw, err := ValidateSerializedManifestSize(cfg)
	if err != nil {
		return "", "", err
	}
	status, err = saveRegisteredManifest(cfg, regDir, opts, a)
	if err != nil {
		return "", "", err
	}
	if status != "registered" && status != "updated" {
		return status, "", nil
	}
	// Readback digest verification (R1:13 / typed adapter contract).
	d, _, derr := openPrivateDir(regDir, a)
	if derr != nil {
		return status, "", derr
	}
	defer d.Close()
	readBack, _, rerr := readMetadata(d, cfg.Seat+".json", nil)
	if rerr != nil {
		return status, "", rerr
	}
	wantSum := sha256.Sum256(raw)
	gotSum := sha256.Sum256(readBack)
	if wantSum != gotSum {
		return status, "", fmt.Errorf("manifest readback digest mismatch for %s", cfg.Seat)
	}
	return status, hex.EncodeToString(gotSum[:]), nil
}

// finalizeRetirementLocked atomically deletes <registryDir>/<seat>.json,
// <claimsDir>/<seat>.claim.json, and <opsDir>/<seat>.op.json in strict recovery
// order while ALWAYS holding a Level-2 transaction lock (P1-01, R3-02):
//   - If registryDir exists: acquires <registryDir>/.registry.lock WITHOUT
//     altering registry ownership (preserving sudo/operator vs RootOnly mode).
//   - If registryDir is absent (empty/unpublished claim cleanup): does NOT
//     create an incompatible root-owned RegistryDir; instead acquires a Level-2
//     flock inside root-private OpsDir (re-checking registryDir absence under lock).
//   - Deletes manifest -> syncs dir -> deletes claim -> deletes op record LAST so
//     any prior failure retains durable recovery metadata in .ops.
func finalizeRetirementLocked(ctx context.Context, seat string, dirs EffectiveDirs, a manifestAccess) error {
	regDir := fallback(dirs.RegistryDir, DefaultRegistryDir)
	regLock, err := lockRegistryDir(ctx, regDir, a, false, -1, 15*time.Second)
	if err == nil {
		defer regLock.Close()
		uerr := unix.Unlinkat(int(regLock.dir.Fd()), seat+".json", 0)
		if uerr != nil && !errors.Is(uerr, os.ErrNotExist) && !errors.Is(uerr, syscall.ENOENT) {
			return fmt.Errorf("removing registry manifest: %w", uerr)
		}
		if serr := regLock.dir.Sync(); serr != nil {
			return fmt.Errorf("syncing registry directory: %w", serr)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		// Registry does not exist: lock root-private OpsDir instead of creating an
		// incompatible root-owned RegistryDir (R3-02).
		opsDir := fallback(dirs.OpsDir, DefaultOpsDir)
		opsLock, lerr := lockRegistryDir(ctx, opsDir, a, true, a.euid, 15*time.Second)
		if lerr != nil {
			return fmt.Errorf("acquiring ops retirement lock: %w", lerr)
		}
		defer opsLock.Close()
		if _, serr := os.Lstat(regDir); serr == nil {
			return fmt.Errorf("registry directory %s appeared concurrently during empty retirement; re-run remove", regDir)
		} else if !errors.Is(serr, os.ErrNotExist) {
			return fmt.Errorf("checking registry directory %s: %w", regDir, serr)
		}
	} else {
		return fmt.Errorf("acquiring registry transaction lock for retirement: %w", err)
	}

	if cerr := removePendingClaim(dirs.ClaimsDir, seat); cerr != nil {
		// Retain .ops/<seat>.op.json until claim removal succeeds!
		return fmt.Errorf("removing pending claim (operation record retained for recovery): %w", cerr)
	}
	if oerr := removeOpRecord(dirs.OpsDir, seat); oerr != nil {
		return fmt.Errorf("removing operation record: %w", oerr)
	}
	return nil
}

// Keep slices import available when sorting claims/peers.
var _ = slices.Sort[[]string]
