package seatprobe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// effectiveOwnerUID resolves the owner UID of a stat result. Production always
// returns the kernel st.Uid; package tests may override it when non-root.
var effectiveOwnerUID = func(_ string, st syscall.Stat_t) uint32 {
	return st.Uid
}

// chownPrivateFile sets file ownership during atomic private publication.
// Production always calls f.Chown; package tests may override it when non-root.
var chownPrivateFile = func(f *os.File, owner int) error {
	return f.Chown(owner, -1)
}

type manifestAccess struct {
	euid, operator, sudo int
	safety               SafetyContext
}

func effectiveUID(getEUID func() int) int {
	if getEUID == nil {
		return os.Geteuid()
	}
	return getEUID()
}

func newManifestAccess(euid int, safety *SafetyContext) manifestAccess {
	a := manifestAccess{euid: euid, operator: os.Getuid(), sudo: -1}
	if safety == nil {
		a.safety = defaultSafetyContext()
	} else {
		a.safety = *safety
	}
	if a.safety.LookupUser == nil {
		a.safety.LookupUser = defaultLookupUser
	}
	if n, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32); err == nil {
		a.sudo = int(n)
	}
	return a
}

func (a manifestAccess) trusts(uid uint32) bool {
	return uid == 0 || (a.euid != 0 && int(uid) == a.euid) || (a.euid == 0 && a.sudo >= MinSeatUID && int(uid) == a.sudo)
}

func fallback(value, def string) string {
	if value != "" {
		return value
	}
	return def
}

// The caller selects an existing session before applying these pure defaults.
func resolveRuntimeDefaults(cfg SeatConfig, sharedBinDirOverride string) SeatRuntimeConfig {
	var r SeatRuntimeConfig
	if cfg.Runtime != nil {
		r = *cfg.Runtime
	}
	r.SanctuaryHome = fallback(r.SanctuaryHome, filepath.Join(cfg.Home, ".curator", "host"))
	r.Execution = fallback(r.Execution, cfg.Seat)
	session := filepath.Join(r.SanctuaryHome, "sessions", r.Execution)
	r.Workspace = fallback(r.Workspace, filepath.Join(cfg.Home, "src", cfg.Seat))
	r.ProxyReadyFile = fallback(r.ProxyReadyFile, filepath.Join(DefaultRunDir, cfg.Seat, "proxy-ready.json"))
	r.SocketGroup = fallback(r.SocketGroup, fallback(cfg.Group, DefaultIPCGroup))
	r.SocketMode = fallback(r.SocketMode, "0660")
	r.Socket = fallback(r.Socket, filepath.Join(DefaultRunDir, r.Execution, "host.sock"))
	r.SharedBinDir = fallback(sharedBinDirOverride, fallback(r.SharedBinDir, SharedBinDir))
	r.PlanFile = fallback(r.PlanFile, filepath.Join(session, "plan.json"))
	r.Adapter = fallback(r.Adapter, "json-fixture")
	r.Mode = fallback(r.Mode, "headless")
	r.Supervisor = fallback(r.Supervisor, "cto")
	r.AxiloomHome = fallback(r.AxiloomHome, filepath.Join(session, "axiloom"))
	r.AxiloomHost = fallback(r.AxiloomHost, cfg.Seat)
	return r
}

func finishManifest(cfg SeatConfig, bin string, a manifestAccess) (SeatConfig, error) {
	cfg = cfg.WithDefaults()
	if err := ValidateSeatName(cfg.Seat); err != nil {
		return cfg, err
	}
	if err := cfg.Validate(a.safety); err != nil {
		return cfg, err
	}
	if cfg.IsV2() {
		pol, err := resolveSeatPolicy(cfg, EffectiveDirs{SharedBinDir: bin}, nil)
		if err != nil {
			return cfg, err
		}
		return pol.Config, pol.Config.Validate(a.safety)
	}
	if cfg.Runtime == nil || cfg.Runtime.Execution == "" {
		rt := resolveRuntimeDefaults(cfg, bin)
		lead := cfg.Seat + "-lead"
		if info, err := os.Lstat(filepath.Join(rt.SanctuaryHome, "sessions", lead)); err == nil && info.IsDir() {
			var partial SeatRuntimeConfig
			if cfg.Runtime != nil {
				partial = *cfg.Runtime
			}
			partial.Execution = lead
			cfg.Runtime = &partial
		}
	}
	rt := resolveRuntimeDefaults(cfg, bin)
	cfg.Runtime = &rt
	return cfg, cfg.Validate(a.safety)
}

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

// Walk directories relative to pinned descriptors, including on macOS where
// /tmp, /etc and /var are system aliases into /private.
func openPathDir(path string, create bool, mode uint32) (*os.File, error) {
	return openDirChain(path, create, mode, nil)
}

// For paths used by privileged commands, check each ancestor before opening
// or creating its child. A root-owned sticky temp directory protects entries
// owned by root or the operator even though other users can create siblings.
func isSystemStickyTempDir(path string) bool {
	clean := filepath.Clean(path)
	return clean == "/tmp" || clean == "/private/tmp" || clean == "/var/tmp" || clean == "/private/var/tmp"
}

func statDirIdentity(path string) (dev uint64, ino uint64, ok bool) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return 0, 0, false
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return 0, 0, false
	}
	info, err := os.Lstat(canonicalizeDarwinPrefix(abs))
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, 0, false
	}
	st, sok := info.Sys().(*syscall.Stat_t)
	if !sok {
		return 0, 0, false
	}
	return uint64(st.Dev), st.Ino, true
}

func openDirChain(path string, create bool, mode uint32, trusted func(uint32) bool) (*os.File, error) {
	return openDirChainMode(path, create, mode, trusted, "")
}

func openDirChainMode(path string, create bool, mode uint32, trusted func(uint32) bool, allowedIPCRoot string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "darwin" {
		first := strings.Split(strings.TrimPrefix(abs, "/"), "/")[0]
		if first == "tmp" || first == "var" || first == "etc" {
			abs = "/private" + abs
		}
	}
	ipcDev, ipcIno, ipcOK := statDirIdentity(allowedIPCRoot)
	fd, err := syscall.Open("/", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	curPath := "/"
	for _, name := range strings.FieldsFunc(abs, func(r rune) bool { return r == '/' }) {
		if trusted != nil {
			var st syscall.Stat_t
			if err := syscall.Fstat(fd, &st); err != nil {
				syscall.Close(fd)
				return nil, err
			}
			uid := effectiveOwnerUID(curPath, st)
			stickyTemp := uid == 0 && st.Mode&syscall.S_ISVTX != 0 && isSystemStickyTempDir(curPath)
			rootSetgidIPC := ipcOK && uint64(st.Dev) == ipcDev && st.Ino == ipcIno &&
				uid == 0 && st.Mode&syscall.S_ISGID != 0 && st.Mode&syscall.S_ISVTX != 0 && st.Mode&0002 == 0
			if !trusted(uid) || (st.Mode&0022 != 0 && !stickyTemp && !rootSetgidIPC) {
				syscall.Close(fd)
				return nil, fmt.Errorf("untrusted ancestor %s of %s (uid=%d mode=%04o)", curPath, path, uid, st.Mode&07777)
			}
		}
		next, e := unix.Openat(fd, name, dirFlags, 0)
		if errors.Is(e, syscall.ENOENT) && create {
			e = unix.Mkdirat(fd, name, mode)
			created := e == nil
			if created || errors.Is(e, syscall.EEXIST) {
				next, e = unix.Openat(fd, name, dirFlags, 0)
				if e == nil && created {
					e = syscall.Fchmod(next, mode)
					if e != nil {
						syscall.Close(next)
					}
				}
			}
		}
		syscall.Close(fd)
		if e != nil {
			return nil, &os.PathError{Op: "open directory", Path: path, Err: e}
		}
		fd = next
		curPath = filepath.Join(curPath, name)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openPrivateDir(path string, a manifestAccess) (*os.File, syscall.Stat_t, error) {
	var st syscall.Stat_t
	f, err := openDirChain(path, false, 0, a.trusts)
	if err != nil {
		return nil, st, err
	}
	if err = syscall.Fstat(int(f.Fd()), &st); err == nil {
		uid := effectiveOwnerUID(path, st)
		if st.Mode&0077 != 0 || !a.trusts(uid) {
			err = fmt.Errorf("unsafe registry %s (uid %d, mode %04o)", path, uid, st.Mode&0777)
		}
	}
	if err != nil {
		f.Close()
		return nil, st, err
	}
	return f, st, nil
}

const metadataLimit = 65536

func readMetadata(dir *os.File, name string, check func(syscall.Stat_t) error) ([]byte, syscall.Stat_t, error) {
	var st syscall.Stat_t
	fd, err := unix.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, &os.PathError{Op: "open", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, st, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Size > metadataLimit {
		return nil, st, fmt.Errorf("invalid metadata file %s (type or size)", name)
	}
	if check != nil {
		if err := check(st); err != nil {
			return nil, st, err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, metadataLimit+1))
	if len(raw) > metadataLimit {
		return nil, st, fmt.Errorf("%s exceeds metadata size limit", name)
	}
	return raw, st, err
}

func readMetadataPath(path string, check func(syscall.Stat_t) error) ([]byte, syscall.Stat_t, error) {
	dir, err := openPathDir(filepath.Dir(path), false, 0)
	if err != nil {
		return nil, syscall.Stat_t{}, err
	}
	defer dir.Close()
	return readMetadata(dir, filepath.Base(path), check)
}

func decodeConfig(raw []byte) (SeatConfig, error) {
	return DecodeSeatConfig(raw, MaxRegistryManifestBytes)
}

type registeredManifest struct {
	cfg          SeatConfig
	path         string
	owner        uint32
	sourceSHA256 string
}

func loadRegisteredManifest(dir *os.File, name, expectedSeat, bin string, a manifestAccess) (registeredManifest, error) {
	m := registeredManifest{path: filepath.Join(dir.Name(), name)}
	raw, st, err := readMetadata(dir, name, func(st syscall.Stat_t) error {
		uid := effectiveOwnerUID(m.path, st)
		if st.Mode&0077 != 0 || st.Nlink != 1 || !a.trusts(uid) {
			return fmt.Errorf("unsafe manifest owner, links, or permissions in %s", m.path)
		}
		return nil
	})
	if err != nil {
		return m, err
	}
	m.owner = effectiveOwnerUID(m.path, st)
	m.sourceSHA256 = sha256Hex(string(raw))
	cfg, err := decodeConfig(raw)
	if err != nil {
		return m, err
	}
	m.cfg, err = finishManifest(cfg, bin, a)
	if err != nil {
		return m, err
	}
	if expectedSeat != "" && m.cfg.Seat != expectedSeat {
		return m, fmt.Errorf("manifest %s declares seat %q", name, m.cfg.Seat)
	}
	acct := a.safety.LookupUser(m.cfg.User)
	if acct.Exists {
		if acct.UID == int(m.owner) {
			return m, errors.New("manifest owned by seat UID")
		}
		if expectedSeat != "" {
			info, err := dir.Stat()
			if err != nil {
				return m, err
			}
			dirUID := effectiveOwnerUID(dir.Name(), *info.Sys().(*syscall.Stat_t))
			if int(dirUID) == acct.UID {
				return m, errors.New("registry owned by seat UID")
			}
		}
	}
	return m, nil
}

func validateTarget(seat string, all bool, config string) error {
	switch {
	case config != "" && (all || seat != ""), all && seat != "":
		return errors.New("choose exactly one of seat name, --all, or --config")
	case seat != "":
		return ValidateSeatName(seat)
	case config == "" && !all:
		return errors.New("specify a seat name, --all, or --config")
	}
	return nil
}

// LoadRegisteredSeatConfig looks up a single seat through the shared trusted
// registry reader (openPrivateDir + O_NOFOLLOW + owner/mode checks + shared
// DecodeSeatConfig). Returns (cfg, path, true, nil) if present, (zero, "", false, nil)
// ONLY when the registry directory or seat manifest does not exist, and propagates
// all other lookup/security/decode errors fail-closed (P1-16, NEW-03).
func LoadRegisteredSeatConfig(registryDir, seat string) (SeatConfig, string, bool, error) {
	if err := ValidateSeatName(seat); err != nil {
		return SeatConfig{}, "", false, err
	}
	regDir := fallback(strings.TrimSpace(registryDir), DefaultRegistryDir)
	sctx := defaultSafetyContext()
	a := newManifestAccess(os.Geteuid(), &sctx)
	manifests, err := resolveTargetManifests(seat, false, "", regDir, "", a)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SeatConfig{}, "", false, nil
		}
		return SeatConfig{}, "", false, err
	}
	if len(manifests) != 1 {
		return SeatConfig{}, "", false, nil
	}
	return manifests[0].cfg, manifests[0].path, true, nil
}

func resolveTargetManifests(seat string, all bool, config, registry, bin string, a manifestAccess) ([]registeredManifest, error) {
	if err := validateTarget(seat, all, config); err != nil {
		return nil, err
	}
	if config != "" {
		d, err := openDirChain(filepath.Dir(config), false, 0, a.trusts)
		if err != nil {
			return nil, err
		}
		defer d.Close()
		var dst syscall.Stat_t
		if err := syscall.Fstat(int(d.Fd()), &dst); err != nil {
			return nil, err
		}
		dirUID := effectiveOwnerUID(filepath.Dir(config), dst)
		stickyTemp := dirUID == 0 && dst.Mode&syscall.S_ISVTX != 0 && isSystemStickyTempDir(filepath.Dir(config))
		if !a.trusts(dirUID) || (dst.Mode&0022 != 0 && !stickyTemp) {
			return nil, fmt.Errorf("untrusted config directory %s", filepath.Dir(config))
		}
		m, err := loadRegisteredManifest(d, filepath.Base(config), "", bin, a)
		if err != nil {
			return nil, err
		}
		return []registeredManifest{m}, nil
	}
	registry = fallback(registry, DefaultRegistryDir)
	empty := fmt.Errorf("no registered seats in %s; run: sudo curator-seat register --discover", registry)
	d, _, err := openPrivateDir(registry, a)
	if all && errors.Is(err, os.ErrNotExist) {
		return nil, empty
	}
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names := []string{seat}
	if all {
		entries, err := d.ReadDir(-1)
		if err != nil {
			return nil, err
		}
		names = nil
		for _, entry := range entries {
			if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".json") {
				names = append(names, strings.TrimSuffix(entry.Name(), ".json"))
			}
		}
		if len(names) == 0 {
			return nil, empty
		}
		slices.Sort(names)
	}
	var out []registeredManifest
	for _, name := range names {
		if err := ValidateSeatName(name); err != nil {
			return nil, err
		}
		m, err := loadRegisteredManifest(d, name+".json", name, bin, a)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, m)
	}
	return out, nil
}

var errPostRenameSync = errors.New("post-rename directory sync failed")

// Publish fully synced data using a same-directory rename, or link for atomic
// no-replace semantics. All operations stay bound to the verified directory.
func publishPrivate(dir *os.File, name string, data []byte, owner int, replace bool) error {
	return publishFileMode(dir, name, data, owner, 0600, replace)
}

func publishFileMode(dir *os.File, name string, data []byte, owner int, mode os.FileMode, replace bool) error {
	fd := int(dir.Fd())
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := ".pending-" + hex.EncodeToString(nonce[:])
	n, err := unix.Openat(fd, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return err
	}
	defer unix.Unlinkat(fd, tmp, 0)
	f := os.NewFile(uintptr(n), tmp)
	err = f.Chmod(mode.Perm())
	if err == nil && owner >= 0 {
		err = chownPrivateFile(f, owner)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if replace {
		var st unix.Stat_t
		err = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil && st.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("unsafe target %s", name)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		err = unix.Renameat(fd, tmp, fd, name)
	} else {
		err = unix.Linkat(fd, tmp, fd, name, 0)
	}
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("%w: %w", errPostRenameSync, err)
	}
	return nil
}

func saveRegisteredManifest(cfg SeatConfig, registry string, opts RegisterOptions, a manifestAccess) (string, error) {
	owner := a.euid
	if a.euid == 0 && !opts.RootOnly && a.sudo >= MinSeatUID {
		owner = a.sudo
	}
	if acct := a.safety.LookupUser(cfg.User); acct.Exists && acct.UID == owner {
		return "", errors.New("refusing seat-owned registry")
	}
	d, st, err := openPrivateDir(registry, a)
	if errors.Is(err, os.ErrNotExist) {
		if opts.DryRun {
			return "planned", nil
		}
		parent := filepath.Dir(registry)
		system := isUnderDir(registry, "/opt/curator")
		p, err := openDirChain(parent, !system || a.euid == 0, 0755, a.trusts)
		if err != nil {
			return "", err
		}
		defer p.Close()
		err = unix.Mkdirat(int(p.Fd()), filepath.Base(registry), 0700)
		created := err == nil
		if !created && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		d, st, err = openPrivateDir(registry, a)
		if err != nil {
			return "", err
		}
		if created {
			if err = d.Chmod(0700); err != nil {
				d.Close()
				return "", err
			}
		}
		if created && a.euid == 0 && int(st.Uid) != owner {
			if err = d.Chown(owner, -1); err != nil {
				d.Close()
				return "", err
			}
			st.Uid = uint32(owner)
		}
	} else if err != nil {
		return "", err
	}
	defer d.Close()
	if int(st.Uid) != owner && int(effectiveOwnerUID(registry, st)) != owner {
		return "", fmt.Errorf("registry %s must be owned by uid %d", registry, owner)
	}
	name := cfg.Seat + ".json"
	var existing unix.Stat_t
	err = unix.Fstatat(int(d.Fd()), name, &existing, unix.AT_SYMLINK_NOFOLLOW)
	exists := err == nil
	if exists && existing.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", fmt.Errorf("unsafe manifest target %s", name)
	}
	if exists && !opts.Force {
		return "skipped", nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if opts.DryRun {
		return "planned", nil
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	if len(data) > metadataLimit {
		return "", errors.New("manifest exceeds size limit")
	}
	chown := -1
	if a.euid == 0 {
		chown = owner
	}
	err = publishPrivate(d, name, data, chown, opts.Force)
	if !opts.Force && errors.Is(err, os.ErrExist) {
		return "skipped", nil
	}
	if err != nil {
		return "", err
	}
	if exists {
		return "updated", nil
	}
	return "registered", nil
}

func readyAddress(data []byte, expectedSeat string) (string, uint16, error) {
	var doc struct {
		SeatID     string `json:"seat_id"`
		ListenAddr string `json:"listen_addr"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", 0, err
	}
	if expectedSeat != "" && doc.SeatID != "" && doc.SeatID != expectedSeat {
		return "", 0, fmt.Errorf("proxy readiness seat_id %q does not match seat %q", doc.SeatID, expectedSeat)
	}
	host, port, err := net.SplitHostPort(doc.ListenAddr)
	if err != nil || (host != "127.0.0.1" && host != "::1") {
		return "", 0, fmt.Errorf("invalid loopback listen_addr %q", doc.ListenAddr)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("invalid loopback port %q", port)
	}
	return doc.ListenAddr, uint16(n), nil
}

func proxyMetadata(path string, a manifestAccess, seatUID int, allowedRunDir string) ([]byte, error) {
	return proxyMetadataForOperator(path, a, seatUID, -1, allowedRunDir)
}

func proxyMetadataForOperator(path string, a manifestAccess, seatUID, allowedOperatorUID int, allowedRunDir string) ([]byte, error) {
	trustNonSeat := func(uid uint32) bool {
		trusted := a.trusts(uid) || (allowedOperatorUID >= MinSeatUID && int(uid) == allowedOperatorUID)
		return trusted && (seatUID <= 0 || int(uid) != seatUID)
	}
	parentPath := filepath.Dir(path)
	// Shared IPC run root (e.g. /opt/curator/run) MUST be independently authorized
	// by the caller rather than inferred from path; parentPath and the readiness
	// file itself remain strictly non-group/world-writable and non-seat-owned.
	dir, err := openDirChainMode(parentPath, false, 0, trustNonSeat, allowedRunDir)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var dst syscall.Stat_t
	if err := syscall.Fstat(int(dir.Fd()), &dst); err != nil {
		return nil, err
	}
	dirUID := effectiveOwnerUID(parentPath, dst)
	stickyTemp := dirUID == 0 && dst.Mode&syscall.S_ISVTX != 0 && isSystemStickyTempDir(parentPath)
	if !trustNonSeat(dirUID) || (dst.Mode&0022 != 0 && !stickyTemp) {
		return nil, fmt.Errorf("unsafe proxy readiness directory %s", parentPath)
	}
	data, _, err := readMetadata(dir, filepath.Base(path), func(st syscall.Stat_t) error {
		uid := effectiveOwnerUID(path, st)
		if st.Mode&0022 != 0 || st.Nlink != 1 || !trustNonSeat(uid) {
			return fmt.Errorf("unsafe proxy readiness file %s", path)
		}
		return nil
	})
	return data, err
}

func discoverManifest(seat, home string, opts RegisterOptions, a manifestAccess) (SeatConfig, error) {
	cfg := SeatConfig{Seat: seat, Home: home}
	markerFile := MarkerPath(home)
	if _, serr := os.Lstat(markerFile); errors.Is(serr, os.ErrNotExist) {
		if _, lerr := os.Lstat(LegacyMarkerPath(home)); lerr == nil {
			markerFile = LegacyMarkerPath(home)
		}
	}
	raw, _, err := readMetadataPath(markerFile, nil)
	if err != nil {
		return cfg, err
	}
	var marker SeatMarker
	if err = json.Unmarshal(raw, &marker); err != nil {
		return cfg, err
	}
	marker, err = VerifySeatMarker(marker.User, home)
	if err != nil {
		return cfg, err
	}
	cfg.User, cfg.Home, cfg.Group = marker.User, marker.Home, marker.Group
	if err = ValidateSeatName(seat); err != nil {
		return cfg, err
	}
	if _, err = ValidateSafety(cfg.User, cfg.Home, a.safety); err != nil {
		return cfg, err
	}
	runDir := fallback(opts.RunDir, DefaultRunDir)
	rt := SeatRuntimeConfig{ProxyReadyFile: filepath.Join(runDir, seat, "proxy-ready.json")}
	cfg.Runtime = &rt
	acct := a.safety.LookupUser(cfg.User)
	uid := -1
	if acct.Exists {
		uid = acct.UID
	}
	raw, err = proxyMetadata(rt.ProxyReadyFile, a, uid, runDir)
	if err != nil {
		return cfg, err
	}
	_, rt.ProxyPort, err = readyAddress(raw, seat)
	if err != nil {
		return cfg, err
	}
	sessions := filepath.Join(home, ".curator", "host", "sessions")
	d, err := openPathDir(sessions, false, 0)
	if errors.Is(err, os.ErrNotExist) {
		legacySessions := filepath.Join(home, ".haligward", "sanctuary", "sessions")
		if ld, lerr := openPathDir(legacySessions, false, 0); lerr == nil {
			sessions = legacySessions
			d = ld
			err = nil
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return cfg, lerr
		}
	}
	if err != nil {
		return cfg, err
	}
	// Preserve the exact discovered session root so resolveRuntimeDefaults and
	// bringup fixture validation agree with PlanFile during legacy migration (P1-9).
	rt.SanctuaryHome = filepath.Dir(sessions)
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return cfg, err
	}
	var candidates []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		session := filepath.Join(sessions, entry.Name())
		info, err := os.Lstat(filepath.Join(session, "launch.json"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return cfg, err
		}
		if !info.Mode().IsRegular() {
			return cfg, fmt.Errorf("unsafe launch.json in %s", session)
		}
		candidates = append(candidates, entry.Name())
	}
	slices.Sort(candidates)
	switch {
	case slices.Contains(candidates, seat+"-lead"):
		rt.Execution = seat + "-lead"
	case slices.Contains(candidates, seat):
		rt.Execution = seat
	default:
		return cfg, fmt.Errorf("expected Sanctuary session %q or %q in %s, found %v (pass --execution explicitly for custom names)", seat+"-lead", seat, sessions, candidates)
	}
	rt.Socket = filepath.Join(runDir, rt.Execution, "host.sock")
	session := filepath.Join(sessions, rt.Execution)
	raw, _, err = readMetadataPath(filepath.Join(session, "launch.json"), nil)
	if err != nil {
		return cfg, err
	}
	// A launch seat label can differ from its actual execution directory.
	// SECURITY: Never promote arbitrary socket_dir paths from seat-writable
	// launch.json into trusted manifest runtime.unix_socket_dirs; approved
	// AF_UNIX directories come strictly from operator-owned config.
	var launch struct {
		Cwd, Mode, Harness, Model, Effort, Supervisor string
	}
	if err = json.Unmarshal(raw, &launch); err != nil {
		return cfg, err
	}
	rt.Workspace, rt.Mode, rt.Model, rt.Reasoning, rt.Supervisor = launch.Cwd, launch.Mode, launch.Model, launch.Effort, launch.Supervisor
	rt.Vendor = map[string]string{
		"claude_code": "anthropic", "claude": "anthropic",
		"codex_cli": "openai", "codex": "openai",
		"antigravity": "google", "agy": "google",
		"kimi_code": "moonshot", "kimi": "moonshot",
	}[launch.Harness]
	rt.PlanFile = filepath.Join(session, "plan.json")
	info, err := os.Lstat(rt.PlanFile)
	if err != nil {
		return cfg, err
	}
	if !info.Mode().IsRegular() {
		return cfg, fmt.Errorf("unsafe plan %s", rt.PlanFile)
	}
	return cfg, nil
}

// RegisterSeats discovers provisioned seats or registers one explicit configuration.
func RegisterSeats(opts RegisterOptions) (RegisterBatchResult, error) {
	b := RegisterBatchResult{DryRun: opts.DryRun, RegistryDir: fallback(opts.RegistryDir, DefaultRegistryDir)}
	a := newManifestAccess(effectiveUID(opts.GetEUID), opts.Safety)
	dirs := DefaultEffectiveDirs(EffectiveDirs{
		RegistryDir:  b.RegistryDir,
		SharedBinDir: opts.SharedBinDir,
		RunDir:       opts.RunDir,
		LockDir:      opts.LockDir,
		ClaimsDir:    opts.ClaimsDir,
	})
	add := func(cfg SeatConfig, err error) {
		if err == nil {
			cfg, err = finishManifest(cfg, opts.SharedBinDir, a)
		}
		if err == nil && !cfg.IsV2() && cfg.Runtime.ProxyPort == 0 {
			err = errors.New("runtime.proxy_port must be greater than zero")
		}
		r := RegisterResult{Seat: cfg.Seat, User: cfg.User, Home: cfg.Home, Config: cfg, ManifestPath: filepath.Join(b.RegistryDir, cfg.Seat+".json")}
		if err == nil {
			// Pass explicit opts.SharedBinDir (not defaulted dirs.SharedBinDir) so v1
			// manifests preserve their own custom runtime.shared_bin_dir (HW-SEAT2-001/009).
			polDirs := dirs
			if !cfg.IsV2() && strings.TrimSpace(opts.SharedBinDir) == "" {
				polDirs.SharedBinDir = ""
			}
			var pol ResolvedSeatPolicy
			pol, err = resolveSeatPolicy(cfg, polDirs, nil)
			if err == nil {
				// Root callers with an accessible LockDir acquire Level-1 <seat>.lock
				// before Level-2 <registryDir>/.registry.lock (total lock order, R1:13).
				var seatLock *seatLifecycleLock
				if !opts.DryRun && a.euid == 0 && (opts.LockDir != "" || os.Geteuid() == 0) {
					seatLock, err = lockSeatLifecycle(context.Background(), dirs.LockDir, cfg.Seat, 15*time.Second)
				}
				if err == nil {
					if seatLock != nil {
						defer seatLock.Close()
					}
					r.Status, _, err = registerLocked(context.Background(), pol, dirs, opts, a)
				}
			}
		}
		if err != nil {
			r.Status = "failed"
			r.Error = err.Error()
		}
		b.Seats = append(b.Seats, r)
	}
	var err error
	if opts.Discover {
		root := fallback(opts.SeatsRoot, DefaultSeatsRoot)
		var d *os.File
		d, err = openPathDir(root, false, 0)
		if err == nil {
			defer d.Close()
			var entries []os.DirEntry
			entries, err = d.ReadDir(-1)
			for _, entry := range entries {
				if !entry.IsDir() {
					continue
				}
				home := filepath.Join(root, entry.Name())
				_, curErr := os.Lstat(MarkerPath(home))
				_, legErr := os.Lstat(LegacyMarkerPath(home))
				if errors.Is(curErr, os.ErrNotExist) && errors.Is(legErr, os.ErrNotExist) {
					continue
				}
				add(discoverManifest(entry.Name(), home, opts, a))
			}
		}
		if err == nil && len(b.Seats) == 0 {
			err = fmt.Errorf("no seats discovered in %s", root)
		}
	} else {
		var cfg SeatConfig
		if opts.ConfigPath != "" {
			var raw []byte
			raw, _, err = readMetadataPath(opts.ConfigPath, func(st syscall.Stat_t) error {
				if !a.trusts(st.Uid) || st.Mode&0022 != 0 {
					return errors.New("untrusted registration config")
				}
				return nil
			})
			if err == nil {
				cfg, err = decodeConfig(raw)
			}
		}
		if err == nil {
			cfg.Seat, cfg.User, cfg.Home, cfg.Group = fallback(opts.Seat, cfg.Seat), fallback(opts.User, cfg.User), fallback(opts.Home, cfg.Home), fallback(opts.Group, cfg.Group)
			cfg.Seat, cfg.User, cfg.Home = NormalizeSeatIdentity(cfg.Seat, cfg.User, cfg.Home, opts.SeatsRoot)
			// Runtime fields use omitempty, so decoding the options overlay
			// preserves each manifest field the operator did not specify.
			raw, e := json.Marshal(opts.Runtime)
			if e == nil {
				e = json.Unmarshal(raw, &cfg.Runtime)
			}
			add(cfg, e)
		}
	}
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	slices.SortFunc(b.Seats, func(x, y RegisterResult) int { return strings.Compare(x.Seat, y.Seat) })
	b.OK = true
	for _, r := range b.Seats {
		if r.Error != "" {
			b.OK = false
		}
	}
	return b, nil
}
