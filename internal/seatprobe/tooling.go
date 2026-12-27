package seatprobe

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/relux-works/curator-rs/internal/seatproxy"
	"golang.org/x/sys/unix"
)

const (
	maxSkillFiles                = 64
	maxSkillFileBytes            = 1 << 20 // 1 MiB
	maxSkillTotalBytes           = 4 << 20 // 4 MiB
	maxAgentsMDBytes             = 256 << 10
	maxSeatZshenvBytes           = 256 << 10
	maxProxyArtifactFiles        = 32
	maxProxyArtifactFileBytes    = 1 << 20
	managedInventoryRelDir       = ".curator-managed"
	legacyManagedInventoryRelDir = ".haligward-managed"
	managedInventoryFile         = "inventory.json"
	managedInventoryPendingFile  = ".inventory.pending"
	managedProxyArtifactsFile    = "proxy-artifacts.json"
	managedProxyPendingFile      = ".proxy-artifacts.pending"
	managedInventorySchema       = "seat-managed-inventory/v1"
	managedPendingSchema         = "seat-managed-inventory-pending/v1"
	managedProxyArtifactsSchema  = "seat-proxy-artifacts/v1"
	seatProxyArtifactsRelDir     = ".curator-proxy"
	zshenvEnvBeginMarker         = "# >>> curator-seat MANAGED ENV >>>"
	zshenvEnvEndMarker           = "# <<< curator-seat MANAGED ENV <<<"
	legacyZshenvEnvBeginMarker   = "# >>> haligward-seat MANAGED ENV >>>"
	legacyZshenvEnvEndMarker     = "# <<< haligward-seat MANAGED ENV <<<"
)

// PlannedManagedFile is a validated file to materialize inside seat home.
type PlannedManagedFile struct {
	RelPath string
	Content []byte
	SHA256  string // lowercase 64-hex
	Mode    os.FileMode
}

// ToolingMaterializationPlan is the pure read-only preflight plan for seat skills & AGENTS.md.
type ToolingMaterializationPlan struct {
	Files         []PlannedManagedFile
	ContentDigest string // "sha256:<hex>"
}

// ManagedInventory persists the pure content map of managed files inside seat home.
type ManagedInventory struct {
	SchemaVersion string            `json:"schema_version"`
	Files         map[string]string `json:"files"`
}

// PendingInventory persists dual hashes before renames for deterministic crash recovery.
type PendingInventory struct {
	SchemaVersion  string            `json:"schema_version"`
	PreviousHashes map[string]string `json:"previous_hashes"`
	IntendedHashes map[string]string `json:"intended_hashes"`
}

// ToolingApplyResult summarizes managed tooling reconciliation.
type ToolingApplyResult struct {
	Written  []string `json:"written,omitempty"`
	Removed  []string `json:"removed,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// RenderStrictTemplate performs pure literal {{VAR_NAME}} substitution with zero
// code execution. Undefined or malformed placeholders and secret-like outputs fail closed.
func RenderStrictTemplate(src []byte, vars map[string]string) ([]byte, error) {
	text := string(src)
	var out strings.Builder
	out.Grow(len(text))
	i := 0
	for i < len(text) {
		idx := strings.Index(text[i:], "{{")
		if idx < 0 {
			out.WriteString(text[i:])
			break
		}
		out.WriteString(text[i : i+idx])
		rest := text[i+idx+2:]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return nil, newSeatError(ErrCodeUndefinedTemplateVar, ErrorKindUsage,
				"unclosed {{ template placeholder in agents_md_source", nil)
		}
		key := rest[:end]
		if !validUpperEnvRe.MatchString(key) {
			return nil, newSeatError(ErrCodeUndefinedTemplateVar, ErrorKindUsage,
				fmt.Sprintf("invalid template placeholder {{%s}} (only uppercase {{VAR_NAME}} is allowed)", key), nil)
		}
		val, ok := vars[key]
		if !ok {
			return nil, newSeatError(ErrCodeUndefinedTemplateVar, ErrorKindUsage,
				fmt.Sprintf("undefined template variable {{%s}} in agents_md_source", key), nil)
		}
		out.WriteString(val)
		i = i + idx + 2 + end + 2
	}
	rendered := out.String()
	if secretValueRe.MatchString(rendered) {
		return nil, newSeatError(ErrCodeSecretPatternRejected, ErrorKindUsage,
			"rendered AGENTS.md contains secret-like material", nil)
	}
	return []byte(rendered), nil
}

func isForbiddenSkillRoot(p string) bool {
	clean := filepath.Clean(p)
	canon := canonicalizeDarwinPrefix(clean)
	for _, bad := range []string{"/", "/tmp", "/private/tmp", "/etc", "/private/etc", "/var/tmp", "/private/var/tmp"} {
		if strings.EqualFold(clean, bad) || strings.EqualFold(canon, bad) ||
			isUnderDirCaseInsensitive(clean, bad) || isUnderDirCaseInsensitive(canon, bad) {
			if bad != "/" {
				return true
			}
		}
	}
	return unsafeHomePaths[strings.ToLower(clean)] || unsafeHomePaths[strings.ToLower(canon)]
}

// openValidatedDirFD opens dir component-by-component with O_NOFOLLOW|O_DIRECTORY
// and verifies owner in {0, opUID}, owner != seatUID, mode&0022==0, and zero extended ACLs.
func openValidatedDirFD(dirPath string, opUID, seatUID int) (*os.File, error) {
	return openValidatedDirFDWithIPC(dirPath, opUID, seatUID, "")
}

func openValidatedDirFDWithIPC(dirPath string, opUID, seatUID int, allowedIPCRoot string) (*os.File, error) {
	clean := filepath.Clean(dirPath)
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("invalid tooling directory %q", dirPath), nil)
	}
	if err := checkNoSymlinkAncestors(clean); err != nil {
		return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, err.Error(), err)
	}
	target := canonicalizeDarwinPrefix(clean)
	ipcDev, ipcIno, ipcOK := statDirIdentity(allowedIPCRoot)
	rawParts := strings.Split(strings.TrimPrefix(target, "/"), "/")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p != "" {
			parts = append(parts, p)
		}
	}
	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("open root: %v", err), err)
	}
	curPath := "/"
	for i, part := range parts {
		nextFD, oerr := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if oerr != nil {
			return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("open tooling directory component %q: %v", filepath.Join(curPath, part), oerr), oerr)
		}
		curFD = nextFD
		curPath = filepath.Join(curPath, part)
		var cst syscall.Stat_t
		if err := syscall.Fstat(curFD, &cst); err != nil {
			_ = unix.Close(curFD)
			return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("fstat %s: %v", curPath, err), err)
		}
		cuid := int(effectiveOwnerUID(curPath, cst))
		stickyRoot := cuid == 0 && cst.Mode&syscall.S_ISVTX != 0 && isSystemStickyTempDir(curPath)
		ipcAncestor := ipcOK && i < len(parts)-1 && uint64(cst.Dev) == ipcDev && cst.Ino == ipcIno &&
			cuid == 0 && cst.Mode&syscall.S_ISGID != 0 && cst.Mode&syscall.S_ISVTX != 0 && cst.Mode&0o002 == 0
		if (cuid != 0 && cuid != opUID) || (seatUID > 0 && cuid == seatUID) {
			_ = unix.Close(curFD)
			return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling directory ancestor %s owned by uid %d (must be root or operator uid %d)", curPath, cuid, opUID), nil)
		}
		if cst.Mode&0o022 != 0 && !stickyRoot && !ipcAncestor {
			_ = unix.Close(curFD)
			return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling directory ancestor %s must not be group/world writable (mode %04o)", curPath, cst.Mode&0o7777), nil)
		}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("fstat %s: %v", clean, err), err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		_ = unix.Close(curFD)
		return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("%s is not a directory", clean), nil)
	}
	if st.Mode&0o022 != 0 {
		_ = unix.Close(curFD)
		return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling directory %s must not be group/world writable (mode %04o)", clean, st.Mode&0o7777), nil)
	}
	uid := int(effectiveOwnerUID(clean, st))
	if (uid != 0 && uid != opUID) || (seatUID > 0 && uid == seatUID) {
		_ = unix.Close(curFD)
		return nil, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling directory %s owned by uid %d (must be root or operator uid %d)", clean, uid, opUID), nil)
	}
	if err := verifyNoExtendedACL(curFD, clean); err != nil {
		_ = unix.Close(curFD)
		return nil, err
	}
	return os.NewFile(uintptr(curFD), clean), nil
}

// readValidatedSourceFileFD opens relPath relative to rootFD step-by-step with O_NOFOLLOW,
// validates S_IFREG, Nlink==1, mode&0002==0, owner, and extended ACLs, and returns bounded bytes + sha256.
func readValidatedSourceFileFD(rootFD int, rootPath, relPath string, opUID, seatUID int, maxBytes int64) ([]byte, string, error) {
	relClean := filepath.Clean(relPath)
	if filepath.IsAbs(relClean) || relClean == "." || relClean == ".." || strings.HasPrefix(relClean, "../") {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("invalid relative tooling path %q", relPath), nil)
	}
	parts := strings.Split(relClean, string(os.PathSeparator))
	curFD := rootFD
	closeCur := false
	defer func() {
		if closeCur {
			_ = unix.Close(curFD)
		}
	}()
	curPath := rootPath
	for i := 0; i < len(parts)-1; i++ {
		nextFD, err := unix.Openat(curFD, parts[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if closeCur {
			_ = unix.Close(curFD)
		}
		if err != nil {
			closeCur = false
			return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("open tooling parent %s: %v", filepath.Join(curPath, parts[i]), err), err)
		}
		curFD = nextFD
		closeCur = true
		curPath = filepath.Join(curPath, parts[i])
		var dst syscall.Stat_t
		if err := syscall.Fstat(curFD, &dst); err != nil {
			return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("fstat %s: %v", curPath, err), err)
		}
		if dst.Mode&0o022 != 0 {
			return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling parent %s is group/world writable", curPath), nil)
		}
		duid := int(effectiveOwnerUID(curPath, dst))
		if (duid != 0 && duid != opUID) || (seatUID > 0 && duid == seatUID) {
			return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling parent %s has untrusted owner uid %d", curPath, duid), nil)
		}
		if err := verifyNoExtendedACL(curFD, curPath); err != nil {
			return nil, "", err
		}
	}

	leaf := parts[len(parts)-1]
	fullPath := filepath.Join(curPath, leaf)
	fd, err := unix.Openat(curFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("open tooling source %s: %v", fullPath, err), err)
	}
	f := os.NewFile(uintptr(fd), fullPath)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("fstat %s: %v", fullPath, err), err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling source %s is not a regular file", fullPath), nil)
	}
	if st.Nlink != 1 {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling source %s has hard-link count %d (want 1)", fullPath, st.Nlink), nil)
	}
	if st.Mode&0o002 != 0 {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling source %s is world-writable", fullPath), nil)
	}
	uid := int(effectiveOwnerUID(fullPath, st))
	if (uid != 0 && uid != opUID) || (seatUID > 0 && uid == seatUID) {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling source %s owned by untrusted uid %d", fullPath, uid), nil)
	}
	if err := verifyNoExtendedACL(fd, fullPath); err != nil {
		return nil, "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindRuntime, fmt.Sprintf("read %s: %v", fullPath, err), err)
	}
	if int64(len(data)) > maxBytes {
		return nil, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling source %s exceeds %d byte cap", fullPath, maxBytes), nil)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

// PrepareToolingPlan performs pure read-only preflight validation of skill_roots,
// skills (single-file & directory), agents_md_source, and template rendering.
func PrepareToolingPlan(cfg SeatConfig, opID OperatorIdentity, seatUID int) (ToolingMaterializationPlan, error) {
	if cfg.Tooling == nil || (len(cfg.Tooling.Skills) == 0 && cfg.Tooling.AgentsMDSource == "") {
		return ToolingMaterializationPlan{
			ContentDigest: computeManagedContentDigest(nil),
		}, nil
	}
	t := *cfg.Tooling
	if len(t.SkillRoots) == 0 {
		return ToolingMaterializationPlan{}, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			"tooling.skill_roots must be non-empty when skills or agents_md_source is configured", nil)
	}

	type openedRoot struct {
		path  string
		canon string
		file  *os.File
	}
	var roots []openedRoot
	defer func() {
		for _, r := range roots {
			_ = r.file.Close()
		}
	}()
	for _, root := range t.SkillRoots {
		cleanRoot := filepath.Clean(root)
		if isForbiddenSkillRoot(cleanRoot) {
			return ToolingMaterializationPlan{}, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling.skill_roots entry %q is forbidden", cleanRoot), nil)
		}
		if cfg.Home != "" && pathsOverlapCaseInsensitive(cleanRoot, cfg.Home) {
			return ToolingMaterializationPlan{}, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("tooling.skill_roots entry %q overlaps seat home %q", cleanRoot, cfg.Home), nil)
		}
		f, err := openValidatedDirFD(cleanRoot, opID.UID, seatUID)
		if err != nil {
			return ToolingMaterializationPlan{}, err
		}
		roots = append(roots, openedRoot{path: cleanRoot, canon: canonicalizeDarwinPrefix(cleanRoot), file: f})
	}

	findRoot := func(src string) (openedRoot, string, error) {
		cleanSrc := filepath.Clean(src)
		canonSrc := canonicalizeDarwinPrefix(cleanSrc)
		for _, r := range roots {
			if canonSrc == r.canon {
				return r, ".", nil
			}
			if isUnderDir(canonSrc, r.canon) {
				rel, err := filepath.Rel(r.canon, canonSrc)
				if err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
					return r, rel, nil
				}
			}
		}
		return openedRoot{}, "", newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling source %q is outside approved skill_roots", src), nil)
	}

	var planned []PlannedManagedFile
	seenTarget := map[string]bool{}
	addFile := func(rel string, data []byte, hexDigest string) error {
		rel = filepath.ToSlash(filepath.Clean(rel))
		if seenTarget[rel] {
			return newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage,
				fmt.Sprintf("duplicate managed target path %q", rel), nil)
		}
		seenTarget[rel] = true
		planned = append(planned, PlannedManagedFile{
			RelPath: rel,
			Content: data,
			SHA256:  hexDigest,
			Mode:    0o644,
		})
		return nil
	}

	for _, sk := range t.Skills {
		r, rel, err := findRoot(sk.Source)
		if err != nil {
			return ToolingMaterializationPlan{}, err
		}
		info, lerr := os.Lstat(filepath.Clean(sk.Source))
		if lerr != nil {
			return ToolingMaterializationPlan{}, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("stat skill %q source %s: %v", sk.Name, sk.Source, lerr), lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return ToolingMaterializationPlan{}, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("skill %q source %s must not be a symlink", sk.Name, sk.Source), nil)
		}
		if !info.IsDir() {
			data, hexHash, rerr := readValidatedSourceFileFD(int(r.file.Fd()), r.path, rel, opID.UID, seatUID, maxSkillFileBytes)
			if rerr != nil {
				return ToolingMaterializationPlan{}, rerr
			}
			if sk.SHA256 != "" && hexHash != sk.SHA256 {
				return ToolingMaterializationPlan{}, newSeatError(ErrCodeBinaryDigestMismatch, ErrorKindUsage,
					fmt.Sprintf("skill %q sha256 mismatch: got %s want %s", sk.Name, hexHash, sk.SHA256), nil)
			}
			targetRel := filepath.ToSlash(filepath.Join("skills", sk.Name, filepath.Base(sk.Source)))
			if err := addFile(targetRel, data, hexHash); err != nil {
				return ToolingMaterializationPlan{}, err
			}
			continue
		}

		// Directory skill: walk via openat(O_NOFOLLOW) enforcing count & byte caps.
		dirFD, derr := openValidatedDirFD(sk.Source, opID.UID, seatUID)
		if derr != nil {
			return ToolingMaterializationPlan{}, derr
		}
		var dirFiles []struct {
			rel  string
			data []byte
			hash string
		}
		var totalBytes int64
		var walkDir func(fd int, curPath, prefix string) error
		walkDir = func(fd int, curPath, prefix string) error {
			dupFD, err := unix.Dup(fd)
			if err != nil {
				return err
			}
			dirFile := os.NewFile(uintptr(dupFD), curPath)
			entries, err := dirFile.ReadDir(-1)
			_ = dirFile.Close()
			if err != nil {
				return err
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, ent := range entries {
				name := ent.Name()
				if name == "" || name == "." || name == ".." {
					continue
				}
				childRel := name
				if prefix != "" {
					childRel = prefix + "/" + name
				}
				childPath := filepath.Join(curPath, name)
				if ent.Type()&os.ModeSymlink != 0 {
					return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
						fmt.Sprintf("skill %q refuses symlink %s", sk.Name, childPath), nil)
				}
				if ent.IsDir() {
					subFD, oerr := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
					if oerr != nil {
						return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("open %s: %v", childPath, oerr), oerr)
					}
					var dst syscall.Stat_t
					if serr := syscall.Fstat(subFD, &dst); serr != nil {
						_ = unix.Close(subFD)
						return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("fstat %s: %v", childPath, serr), serr)
					}
					if dst.Mode&0o022 != 0 {
						_ = unix.Close(subFD)
						return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("skill subdir %s is group/world writable", childPath), nil)
					}
					duid := int(effectiveOwnerUID(childPath, dst))
					if (duid != 0 && duid != opID.UID) || (seatUID > 0 && duid == seatUID) {
						_ = unix.Close(subFD)
						return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage, fmt.Sprintf("skill subdir %s owned by untrusted uid %d", childPath, duid), nil)
					}
					if aerr := verifyNoExtendedACL(subFD, childPath); aerr != nil {
						_ = unix.Close(subFD)
						return aerr
					}
					werr := walkDir(subFD, childPath, childRel)
					_ = unix.Close(subFD)
					if werr != nil {
						return werr
					}
					continue
				}
				if len(dirFiles) >= maxSkillFiles {
					return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
						fmt.Sprintf("skill %q exceeds max %d files", sk.Name, maxSkillFiles), nil)
				}
				data, hexHash, rerr := readValidatedSourceFileFD(fd, curPath, name, opID.UID, seatUID, maxSkillFileBytes)
				if rerr != nil {
					return rerr
				}
				totalBytes += int64(len(data))
				if totalBytes > maxSkillTotalBytes {
					return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
						fmt.Sprintf("skill %q exceeds max %d total bytes", sk.Name, maxSkillTotalBytes), nil)
				}
				dirFiles = append(dirFiles, struct {
					rel  string
					data []byte
					hash string
				}{rel: childRel, data: data, hash: hexHash})
			}
			return nil
		}
		werr := walkDir(int(dirFD.Fd()), filepath.Clean(sk.Source), "")
		_ = dirFD.Close()
		if werr != nil {
			return ToolingMaterializationPlan{}, werr
		}
		if len(dirFiles) == 0 {
			return ToolingMaterializationPlan{}, newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
				fmt.Sprintf("skill directory %q (%s) contains no regular files", sk.Name, sk.Source), nil)
		}
		sort.Slice(dirFiles, func(i, j int) bool { return dirFiles[i].rel < dirFiles[j].rel })
		treeHash := computeSkillTreeSHA256(dirFiles)
		if sk.SHA256 != "" && treeHash != sk.SHA256 {
			return ToolingMaterializationPlan{}, newSeatError(ErrCodeBinaryDigestMismatch, ErrorKindUsage,
				fmt.Sprintf("skill directory %q tree sha256 mismatch: got %s want %s", sk.Name, treeHash, sk.SHA256), nil)
		}
		for _, df := range dirFiles {
			targetRel := filepath.ToSlash(filepath.Join("skills", sk.Name, df.rel))
			if err := addFile(targetRel, df.data, df.hash); err != nil {
				return ToolingMaterializationPlan{}, err
			}
		}
	}

	if t.AgentsMDSource != "" {
		r, rel, err := findRoot(t.AgentsMDSource)
		if err != nil {
			return ToolingMaterializationPlan{}, err
		}
		raw, _, err := readValidatedSourceFileFD(int(r.file.Fd()), r.path, rel, opID.UID, seatUID, maxAgentsMDBytes)
		if err != nil {
			return ToolingMaterializationPlan{}, err
		}
		rendered, err := RenderStrictTemplate(raw, t.TemplateVars)
		if err != nil {
			return ToolingMaterializationPlan{}, err
		}
		sum := sha256.Sum256(rendered)
		if err := addFile("AGENTS.md", rendered, hex.EncodeToString(sum[:])); err != nil {
			return ToolingMaterializationPlan{}, err
		}
	}

	sort.Slice(planned, func(i, j int) bool { return planned[i].RelPath < planned[j].RelPath })
	return ToolingMaterializationPlan{
		Files:         planned,
		ContentDigest: computeManagedContentDigest(planned),
	}, nil
}

func computeSkillTreeSHA256(files []struct {
	rel  string
	data []byte
	hash string
}) string {
	h := sha256.New()
	for _, f := range files {
		_, _ = h.Write([]byte(f.rel))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(f.hash))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func computeManagedContentDigest(files []PlannedManagedFile) string {
	m := make(map[string]string, len(files))
	for _, f := range files {
		m[f.RelPath] = f.SHA256
	}
	raw, _ := json.Marshal(m)
	return seatproxy.BytesSHA256(raw)
}

func validateManagedRelPath(rel string) error {
	if rel == "" || strings.Contains(rel, "\\") || strings.ContainsAny(rel, "\x00\r\n") {
		return fmt.Errorf("invalid managed relative path %q", rel)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if clean != rel || !filepath.IsLocal(filepath.FromSlash(clean)) {
		return fmt.Errorf("non-canonical or escaping managed path %q", rel)
	}
	if clean == "AGENTS.md" {
		return nil
	}
	if strings.HasPrefix(clean, "skills/") {
		parts := strings.Split(clean, "/")
		if len(parts) < 3 || !validSkillRe.MatchString(parts[1]) {
			return fmt.Errorf("invalid managed skill path %q", rel)
		}
		for _, p := range parts[2:] {
			if p == "" || p == "." || p == ".." {
				return fmt.Errorf("invalid managed skill path segment in %q", rel)
			}
		}
		return nil
	}
	return fmt.Errorf("managed path %q outside allowed destinations (AGENTS.md or skills/<name>/...)", rel)
}

func validateManagedHashMap(label string, m map[string]string) error {
	for rel, h := range m {
		if err := validateManagedRelPath(rel); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if !validSHA256Re.MatchString(h) {
			return fmt.Errorf("%s: invalid sha256 %q for %s", label, h, rel)
		}
	}
	return nil
}

func openPinnedSeatHomeFD(seatHome string) (int, error) {
	home := filepath.Clean(seatHome)
	if err := checkNoSymlinkAncestors(home); err != nil {
		return -1, err
	}
	fd, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return -1, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("seat home %s must be a real directory (not symlink/file)", home), err)
		}
		return -1, err
	}
	return fd, nil
}

func verifyPinnedInventoryDirStat(dirLabel string, fd int, asRoot bool) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return st, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return st, fmt.Errorf("inventory directory %s must be a real directory (not symlink/file)", dirLabel)
	}
	if st.Mode&0o022 != 0 {
		return st, fmt.Errorf("inventory directory %s has unsafe writable mode %04o", dirLabel, st.Mode&0o7777)
	}
	uid := effectiveOwnerUID(dirLabel, st)
	if ((asRoot && verifyMarkerRequireRoot()) && uid != 0) || (uid != 0 && uid != uint32(os.Geteuid())) {
		return st, fmt.Errorf("inventory directory %s must be root-owned (got uid=%d)", dirLabel, uid)
	}
	return st, nil
}

// openExistingTrustedInventoryDirFD opens an existing inventory subdirectory
// strictly relative to a pinned seatHome descriptor and verifies its custody via
// Fstat before returning the pinned dirfd (-1, false, nil if absent).
func openExistingTrustedInventoryDirFD(homeFD int, homePath, relName string, asRoot bool) (int, syscall.Stat_t, bool, error) {
	dirLabel := filepath.Join(homePath, relName)
	fd, err := unix.Openat(homeFD, relName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return -1, syscall.Stat_t{}, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return -1, syscall.Stat_t{}, false, fmt.Errorf("inventory directory %s must be a real directory (not symlink/file)", dirLabel)
		}
		return -1, syscall.Stat_t{}, false, err
	}
	st, serr := verifyPinnedInventoryDirStat(dirLabel, fd, asRoot)
	if serr != nil {
		_ = unix.Close(fd)
		return -1, syscall.Stat_t{}, false, serr
	}
	return fd, st, true, nil
}

// ensureTrustedInventoryDirFD creates (or opens existing) relName relative to
// homeFD, validates custody via Fstat on the pinned descriptor, and applies
// Fchmod/Fchown strictly to the pinned dirfd while propagating every error (P0-3).
func ensureTrustedInventoryDirFD(homeFD int, homePath, relName string, asRoot bool) (int, error) {
	dirLabel := filepath.Join(homePath, relName)
	if err := unix.Mkdirat(homeFD, relName, 0o755); err != nil && !errors.Is(err, syscall.EEXIST) {
		return -1, fmt.Errorf("creating inventory directory %s: %w", dirLabel, err)
	}
	fd, err := unix.Openat(homeFD, relName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return -1, fmt.Errorf("inventory directory %s must be a real directory (not symlink/file)", dirLabel)
		}
		return -1, err
	}
	if _, serr := verifyPinnedInventoryDirStat(dirLabel, fd, asRoot); serr != nil {
		_ = unix.Close(fd)
		return -1, serr
	}
	if err := unix.Fchmod(fd, 0o755); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("chmod inventory directory %s: %w", dirLabel, err)
	}
	if asRoot && os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, 0); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("chown inventory directory %s: %w", dirLabel, err)
		}
	}
	return fd, nil
}

func readTrustedInventoryJSONAt(dirFD int, dirPath, name string, maxBytes int64, asRoot bool, dst any) (bool, error) {
	if dirFD < 0 {
		return false, nil
	}
	path := filepath.Join(dirPath, name)
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return false, fmt.Errorf("refusing non-regular or hard-linked inventory file %s", path)
	}
	if st.Mode&0o022 != 0 {
		return false, fmt.Errorf("inventory file %s has unsafe writable mode %04o", path, st.Mode&0o7777)
	}
	uid := effectiveOwnerUID(path, st)
	if ((asRoot && verifyMarkerRequireRoot()) && uid != 0) || (uid != 0 && uid != uint32(os.Geteuid())) {
		return false, fmt.Errorf("inventory file %s must be root-owned (got uid=%d)", path, uid)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return false, err
	}
	if int64(len(raw)) > maxBytes {
		return false, fmt.Errorf("inventory file %s exceeds %d bytes", path, maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return false, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("trailing data in inventory file %s", path)
	}
	return true, nil
}

// atomicWriteFileAt writes data into an unpredictable O_CREAT|O_EXCL (0600) temp
// file inside the pinned dirFD, applies Fchown/Fchmod/Fsync on the fd, and commits
// atomically via Renameat+Fsync(dirFD) with zero pathname TOCTOU (P0-3 / P0-4).
func atomicWriteFileAt(dirFD int, name string, data []byte, mode os.FileMode, uid, gid int, chown bool) error {
	var randBytes [12]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return fmt.Errorf("generating temp filename for %s: %w", name, err)
	}
	tmpName := fmt.Sprintf(".%s.tmp-%s", name, hex.EncodeToString(randBytes[:]))
	fd, err := unix.Openat(dirFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmpName)
	closed := false
	cleanup := true
	defer func() {
		if cleanup {
			if !closed {
				_ = f.Close()
			}
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if chown && os.Geteuid() == 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return err
		}
	}
	if err := unix.Fchmod(fd, uint32(mode)); err != nil {
		return err
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, name); err != nil {
		return err
	}
	_ = unix.Fsync(dirFD)
	cleanup = false
	return nil
}

func unlinkAtIgnoreNotExist(dirFD int, name string) error {
	if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// removePinnedEmptyDirAt unlinks relName inside parentFD ONLY if Fstatat confirms
// relName still refers to the exact (Dev, Ino) previously validated in pinnedFD.
func removePinnedEmptyDirAt(parentFD int, relName string, expected syscall.Stat_t) error {
	var cur unix.Stat_t
	if err := unix.Fstatat(parentFD, relName, &cur, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if cur.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(cur.Dev) != uint64(expected.Dev) || uint64(cur.Ino) != uint64(expected.Ino) {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("inventory directory %s was substituted before cleanup", relName), nil)
	}
	if err := unix.Unlinkat(parentFD, relName, unix.AT_REMOVEDIR); err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return nil
}

// readSeatZshenvNoFollow reads <seatHome>/.zshenv strictly via pinned O_NOFOLLOW|O_NONBLOCK
// regular-file descriptor with Nlink==1 and bounded size cap (refusing symlinks, FIFOs,
// hardlinks, and oversized files; P0-4).
func readSeatZshenvNoFollow(homeFD int, homePath string) (string, bool, error) {
	path := filepath.Join(homePath, ".zshenv")
	fd, err := unix.Openat(homeFD, ".zshenv", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return "", false, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("refusing symlink %s", path), err)
		}
		return "", false, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return "", false, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("refusing non-regular or hard-linked %s", path), nil)
	}
	if st.Size > maxSeatZshenvBytes {
		return "", false, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("%s exceeds maximum size (%d bytes)", path, maxSeatZshenvBytes), nil)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSeatZshenvBytes+1))
	if err != nil {
		return "", false, err
	}
	if len(raw) > maxSeatZshenvBytes {
		return "", false, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("%s exceeds maximum size (%d bytes)", path, maxSeatZshenvBytes), nil)
	}
	return string(raw), true, nil
}

// updateSeatZshenvAt performs a descriptor-pinned, symlink-safe read-modify-write
// of <seatHome>/.zshenv using an unpredictable O_CREAT|O_EXCL (0600) temp file
// committed via Renameat (P0-4).
func updateSeatZshenvAt(seatHome string, seatUID, seatGID int, asRoot bool, transform func(existing string, existed bool) (next string, write bool, err error)) (string, bool, error) {
	home := filepath.Clean(seatHome)
	path := filepath.Join(home, ".zshenv")
	homeFD, err := openPinnedSeatHomeFD(home)
	if err != nil {
		return path, false, err
	}
	defer unix.Close(homeFD)
	existing, existed, err := readSeatZshenvNoFollow(homeFD, home)
	if err != nil {
		return path, false, err
	}
	next, write, err := transform(existing, existed)
	if err != nil {
		return path, false, err
	}
	if !write {
		return path, false, nil
	}
	if err := atomicWriteFileAt(homeFD, ".zshenv", []byte(next), 0o644, seatUID, seatGID, asRoot); err != nil {
		return path, false, err
	}
	return path, true, nil
}

func verifyTrustedInventoryDir(dir string, asRoot bool) (bool, error) {
	if err := checkNoSymlinkAncestors(dir); err != nil {
		return false, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false, fmt.Errorf("inventory directory %s must be a real directory (not symlink/file)", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return false, fmt.Errorf("inventory directory %s has unsafe writable mode %04o", dir, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid := effectiveOwnerUID(dir, *st)
		if ((asRoot && verifyMarkerRequireRoot()) && uid != 0) || (uid != 0 && uid != uint32(os.Geteuid())) {
			return false, fmt.Errorf("inventory directory %s must be root-owned (got uid=%d)", dir, uid)
		}
	}
	return true, nil
}

func readTrustedInventoryJSON(path string, maxBytes int64, asRoot bool, dst any) (bool, error) {
	if err := checkNoSymlinkAncestors(path); err != nil {
		return false, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return false, fmt.Errorf("refusing non-regular or hard-linked inventory file %s", path)
	}
	if st.Mode&0o022 != 0 {
		return false, fmt.Errorf("inventory file %s has unsafe writable mode %04o", path, st.Mode&0o7777)
	}
	uid := effectiveOwnerUID(path, st)
	if ((asRoot && verifyMarkerRequireRoot()) && uid != 0) || (uid != 0 && uid != uint32(os.Geteuid())) {
		return false, fmt.Errorf("inventory file %s must be root-owned (got uid=%d)", path, uid)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return false, err
	}
	if int64(len(raw)) > maxBytes {
		return false, fmt.Errorf("inventory file %s exceeds %d bytes", path, maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return false, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("trailing data in inventory file %s", path)
	}
	return true, nil
}

// openConfinedDirNoFollow opens root/relDir strictly via O_DIRECTORY|O_NOFOLLOW
// descriptor traversal so privileged retirement can never escape seatHome.
func openConfinedDirNoFollow(root, relDir string) (int, error) {
	fd, err := unix.Open(filepath.Clean(root), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if relDir == "" || relDir == "." {
		return fd, nil
	}
	for _, seg := range strings.Split(relDir, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("refusing parent traversal segment in %q", relDir)
		}
		next, oerr := unix.Openat(fd, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if oerr != nil {
			return -1, oerr
		}
		fd = next
	}
	return fd, nil
}

func inspectAndRetireConfinedFile(home, rel string, allowedHashes map[string]bool) (removed bool, preserved bool, err error) {
	if err := validateManagedRelPath(rel); err != nil {
		return false, false, err
	}
	parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel)))
	base := filepath.Base(filepath.FromSlash(rel))
	dirFD, err := openConfinedDirNoFollow(home, parentRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return false, false, nil
		}
		return false, false, err
	}
	defer unix.Close(dirFD)

	fileFD, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return false, false, nil
		}
		return false, false, err
	}
	var st syscall.Stat_t
	fErr := syscall.Fstat(fileFD, &st)
	var diskHash string
	if fErr == nil {
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
			_ = unix.Close(fileFD)
			return false, false, fmt.Errorf("retired path %s is not a standalone regular file", rel)
		}
		h := sha256.New()
		f := os.NewFile(uintptr(fileFD), rel)
		_, cErr := io.Copy(h, f)
		_ = f.Close()
		if cErr != nil {
			return false, false, cErr
		}
		diskHash = hex.EncodeToString(h.Sum(nil))
	} else {
		_ = unix.Close(fileFD)
		return false, false, fErr
	}
	if !allowedHashes[diskHash] {
		return false, true, nil
	}
	if uerr := unix.Unlinkat(dirFD, base, 0); uerr != nil && !errors.Is(uerr, os.ErrNotExist) && !errors.Is(uerr, syscall.ENOENT) {
		return false, false, uerr
	}
	// Best-effort confined prune of empty managed parent directories under skills/.
	for cur := parentRel; cur != "" && cur != "." && (cur == "skills" || strings.HasPrefix(cur, "skills/")); {
		anc := filepath.ToSlash(filepath.Dir(filepath.FromSlash(cur)))
		leaf := filepath.Base(filepath.FromSlash(cur))
		ancFD, aerr := openConfinedDirNoFollow(home, anc)
		if aerr != nil {
			break
		}
		rmErr := unix.Unlinkat(ancFD, leaf, unix.AT_REMOVEDIR)
		_ = unix.Close(ancFD)
		if rmErr != nil {
			break
		}
		if anc == "." || anc == cur {
			break
		}
		cur = anc
	}
	return true, false, nil
}

func readJSONFileNoFollow(path string, maxBytes int64, dst any) (bool, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return false, fmt.Errorf("refusing non-regular or hard-linked file %s", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return false, err
	}
	if int64(len(raw)) > maxBytes {
		return false, fmt.Errorf("file %s exceeds %d bytes", path, maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return false, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("trailing data in JSON file %s", path)
	}
	return true, nil
}

// openOrCreateSeatSubdirAt traverses/creates relDir strictly inside pinned rootFD
// using Mkdirat + Openat(O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK) and applies Fchmod/Fchown
// strictly on each newly created or pinned directory descriptor (zero pathname TOCTOU).
func openOrCreateSeatSubdirAt(rootFD int, relDir string, mode os.FileMode, uid, gid int, chown bool) (int, error) {
	curFD, err := unix.Dup(rootFD)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(curFD)
	clean := filepath.ToSlash(filepath.Clean(relDir))
	if clean == "." || clean == "" {
		return curFD, nil
	}
	if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		_ = unix.Close(curFD)
		return -1, newSeatError(ErrCodeUnmanagedDestConflict, ErrorKindUsage,
			fmt.Sprintf("invalid relative seat directory %q", relDir), nil)
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			_ = unix.Close(curFD)
			return -1, newSeatError(ErrCodeUnmanagedDestConflict, ErrorKindUsage,
				fmt.Sprintf("invalid relative seat directory %q", relDir), nil)
		}
		created := false
		if merr := unix.Mkdirat(curFD, part, uint32(mode)); merr == nil {
			created = true
		} else if !errors.Is(merr, syscall.EEXIST) {
			_ = unix.Close(curFD)
			return -1, merr
		}
		nextFD, oerr := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if oerr != nil {
			if errors.Is(oerr, syscall.ELOOP) || errors.Is(oerr, syscall.ENOTDIR) {
				return -1, newSeatError(ErrCodeUnmanagedDestConflict, ErrorKindUsage,
					fmt.Sprintf("managed path component %q is not a real directory", part), oerr)
			}
			return -1, oerr
		}
		curFD = nextFD
		if created || mode != 0 {
			if err := unix.Fchmod(curFD, uint32(mode)); err != nil {
				_ = unix.Close(curFD)
				return -1, err
			}
			if chown && os.Geteuid() == 0 {
				if err := unix.Fchown(curFD, uid, gid); err != nil {
					_ = unix.Close(curFD)
					return -1, err
				}
			}
		}
	}
	return curFD, nil
}

// openExistingSubdirAt opens relDir strictly inside pinned rootFD using
// O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK without creating any directories.
func openExistingSubdirAt(rootFD int, relDir string) (int, error) {
	curFD, err := unix.Dup(rootFD)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(curFD)
	clean := filepath.ToSlash(filepath.Clean(relDir))
	if clean == "." || clean == "" {
		return curFD, nil
	}
	if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		_ = unix.Close(curFD)
		return -1, fmt.Errorf("invalid relative path %q", relDir)
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." {
			continue
		}
		nextFD, oerr := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if oerr != nil {
			return -1, oerr
		}
		curFD = nextFD
	}
	return curFD, nil
}

func sha256RegularAt(dirFD int, leaf string) (string, bool, error) {
	fd, err := unix.Openat(dirFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return "", false, nil
		}
		return "", false, err
	}
	f := os.NewFile(uintptr(fd), leaf)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", true, fmt.Errorf("path %s is not a regular file", leaf)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", true, err
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

// convergeExistingRegularAt opens leaf once under dirFD (O_NOFOLLOW|O_NONBLOCK),
// verifies standalone regular-file + trusted ownership + content digest on that
// single descriptor, and applies Fchmod/Fchown strictly to that same fd.
// Returns (true, nil) when converged in place, (false, nil) when absent or needing
// atomic replacement (digest mismatch, hardlink, or unexpected owner).
func convergeExistingRegularAt(dirFD int, leaf, wantSHA256 string, mode os.FileMode, uid, gid int, chown bool) (bool, error) {
	fd, err := unix.Openat(dirFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, err
	}
	f := os.NewFile(uintptr(fd), leaf)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return false, fmt.Errorf("path %s is not a regular file", leaf)
	}
	// Detach hardlinks or unexpected third-party owners via atomic replacement
	// instead of mutating metadata on an untrusted inode.
	if st.Nlink != 1 {
		return false, nil
	}
	if chown && os.Geteuid() == 0 && st.Uid != 0 && int(st.Uid) != uid {
		return false, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA256 {
		return false, nil
	}
	if err := unix.Fchmod(fd, uint32(mode)); err != nil {
		return false, err
	}
	if chown && os.Geteuid() == 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return false, err
		}
	}
	return true, nil
}

func unlinkConfinedAt(rootFD int, relPath string) error {
	clean := filepath.ToSlash(filepath.Clean(relPath))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("invalid relative path %q", relPath)
	}
	parts := strings.Split(clean, "/")
	leaf := parts[len(parts)-1]
	dirParts := parts[:len(parts)-1]

	type fdStep struct {
		fd   int
		name string
	}
	curFD, err := unix.Dup(rootFD)
	if err != nil {
		return err
	}
	unix.CloseOnExec(curFD)
	stack := []fdStep{{fd: curFD}}
	defer func() {
		for _, s := range stack {
			_ = unix.Close(s.fd)
		}
	}()
	for _, part := range dirParts {
		nextFD, oerr := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, os.ErrNotExist) || errors.Is(oerr, syscall.ENOENT) {
				return nil
			}
			return oerr
		}
		curFD = nextFD
		stack = append(stack, fdStep{fd: curFD, name: part})
	}
	if err := unix.Unlinkat(curFD, leaf, 0); err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Prune empty intermediate dirs strictly inside rootFD via Unlinkat(AT_REMOVEDIR).
	for i := len(stack) - 1; i >= 1; i-- {
		parentFD := stack[i-1].fd
		if err := unix.Unlinkat(parentFD, stack[i].name, unix.AT_REMOVEDIR); err != nil {
			break
		}
	}
	return nil
}

func sha256RegularNoFollow(path string) (string, bool, error) {
	if err := checkNoSymlinkAncestors(path); err != nil {
		return "", false, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", true, fmt.Errorf("path %s is not a regular file", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", true, err
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

func atomicWriteSeatFile(path string, data []byte, mode os.FileMode, uid, gid int, chown bool) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := checkNoSymlinkAncestors(dir); err != nil {
		return err
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	return atomicWriteFileAt(dirFD, filepath.Base(clean), data, mode, uid, gid, chown)
}

func ensureSeatSubdir(seatHome, relDir string, mode os.FileMode, uid, gid int, asRoot bool) error {
	homeFD, err := openPinnedSeatHomeFD(filepath.Clean(seatHome))
	if err != nil {
		return err
	}
	defer unix.Close(homeFD)
	subFD, err := openOrCreateSeatSubdirAt(homeFD, relDir, mode, uid, gid, asRoot)
	if err != nil {
		return err
	}
	return unix.Close(subFD)
}

// ApplyToolingPlan materializes managed skills and AGENTS.md into seatHome with
// unmanaged-destination refusal, local-edit preservation, and .inventory.pending crash recovery.
// All inventory directory validation, creation, Fchmod/Fchown, publication, and cleanup
// stay pinned to verified O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK descriptors (P0-3).
func ApplyToolingPlan(seatHome string, seatUID, seatGID int, plan ToolingMaterializationPlan, asRoot bool) (ToolingApplyResult, error) {
	home := filepath.Clean(seatHome)
	invDir := filepath.Join(home, managedInventoryRelDir)
	invPath := filepath.Join(invDir, managedInventoryFile)
	pendingPath := filepath.Join(invDir, managedInventoryPendingFile)
	legacyInvDir := filepath.Join(home, legacyManagedInventoryRelDir)
	legacyInvPath := filepath.Join(legacyInvDir, managedInventoryFile)
	legacyPendingPath := filepath.Join(legacyInvDir, managedInventoryPendingFile)

	homeFD, err := openPinnedSeatHomeFD(home)
	if err != nil {
		return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("opening seat home %s: %v", home, err), err)
	}
	defer unix.Close(homeFD)

	// Open & verify existing current and legacy inventory dirs via pinned descriptors.
	invFD, _, _, err := openExistingTrustedInventoryDirFD(homeFD, home, managedInventoryRelDir, asRoot)
	if err != nil {
		return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("verifying managed inventory dir %s: %v", invDir, err), err)
	}
	defer func() {
		if invFD >= 0 {
			_ = unix.Close(invFD)
		}
	}()
	legacyInvFD, legacyDirStat, legacyDirExists, err := openExistingTrustedInventoryDirFD(homeFD, home, legacyManagedInventoryRelDir, asRoot)
	if err != nil {
		return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("verifying legacy managed inventory dir %s: %v", legacyInvDir, err), err)
	}
	defer func() {
		if legacyInvFD >= 0 {
			_ = unix.Close(legacyInvFD)
		}
	}()

	var currentInv ManagedInventory
	invExists, err := readTrustedInventoryJSONAt(invFD, invDir, managedInventoryFile, 1<<20, asRoot, &currentInv)
	if err != nil {
		return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("reading managed inventory %s: %v", invPath, err), err)
	}
	if invExists {
		if currentInv.SchemaVersion != managedInventorySchema {
			return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("invalid managed inventory schema %q in %s", currentInv.SchemaVersion, invPath), nil)
		}
		if err := validateManagedHashMap(invPath, currentInv.Files); err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime, err.Error(), err)
		}
	}
	if !invExists || currentInv.Files == nil {
		currentInv.Files = map[string]string{}
	}

	var pendingInv PendingInventory
	pendingExists, err := readTrustedInventoryJSONAt(invFD, invDir, managedInventoryPendingFile, 1<<20, asRoot, &pendingInv)
	if err != nil {
		return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("reading pending inventory %s: %v", pendingPath, err), err)
	}
	if pendingExists {
		if pendingInv.SchemaVersion != managedPendingSchema {
			return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("invalid pending inventory schema %q in %s", pendingInv.SchemaVersion, pendingPath), nil)
		}
		if err := validateManagedHashMap(pendingPath+" previous_hashes", pendingInv.PreviousHashes); err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime, err.Error(), err)
		}
		if err := validateManagedHashMap(pendingPath+" intended_hashes", pendingInv.IntendedHashes); err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime, err.Error(), err)
		}
	}

	// P1-13: Import legacy .haligward-managed ONLY when committed .curator-managed state
	// does NOT exist yet! Once current inventory is committed, it is strictly authoritative
	// so leftover legacy inventory files can NEVER weaken local-edit protection.
	var legacyInv ManagedInventory
	var legacyPendingInv PendingInventory
	legacyInvExists := false
	legacyPendingExists := false
	if legacyDirExists {
		legacyInvExists, err = readTrustedInventoryJSONAt(legacyInvFD, legacyInvDir, managedInventoryFile, 1<<20, asRoot, &legacyInv)
		if err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("reading legacy managed inventory %s: %v", legacyInvPath, err), err)
		}
		if legacyInvExists {
			if legacyInv.SchemaVersion != managedInventorySchema {
				return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
					fmt.Sprintf("invalid legacy managed inventory schema %q in %s", legacyInv.SchemaVersion, legacyInvPath), nil)
			}
			if err := validateManagedHashMap(legacyInvPath, legacyInv.Files); err != nil {
				return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime, err.Error(), err)
			}
		}
		legacyPendingExists, err = readTrustedInventoryJSONAt(legacyInvFD, legacyInvDir, managedInventoryPendingFile, 1<<20, asRoot, &legacyPendingInv)
		if err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("reading legacy pending inventory %s: %v", legacyPendingPath, err), err)
		}
		if legacyPendingExists {
			if legacyPendingInv.SchemaVersion != managedPendingSchema {
				return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
					fmt.Sprintf("invalid legacy pending inventory schema %q in %s", legacyPendingInv.SchemaVersion, legacyPendingPath), nil)
			}
			if err := validateManagedHashMap(legacyPendingPath+" previous_hashes", legacyPendingInv.PreviousHashes); err != nil {
				return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime, err.Error(), err)
			}
			if err := validateManagedHashMap(legacyPendingPath+" intended_hashes", legacyPendingInv.IntendedHashes); err != nil {
				return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime, err.Error(), err)
			}
		}
	}

	// Build allowed baseline hashes per relpath.
	// Current .curator-managed state is strictly authoritative whenever present; legacy
	// hashes are imported ONLY prior to initial migration (!invExists && !pendingExists).
	allowed := map[string]map[string]bool{}
	addAllowed := func(rel, h string) {
		if rel == "" || h == "" {
			return
		}
		if allowed[rel] == nil {
			allowed[rel] = map[string]bool{}
		}
		allowed[rel][h] = true
	}
	if invExists || pendingExists {
		for k, v := range currentInv.Files {
			addAllowed(k, v)
		}
		if pendingExists {
			for k, v := range pendingInv.PreviousHashes {
				addAllowed(k, v)
			}
			for k, v := range pendingInv.IntendedHashes {
				addAllowed(k, v)
			}
		}
	} else {
		if legacyInvExists {
			for k, v := range legacyInv.Files {
				addAllowed(k, v)
			}
		}
		if legacyPendingExists {
			for k, v := range legacyPendingInv.PreviousHashes {
				addAllowed(k, v)
			}
			for k, v := range legacyPendingInv.IntendedHashes {
				addAllowed(k, v)
			}
		}
	}

	intendedMap := make(map[string]string, len(plan.Files))
	for _, f := range plan.Files {
		if err := validateManagedRelPath(f.RelPath); err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeUnmanagedDestConflict, ErrorKindUsage, err.Error(), err)
		}
		intendedMap[f.RelPath] = f.SHA256
	}

	// If nothing is planned and no prior managed state exists (current or legacy), skip creating .curator-managed.
	if len(plan.Files) == 0 && !invExists && !pendingExists && !legacyInvExists && !legacyPendingExists {
		return ToolingApplyResult{}, nil
	}

	// Phase 1: Pure pre-check of every planned target before mutating any file.
	for _, f := range plan.Files {
		full := filepath.Join(home, filepath.FromSlash(f.RelPath))
		if err := checkNoSymlinkAncestors(full); err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeUnmanagedDestConflict, ErrorKindUsage, err.Error(), err)
		}
		diskHash, exists, err := sha256RegularNoFollow(full)
		if err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeUnmanagedDestConflict, ErrorKindUsage, err.Error(), err)
		}
		if exists {
			baseSet := allowed[f.RelPath]
			if len(baseSet) == 0 {
				return ToolingApplyResult{}, newSeatError(ErrCodeUnmanagedDestConflict, ErrorKindUsage,
					fmt.Sprintf("refusing to overwrite unmanaged existing file %s", full), nil)
			}
			if !baseSet[diskHash] && diskHash != f.SHA256 {
				return ToolingApplyResult{}, newSeatError(ErrCodeManagedFileModified, ErrorKindUsage,
					fmt.Sprintf("managed file %s was modified locally (disk=%s)", full, diskHash), nil)
			}
		}
	}

	// Identify retired managed files.
	retiredSet := map[string]bool{}
	for k := range allowed {
		if _, stillPlanned := intendedMap[k]; !stillPlanned {
			retiredSet[k] = true
		}
	}
	var retired []string
	for k := range retiredSet {
		retired = append(retired, k)
	}
	sort.Strings(retired)

	// Ensure .curator-managed directory exists via pinned dirfd (root-owned 0755; zero TOCTOU, P0-3).
	if invFD < 0 {
		invFD, err = ensureTrustedInventoryDirFD(homeFD, home, managedInventoryRelDir, asRoot)
		if err != nil {
			return ToolingApplyResult{}, newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime, err.Error(), err)
		}
	} else {
		if err := unix.Fchmod(invFD, 0o755); err != nil {
			return ToolingApplyResult{}, fmt.Errorf("chmod inventory directory %s: %w", invDir, err)
		}
		if asRoot && os.Geteuid() == 0 {
			if err := unix.Fchown(invFD, 0, 0); err != nil {
				return ToolingApplyResult{}, fmt.Errorf("chown inventory directory %s: %w", invDir, err)
			}
		}
	}

	// Phase 2: Compute verified current on-disk baseline before renewing .inventory.pending
	// so repeated interrupted runs with changing desired content never lose track of bytes
	// currently on disk. Abort renewal immediately on ANY indeterminate inspection error so
	// existing pending-only hashes are never discarded (P1-08 / R1:26).
	verifiedPrevious := make(map[string]string, len(allowed))
	for rel, hashes := range allowed {
		full := filepath.Join(home, filepath.FromSlash(rel))
		diskHash, exists, serr := sha256RegularNoFollow(full)
		if serr != nil {
			return ToolingApplyResult{}, fmt.Errorf("inspecting managed file %s before journal renewal (preserving existing pending journal): %w", rel, serr)
		}
		if exists && hashes[diskHash] {
			verifiedPrevious[rel] = diskHash
		} else if !exists {
			// Retain committed OR pending-only hash when absent so recovery/retirement stays complete.
			if h, ok := currentInv.Files[rel]; ok {
				verifiedPrevious[rel] = h
			} else {
				var sortedHashes []string
				for h := range hashes {
					sortedHashes = append(sortedHashes, h)
				}
				sort.Strings(sortedHashes)
				if len(sortedHashes) > 0 {
					verifiedPrevious[rel] = sortedHashes[0]
				}
			}
		}
	}
	pending := PendingInventory{
		SchemaVersion:  managedPendingSchema,
		PreviousHashes: verifiedPrevious,
		IntendedHashes: intendedMap,
	}
	pendingRaw, err := json.MarshalIndent(pending, "", "  ")
	if err != nil {
		return ToolingApplyResult{}, err
	}
	pendingRaw = append(pendingRaw, '\n')
	if err := atomicWriteFileAt(invFD, managedInventoryPendingFile, pendingRaw, 0o644, 0, 0, asRoot); err != nil {
		return ToolingApplyResult{}, err
	}

	// Phase 3: Materialize all planned files strictly via pinned dirfds under homeFD.
	var res ToolingApplyResult
	for _, f := range plan.Files {
		parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(f.RelPath)))
		leaf := filepath.Base(filepath.FromSlash(f.RelPath))
		parentFD, derr := openOrCreateSeatSubdirAt(homeFD, parentRel, 0o755, seatUID, seatGID, asRoot)
		if derr != nil {
			return res, derr
		}
		converged, cerr := convergeExistingRegularAt(parentFD, leaf, f.SHA256, f.Mode, seatUID, seatGID, asRoot)
		if cerr != nil {
			_ = unix.Close(parentFD)
			return res, cerr
		}
		if converged {
			_ = unix.Close(parentFD)
			continue
		}
		werr := atomicWriteFileAt(parentFD, leaf, f.Content, f.Mode, seatUID, seatGID, asRoot)
		_ = unix.Close(parentFD)
		if werr != nil {
			return res, werr
		}
		res.Written = append(res.Written, f.RelPath)
	}

	// Phase 4: Retire removed managed files strictly through confined O_NOFOLLOW
	// directory descriptors (preserve locally modified ones with warning; fail closed
	// on inspection/unlink errors so .inventory.pending retains recovery state, P0 / P1-08).
	for _, rel := range retired {
		removed, preserved, rerr := inspectAndRetireConfinedFile(home, rel, allowed[rel])
		if rerr != nil {
			return res, fmt.Errorf("retiring managed file %s (preserving pending recovery state): %w", rel, rerr)
		}
		if preserved {
			res.Warnings = append(res.Warnings, fmt.Sprintf("preserved locally modified retired file %s", rel))
		}
		if removed {
			res.Removed = append(res.Removed, rel)
		}
	}

	// Phase 5: Commit inventory.json atomically and remove .inventory.pending + legacy inventory.
	finalInv := ManagedInventory{
		SchemaVersion: managedInventorySchema,
		Files:         intendedMap,
	}
	invRaw, err := json.MarshalIndent(finalInv, "", "  ")
	if err != nil {
		return res, err
	}
	invRaw = append(invRaw, '\n')
	if err := atomicWriteFileAt(invFD, managedInventoryFile, invRaw, 0o644, 0, 0, asRoot); err != nil {
		return res, err
	}
	if err := unlinkAtIgnoreNotExist(invFD, managedInventoryPendingFile); err != nil {
		return res, fmt.Errorf("removing pending inventory %s: %w", pendingPath, err)
	}
	if legacyInvFD >= 0 && (legacyInvExists || legacyPendingExists) {
		if err := unlinkAtIgnoreNotExist(legacyInvFD, managedInventoryFile); err != nil {
			return res, fmt.Errorf("removing legacy inventory %s: %w", legacyInvPath, err)
		}
		if err := unlinkAtIgnoreNotExist(legacyInvFD, managedInventoryPendingFile); err != nil {
			return res, fmt.Errorf("removing legacy pending inventory %s: %w", legacyPendingPath, err)
		}
		if err := removePinnedEmptyDirAt(homeFD, legacyManagedInventoryRelDir, legacyDirStat); err != nil && !errors.Is(err, syscall.ENOTEMPTY) {
			return res, fmt.Errorf("removing legacy inventory directory %s: %w", legacyInvDir, err)
		}
	}
	return res, nil
}

// VerifyManagedInventory performs a read-only on-disk verification of every file
// recorded in plan against inventory.json and actual file SHA-256 digests (R1:29),
// using pinned O_NOFOLLOW descriptors and trusted inventory custody checks.
func VerifyManagedInventory(seatHome string, plan ToolingMaterializationPlan) error {
	home := filepath.Clean(seatHome)
	invDir := filepath.Join(home, managedInventoryRelDir)
	invPath := filepath.Join(invDir, managedInventoryFile)
	pendingPath := filepath.Join(invDir, managedInventoryPendingFile)
	asRoot := os.Geteuid() == 0

	homeFD, err := openPinnedSeatHomeFD(home)
	if err != nil {
		return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("opening seat home %s: %v", home, err), err)
	}
	defer unix.Close(homeFD)

	invFD, _, invDirExists, err := openExistingTrustedInventoryDirFD(homeFD, home, managedInventoryRelDir, asRoot)
	if err != nil {
		return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("verifying managed inventory directory %s: %v", invDir, err), err)
	}
	if invDirExists {
		defer unix.Close(invFD)
	}

	var inv ManagedInventory
	var invExists bool
	if invDirExists {
		var pst unix.Stat_t
		if perr := unix.Fstatat(invFD, managedInventoryPendingFile, &pst, unix.AT_SYMLINK_NOFOLLOW); perr == nil {
			return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("interrupted managed inventory pending file present at %s", pendingPath), nil)
		}
		invExists, err = readTrustedInventoryJSONAt(invFD, invPath, managedInventoryFile, 1<<20, asRoot, &inv)
		if err != nil {
			return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("reading managed inventory %s: %v", invPath, err), err)
		}
	}
	if len(plan.Files) == 0 {
		if !invExists || len(inv.Files) == 0 {
			return nil
		}
		return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("managed inventory %s still tracks %d retired files", invPath, len(inv.Files)), nil)
	}
	if !invExists {
		return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("managed inventory missing at %s", invPath), nil)
	}
	if len(inv.Files) != len(plan.Files) {
		return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
			fmt.Sprintf("managed inventory file count mismatch: disk=%d plan=%d", len(inv.Files), len(plan.Files)), nil)
	}
	for _, f := range plan.Files {
		if inv.Files[f.RelPath] != f.SHA256 {
			return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("managed inventory hash mismatch for %s", f.RelPath), nil)
		}
		parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(f.RelPath)))
		leaf := filepath.Base(filepath.FromSlash(f.RelPath))
		parentFD, derr := openExistingSubdirAt(homeFD, parentRel)
		if derr != nil {
			return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("managed file %s missing or modified on disk", f.RelPath), derr)
		}
		diskHash, exists, serr := sha256RegularAt(parentFD, leaf)
		_ = unix.Close(parentFD)
		if serr != nil || !exists || diskHash != f.SHA256 {
			return newSeatError(ErrCodeManagedFileModified, ErrorKindRuntime,
				fmt.Sprintf("managed file %s missing or modified on disk", f.RelPath), serr)
		}
	}
	return nil
}

// validateRelArtifactPath validates the shared POSIX relative path contract
// emitted by seatproxy.Broker.PublishSeatArtifacts (e.g. "ca-bundle.pem" or
// "codex/auth.json"), rejecting absolute paths, traversal, backslashes, or deep trees.
func validateRelArtifactPath(name string) (string, error) {
	if name == "" || strings.Contains(name, "\\") || strings.ContainsAny(name, "\x00\r\n") {
		return "", newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("invalid proxy artifact path %q", name), nil)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
	if clean != name || clean == "." || clean == ".." || !filepath.IsLocal(filepath.FromSlash(clean)) {
		return "", newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("non-canonical proxy artifact path %q", name), nil)
	}
	parts := strings.Split(clean, "/")
	if len(parts) > 4 {
		return "", newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy artifact path %q exceeds max depth 4", name), nil)
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("invalid proxy artifact path segment in %q", name), nil)
		}
	}
	return clean, nil
}

func collectRelFilesNoFollow(root string) ([]string, error) {
	var files []string
	var walk func(cur, prefix string) error
	walk = func(cur, prefix string) error {
		entries, err := os.ReadDir(cur)
		if err != nil {
			return err
		}
		for _, ent := range entries {
			name := ent.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			rel := name
			if prefix != "" {
				rel = prefix + "/" + name
			}
			full := filepath.Join(cur, name)
			info, lerr := os.Lstat(full)
			if lerr != nil {
				return lerr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("unexpected symlink %s in seat proxy artifacts", full)
			}
			if info.IsDir() {
				if err := walk(full, rel); err != nil {
					return err
				}
				continue
			}
			files = append(files, rel)
		}
		return nil
	}
	if err := walk(root, ""); err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// SyncSeatProxyArtifacts validates and copies public proxy artifacts (ca-bundle.pem +
// nested dummy macros such as codex/auth.json) from operator-owned sourceEnvDir into
// <seatHome>/.curator-proxy/, verifying every file against expectedArtifacts and
// retiring stale files (and empty subdirs) when mounts disappear (P0-1, R1:22).
func SyncSeatProxyArtifacts(seatHome, sourceEnvDir string, opUID, seatUID, seatGID int, expectedArtifacts map[string]string, caBundleSHA256 string, asRoot bool) error {
	return SyncSeatProxyArtifactsWithRunDir(seatHome, sourceEnvDir, "", opUID, seatUID, seatGID, expectedArtifacts, caBundleSHA256, asRoot)
}

// SyncSeatProxyArtifactsWithRunDir performs SyncSeatProxyArtifacts while permitting
// the exact configured root-owned sticky+setgid (3770) shared IPC run root ancestor.
func SyncSeatProxyArtifactsWithRunDir(seatHome, sourceEnvDir, allowedRunDir string, opUID, seatUID, seatGID int, expectedArtifacts map[string]string, caBundleSHA256 string, asRoot bool) error {
	if len(expectedArtifacts) > maxProxyArtifactFiles {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy artifacts count %d exceeds cap %d", len(expectedArtifacts), maxProxyArtifactFiles), nil)
	}
	srcDirFD, err := openValidatedDirFDWithIPC(sourceEnvDir, opUID, seatUID, allowedRunDir)
	if err != nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy env dir %s failed custody validation: %v", sourceEnvDir, err), err)
	}
	defer srcDirFD.Close()

	if caBundleSHA256 != "" {
		wantCA, ok := expectedArtifacts["ca-bundle.pem"]
		if !ok || wantCA != caBundleSHA256 {
			return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				"proxy receipt ca_bundle_sha256 disagrees with artifacts[\"ca-bundle.pem\"]", nil)
		}
	}

	destDir := filepath.Join(filepath.Clean(seatHome), seatProxyArtifactsRelDir)
	if err := ensureSeatSubdir(seatHome, seatProxyArtifactsRelDir, 0o755, seatUID, seatGID, asRoot); err != nil {
		return err
	}

	names := make([]string, 0, len(expectedArtifacts))
	for name := range expectedArtifacts {
		cleanRel, verr := validateRelArtifactPath(name)
		if verr != nil {
			return verr
		}
		names = append(names, cleanRel)
	}
	sort.Strings(names)

	// Step 1 (R3-01 / NEW-01): Read committed proxy-artifacts.json + any prior interrupted
	// .proxy-artifacts.pending and journal the pending set BEFORE copying any new artifacts
	// so an interrupted copy can never leave untracked stale files, while unrelated harness
	// files (e.g. CODEX_HOME/config.toml, sessions/) are always preserved!
	home := filepath.Clean(seatHome)
	homeFD, err := openPinnedSeatHomeFD(home)
	if err != nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("opening seat home %s: %v", home, err), err)
	}
	defer unix.Close(homeFD)
	invDir := filepath.Join(home, managedInventoryRelDir)
	invFD, err := ensureTrustedInventoryDirFD(homeFD, home, managedInventoryRelDir, asRoot)
	if err != nil {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime, err.Error(), err)
	}
	defer unix.Close(invFD)
	artInvPath := filepath.Join(invDir, managedProxyArtifactsFile)
	artPendPath := filepath.Join(invDir, managedProxyPendingFile)

	var prevArtInv ManagedInventory
	prevExists, perr := readTrustedInventoryJSONAt(invFD, invDir, managedProxyArtifactsFile, 1<<20, asRoot, &prevArtInv)
	if perr != nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("reading managed proxy artifacts inventory %s: %v", artInvPath, perr), perr)
	}
	if prevExists && prevArtInv.SchemaVersion != managedProxyArtifactsSchema {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("unsupported proxy artifacts inventory schema %q in %s", prevArtInv.SchemaVersion, artInvPath), nil)
	}
	var prevArtPend PendingInventory
	prevPendExists, pperr := readTrustedInventoryJSONAt(invFD, invDir, managedProxyPendingFile, 1<<20, asRoot, &prevArtPend)
	if pperr != nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("reading pending proxy artifacts journal %s: %v", artPendPath, pperr), pperr)
	}
	if prevPendExists && prevArtPend.SchemaVersion != managedPendingSchema {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("unsupported pending proxy artifacts journal schema %q in %s", prevArtPend.SchemaVersion, artPendPath), nil)
	}

	// Separate confirmed previously managed artifacts (committed inventory + prior
	// pending PreviousHashes) from pending-only IntendedHashes (files that may never
	// have been written before a crash; R4-01).
	committedPrev := make(map[string]string, len(prevArtInv.Files)+len(prevArtPend.PreviousHashes))
	for rel, h := range prevArtInv.Files {
		committedPrev[rel] = h
	}
	for rel, h := range prevArtPend.PreviousHashes {
		committedPrev[rel] = h
	}
	pendingOnlyPrev := make(map[string]string, len(prevArtPend.IntendedHashes))
	for rel, h := range prevArtPend.IntendedHashes {
		if _, wasCommitted := committedPrev[rel]; !wasCommitted {
			pendingOnlyPrev[rel] = h
		}
	}
	// Preserve confirmed managed files in PreviousHashes of the renewed journal;
	// only promote pending-only files whose exact on-disk digest matches the
	// interrupted intended hash (never adopting unmatched pre-existing files; R4-01).
	journalPrev := make(map[string]string, len(committedPrev)+len(pendingOnlyPrev))
	for rel, h := range committedPrev {
		journalPrev[rel] = h
	}
	for rel, wantHash := range pendingOnlyPrev {
		cleanRel, verr := validateRelArtifactPath(rel)
		if verr != nil {
			return verr
		}
		diskHex, exists, serr := sha256RegularNoFollow(filepath.Join(destDir, filepath.FromSlash(cleanRel)))
		if serr != nil {
			return fmt.Errorf("inspecting pending proxy artifact %s before journal renewal (preserving existing pending journal): %w", rel, serr)
		}
		if exists && "sha256:"+diskHex == wantHash {
			journalPrev[rel] = wantHash
		}
	}
	artPending := PendingInventory{
		SchemaVersion:  managedPendingSchema,
		PreviousHashes: journalPrev,
		IntendedHashes: expectedArtifacts,
	}
	pendRaw, pmerr := json.MarshalIndent(artPending, "", "  ")
	if pmerr != nil {
		return pmerr
	}
	pendRaw = append(pendRaw, '\n')
	if err := atomicWriteFileAt(invFD, managedProxyPendingFile, pendRaw, 0o644, 0, 0, asRoot); err != nil {
		return err
	}

	// Step 2: Copy validated proxy artifacts into <seatHome>/.curator-proxy/ strictly via pinned dirfds.
	destRootFD, derr := openOrCreateSeatSubdirAt(homeFD, seatProxyArtifactsRelDir, 0o755, seatUID, seatGID, asRoot)
	if derr != nil {
		return derr
	}
	defer unix.Close(destRootFD)

	for _, rel := range names {
		wantDigest := expectedArtifacts[rel]
		data, hexHash, rerr := readValidatedSourceFileFD(int(srcDirFD.Fd()), sourceEnvDir, filepath.FromSlash(rel), opUID, seatUID, maxProxyArtifactFileBytes)
		if rerr != nil {
			return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("reading proxy artifact %s: %v", rel, rerr), rerr)
		}
		gotDigest := "sha256:" + hexHash
		if gotDigest != wantDigest {
			return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("proxy artifact %s digest mismatch: got %s want %s", rel, gotDigest, wantDigest), nil)
		}
		parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel)))
		leaf := filepath.Base(filepath.FromSlash(rel))
		parentFD, perr := openOrCreateSeatSubdirAt(destRootFD, parentRel, 0o755, seatUID, seatGID, asRoot)
		if perr != nil {
			return perr
		}
		werr := atomicWriteFileAt(parentFD, leaf, data, 0o644, seatUID, seatGID, asRoot)
		_ = unix.Close(parentFD)
		if werr != nil {
			return werr
		}
	}

	// Step 3: Retire ONLY verified managed proxy artifacts absent from expectedArtifacts
	// strictly via confined O_NOFOLLOW descriptors under destRootFD.
	prevKeys := make([]string, 0, len(journalPrev))
	for rel := range journalPrev {
		prevKeys = append(prevKeys, rel)
	}
	sort.Strings(prevKeys)
	for _, rel := range prevKeys {
		if _, keep := expectedArtifacts[rel]; keep {
			continue
		}
		cleanRel, verr := validateRelArtifactPath(rel)
		if verr != nil {
			return verr
		}
		if rerr := unlinkConfinedAt(destRootFD, cleanRel); rerr != nil {
			return rerr
		}
	}

	// Step 4: Atomically commit proxy-artifacts.json and clear .proxy-artifacts.pending.
	newArtInv := ManagedInventory{
		SchemaVersion: managedProxyArtifactsSchema,
		Files:         make(map[string]string, len(expectedArtifacts)),
	}
	for _, rel := range names {
		newArtInv.Files[rel] = expectedArtifacts[rel]
	}
	invRaw, merr := json.MarshalIndent(newArtInv, "", "  ")
	if merr != nil {
		return merr
	}
	invRaw = append(invRaw, '\n')
	if err := atomicWriteFileAt(invFD, managedProxyArtifactsFile, invRaw, 0o644, 0, 0, asRoot); err != nil {
		return err
	}
	if rerr := unlinkAtIgnoreNotExist(invFD, managedProxyPendingFile); rerr != nil {
		return rerr
	}
	return nil
}

// VerifySeatProxyArtifacts verifies read-only that no interrupted proxy artifact
// journal exists, every expected proxy artifact exists in <seatHome>/.curator-proxy/
// with exact SHA-256, and the managed proxy-artifacts inventory matches expectedArtifacts,
// while preserving unrelated harness-created runtime files (NEW-01, R3-01).
func VerifySeatProxyArtifacts(seatHome string, expectedArtifacts map[string]string, caBundleSHA256 string) error {
	home := filepath.Clean(seatHome)
	asRoot := os.Geteuid() == 0
	for name := range expectedArtifacts {
		if _, err := validateRelArtifactPath(name); err != nil {
			return err
		}
	}
	homeFD, err := openPinnedSeatHomeFD(home)
	if err != nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("opening seat home %s: %v", home, err), err)
	}
	defer unix.Close(homeFD)

	invDir := filepath.Join(home, managedInventoryRelDir)
	invFD, _, invDirExists, err := openExistingTrustedInventoryDirFD(homeFD, home, managedInventoryRelDir, asRoot)
	if err != nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("verifying managed proxy inventory directory %s: %v", invDir, err), err)
	}
	if !invDirExists {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("managed proxy artifacts inventory missing at %s", filepath.Join(invDir, managedProxyArtifactsFile)), nil)
	}
	defer unix.Close(invFD)

	artPendPath := filepath.Join(invDir, managedProxyPendingFile)
	var pst unix.Stat_t
	if perr := unix.Fstatat(invFD, managedProxyPendingFile, &pst, unix.AT_SYMLINK_NOFOLLOW); perr == nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("interrupted proxy artifacts pending journal present at %s", artPendPath), nil)
	}
	artInvPath := filepath.Join(invDir, managedProxyArtifactsFile)
	var inv ManagedInventory
	invExists, ierr := readTrustedInventoryJSONAt(invFD, artInvPath, managedProxyArtifactsFile, 1<<20, asRoot, &inv)
	if ierr != nil {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("reading managed proxy artifacts inventory %s: %v", artInvPath, ierr), ierr)
	}
	if !invExists || inv.SchemaVersion != managedProxyArtifactsSchema {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("managed proxy artifacts inventory missing or invalid at %s", artInvPath), nil)
	}
	if len(inv.Files) != len(expectedArtifacts) {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("managed proxy artifacts count mismatch: inventory=%d want=%d", len(inv.Files), len(expectedArtifacts)), nil)
	}
	destRootFD, derr := openExistingSubdirAt(homeFD, seatProxyArtifactsRelDir)
	if derr != nil && len(expectedArtifacts) > 0 {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("seat proxy artifacts dir missing or invalid: %v", derr), derr)
	}
	if derr == nil {
		defer unix.Close(destRootFD)
	}
	for rel, wantDigest := range expectedArtifacts {
		if inv.Files[rel] != wantDigest {
			return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("managed proxy artifacts inventory digest mismatch for %s", rel), nil)
		}
		parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel)))
		leaf := filepath.Base(filepath.FromSlash(rel))
		parentFD, perr := openExistingSubdirAt(destRootFD, parentRel)
		if perr != nil {
			return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("seat proxy artifact %s missing or invalid", rel), perr)
		}
		diskHex, exists, serr := sha256RegularAt(parentFD, leaf)
		_ = unix.Close(parentFD)
		if serr != nil || !exists {
			return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("seat proxy artifact %s missing or invalid", rel), serr)
		}
		if "sha256:"+diskHex != wantDigest {
			return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("seat proxy artifact %s digest mismatch on disk", rel), nil)
		}
	}
	if caBundleSHA256 != "" && expectedArtifacts["ca-bundle.pem"] != caBundleSHA256 {
		return newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			"ca_bundle_sha256 mismatch in seat proxy artifacts", nil)
	}
	return nil
}

// ValidateExistingSessionPlan validates that an existing canonical plan.json exists,
// is a standalone regular non-symlink file, has no trailing JSON tokens, and matches
// the required Sanctuary session-plan structure (single-fd O_NOFOLLOW|O_NONBLOCK read+hash).
func ValidateExistingSessionPlan(planPath string) (string, error) {
	clean := filepath.Clean(planPath)
	if err := checkNoSymlinkAncestors(clean); err != nil {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage, err.Error(), err)
	}
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage,
				fmt.Sprintf("no runtime.command set and session plan %s does not exist", clean), nil)
		}
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage, err.Error(), err)
	}
	f := os.NewFile(uintptr(fd), clean)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage, err.Error(), err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage,
			fmt.Sprintf("existing session plan %s must be a standalone regular file", clean), nil)
	}
	raw, rerr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if rerr != nil {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage, rerr.Error(), rerr)
	}
	if len(raw) > 1<<20 {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage,
			fmt.Sprintf("existing session plan %s exceeds 1 MiB limit", clean), nil)
	}
	sum := sha256.Sum256(raw)
	hexHash := hex.EncodeToString(sum[:])
	var doc struct {
		Binary    string            `json:"binary"`
		Args      []string          `json:"args"`
		CWD       string            `json:"cwd"`
		Env       map[string]string `json:"env"`
		Execution string            `json:"execution"`
		Workspace string            `json:"workspace"`
		Adapter   string            `json:"adapter"`
		Command   []string          `json:"command"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if jerr := dec.Decode(&doc); jerr != nil {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage,
			fmt.Sprintf("existing session plan %s is not valid JSON: %v", clean, jerr), jerr)
	}
	var extra any
	if jerr := dec.Decode(&extra); !errors.Is(jerr, io.EOF) {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage,
			fmt.Sprintf("existing session plan %s contains trailing JSON data", clean), jerr)
	}
	validGenerated := strings.TrimSpace(doc.Binary) != "" && filepath.IsAbs(doc.Binary) && !hasUnsafeControlOrBiDi(doc.Binary) &&
		strings.TrimSpace(doc.CWD) != "" && filepath.IsAbs(doc.CWD) && !hasUnsafeControlOrBiDi(doc.CWD)
	validCommand := len(doc.Command) > 0 && strings.TrimSpace(doc.Command[0]) != "" && filepath.IsAbs(doc.Command[0]) && !hasUnsafeControlOrBiDi(doc.Command[0])
	for _, arg := range doc.Command {
		if hasUnsafeControlOrBiDi(arg) {
			validCommand = false
			break
		}
	}
	validSanctuary := strings.TrimSpace(doc.Execution) != "" && !hasUnsafeControlOrBiDi(doc.Execution) &&
		strings.TrimSpace(doc.Workspace) != "" && filepath.IsAbs(doc.Workspace) && !hasUnsafeControlOrBiDi(doc.Workspace) &&
		((strings.TrimSpace(doc.Adapter) != "" && !hasUnsafeControlOrBiDi(doc.Adapter)) || validCommand)
	if !validGenerated && !validSanctuary {
		return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage,
			fmt.Sprintf("existing session plan %s is missing required session plan fields (abs binary+cwd or execution+abs workspace+adapter/abs command)", clean), nil)
	}
	return "sha256:" + hexHash, nil
}

type generatedSessionPlan struct {
	Binary string            `json:"binary"`
	Args   []string          `json:"args,omitempty"`
	CWD    string            `json:"cwd"`
	Env    map[string]string `json:"env,omitempty"`
}

// EnsureSeatWorkspaceAndPlan materializes runtime.workspace (0700 seatUID:seatGID)
// and publishes deterministic plan.json when runtime.command is set (or verifies
// existing plan.json when omitted), confining all seat-home dir creation and writes
// to pinned O_NOFOLLOW|O_DIRECTORY descriptors.
func EnsureSeatWorkspaceAndPlan(pol ResolvedSeatPolicy, seatUID, seatGID int, env map[string]string, asRoot bool) (string, error) {
	seatHome := filepath.Clean(pol.Config.Home)
	ws := filepath.Clean(pol.Runtime.Workspace)
	homeFD, herr := openPinnedSeatHomeFD(seatHome)
	if herr != nil {
		return "", newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, herr.Error(), herr)
	}
	defer unix.Close(homeFD)

	ensureSeatPathDir := func(target string) (int, error) {
		target = filepath.Clean(target)
		if rel, rerr := filepath.Rel(seatHome, target); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return openOrCreateSeatSubdirAt(homeFD, rel, 0o700, seatUID, seatGID, asRoot)
		}
		if err := ensureOwnedDirNoFollow(target, 0o700, seatUID, seatGID); err != nil {
			return -1, err
		}
		return openPinnedSeatHomeFD(target)
	}

	wsFD, werr := ensureSeatPathDir(ws)
	if werr != nil {
		return "", werr
	}
	_ = unix.Close(wsFD)

	planPath := filepath.Clean(pol.ResolvedPlanFile)
	if len(pol.Runtime.Command) == 0 {
		return ValidateExistingSessionPlan(planPath)
	}

	// Materialize SanctuaryHome/sessions/Execution directories as 0700 seatUID:seatGID.
	var planDirFD int = -1
	for _, d := range []string{
		pol.ResolvedSanctuaryHome,
		filepath.Join(pol.ResolvedSanctuaryHome, "sessions"),
		filepath.Dir(planPath),
	} {
		fd, derr := ensureSeatPathDir(d)
		if derr != nil {
			if planDirFD >= 0 {
				_ = unix.Close(planDirFD)
			}
			return "", derr
		}
		if planDirFD >= 0 {
			_ = unix.Close(planDirFD)
		}
		planDirFD = fd
	}
	defer unix.Close(planDirFD)

	planDoc := generatedSessionPlan{
		Binary: pol.Runtime.Command[0],
		Args:   append([]string(nil), pol.Runtime.Command[1:]...),
		CWD:    ws,
		Env:    env,
	}
	raw, err := json.MarshalIndent(planDoc, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := atomicWriteFileAt(planDirFD, filepath.Base(planPath), raw, 0o600, seatUID, seatGID, asRoot); err != nil {
		return "", err
	}
	return seatproxy.BytesSHA256(raw), nil
}

// ComputeExpectedPlanSHA256 computes the exact SHA-256 of the plan.json that
// EnsureSeatWorkspaceAndPlan will produce (or the existing plan.json hash).
func ComputeExpectedPlanSHA256(pol ResolvedSeatPolicy, env map[string]string) (string, error) {
	if len(pol.Runtime.Command) == 0 {
		hexHash, exists, err := sha256RegularNoFollow(filepath.Clean(pol.ResolvedPlanFile))
		if err != nil || !exists {
			return "", newSeatError(ErrCodeMissingSessionPlan, ErrorKindUsage,
				fmt.Sprintf("missing session plan %s", pol.ResolvedPlanFile), err)
		}
		return "sha256:" + hexHash, nil
	}
	planDoc := generatedSessionPlan{
		Binary: pol.Runtime.Command[0],
		Args:   append([]string(nil), pol.Runtime.Command[1:]...),
		CWD:    filepath.Clean(pol.Runtime.Workspace),
		Env:    env,
	}
	raw, err := json.MarshalIndent(planDoc, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	return seatproxy.BytesSHA256(raw), nil
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// UpsertSeatZshenvEnv idempotently updates (or removes when env is empty) the
// POSIX single-quoted managed environment block in <seatHome>/.zshenv using
// bounded O_NOFOLLOW|O_NONBLOCK regular-file reads and atomic Renameat publication (P0-4).
func UpsertSeatZshenvEnv(seatHome string, env map[string]string, seatUID, seatGID int, asRoot bool) (bool, error) {
	var block string
	if len(env) > 0 {
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString(zshenvEnvBeginMarker)
		b.WriteByte('\n')
		for _, k := range keys {
			fmt.Fprintf(&b, "export %s=%s\n", k, posixSingleQuote(env[k]))
		}
		b.WriteString(zshenvEnvEndMarker)
		b.WriteByte('\n')
		block = b.String()
	}

	_, wrote, err := updateSeatZshenvAt(seatHome, seatUID, seatGID, asRoot, func(existing string, existed bool) (string, bool, error) {
		next, err := replaceManagedZshenvBlock(existing, zshenvEnvBeginMarker, zshenvEnvEndMarker, legacyZshenvEnvBeginMarker, legacyZshenvEnvEndMarker, block)
		if err != nil {
			return "", false, err
		}
		if existed && next == existing {
			return "", false, nil
		}
		if !existed && next == "" {
			return "", false, nil
		}
		return next, true, nil
	})
	return wrote, err
}

// replaceManagedZshenvBlock validates and atomically replaces or removes both
// current (# >>> curator-seat ...) and legacy (# >>> haligward-seat ...) managed
// .zshenv blocks so stale legacy exports never survive reconciliation (P1-14).
func replaceManagedZshenvBlock(existing, newBegin, newEnd, legacyBegin, legacyEnd, replacement string) (string, error) {
	findSpan := func(s, begin, end string) (int, int, bool, error) {
		if begin == "" || end == "" {
			return -1, -1, false, nil
		}
		bIdx := strings.Index(s, begin)
		eIdx := strings.Index(s, end)
		if bIdx < 0 && eIdx < 0 {
			return -1, -1, false, nil
		}
		if bIdx < 0 || eIdx < 0 || eIdx < bIdx {
			return -1, -1, false, fmt.Errorf("malformed managed .zshenv block markers (%s / %s)", begin, end)
		}
		if strings.Index(s[bIdx+len(begin):], begin) >= 0 {
			return -1, -1, false, fmt.Errorf("duplicate managed .zshenv begin marker %s", begin)
		}
		after := eIdx + len(end)
		if strings.Index(s[after:], end) >= 0 {
			return -1, -1, false, fmt.Errorf("duplicate managed .zshenv end marker %s", end)
		}
		if after < len(s) && s[after] == '\n' {
			after++
		}
		return bIdx, after, true, nil
	}

	curStart, curEnd, hasCur, err := findSpan(existing, newBegin, newEnd)
	if err != nil {
		return "", err
	}
	legStart, legEnd, hasLeg, err := findSpan(existing, legacyBegin, legacyEnd)
	if err != nil {
		return "", err
	}
	if hasCur && hasLeg && !(curEnd <= legStart || legEnd <= curStart) {
		return "", fmt.Errorf("overlapping managed .zshenv blocks (%s and %s)", newBegin, legacyBegin)
	}

	work := existing
	if hasCur && hasLeg {
		// Remove legacy block first, then replace current block in place.
		if legStart > curStart {
			work = work[:legStart] + work[legEnd:]
			work = work[:curStart] + replacement + work[curEnd:]
		} else {
			work = work[:curStart] + replacement + work[curEnd:]
			work = work[:legStart] + work[legEnd:]
		}
		return work, nil
	}
	if hasCur {
		return work[:curStart] + replacement + work[curEnd:], nil
	}
	if hasLeg {
		return work[:legStart] + replacement + work[legEnd:], nil
	}
	if replacement == "" {
		return work, nil
	}
	if work != "" && !strings.HasSuffix(work, "\n") {
		work += "\n"
	}
	return work + replacement, nil
}

// Unused runtime reference guard on non-darwin if needed.
var _ = runtime.GOOS
