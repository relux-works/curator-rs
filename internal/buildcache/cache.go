// Package buildcache stores immutable, manager-protected go-v1 build outputs.
// Logical identities remain in buildmeta; this package owns only filesystem
// layout, protected-state validation, quarantine, and atomic publication.
package buildcache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/buildmeta"
	"github.com/relux-works/curator-rs/internal/closureexec"
)

const (
	// ReceiptFilename is deliberately Curator-local. It is not part of the
	// portable receipt schema or logical cache identity.
	ReceiptFilename = "curator-receipt.ccj.json"
	// ExecutionReceiptFilename binds the protected entry to the exact assurance
	// strategy and compiler-session evidence that authorized publication.
	ExecutionReceiptFilename = "curator-execution-receipt.ccj.json"
	maxReceiptBytes          = 1 << 20
)

// Status is the reusable-cache outcome. Every non-Hit value fails closed.
type Status string

// Reusable-cache outcomes. Only Hit permits reuse.
const (
	Hit                 Status = "hit"
	Miss                Status = "miss"
	Corrupt             Status = "corrupt"
	UntrustedProvenance Status = "untrusted-provenance"
	Unsupported         Status = "unsupported"
)

// Expectation is the independently derived logical state required for reuse.
// ReceiptHash may be empty during a cold cache lookup. Marker/currentness
// callers set it to require an exact previously recorded receipt identity.
type Expectation struct {
	Input       buildmeta.Input
	ReceiptHash buildmeta.ReceiptHash
	Assurance   closureexec.AssuranceBinding
}

// Result describes a read-only cache inspection. ArtifactPath is returned only
// for a protected, exact Hit and is never executed by this package.
type Result struct {
	Status           Status
	Reason           string
	Receipt          buildmeta.Receipt
	ReceiptBytes     []byte
	ReceiptHash      buildmeta.ReceiptHash
	ArtifactPath     string
	CacheKey         buildmeta.CacheKey
	ExecutionReceipt closureexec.BuildSessionReceipt
	artifactInfo     os.FileInfo // From the validated open artifact, never a pathname re-read.
}

// DryRunOutcome maps a read-only inspection to the stable planner vocabulary.
// It performs no I/O and, in particular, never repairs untrusted state.
func (result Result) DryRunOutcome() string {
	switch result.Status {
	case Hit:
		return "cache-hit"
	case Miss:
		return "would-preflight-and-build"
	case UntrustedProvenance:
		return "would-rebuild-untrusted-cache"
	case Corrupt:
		return "corrupt"
	default:
		return "unsupported"
	}
}

// Store addresses the Curator-local go-v1 cache below one manager home.
type Store struct {
	home      string
	supported func() bool
	// ExecutablePaths optionally supplies the process-table dependency for a
	// sweep. Nil uses native enumeration; any error retains all builds.
	ExecutablePaths func() ([]string, error)
	// faults is the deterministic in-package fault seam over the mutation
	// boundaries of publication and reversal. New never sets it, so a store any
	// caller outside this package can construct always takes the unhooked path.
	faults func(faultPoint) error
}

// New constructs a store without creating or changing any filesystem state.
func New(home string) (*Store, error) {
	if home == "" {
		return nil, fmt.Errorf("manager home is empty")
	}
	abs, err := filepath.Abs(home)
	if err != nil {
		return nil, fmt.Errorf("resolve manager home: %w", err)
	}
	if filepath.Clean(home) != home && filepath.IsAbs(home) {
		return nil, fmt.Errorf("manager home must be a clean absolute path")
	}
	return &Store{home: abs, supported: protectionSupported}, nil
}

// Home returns the clean absolute manager home used by this store.
func (store *Store) Home() string { return store.home }

// Inspect is strictly read-only. It validates the complete protected boundary,
// exact canonical receipt, complete expected input, optional receipt hash, and
// artifact path, bytes, size, and hash.
func (store *Store) Inspect(expect Expectation) Result {
	if store == nil || store.supported == nil || !store.supported() {
		return Result{Status: Unsupported, Reason: "platform protection is unavailable"}
	}
	logicalKey, err := expect.Input.CacheKey()
	if err != nil {
		return Result{Status: Corrupt, Reason: "invalid expected input: " + err.Error()}
	}
	assuredID, err := (closureexec.AssuredBuildCacheInput{BuildInput: expect.Input, Binding: expect.Assurance}).ID()
	if err != nil {
		return Result{Status: Corrupt, Reason: "invalid assurance cache input: " + err.Error()}
	}
	key := buildmeta.CacheKey(assuredID)
	entryPath, _, err := store.pathsIn(key, expect.Input.SourceAware())
	if err != nil {
		return Result{Status: Corrupt, Reason: err.Error()}
	}
	if _, err := os.Lstat(entryPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{Status: Miss, Reason: "cache entry is absent"}
		}
		return Result{Status: UntrustedProvenance, Reason: "inspect cache boundary: " + err.Error()}
	}

	return store.inspectEntry(entryPath, expect, key, logicalKey)
}

func (store *Store) inspectEntry(entryPath string, expect Expectation, key buildmeta.CacheKey, logicalKeys ...buildmeta.CacheKey) Result {
	logicalKey, err := expect.Input.CacheKey()
	if err != nil {
		return Result{Status: Corrupt, Reason: "invalid expected input: " + err.Error()}
	}
	if len(logicalKeys) > 0 {
		logicalKey = logicalKeys[0]
	}
	artifactRel, err := buildmeta.ArtifactPath(expect.Input.Command, expect.Input.Target.GOOS)
	if err != nil {
		return Result{Status: Corrupt, Reason: "derive artifact path: " + err.Error()}
	}
	opened, err := openProtectedEntry(store.home, entryPath, artifactRel)
	if err != nil {
		return openFailure(err)
	}
	defer opened.close()
	return classifyEntry(opened, artifactRel, entryPath, expect, key, logicalKey)
}

// inspectProvenEntry classifies the entry a maintenance sweep already resolved
// and proved, using only the handles of that proof.
//
// Every decisive check — the exact entry members, the receipt bytes and their
// identity, the artifact bytes and size — is read through the directory object
// the sweep proved rather than by resolving the cache pathname a second time.
// On Unix an open descriptor does not pin later pathname resolution, so a cache
// root exchanged between the boundary proof and the classification would
// otherwise let a planted replacement answer for the candidate that is about to
// be removed: the sweep would validate one entry and retire another.
func inspectProvenEntry(entry *protectedDir, entryPath string, expect Expectation, key buildmeta.CacheKey) Result {
	logicalKey, err := expect.Input.CacheKey()
	if err != nil {
		return Result{Status: Corrupt, Reason: "invalid expected input: " + err.Error()}
	}
	artifactRel, err := buildmeta.ArtifactPath(expect.Input.Command, expect.Input.Target.GOOS)
	if err != nil {
		return Result{Status: Corrupt, Reason: "derive artifact path: " + err.Error()}
	}
	opened, err := openProtectedEntryFrom(entry, artifactRel)
	if err != nil {
		return openFailure(err)
	}
	defer opened.close()
	return classifyEntry(opened, artifactRel, entryPath, expect, key, logicalKey)
}

func openFailure(err error) Result {
	status := Corrupt
	if errors.Is(err, errUntrusted) {
		status = UntrustedProvenance
	}
	return Result{Status: status, Reason: err.Error()}
}

// classifyEntry is the one read-only decision procedure both entry points
// share. It reads exclusively through the handles it is given; entryPath only
// names the result for a caller that wants to launch the artifact later.
func classifyEntry(opened *openedEntry, artifactRel, entryPath string, expect Expectation, key, logicalKey buildmeta.CacheKey) Result {
	if err := exactEntryContents(opened, artifactRel); err != nil {
		return Result{Status: Corrupt, Reason: err.Error()}
	}
	receiptBytes, err := readExactFile(opened.receipt)
	if err != nil {
		return Result{Status: Corrupt, Reason: "read receipt: " + err.Error()}
	}
	receipt, err := buildmeta.DecodeExpectedReceipt(receiptBytes, expect.Input)
	if err != nil {
		return Result{Status: Corrupt, Reason: "invalid receipt: " + err.Error()}
	}
	if receipt.CacheKey != logicalKey {
		return Result{Status: Corrupt, Reason: "receipt cache key does not match logical build input"}
	}
	receiptHash, err := buildmeta.HashReceiptBytes(receiptBytes)
	if err != nil {
		return Result{Status: Corrupt, Reason: "hash receipt: " + err.Error()}
	}
	if expect.ReceiptHash != "" && receiptHash != expect.ReceiptHash {
		return Result{Status: Corrupt, Reason: "receipt hash mismatch"}
	}

	artifactHash, artifactSize, err := hashOpenFile(opened.artifact)
	if err != nil {
		return Result{Status: Corrupt, Reason: "read artifact: " + err.Error()}
	}
	if artifactSize != receipt.Artifact.Size {
		return Result{Status: Corrupt, Reason: "artifact size mismatch"}
	}
	if artifactHash != receipt.Artifact.SHA256 {
		return Result{Status: Corrupt, Reason: "artifact hash mismatch"}
	}
	executionBytes, err := readExactFile(opened.executionReceipt)
	if err != nil {
		return Result{Status: Corrupt, Reason: "read execution receipt: " + err.Error()}
	}
	execution, err := closureexec.DecodeBuildSessionReceipt(executionBytes)
	if err != nil {
		return Result{Status: Corrupt, Reason: "invalid execution receipt: " + err.Error()}
	}
	if err := execution.ValidateFor(expect.Assurance, expect.Input, receipt.Artifact); err != nil {
		return Result{Status: Corrupt, Reason: "execution receipt mismatch: " + err.Error()}
	}
	artifactInfo, err := opened.artifact.Stat()
	if err != nil {
		return Result{Status: Corrupt, Reason: "stat artifact: " + err.Error()}
	}
	return Result{
		artifactInfo: artifactInfo,
		Status:       Hit,
		Receipt:      receipt,
		ReceiptBytes: append([]byte(nil), receiptBytes...),
		ReceiptHash:  receiptHash,
		ArtifactPath: filepath.Join(entryPath, filepath.FromSlash(artifactRel)),
		CacheKey:     key, ExecutionReceipt: execution,
	}
}

// Cache namespaces below <home>/cache/build. Legacy schema-1 receipts and
// draft receipt-3 entries never share a root: a source-aware lookup can only
// be answered by an entry published under the receipt-3 namespace, so no
// legacy hit can satisfy it (skillfile-sources §4).
const (
	// Namespace is the legacy go-v1 cache root name.
	Namespace = buildmeta.DriverGoV1
	// SourceAwareNamespace is the distinct receipt-3 cache root name.
	SourceAwareNamespace = buildmeta.DriverGoV1 + "-receipt-3"
)

func namespaceName(sourceAware bool) string {
	if sourceAware {
		return SourceAwareNamespace
	}
	return Namespace
}

func (store *Store) namespaceBase(sourceAware bool) (string, error) {
	base := filepath.Join(store.home, "cache", "build", namespaceName(sourceAware))
	if !pathWithin(store.home, base) {
		return "", fmt.Errorf("cache path crosses the manager-home boundary")
	}
	return base, nil
}

// paths resolves a legacy-namespace entry; pathsIn selects the namespace.
func (store *Store) paths(key buildmeta.CacheKey) (entry, base string, err error) {
	return store.pathsIn(key, false)
}

func (store *Store) pathsIn(key buildmeta.CacheKey, sourceAware bool) (entry, base string, err error) {
	keyText := string(key)
	if !strings.HasPrefix(keyText, "sha256:") || len(keyText) != len("sha256:")+64 {
		return "", "", fmt.Errorf("cache key is malformed")
	}
	hexKey := strings.TrimPrefix(keyText, "sha256:")
	if _, err := hex.DecodeString(hexKey); err != nil || strings.ToLower(hexKey) != hexKey {
		return "", "", fmt.Errorf("cache key is malformed")
	}
	base, err = store.namespaceBase(sourceAware)
	if err != nil {
		return "", "", err
	}
	entry = filepath.Join(base, hexKey)
	if !pathWithin(base, entry) {
		return "", "", fmt.Errorf("cache path crosses the manager-home boundary")
	}
	return entry, base, nil
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

type openedEntry struct {
	entryDir         *os.File
	binDir           *os.File
	receipt          *os.File
	executionReceipt *os.File
	artifact         *os.File
	extra            []io.Closer
	// borrowedEntryDir marks entryDir as owned by the caller. A maintenance
	// sweep classifies through the entry handle it already proved, and closing
	// that handle here would drop the very proof the caller still relies on for
	// the removal that follows.
	borrowedEntryDir bool
}

func (opened *openedEntry) close() {
	if opened == nil {
		return
	}
	closers := []io.Closer{opened.artifact, opened.executionReceipt, opened.receipt, opened.binDir}
	if !opened.borrowedEntryDir {
		closers = append(closers, opened.entryDir)
	}
	for _, closer := range closers {
		if !isNilCloser(closer) {
			_ = closer.Close()
		}
	}
	for i := len(opened.extra) - 1; i >= 0; i-- {
		if opened.extra[i] != nil {
			_ = opened.extra[i].Close()
		}
	}
}

func isNilCloser(closer io.Closer) bool {
	if closer == nil {
		return true
	}
	value := reflect.ValueOf(closer)
	return value.Kind() == reflect.Pointer && value.IsNil()
}

func exactEntryContents(opened *openedEntry, artifactRel string) error {
	entryNames, err := directoryNames(opened.entryDir)
	if err != nil {
		return fmt.Errorf("list cache entry: %w", err)
	}
	if len(entryNames) != 3 || entryNames[0] != "bin" || entryNames[1] != ExecutionReceiptFilename || entryNames[2] != ReceiptFilename {
		return fmt.Errorf("cache entry has unexpected contents")
	}
	binNames, err := directoryNames(opened.binDir)
	if err != nil {
		return fmt.Errorf("list artifact directory: %w", err)
	}
	wantName := filepath.Base(filepath.FromSlash(artifactRel))
	if len(binNames) != 1 || binNames[0] != wantName {
		return fmt.Errorf("artifact directory has unexpected contents")
	}
	return nil
}

// artifactChildName validates that the derived artifact path names exactly one
// direct child of the entry's bin directory, and returns that name.
func artifactChildName(artifactRel string) (string, error) {
	parts := strings.Split(filepath.Clean(filepath.FromSlash(artifactRel)), string(filepath.Separator))
	if len(parts) != 2 || parts[0] != "bin" || parts[1] == "" || parts[1] == "." || parts[1] == ".." {
		return "", untrustedf("artifact path is not a direct bin child")
	}
	return parts[1], nil
}

func directoryNames(dir *os.File) ([]string, error) {
	if _, err := dir.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	sort.Strings(names)
	return names, nil
}

func readExactFile(file *os.File) ([]byte, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() < 0 || info.Size() > maxReceiptBytes {
		return nil, fmt.Errorf("file size is outside the supported range")
	}
	payload, err := io.ReadAll(io.LimitReader(file, info.Size()+1))
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) != info.Size() {
		return nil, fmt.Errorf("file changed while reading")
	}
	return payload, nil
}

func hashOpenFile(file *os.File) (string, int64, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), size, nil
}

var errUntrusted = errors.New("untrusted cache provenance")

func untrustedf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUntrusted, fmt.Sprintf(format, args...))
}
