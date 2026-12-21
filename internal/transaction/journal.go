package transaction

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/relux-works/curator-rs/internal/privatedir"
	"github.com/relux-works/curator-rs/internal/stateread"
)

func (engine *Engine) journalPath(transactionID string) string {
	return filepath.Join(engine.journalRoot, transactionID+".json")
}

func requireHomeLock(lock HomeLock) error {
	if lock == nil {
		return fmt.Errorf("manager-home lock is required")
	}
	value := reflect.ValueOf(lock)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			return fmt.Errorf("manager-home lock is required")
		}
	}
	if err := lock.AssertHeld(); err != nil {
		return fmt.Errorf("manager-home lock is not held: %w", err)
	}
	return nil
}

func (engine *Engine) ensureJournalRoot() error {
	return makeDurableDirectories(engine.journalRoot)
}

func makeDurableDirectories(path string) error {
	metadata, err := stateread.Lstat(path)
	if err != nil {
		return err
	}
	if metadata.Kind == stateread.KindPresent {
		info := metadata.Info
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("transaction state path is not a safe directory: %s", path)
		}
		return nil
	}
	parent := filepath.Dir(path)
	if parent == path {
		return fmt.Errorf("transaction state has no existing directory ancestor: %s", path)
	}
	if err := makeDurableDirectories(parent); err != nil {
		return err
	}
	if err := privatedir.Make(path); err != nil && !os.IsExist(err) {
		return err
	}
	if err := syncDirectory(path); err != nil {
		return err
	}
	return syncDirectory(parent)
}

func (engine *Engine) saveJournal(journal *Journal) error {
	if err := engine.checkOwnership(); err != nil {
		return err
	}
	if err := engine.validateJournal(journal); err != nil {
		return err
	}
	if err := engine.ensureJournalRoot(); err != nil {
		return err
	}
	payload, err := marshalJournal(journal)
	if err != nil {
		return err
	}
	path := engine.journalPath(journal.TransactionID)
	tombState, err := stateread.Lstat(path + ".delete")
	if err != nil {
		return err
	}
	if tombState.Kind == stateread.KindPresent {
		return corruptionf("journal cleanup tomb exists while saving transaction %s", journal.TransactionID)
	}
	temporary, err := privatedir.CreateTemp(engine.journalRoot, ".journal-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	ok := false
	defer func() {
		_ = temporary.Close()
		if !ok {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temporary.Write(payload); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	pathState, err := stateread.Lstat(path)
	if err != nil {
		return err
	}
	if err := engine.checkOwnership(); err != nil {
		return err
	}
	if pathState.Kind == stateread.KindPresent {
		if err := durableReplaceFile(temporaryPath, path); err != nil {
			return err
		}
	} else {
		if err := durableRenameNoReplace(temporaryPath, path); err != nil {
			return err
		}
	}
	ok = true
	return nil
}

func marshalJournal(journal *Journal) ([]byte, error) {
	payload, err := json.Marshal(journal)
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

func (engine *Engine) loadJournal(transactionID string) (*Journal, error) {
	if !transactionIDPattern.MatchString(transactionID) {
		return nil, journalf("invalid transaction id")
	}
	path, tomb, err := engine.journalRecordPath(transactionID)
	if err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() > 16*1024*1024 {
		return nil, journalf("journal %s is not a bounded regular file", transactionID)
	}
	file, err := os.Open(path) // #nosec G304 -- validated manager-owned journal path
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		_ = file.Close()
		return nil, journalf("journal %s changed while opening", transactionID)
	}
	payload, readErr := io.ReadAll(io.LimitReader(file, 16*1024*1024+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if len(payload) > 16*1024*1024 {
		return nil, journalf("journal %s exceeds the size limit", transactionID)
	}
	decoder := json.NewDecoder(bufio.NewReader(bytes.NewReader(payload)))
	decoder.DisallowUnknownFields()
	var journal Journal
	if err := decoder.Decode(&journal); err != nil {
		return nil, journalf("decode %s: %v", transactionID, err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, journalf("decode %s: %v", transactionID, err)
	}
	if err := engine.validateJournal(&journal); err != nil {
		return nil, err
	}
	if tomb && journal.Phase != PhaseCleanup && journal.Phase != PhaseRollbackCleanup {
		return nil, corruptionf("journal cleanup tomb for transaction %s has phase %q", transactionID, journal.Phase)
	}
	canonical, err := marshalJournal(&journal)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(payload, canonical) {
		return nil, journalf("journal %s is not canonical", transactionID)
	}
	return &journal, nil
}

func (engine *Engine) journalRecordPath(transactionID string) (string, bool, error) {
	path := engine.journalPath(transactionID)
	tomb := path + ".delete"
	pathState, pathErr := stateread.Lstat(path)
	if pathErr != nil {
		return "", false, pathErr
	}
	tombState, tombErr := stateread.Lstat(tomb)
	if tombErr != nil {
		return "", false, tombErr
	}
	pathExists := pathState.Kind == stateread.KindPresent
	tombExists := tombState.Kind == stateread.KindPresent
	if pathExists && tombExists {
		return "", false, corruptionf("transaction %s has both journal and cleanup tomb", transactionID)
	}
	if pathExists {
		return path, false, nil
	}
	if tombExists {
		return tomb, true, nil
	}
	return "", false, os.ErrNotExist
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return fmt.Errorf("multiple JSON values")
	}
	return err
}

func validateJournal(journal *Journal) error {
	return validateJournalWithResolver(journal, canonicalNamespaceTargetPath, canonicalNamespacePath)
}

func validateJournalWithResolver(journal *Journal, resolveTarget func(string, bool) (string, error), resolve func(string) (string, error)) error {
	if resolveTarget == nil {
		resolveTarget = canonicalNamespaceTargetPath
	}
	if resolve == nil {
		resolve = canonicalNamespacePath
	}
	if journal == nil || journal.Schema != journalSchema || !transactionIDPattern.MatchString(journal.TransactionID) {
		return journalf("schema or transaction id is invalid")
	}
	if journal.ProjectIdentity == "" || !validText(journal.ProjectIdentity) {
		return journalf("project identity is invalid")
	}
	switch journal.Phase {
	case PhasePreparing, PhasePrepared, PhaseCommitting, PhaseCleanup, PhaseRollingBack, PhaseRollbackCleanup:
	default:
		return journalf("phase %q is invalid", journal.Phase)
	}
	if journal.RemovalPath != "" {
		if journal.Phase != PhasePreparing && journal.Phase != PhaseCleanup && journal.Phase != PhaseRollbackCleanup {
			return journalf("removal progress is invalid during phase %q", journal.Phase)
		}
		candidate, found := findRemovalCandidate(journal, journal.RemovalPath)
		if !found {
			return journalf("removal path is not a canonical transaction sidecar")
		}
		if !validDigest(journal.RemovalDigest) || (journal.Phase != PhasePreparing && journal.RemovalDigest != candidate.digest) {
			return journalf("removal digest is invalid for phase %q", journal.Phase)
		}
		if err := validateRemovalEntries(journal.RemovalEntries); err != nil {
			return journalf("removal entries are not canonical: %v", err)
		}
	} else if journal.RemovalDigest != "" || len(journal.RemovalEntries) != 0 {
		return journalf("removal metadata exists without removal progress")
	}
	if !sortedUniqueStrings(journal.ReferencedBuildKeys) {
		return journalf("referenced build keys are not canonical")
	}
	if len(journal.Targets) == 0 {
		return journalf("target list is empty")
	}
	for index := range journal.Targets {
		target := &journal.Targets[index]
		if target.Class == "" || target.Identifier == "" || !validText(target.Class) || !validText(target.Identifier) {
			return journalf("target %d class or identifier is invalid", index)
		}
		if !target.Kind.valid() {
			return journalf("target %d kind %q is invalid", index, target.Kind)
		}
		if target.PrivateFile && (target.Kind != KindBytes || target.DesiredDigest == DigestAbsent) {
			return journalf("target %d private file requires a present byte replacement", index)
		}
		if target.Kind == KindExchange && (!exchangeSupported || target.PreimageDigest == "" || target.PreimageDigest == DigestAbsent || target.DesiredDigest == DigestAbsent || target.GenerationPath != "" || target.ExpectedGeneration != "") {
			return journalf("target %d exchange requires supported present byte preimages and replacements", index)
		}
		if target.Kind == KindEntry && (target.ExpectedGeneration != "" || target.GenerationPath != "") {
			return journalf("target %d owns a directory entry and cannot carry a generation expectation", index)
		}
		if index > 0 && compareTargetRecords(journal.Targets[index-1], *target) >= 0 {
			return journalf("targets are not in strict canonical order")
		}
		if !filepath.IsAbs(target.LivePath) || !filepath.IsAbs(target.BackupPath) || !filepath.IsAbs(target.RollbackPath) || (target.StagedPath != "" && !filepath.IsAbs(target.StagedPath)) {
			return journalf("target %d paths are not absolute", index)
		}
		if filepath.Dir(target.LivePath) != filepath.Dir(target.BackupPath) || filepath.Dir(target.LivePath) != filepath.Dir(target.RollbackPath) || (target.StagedPath != "" && filepath.Dir(target.LivePath) != filepath.Dir(target.StagedPath)) {
			return journalf("target %d sidecars do not share the live parent", index)
		}
		expectedStaged := ""
		if target.DesiredDigest != DigestAbsent {
			expectedStaged = sidecarPath(target.LivePath, journal.TransactionID, index, "desired")
		}
		if target.StagedPath != expectedStaged || target.BackupPath != sidecarPath(target.LivePath, journal.TransactionID, index, "backup") || target.RollbackPath != sidecarPath(target.LivePath, journal.TransactionID, index, "rollback") {
			return journalf("target %d sidecars are not canonical", index)
		}
		if (target.PreimageDigest == "") == (target.ExpectedGeneration == "") {
			return journalf("target %d must have exactly one preimage expectation", index)
		}
		if target.PreimageDigest != "" && !validDigest(target.PreimageDigest) {
			return journalf("target %d preimage digest is invalid", index)
		}
		if target.ExpectedGeneration != "" && !validText(target.ExpectedGeneration) {
			return journalf("target %d expected generation is invalid", index)
		}
		if target.GenerationPath != "" && (filepath.IsAbs(target.GenerationPath) || filepath.Clean(target.GenerationPath) == ".." || strings.HasPrefix(filepath.Clean(target.GenerationPath), ".."+string(filepath.Separator))) {
			return journalf("target %d generation path escapes the live target", index)
		}
		if !validDigest(target.DesiredDigest) || (target.DesiredDigest == DigestAbsent) != (target.StagedPath == "") {
			return journalf("target %d desired digest or staging path is invalid", index)
		}
		if journal.Phase == PhasePreparing && target.StagedPath != "" {
			if !filepath.IsAbs(target.StagedSource) || filepath.Clean(target.StagedSource) != target.StagedSource {
				return journalf("target %d staged source is invalid", index)
			}
			if err := validateRemovalEntries(target.StagingEntries); err != nil {
				return journalf("target %d staging manifest is invalid: %v", index, err)
			}
			if target.StagingIndex < 0 || target.StagingIndex > len(target.StagingEntries) || (target.StagingActive && target.StagingIndex == len(target.StagingEntries)) || (target.StagingCreated && !target.StagingActive) || (target.StagingDiscarded && target.StagingActive) {
				return journalf("target %d staging progress is invalid", index)
			}
			if target.StagingBytes < 0 || (target.StagingBytes == 0) != (target.StagingPrefixDigest == "") {
				return journalf("target %d staging byte progress is invalid", index)
			}
			if target.StagingWriteBytes < 0 || (target.StagingWriteBytes == 0) != (target.StagingWriteDigest == "") || (target.StagingWriteBytes != 0 && (target.StagingWriteBytes <= target.StagingBytes || target.StagingWriteBytes-target.StagingBytes > stagingCopyChunkSize)) {
				return journalf("target %d staging write-ahead progress is invalid", index)
			}
			if target.StagingBytes > 0 {
				if !target.StagingActive || !target.StagingCreated || target.StagingPrefixDigest == DigestAbsent || !validDigest(target.StagingPrefixDigest) || target.StagingEntries[target.StagingIndex].Kind != "file" {
					return journalf("target %d staging prefix progress is invalid", index)
				}
			}
			if target.StagingWriteBytes > 0 {
				if !target.StagingActive || !target.StagingCreated || target.StagingWriteDigest == DigestAbsent || !validDigest(target.StagingWriteDigest) || target.StagingEntries[target.StagingIndex].Kind != "file" {
					return journalf("target %d staging write-ahead progress is invalid", index)
				}
			}
		} else if target.StagedSource != "" || len(target.StagingEntries) != 0 || target.StagingIndex != 0 || target.StagingActive || target.StagingCreated || target.StagingBytes != 0 || target.StagingPrefixDigest != "" || target.StagingWriteBytes != 0 || target.StagingWriteDigest != "" || target.StagingDiscarded {
			return journalf("target %d has staging progress outside preparation", index)
		}
		if target.BackupDigest != "" && !validDigest(target.BackupDigest) {
			return journalf("target %d backup digest is invalid", index)
		}
		switch target.State {
		case StatePending, StateBackedUp, StateCommitted, StateRolledBack:
		default:
			return journalf("target %d state %q is invalid", index, target.State)
		}
	}
	if err := validateIndependentTargetNamespacesWithResolver(journal.Targets, resolveTarget, resolve); err != nil {
		return journalf("target namespaces are not independent: %v", err)
	}
	if err := validateBoundaryProof(journal); err != nil {
		return err
	}
	if err := validateReadInputs(journal); err != nil {
		return err
	}
	return nil
}

func validateBoundaryProof(journal *Journal) error {
	proof := journal.BoundaryProof
	if proof == nil {
		return nil
	}
	for canonical, token := range proof.Admitted {
		if !validText(canonical) || !filepath.IsAbs(canonical) || filepath.Clean(canonical) != canonical {
			return journalf("boundary admitted path is invalid")
		}
		if token == "" || !validText(token) {
			return journalf("boundary admitted identity is invalid")
		}
	}
	livePaths := make(map[string]struct{}, len(journal.Targets))
	for _, target := range journal.Targets {
		livePaths[target.LivePath] = struct{}{}
	}
	for live, record := range proof.Targets {
		if !validText(live) || !filepath.IsAbs(live) || filepath.Clean(live) != live {
			return journalf("boundary target path is invalid")
		}
		if _, known := livePaths[live]; !known {
			return journalf("boundary proof names an unknown live path")
		}
		if !validText(record.Canonical) || !filepath.IsAbs(record.Canonical) || filepath.Clean(record.Canonical) != record.Canonical {
			return journalf("boundary target canonical path is invalid")
		}
		for ancestor, token := range record.Ancestors {
			if !validText(ancestor) || !filepath.IsAbs(ancestor) || filepath.Clean(ancestor) != ancestor {
				return journalf("boundary ancestor path is invalid")
			}
			if token == "" || !validText(token) {
				return journalf("boundary ancestor identity is invalid")
			}
		}
	}
	return nil
}

func (engine *Engine) validateJournal(journal *Journal) error {
	// Guarded transactions share canonical resolutions across saves in one
	// recheck epoch; legacy journals without a recheck walk every save so
	// the independence proof never relies on a stale resolution.
	transactionID := ""
	useCache := false
	if journal != nil {
		transactionID = journal.TransactionID
		useCache = engine.namespaceRecheckPresent(journal)
	}
	var resolveTarget func(string, bool) (string, error)
	var resolve func(string) (string, error)
	if useCache {
		resolveTarget = func(path string, entry bool) (string, error) {
			return engine.cachedCanonicalTargetPath(transactionID, path, entry)
		}
		resolve = func(path string) (string, error) {
			return engine.cachedCanonicalPath(transactionID, path)
		}
	} else {
		resolveTarget = engine.resolveTargetPath
		resolve = engine.resolveCanonical
	}
	if err := validateJournalWithResolver(journal, resolveTarget, resolve); err != nil {
		return err
	}
	if err := validateIndependentTargetNamespacesWithResolver(journal.Targets, resolveTarget, resolve, targetNamespacePath{
		owner: "engine",
		kind:  "journal namespace",
		path:  engine.journalRoot,
	}); err != nil {
		return journalf("target namespaces overlap manager transaction state: %v", err)
	}
	return nil
}

func validText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func validDigest(value string) bool {
	if value == DigestAbsent {
		return true
	}
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, value := range value[len("sha256:"):] {
		if (value < '0' || value > '9') && (value < 'a' || value > 'f') {
			return false
		}
	}
	return true
}

func sortedUniqueStrings(values []string) bool {
	for index, value := range values {
		if value == "" || !validText(value) || (index > 0 && strings.Compare(values[index-1], value) >= 0) {
			return false
		}
	}
	return true
}

func validateRemovalEntries(entries []RemovalEntry) error {
	if len(entries) == 0 || entries[0].RelativePath != "" {
		return fmt.Errorf("root entry is missing")
	}
	byPath := make(map[string]RemovalEntry, len(entries))
	// Carrying the preceding path forward keeps the strict-order check on a
	// value the loop has already validated, rather than reaching backwards
	// into the slice under a guard that only the reader can see is safe.
	previousPath := ""
	for index, entry := range entries {
		if !validText(entry.RelativePath) || (index > 0 && bytes.Compare([]byte(previousPath), []byte(entry.RelativePath)) >= 0) {
			return fmt.Errorf("entry paths are not in strict unsigned-byte order")
		}
		if entry.RelativePath != "" {
			if pathpkg.IsAbs(entry.RelativePath) || pathpkg.Clean(entry.RelativePath) != entry.RelativePath || entry.RelativePath == ".." || strings.HasPrefix(entry.RelativePath, "../") {
				return fmt.Errorf("entry path %q is not a safe canonical relative path", entry.RelativePath)
			}
		}
		if entry.Mode > 0o777 {
			return fmt.Errorf("entry %q mode is invalid", entry.RelativePath)
		}
		if entry.Kind != "link" && entry.LinkTarget != "" {
			return fmt.Errorf("entry %q kind %q has a link destination", entry.RelativePath, entry.Kind)
		}
		switch entry.Kind {
		case "link":
			// A link is only ever owned as the target itself; the digest and copy
			// layers both refuse one inside a tree, so a nested link entry could
			// not have been captured and must not be accepted from a journal.
			if entry.RelativePath != "" {
				return fmt.Errorf("link entry %q is not the target itself", entry.RelativePath)
			}
			if entry.Digest != "" {
				return fmt.Errorf("link entry %q has a digest", entry.RelativePath)
			}
			if entry.LinkTarget == "" || !validText(entry.LinkTarget) {
				return fmt.Errorf("link entry %q destination is invalid", entry.RelativePath)
			}
		case "directory":
			if entry.Digest != "" {
				return fmt.Errorf("directory entry %q has a digest", entry.RelativePath)
			}
		case "file":
			if !validDigest(entry.Digest) || entry.Digest == DigestAbsent {
				return fmt.Errorf("file entry %q digest is invalid", entry.RelativePath)
			}
		default:
			return fmt.Errorf("entry %q kind %q is invalid", entry.RelativePath, entry.Kind)
		}
		byPath[entry.RelativePath] = entry
		previousPath = entry.RelativePath
	}
	for _, entry := range entries[1:] {
		parent := pathpkg.Dir(entry.RelativePath)
		if parent == "." {
			parent = ""
		}
		parentEntry, found := byPath[parent]
		if !found || parentEntry.Kind != "directory" {
			return fmt.Errorf("entry %q has no recorded directory parent", entry.RelativePath)
		}
	}
	return nil
}

func (engine *Engine) journalIDs() ([]string, error) {
	listing, err := stateread.ReadDir(engine.journalRoot)
	if err != nil {
		return nil, err
	}
	if listing.Kind == stateread.KindAbsent {
		return nil, nil
	}
	entries := listing.Entries
	seen := make(map[string]string, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		suffix := ""
		switch {
		case strings.HasSuffix(name, ".json.delete"):
			suffix = ".json.delete"
		case strings.HasSuffix(name, ".json"):
			suffix = ".json"
		default:
			continue
		}
		id := strings.TrimSuffix(name, suffix)
		if !transactionIDPattern.MatchString(id) {
			return nil, journalf("unexpected journal filename %q", name)
		}
		if prior, exists := seen[id]; exists {
			return nil, corruptionf("transaction %s has multiple journal records %q and %q", id, prior, name)
		}
		seen[id] = name
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return bytes.Compare([]byte(ids[i]), []byte(ids[j])) < 0 })
	return ids, nil
}

func removeDurably(path, expectedDigest string) error {
	return removeDurablyUnrecorded(path, expectedDigest, nil, nil)
}

func captureRemovalEntries(kind TargetKind, path, expectedDigest string) ([]RemovalEntry, error) {
	if err := verifyRemovalDigest(kind, path, expectedDigest); err != nil {
		return nil, err
	}
	if kind == KindEntry {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return captureLinkRemovalEntries(kind, path, expectedDigest, info)
		}
	}
	var entries []RemovalEntry
	err := filepath.Walk(path, func(current string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.Mode().IsRegular() && !info.IsDir()) {
			return corruptionf("durable removal refused unsafe entry %s", current)
		}
		relative, err := filepath.Rel(path, current)
		if err != nil {
			return err
		}
		if relative == "." {
			relative = ""
		} else {
			relative = filepath.ToSlash(relative)
		}
		entry := RemovalEntry{RelativePath: relative, Mode: uint32(info.Mode().Perm())}
		if info.IsDir() {
			entry.Kind = "directory"
		} else {
			entry.Kind = "file"
			entry.Digest, err = DigestPath(current)
			if err != nil {
				return err
			}
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		return bytes.Compare([]byte(entries[i].RelativePath), []byte(entries[j].RelativePath)) < 0
	})
	if err := validateRemovalEntries(entries); err != nil {
		return nil, corruptionf("durable removal manifest for %s is invalid: %v", path, err)
	}
	if err := verifyRemovalDigest(kind, path, expectedDigest); err != nil {
		return nil, err
	}
	return entries, nil
}

// captureLinkRemovalEntries records the one entry a symbolic-link target has.
// The destination string is the whole of its content, so the manifest is exact.
func captureLinkRemovalEntries(kind TargetKind, path, expectedDigest string, info os.FileInfo) ([]RemovalEntry, error) {
	destination, err := os.Readlink(path)
	if err != nil {
		return nil, err
	}
	entries := []RemovalEntry{{
		Kind:       "link",
		Mode:       uint32(info.Mode().Perm()),
		LinkTarget: destination,
	}}
	if err := validateRemovalEntries(entries); err != nil {
		return nil, corruptionf("durable removal manifest for %s is invalid: %v", path, err)
	}
	if err := verifyRemovalDigest(kind, path, expectedDigest); err != nil {
		return nil, err
	}
	return entries, nil
}

func validateRemovalStart(kind TargetKind, path, expectedDigest string) (bool, error) {
	if expectedDigest == "" {
		expectedDigest = DigestAbsent
	}
	if !validDigest(expectedDigest) {
		return false, corruptionf("durable removal for %s has invalid expected digest", path)
	}
	tomb := path + ".delete"
	_, pathErr := os.Lstat(path)
	_, tombErr := os.Lstat(tomb)
	pathExists := pathErr == nil
	tombExists := tombErr == nil
	if pathErr != nil && !os.IsNotExist(pathErr) {
		return false, pathErr
	}
	if tombErr != nil && !os.IsNotExist(tombErr) {
		return false, tombErr
	}
	if pathExists && tombExists {
		return false, corruptionf("durable removal refused simultaneous original and tomb for %s", path)
	}
	if tombExists {
		return false, corruptionf("durable removal refused unowned tomb for %s", path)
	}
	if !pathExists {
		return false, nil
	}
	if err := verifyRemovalDigest(kind, path, expectedDigest); err != nil {
		return false, err
	}
	return true, nil
}

func removeDurablyUnrecorded(path, expectedDigest string, afterRename, afterRemoval func() error) error {
	return removeUnrecordedChecked(path, expectedDigest, afterRename, afterRemoval, func() error { return nil })
}
func removeUnrecordedChecked(path, expectedDigest string, afterRename, afterRemoval, check func() error) error {
	if expectedDigest == "" {
		expectedDigest = DigestAbsent
	}
	if !validDigest(expectedDigest) {
		return corruptionf("durable removal for %s has invalid expected digest", path)
	}
	tomb := path + ".delete"
	_, pathErr := os.Lstat(path)
	_, tombErr := os.Lstat(tomb)
	pathExists := pathErr == nil
	tombExists := tombErr == nil
	if pathErr != nil && !os.IsNotExist(pathErr) {
		return pathErr
	}
	if tombErr != nil && !os.IsNotExist(tombErr) {
		return tombErr
	}
	if pathExists && tombExists {
		return corruptionf("durable removal refused simultaneous original and tomb for %s", path)
	}
	if tombExists {
		if err := verifyRemovalDigest(KindBytes, tomb, expectedDigest); err != nil {
			return err
		}
	}
	if pathExists {
		if err := verifyRemovalDigest(KindBytes, path, expectedDigest); err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
		if err := durableRenameNoReplace(path, tomb); err != nil {
			return err
		}
		if err := verifyRemovalDigest(KindBytes, tomb, expectedDigest); err != nil {
			return err
		}
		if afterRename != nil {
			if err := afterRename(); err != nil {
				return err
			}
		}
		tombExists = true
	}
	if !tombExists {
		return nil
	}
	if _, err := os.Lstat(path); err == nil {
		return corruptionf("durable removal refused concurrent original and tomb for %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}
	return removeTreeChecked(tomb, afterRemoval, check)
}

func removeTreeChecked(path string, afterRemoval, check func() error) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || (!info.Mode().IsRegular() && !info.IsDir()) {
		return corruptionf("durable removal refused unsafe tomb entry %s", path)
	}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := removeTreeChecked(filepath.Join(path, entry.Name()), afterRemoval, check); err != nil {
				return err
			}
		}
	}
	if err := check(); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if afterRemoval != nil {
		return afterRemoval()
	}
	return nil
}

func removeDurablyWithEntries(kind TargetKind, path, expectedDigest string, entries []RemovalEntry, afterRename, afterRemoval, check func() error) error {
	if err := validateRemovalEntries(entries); err != nil {
		return corruptionf("durable removal for %s has invalid manifest: %v", path, err)
	}
	tomb := path + ".delete"
	_, pathErr := os.Lstat(path)
	_, tombErr := os.Lstat(tomb)
	pathExists := pathErr == nil
	tombExists := tombErr == nil
	if pathErr != nil && !os.IsNotExist(pathErr) {
		return pathErr
	}
	if tombErr != nil && !os.IsNotExist(tombErr) {
		return tombErr
	}
	if pathExists && tombExists {
		return corruptionf("durable removal refused simultaneous original and tomb for %s", path)
	}
	if pathExists {
		if err := verifyRemovalDigest(kind, path, expectedDigest); err != nil {
			return err
		}
		if err := validateRemovalTree(path, entries, true); err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
		if err := durableRenameNoReplace(path, tomb); err != nil {
			return err
		}
		if err := validateRemovalTree(tomb, entries, true); err != nil {
			return err
		}
		if afterRename != nil {
			if err := afterRename(); err != nil {
				return err
			}
		}
		tombExists = true
	}
	if !tombExists {
		return nil
	}
	if _, err := os.Lstat(path); err == nil {
		return corruptionf("durable removal refused concurrent original and tomb for %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := validateRemovalTree(tomb, entries, false); err != nil {
		return err
	}
	for index := len(entries) - 1; index >= 0; index-- {
		entry := entries[index]
		current := tomb
		if entry.RelativePath != "" {
			current = filepath.Join(tomb, filepath.FromSlash(entry.RelativePath))
		}
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if err := verifyRemovalEntry(current, info, entry); err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
		if err := os.Remove(current); err != nil {
			if entry.Kind == "directory" {
				return corruptionf("durable removal refused nonempty recorded directory %s: %v", current, err)
			}
			return err
		}
		if err := syncDirectory(filepath.Dir(current)); err != nil {
			return err
		}
		if afterRemoval != nil {
			if err := afterRemoval(); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRemovalTree(root string, entries []RemovalEntry, requireComplete bool) error {
	expected := make(map[string]RemovalEntry, len(entries))
	for _, entry := range entries {
		expected[entry.RelativePath] = entry
	}
	seen := make(map[string]struct{}, len(entries))
	err := filepath.Walk(root, func(current string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		if relative == "." {
			relative = ""
		} else {
			relative = filepath.ToSlash(relative)
		}
		entry, found := expected[relative]
		if !found {
			return corruptionf("durable removal refused unrecorded tomb entry %s", current)
		}
		if err := verifyRemovalEntry(current, info, entry); err != nil {
			return err
		}
		seen[relative] = struct{}{}
		return nil
	})
	if err != nil {
		return err
	}
	if requireComplete && len(seen) != len(entries) {
		return corruptionf("durable removal refused incomplete original tree %s", root)
	}
	return nil
}

func verifyRemovalEntry(path string, info os.FileInfo, entry RemovalEntry) error {
	if uint32(info.Mode().Perm()) != entry.Mode {
		return corruptionf("durable removal refused changed tomb entry %s", path)
	}
	if entry.Kind != "link" && info.Mode()&os.ModeSymlink != 0 {
		return corruptionf("durable removal refused changed tomb entry %s", path)
	}
	switch entry.Kind {
	case "link":
		if info.Mode()&os.ModeSymlink == 0 {
			return corruptionf("durable removal refused changed tomb entry %s", path)
		}
		destination, err := os.Readlink(path)
		if err != nil || destination != entry.LinkTarget {
			return corruptionf("durable removal refused changed tomb entry %s", path)
		}
	case "directory":
		if !info.IsDir() {
			return corruptionf("durable removal refused changed tomb entry %s", path)
		}
	case "file":
		if !info.Mode().IsRegular() {
			return corruptionf("durable removal refused changed tomb entry %s", path)
		}
		digest, err := DigestPath(path)
		if err != nil || digest != entry.Digest {
			return corruptionf("durable removal refused changed tomb entry %s", path)
		}
	default:
		return corruptionf("durable removal refused unknown tomb entry kind %q", entry.Kind)
	}
	return nil
}

func verifyRemovalDigest(kind TargetKind, path, expectedDigest string) error {
	digest, err := DigestTarget(kind, path)
	if err != nil {
		return corruptionf("durable removal cannot verify %s: %v", path, err)
	}
	if digest != expectedDigest {
		return corruptionf("durable removal refused %s digest %s, want %s", path, digest, expectedDigest)
	}
	return nil
}

func journalDigest(journal *Journal) (string, error) {
	payload, err := marshalJournal(journal)
	if err != nil {
		return "", err
	}
	return digestRegularPayload(payload, journalMode())
}

func (engine *Engine) removeJournalDurably(journal *Journal) error {
	if err := engine.checkOwnership(); err != nil {
		return err
	}
	// Every terminal journal removal funnels through here (committed
	// cleanup and completed rollback), so the retained per-write
	// boundary check is released with it. A failed removal leaves the
	// journal for recovery, which resumes rollback or cleanup — neither
	// commits new targets, so the gate is no longer needed either way.
	delete(engine.guards, journal.TransactionID)
	delete(engine.nsCache, journal.TransactionID)
	digest, err := journalDigest(journal)
	if err != nil {
		return err
	}
	return removeUnrecordedChecked(engine.journalPath(journal.TransactionID), digest, nil, nil, engine.checkOwnership)
}

func compareTargetRecords(left, right TargetRecord) int {
	if compared := bytes.Compare([]byte(left.Class), []byte(right.Class)); compared != 0 {
		return compared
	}
	return bytes.Compare([]byte(left.Identifier), []byte(right.Identifier))
}
