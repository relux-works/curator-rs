package transaction

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/relux-works/curator-rs/internal/privatedir"
)

const stagingCopyChunkSize = 32 * 1024

var stagingPrefixDigestDomain = []byte("curator-transaction-staging-prefix-v1\x00")

func (engine *Engine) stageTarget(journal *Journal, targetIndex int) error {
	target := &journal.Targets[targetIndex]
	for target.StagingIndex < len(target.StagingEntries) {
		entry := target.StagingEntries[target.StagingIndex]
		target.StagingActive = true
		target.StagingCreated = false
		target.StagingBytes = 0
		target.StagingPrefixDigest = ""
		target.StagingWriteBytes = 0
		target.StagingWriteDigest = ""
		if err := engine.saveJournal(journal); err != nil {
			return err
		}
		if err := engine.stageEntry(journal, targetIndex, entry); err != nil {
			return err
		}
		path := stagingEntryPath(target.StagedPath, entry.RelativePath)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if err := verifyRemovalEntry(path, info, entry); err != nil {
			return err
		}
		target.StagingIndex++
		target.StagingActive = false
		target.StagingCreated = false
		target.StagingBytes = 0
		target.StagingPrefixDigest = ""
		target.StagingWriteBytes = 0
		target.StagingWriteDigest = ""
		if err := engine.saveJournal(journal); err != nil {
			return err
		}
	}
	return nil
}

// Keep the exclusively created descriptor while copying. The desired mode may
// be read-only; reopening that path for writing would fail. The descriptor
// preserves write access without ever relaxing the staged or live inode mode.
func (engine *Engine) stageEntry(journal *Journal, targetIndex int, entry RemovalEntry) (result error) {
	file, err := engine.createStagingEntry(journal, targetIndex, entry)
	if err != nil {
		return err
	}
	if file != nil {
		defer func() { result = errors.Join(result, file.Close()) }()
	}
	journal.Targets[targetIndex].StagingCreated = true
	if err := engine.saveJournal(journal); err != nil {
		return err
	}
	if file != nil {
		return engine.copyStagingFile(journal, targetIndex, entry, file)
	}
	return nil
}

func (engine *Engine) createStagingEntry(journal *Journal, targetIndex int, entry RemovalEntry) (file *os.File, result error) {
	defer func() {
		if result != nil && file != nil {
			result = errors.Join(result, file.Close())
			file = nil
		}
	}()
	target := &journal.Targets[targetIndex]
	destination := stagingEntryPath(target.StagedPath, entry.RelativePath)
	source := stagingEntryPath(target.StagedSource, entry.RelativePath)
	if _, err := os.Lstat(destination); err == nil {
		return nil, corruptionf("staging entry already exists before creation: %s", destination)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	switch entry.Kind {
	case "link":
		// Link creation is complete: its destination string is all its content.
		if err := os.Symlink(entry.LinkTarget, destination); err != nil {
			return nil, err
		}
	case "directory":
		if err := makePublicationDirectory(destination, 0); err != nil {
			return nil, err
		}
		if err := os.Chmod(destination, os.FileMode(entry.Mode)); err != nil {
			return nil, err
		}
		if err := syncDirectory(destination); err != nil {
			return nil, err
		}
	case "file":
		info, err := os.Lstat(source)
		if err != nil {
			return nil, err
		}
		if err := verifyRemovalEntry(source, info, entry); err != nil {
			return nil, corruptionf("staging source entry changed before copy: %s", source)
		}
		if target.PrivateFile {
			if err := privatedir.ValidateFile(source); err != nil {
				return nil, fmt.Errorf("private transaction source: %w", err)
			}
		}
		file, result = createStagingFile(destination, target.PrivateFile)
		if result != nil {
			return file, result
		}
		if result = file.Chmod(os.FileMode(entry.Mode)); result != nil {
			return file, result
		}
		if result = file.Sync(); result != nil {
			return file, result
		}
	default:
		return nil, journalf("unknown staging entry kind %q", entry.Kind)
	}
	return file, syncDirectory(filepath.Dir(destination))
}

func createStagingFile(path string, private bool) (*os.File, error) {
	if private {
		return privatedir.Create(path, 0o600)
	}
	return createPublicationFile(path, 0)
}

func validatePrivateReplacement(target *TargetRecord, path string) error {
	if target.PrivateFile {
		if err := privatedir.ValidateFile(path); err != nil {
			return fmt.Errorf("private transaction replacement: %w", err)
		}
	}
	return nil
}

func (engine *Engine) copyStagingFile(journal *Journal, targetIndex int, entry RemovalEntry, destination *os.File) (result error) {
	target := &journal.Targets[targetIndex]
	sourcePath := stagingEntryPath(target.StagedSource, entry.RelativePath)
	source, err := os.Open(sourcePath) // #nosec G304 -- caller-selected private staging source
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, source.Close()) }()
	buffer := make([]byte, stagingCopyChunkSize)
	prefix := sha256.New()
	_, _ = prefix.Write(stagingPrefixDigestDomain)
	for {
		count, readErr := source.Read(buffer)
		if count > 0 {
			_, _ = prefix.Write(buffer[:count])
			target.StagingWriteBytes = target.StagingBytes + int64(count)
			target.StagingWriteDigest = "sha256:" + hex.EncodeToString(prefix.Sum(nil))
			if err := engine.saveJournal(journal); err != nil {
				return err
			}
			written, err := destination.Write(buffer[:count])
			if err != nil {
				return err
			}
			if written != count {
				return io.ErrShortWrite
			}
			if err := destination.Sync(); err != nil {
				return err
			}
			if err := engine.emit(journal, targetIndex, PointAfterStagingChunkSync); err != nil {
				return err
			}
			target.StagingBytes = target.StagingWriteBytes
			target.StagingPrefixDigest = target.StagingWriteDigest
			target.StagingWriteBytes = 0
			target.StagingWriteDigest = ""
			if err := engine.saveJournal(journal); err != nil {
				return err
			}
			if err := engine.emit(journal, targetIndex, PointDuringStagingCopy); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	return nil
}

func (engine *Engine) discardPreparing(journal *Journal) error {
	if journal.Phase != PhasePreparing {
		return journalf("discard preparation in phase %q", journal.Phase)
	}
	if err := engine.resumeRecordedRemoval(journal); err != nil {
		return err
	}
	for index := len(journal.Targets) - 1; index >= 0; index-- {
		target := &journal.Targets[index]
		if target.StagedPath == "" {
			continue
		}
		if target.StagingDiscarded {
			if digest, err := target.digest(target.StagedPath); err != nil {
				return err
			} else if digest != DigestAbsent {
				return corruptionf("discarded preparation staging reappeared: %s", target.StagedPath)
			}
			continue
		}
		if err := validatePreparingTarget(target); err != nil {
			return err
		}
		digest, err := target.digest(target.StagedPath)
		if err != nil {
			return err
		}
		if digest == DigestAbsent {
			continue
		}
		entries, err := captureRemovalEntries(target.Kind, target.StagedPath, digest)
		if err != nil {
			return err
		}
		if err := validatePreparingTarget(target); err != nil {
			return err
		}
		journal.RemovalPath = target.StagedPath
		journal.RemovalDigest = digest
		journal.RemovalEntries = entries
		if err := engine.saveJournal(journal); err != nil {
			journal.RemovalPath = ""
			journal.RemovalDigest = ""
			journal.RemovalEntries = nil
			return err
		}
		if err := engine.finishRecordedRemoval(journal, removalCandidate{
			targetIndex: index, kind: target.Kind, path: target.StagedPath, digest: digest,
		}); err != nil {
			return err
		}
	}
	for index := range journal.Targets {
		target := &journal.Targets[index]
		target.StagedSource = ""
		target.StagingEntries = nil
		target.StagingIndex = 0
		target.StagingActive = false
		target.StagingCreated = false
		target.StagingBytes = 0
		target.StagingPrefixDigest = ""
		target.StagingWriteBytes = 0
		target.StagingWriteDigest = ""
		target.StagingDiscarded = false
	}
	journal.Phase = PhaseRollbackCleanup
	if err := engine.saveJournal(journal); err != nil {
		return err
	}
	return engine.rollback(journal)
}

func validatePreparingTarget(target *TargetRecord) error {
	if target.StagedPath == "" {
		return nil
	}
	if target.StagingIndex < 0 || target.StagingIndex > len(target.StagingEntries) || (target.StagingActive && target.StagingIndex == len(target.StagingEntries)) {
		return journalf("staging progress for %s/%s is invalid", target.Class, target.Identifier)
	}
	positions := make(map[string]int, len(target.StagingEntries))
	for index, entry := range target.StagingEntries {
		positions[entry.RelativePath] = index
	}
	seen := make(map[int]struct{}, target.StagingIndex+1)
	_, rootErr := os.Lstat(target.StagedPath)
	if os.IsNotExist(rootErr) {
		if target.StagingIndex != 0 || target.StagingCreated || target.StagingBytes != 0 || target.StagingPrefixDigest != "" || target.StagingWriteBytes != 0 || target.StagingWriteDigest != "" {
			return corruptionf("preparing target %s/%s lost recorded staging", target.Class, target.Identifier)
		}
		return nil
	}
	if rootErr != nil {
		return rootErr
	}
	err := filepath.Walk(target.StagedPath, func(current string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(target.StagedPath, current)
		if err != nil {
			return err
		}
		if relative == "." {
			relative = ""
		} else {
			relative = filepath.ToSlash(relative)
		}
		position, found := positions[relative]
		if !found {
			return corruptionf("preparing target %s/%s contains unrecorded staging entry %s", target.Class, target.Identifier, current)
		}
		entry := target.StagingEntries[position]
		switch {
		case position < target.StagingIndex:
			if err := verifyRemovalEntry(current, info, entry); err != nil {
				return err
			}
		case position == target.StagingIndex && target.StagingActive:
			if err := validateActiveStagingEntry(target, current, info, entry); err != nil {
				return err
			}
		default:
			return corruptionf("preparing target %s/%s contains staging beyond durable progress: %s", target.Class, target.Identifier, current)
		}
		seen[position] = struct{}{}
		return nil
	})
	if err != nil {
		return err
	}
	for index := 0; index < target.StagingIndex; index++ {
		if _, found := seen[index]; !found {
			return corruptionf("preparing target %s/%s is missing completed staging entry %q", target.Class, target.Identifier, target.StagingEntries[index].RelativePath)
		}
	}
	if target.StagingActive && target.StagingCreated {
		if _, found := seen[target.StagingIndex]; !found {
			return corruptionf("preparing target %s/%s is missing active staging entry", target.Class, target.Identifier)
		}
	}
	return nil
}

func validateActiveStagingEntry(target *TargetRecord, path string, info os.FileInfo, entry RemovalEntry) (result error) {
	if entry.Kind == "link" {
		// A link staging entry is created atomically, so the only state it can
		// durably be in is exactly the recorded one, with no byte progress.
		if err := verifyRemovalEntry(path, info, entry); err != nil {
			return corruptionf("preparing target contains changed active staging link %s", path)
		}
		if target.StagingBytes != 0 || target.StagingPrefixDigest != "" ||
			target.StagingWriteBytes != 0 || target.StagingWriteDigest != "" {
			return corruptionf("preparing target records byte progress for staging link %s", path)
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return corruptionf("preparing target contains unsafe active staging entry %s", path)
	}
	if entry.Kind == "directory" {
		if !info.IsDir() || (target.StagingCreated && uint32(info.Mode().Perm()) != entry.Mode) {
			return corruptionf("preparing target contains changed active staging directory %s", path)
		}
		return nil
	}
	if entry.Kind != "file" || !info.Mode().IsRegular() {
		return corruptionf("preparing target contains changed active staging entry %s", path)
	}
	if !target.StagingCreated {
		if info.Size() != 0 || target.StagingBytes != 0 || target.StagingPrefixDigest != "" {
			return corruptionf("preparing target contains bytes before active staging ownership %s", path)
		}
		return nil
	}
	if uint32(info.Mode().Perm()) != entry.Mode {
		return corruptionf("preparing target contains changed active staging mode %s", path)
	}
	source := stagingEntryPath(target.StagedSource, entry.RelativePath)
	sourceInfo, err := os.Lstat(source)
	if err != nil {
		return corruptionf("cannot verify partial staging source %s: %v", source, err)
	}
	if err := verifyRemovalEntry(source, sourceInfo, entry); err != nil {
		return corruptionf("partial staging source changed: %s", source)
	}
	if target.StagingBytes < 0 || target.StagingBytes > sourceInfo.Size() {
		return corruptionf("recorded partial staging size is invalid: %s", path)
	}
	if target.StagingWriteBytes > sourceInfo.Size() {
		return corruptionf("recorded staging write-ahead size is invalid: %s", path)
	}
	if target.StagingWriteBytes != 0 {
		expectedWriteBytes := target.StagingBytes + stagingCopyChunkSize
		if expectedWriteBytes > sourceInfo.Size() {
			expectedWriteBytes = sourceInfo.Size()
		}
		if target.StagingWriteBytes != expectedWriteBytes {
			return corruptionf("staging write-ahead range is not canonical: %s", path)
		}
	}
	maximumSize := target.StagingBytes
	if target.StagingWriteBytes != 0 {
		maximumSize = target.StagingWriteBytes
	}
	if info.Size() < target.StagingBytes || info.Size() > maximumSize {
		return corruptionf("partial staging size is outside durable ownership: %s", path)
	}
	if target.StagingWriteBytes != 0 {
		pendingSource, err := os.Open(source) // #nosec G304 -- recorded staging source
		if err != nil {
			return err
		}
		pendingDigest, digestErr := stagingPrefixDigest(io.LimitReader(pendingSource, target.StagingWriteBytes))
		closeErr := pendingSource.Close()
		if err := errors.Join(digestErr, closeErr); err != nil {
			return err
		}
		if pendingDigest != target.StagingWriteDigest {
			return corruptionf("staging write-ahead digest changed from source: %s", path)
		}
	}
	if info.Size() == 0 {
		if target.StagingBytes != 0 || target.StagingPrefixDigest != "" {
			return corruptionf("empty partial staging disagrees with durable progress: %s", path)
		}
		return nil
	}
	stagedFile, err := os.Open(path) // #nosec G304 -- validated transaction sidecar
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stagedFile.Close()) }()
	sourceFile, err := os.Open(source) // #nosec G304 -- recorded staging source
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, sourceFile.Close()) }()
	stagedDigest, err := stagingPrefixDigest(stagedFile)
	if err != nil {
		return err
	}
	sourceDigest, err := stagingPrefixDigest(io.LimitReader(sourceFile, info.Size()))
	if err != nil {
		return err
	}
	if stagedDigest != sourceDigest {
		return corruptionf("partial staging bytes changed from durable source prefix: %s", path)
	}
	if info.Size() == target.StagingBytes && stagedDigest != target.StagingPrefixDigest {
		return corruptionf("partial staging bytes changed from durable progress: %s", path)
	}
	return nil
}

func stagingPrefixDigest(reader io.Reader) (string, error) {
	hash := sha256.New()
	_, _ = hash.Write(stagingPrefixDigestDomain)
	if _, err := io.Copy(hash, reader); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func stagingEntryPath(root, relative string) string {
	if relative == "" {
		return root
	}
	return filepath.Join(root, filepath.FromSlash(relative))
}
