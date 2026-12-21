package transaction

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/relux-works/curator-rs/internal/envauthority"
	"github.com/relux-works/curator-rs/internal/managerlock"
	"github.com/relux-works/curator-rs/internal/privatedir"
	"github.com/relux-works/curator-rs/internal/staging"
)

// Engine owns journals beneath one manager home. It does not acquire locks;
// every mutating or journal-reading entry point requires the caller's witness.
type Engine struct {
	mu               sync.Mutex
	home             string
	commitCheck      CommitCheck
	commitLock       HomeLock // scoped to Prepare/Commit/Recover while mu is held
	journalRoot      string
	hooks            Hooks
	syncStagedParent func(string) error
	// guards retains the in-memory per-write boundary check of every
	// prepared transaction, keyed by transaction id. A transaction
	// prepared without a check has no entry; a journal resumed after a
	// restart re-verifies its durable proof instead, and only a legacy
	// journal (nil proof) skips the gate.
	guards map[string]BoundaryCheck
	// nsCache retains canonical namespace resolutions per transaction,
	// keyed by transaction id then the exact input path. Each entry holds
	// the resolved path or the resolution error from the first walk in the
	// current recheck epoch. checkBoundary invalidates the transaction's
	// entry on every per-write recheck, so the next save re-walks the
	// filesystem; legacy journals without a recheck bypass the cache and
	// walk every save. The cache never crosses transactions or engines.
	// All callers hold mu.
	nsCache map[string]map[string]canonicalCacheEntry
	// canonicalResolver resolves one absolute path for namespace
	// validation. Nil means canonicalNamespacePath. Tests inject a
	// counting wrapper to prove hit/miss behavior.
	canonicalResolver func(string) (string, error)
}

// canonicalCacheEntry is one cached canonicalization: the resolved path on
// success, or the resolution error the walk returned.
type canonicalCacheEntry struct {
	resolved string
	err      error
}

// New constructs an engine without creating manager-home state.
func New(home string, options ...Option) (*Engine, error) {
	if home == "" {
		return nil, fmt.Errorf("manager home is empty")
	}
	absolute, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	engine := &Engine{
		home:             filepath.Clean(absolute),
		journalRoot:      filepath.Join(filepath.Clean(absolute), "state", "transactions", "v1"),
		syncStagedParent: syncDirectory,
		guards:           map[string]BoundaryCheck{},
		nsCache:          map[string]map[string]canonicalCacheEntry{},
	}
	for _, option := range options {
		if option != nil {
			option(engine)
		}
	}
	return engine, nil
}

// Prepare creates the durable journal before copying deterministic sibling
// staging targets. Live targets are not changed. Preparation is kept under the
// home lock so one transaction id cannot race another process.
func (engine *Engine) Prepare(lock HomeLock, plan Plan) (*Journal, error) {
	if err := requireHomeLock(lock); err != nil {
		return nil, err
	}
	if err := envauthority.Validate(engine.home); err != nil {
		return nil, err
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	engine.commitLock = lock
	defer func() { engine.commitLock = nil }()
	if err := engine.checkOwnership(); err != nil {
		return nil, err
	}

	journal, _, err := engine.buildJournal(plan)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(engine.journalPath(journal.TransactionID)); err == nil {
		return nil, fmt.Errorf("transaction %s already exists", journal.TransactionID)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := engine.saveJournal(journal); err != nil {
		return nil, err
	}
	prepared := false
	defer func() {
		if !prepared {
			_ = engine.removePreparedSidecars(journal)
		}
	}()
	for index := range journal.Targets {
		target := &journal.Targets[index]
		if target.StagedPath == "" {
			continue
		}
		if err := engine.stageTarget(journal, index); err != nil {
			return nil, engine.abortPreparation(journal, err)
		}
		if err := validatePrivateReplacement(target, target.StagedPath); err != nil {
			return nil, engine.abortPreparation(journal, err)
		}
		got, err := target.digest(target.StagedPath)
		if err != nil || got != target.DesiredDigest {
			if err == nil {
				err = corruptionf("staged target %s/%s digest %s, want %s", target.Class, target.Identifier, got, target.DesiredDigest)
			}
			return nil, engine.abortPreparation(journal, err)
		}
		if err := engine.syncStagedParent(filepath.Dir(target.StagedPath)); err != nil {
			return nil, engine.abortPreparation(journal, err)
		}
	}
	for index := range journal.Targets {
		journal.Targets[index].StagedSource = ""
		journal.Targets[index].StagingEntries = nil
		journal.Targets[index].StagingIndex = 0
		journal.Targets[index].StagingActive = false
		journal.Targets[index].StagingCreated = false
		journal.Targets[index].StagingBytes = 0
		journal.Targets[index].StagingPrefixDigest = ""
		journal.Targets[index].StagingWriteBytes = 0
		journal.Targets[index].StagingWriteDigest = ""
		journal.Targets[index].StagingDiscarded = false
	}
	journal.Phase = PhasePrepared
	if err := engine.saveJournal(journal); err != nil {
		return nil, engine.abortPreparation(journal, err)
	}
	if err := engine.emit(journal, -1, PointPrepared); err != nil {
		return nil, engine.abortPreparation(journal, err)
	}
	prepared = true
	if plan.BoundaryCheck != nil {
		engine.guards[journal.TransactionID] = plan.BoundaryCheck
	}
	return cloneJournal(journal), nil
}

func (engine *Engine) buildJournal(plan Plan) (*Journal, []string, error) {
	if !transactionIDPattern.MatchString(plan.TransactionID) {
		return nil, nil, fmt.Errorf("invalid transaction id")
	}
	if plan.ProjectIdentity == "" || !validText(plan.ProjectIdentity) {
		return nil, nil, fmt.Errorf("invalid project identity")
	}
	if len(plan.Targets) == 0 {
		return nil, nil, fmt.Errorf("transaction has no targets")
	}
	keys := append([]string(nil), plan.ReferencedBuildKeys...)
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare([]byte(keys[i]), []byte(keys[j])) < 0 })
	if !sortedUniqueStrings(keys) && len(keys) > 0 {
		return nil, nil, fmt.Errorf("referenced build keys must be nonempty and unique")
	}
	targets := append([]Target(nil), plan.Targets...)
	sort.Slice(targets, func(i, j int) bool {
		if compared := bytes.Compare([]byte(targets[i].Class), []byte(targets[j].Class)); compared != 0 {
			return compared < 0
		}
		return bytes.Compare([]byte(targets[i].Identifier), []byte(targets[j].Identifier)) < 0
	})
	journal := &Journal{
		ReadInputs:          cloneReadInputs(plan.ReadInputs),
		Schema:              journalSchema,
		TransactionID:       plan.TransactionID,
		ProjectIdentity:     plan.ProjectIdentity,
		Phase:               PhasePreparing,
		ReferencedBuildKeys: keys,
		Targets:             make([]TargetRecord, len(targets)),
		BoundaryProof:       cloneDurableProof(plan.BoundaryProof),
	}
	if journal.BoundaryProof == nil && plan.BoundaryCheck != nil {
		journal.BoundaryProof = &staging.DurableSnapshot{}
	}
	sources := make([]string, len(targets))
	livePaths := make(map[string]struct{}, len(targets))
	for index, target := range targets {
		if target.Class == "" || target.Identifier == "" || !validText(target.Class) || !validText(target.Identifier) {
			return nil, nil, fmt.Errorf("target %d has invalid class or identifier", index)
		}
		if !target.Kind.valid() {
			return nil, nil, fmt.Errorf("target %s/%s has invalid kind %q", target.Class, target.Identifier, target.Kind)
		}
		if target.Kind == KindEntry && target.PreimageDigest == "" {
			return nil, nil, fmt.Errorf("target %s/%s owns a directory entry and must expect a preimage digest", target.Class, target.Identifier)
		}
		if index > 0 && target.Class == targets[index-1].Class && target.Identifier == targets[index-1].Identifier {
			return nil, nil, fmt.Errorf("duplicate transaction target %s/%s", target.Class, target.Identifier)
		}
		if (target.PreimageDigest == "") == (target.ExpectedGeneration == "") {
			return nil, nil, fmt.Errorf("target %s/%s must have exactly one preimage expectation", target.Class, target.Identifier)
		}
		if target.PreimageDigest != "" && !validDigest(target.PreimageDigest) {
			return nil, nil, fmt.Errorf("target %s/%s has invalid preimage digest", target.Class, target.Identifier)
		}
		live, err := filepath.Abs(target.LivePath)
		if err != nil || target.LivePath == "" {
			return nil, nil, fmt.Errorf("target %s/%s live path is invalid", target.Class, target.Identifier)
		}
		live = filepath.Clean(live)
		if _, duplicate := livePaths[live]; duplicate {
			return nil, nil, fmt.Errorf("multiple transaction targets share live path %s", live)
		}
		livePaths[live] = struct{}{}
		if err := validateGenerationPath(target.GenerationPath); err != nil {
			return nil, nil, fmt.Errorf("target %s/%s: %w", target.Class, target.Identifier, err)
		}
		desiredDigest := DigestAbsent
		stagedPath := ""
		stagedSource := ""
		var stagingEntries []RemovalEntry
		if target.StagedSource != "" {
			source, err := filepath.Abs(target.StagedSource)
			if err != nil {
				return nil, nil, err
			}
			source = filepath.Clean(source)
			if target.PrivateFile {
				if err := privatedir.ValidateFile(source); err != nil {
					return nil, nil, fmt.Errorf("private transaction source: %w", err)
				}
			}
			if source == live {
				return nil, nil, fmt.Errorf("target %s/%s stages from its live path", target.Class, target.Identifier)
			}
			desiredDigest, err = DigestTarget(target.Kind, source)
			if err != nil || desiredDigest == DigestAbsent {
				if err == nil {
					err = fmt.Errorf("staged source is absent")
				}
				return nil, nil, fmt.Errorf("target %s/%s: %w", target.Class, target.Identifier, err)
			}
			sources[index] = source
			stagedSource = source
			stagedPath = sidecarPath(live, plan.TransactionID, index, "desired")
			stagingEntries, err = captureRemovalEntries(target.Kind, source, desiredDigest)
			if err != nil {
				return nil, nil, fmt.Errorf("target %s/%s: capture staging manifest: %w", target.Class, target.Identifier, err)
			}
		}
		record := TargetRecord{
			PrivateFile:        target.PrivateFile,
			Class:              target.Class,
			Identifier:         target.Identifier,
			Kind:               target.Kind,
			LivePath:           live,
			StagedPath:         stagedPath,
			StagedSource:       stagedSource,
			StagingEntries:     stagingEntries,
			PreimageDigest:     target.PreimageDigest,
			ExpectedGeneration: target.ExpectedGeneration,
			GenerationPath:     target.GenerationPath,
			BackupPath:         sidecarPath(live, plan.TransactionID, index, "backup"),
			RollbackPath:       sidecarPath(live, plan.TransactionID, index, "rollback"),
			DesiredDigest:      desiredDigest,
			State:              StatePending,
		}
		for _, sidecar := range []string{record.StagedPath, record.BackupPath, record.RollbackPath} {
			if sidecar == "" {
				continue
			}
			if _, err := os.Lstat(sidecar); err == nil {
				return nil, nil, corruptionf("unreferenced transaction sidecar exists: %s", sidecar)
			} else if !os.IsNotExist(err) {
				return nil, nil, err
			}
		}
		journal.Targets[index] = record
	}
	if err := engine.validateJournal(journal); err != nil {
		return nil, nil, err
	}
	return journal, sources, nil
}

func validateGenerationPath(path string) error {
	if path == "" {
		return nil
	}
	clean := filepath.Clean(filepath.FromSlash(path))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("generation path escapes the live target")
	}
	return nil
}

func (engine *Engine) abortPreparation(journal *Journal, cause error) error {
	if journal.Phase == PhasePreparing {
		if err := engine.discardPreparing(journal); err != nil {
			return errors.Join(cause, err)
		}
		return cause
	}
	journal.Phase = PhaseRollingBack
	if err := engine.saveJournal(journal); err != nil {
		return errors.Join(cause, err)
	}
	if err := engine.rollback(journal); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// Commit resumes a prepared or interrupted commit by id. Any ordinary commit
// failure durably switches the journal to rollback before restoring targets.
func (engine *Engine) Commit(lock HomeLock, transactionID string) error {
	if err := requireHomeLock(lock); err != nil {
		return err
	}
	if err := envauthority.Validate(engine.home); err != nil {
		return err
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	engine.commitLock = lock
	defer func() { engine.commitLock = nil }()
	journal, err := engine.loadJournal(transactionID)
	if err != nil {
		return err
	}
	return engine.resume(journal)
}

// Recover processes every journal in unsigned transaction-id order. Recovery
// is home-scoped and intentionally does not accept a current project filter.
func (engine *Engine) Recover(lock HomeLock) error {
	_, err := engine.RecoverWithOutcome(lock)
	return err
}

// RecoverWithOutcome runs the same recovery loop and reports whether a nonempty
// inventory was recovered. True with an authority refusal reports completed
// intent before further recovery was stopped. False with an error does not mean
// zero writes: earlier journals may already have completed. Unsupported authority
// refuses before the recovery observer or any journal write.
func (engine *Engine) RecoverWithOutcome(lock HomeLock) (bool, error) {
	if err := requireHomeLock(lock); err != nil {
		return false, err
	}
	if err := envauthority.Validate(engine.home); err != nil {
		return false, err
	}
	if engine.hooks.ObserveRecovery != nil {
		engine.hooks.ObserveRecovery()
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	engine.commitLock = lock
	defer func() { engine.commitLock = nil }()
	ids, err := engine.journalIDs()
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		journal, err := engine.loadJournal(id)
		if err != nil {
			return false, err
		}
		if err := engine.resume(journal); err != nil {
			return false, fmt.Errorf("recover transaction %s: %w", id, err)
		}
		// Completed durable intent can change authority. Stop before another
		// journal or the caller publishes anything under the recovered marker.
		if err := envauthority.Validate(engine.home); err != nil {
			return true, fmt.Errorf("%w; previously pending transaction recovery completed", err)
		}
	}
	return len(ids) != 0, nil
}

func (engine *Engine) resume(journal *Journal) error {
	switch journal.Phase {
	case PhasePreparing:
		return engine.discardPreparing(journal)
	case PhasePrepared, PhaseCommitting:
		return engine.commit(journal)
	case PhaseCleanup:
		return engine.cleanupCommitted(journal)
	case PhaseRollingBack, PhaseRollbackCleanup:
		return engine.rollback(journal)
	default:
		return journalf("unsupported recovery phase %q", journal.Phase)
	}
}

func (engine *Engine) commit(journal *Journal) error {
	if err := engine.checkCommit(journal); err != nil {
		return engine.abortPreparation(journal, err)
	}
	if journal.Phase == PhasePrepared {
		journal.Phase = PhaseCommitting
		if err := engine.saveJournal(journal); err != nil {
			return err
		}
	}
	for index := range journal.Targets {
		if err := engine.commitTarget(journal, index); err != nil {
			journal.Phase = PhaseRollingBack
			if saveErr := engine.saveJournal(journal); saveErr != nil {
				return errors.Join(err, saveErr)
			}
			return errors.Join(err, engine.rollback(journal))
		}
	}
	journal.Phase = PhaseCleanup
	if err := engine.saveJournal(journal); err != nil {
		return err
	}
	if err := engine.emit(journal, -1, PointBeforeCleanup); err != nil {
		return err
	}
	return engine.cleanupCommitted(journal)
}

func (engine *Engine) commitTarget(journal *Journal, index int) error {
	target := &journal.Targets[index]
	if target.Kind == KindExchange {
		return engine.commitExchange(journal, index)
	}
	switch target.State {
	case StatePending:
		if err := engine.recoverPendingBackup(target); err != nil {
			return err
		}
		if target.State == StateBackedUp {
			// A prior process may have crashed after the durable backup rename
			// but before recording it. Persist the recovered state before the
			// desired swap, exactly like the ordinary backup path below.
			if err := engine.saveJournal(journal); err != nil {
				return err
			}
		}
		if target.State == StatePending {
			if err := engine.emit(journal, index, PointBeforeBackup); err != nil {
				return err
			}
			if err := verifyPreimage(target); err != nil {
				return err
			}
			digest, err := target.digest(target.LivePath)
			if err != nil {
				return err
			}
			if target.PreimageDigest != "" && digest != target.PreimageDigest {
				return corruptionf("target %s/%s changed before backup", target.Class, target.Identifier)
			}
			if digest != DigestAbsent {
				if err := engine.checkBoundary(journal, index); err != nil {
					return err
				}
				if err := engine.renameNoReplace(target.LivePath, target.BackupPath); err != nil {
					return err
				}
				if err := syncTree(target.BackupPath); err != nil {
					return err
				}
				captured, err := target.digest(target.BackupPath)
				if err != nil {
					return err
				}
				if captured != digest {
					if restoreErr := engine.renameNoReplace(target.BackupPath, target.LivePath); restoreErr != nil {
						return errors.Join(corruptionf("target %s/%s changed while backing up", target.Class, target.Identifier), restoreErr)
					}
					return corruptionf("target %s/%s changed while backing up", target.Class, target.Identifier)
				}
				digest = captured
			}
			target.BackupDigest = digest
			if err := engine.emit(journal, index, PointAfterBackup); err != nil {
				return err
			}
			target.State = StateBackedUp
			if err := engine.saveJournal(journal); err != nil {
				return err
			}
		}
		fallthrough
	case StateBackedUp:
		current, err := target.digest(target.LivePath)
		if err != nil {
			return err
		}
		if current == target.DesiredDigest {
			if err := validatePrivateReplacement(target, target.LivePath); err != nil {
				return err
			}
			target.State = StateCommitted
			if err := engine.saveJournal(journal); err != nil {
				return err
			}
			return engine.emit(journal, index, PointTargetCommitted)
		}
		if current != DigestAbsent {
			return corruptionf("target %s/%s contains unknown bytes before install", target.Class, target.Identifier)
		}
		if err := engine.emit(journal, index, PointBeforeInstall); err != nil {
			return err
		}
		if target.DesiredDigest != DigestAbsent {
			if err := validatePrivateReplacement(target, target.StagedPath); err != nil {
				return err
			}
			stagedDigest, err := target.digest(target.StagedPath)
			if err != nil || stagedDigest != target.DesiredDigest {
				if err == nil {
					err = corruptionf("staged target %s/%s digest changed", target.Class, target.Identifier)
				}
				return err
			}
			if err := engine.checkBoundary(journal, index); err != nil {
				return err
			}
			// The caller's last boundary callback can itself expose a changed
			// sidecar. Recheck privacy after that callback, before publication.
			if err := validatePrivateReplacement(target, target.StagedPath); err != nil {
				return err
			}
			if err := engine.renameNoReplace(target.StagedPath, target.LivePath); err != nil {
				return err
			}
			if err := syncTree(target.LivePath); err != nil {
				return err
			}
		}
		if err := engine.emit(journal, index, PointAfterInstall); err != nil {
			return err
		}
		target.State = StateCommitted
		if err := engine.saveJournal(journal); err != nil {
			return err
		}
		return engine.emit(journal, index, PointTargetCommitted)
	case StateCommitted:
		if err := validatePrivateReplacement(target, target.LivePath); err != nil {
			return err
		}
		current, err := target.digest(target.LivePath)
		if err != nil {
			return err
		}
		if current != target.DesiredDigest {
			return corruptionf("committed target %s/%s digest %s, want %s", target.Class, target.Identifier, current, target.DesiredDigest)
		}
		return nil
	default:
		return journalf("target %s/%s has state %q during commit", target.Class, target.Identifier, target.State)
	}
}

// checkBoundary runs the transaction's per-write boundary recheck for one
// target. The caller holds the engine mutex and calls this immediately
// before a live mutation, after all verification of the bytes involved. A
// retained in-memory check covers the same-process commit; a journal
// resumed after a restart re-verifies its durable proof instead, and only
// a legacy journal (nil proof) skips the gate. A protected journal whose
// proof cannot be restored fails closed. Rollback never calls this: a
// refusal must restore published state, not refuse the restoration.
//
// This is also the per-write invalidation seam for the canonical namespace
// cache: the entry is dropped before the recheck runs, so the recheck
// itself always re-walks the live filesystem and the next journal save
// after it re-resolves every path. A symlink swapped between two saves in
// one epoch is therefore still caught here, and the transaction refuses as
// before.
func (engine *Engine) checkBoundary(journal *Journal, index int) error {
	if err := engine.checkOwnership(); err != nil {
		return err
	}
	if err := engine.checkCommit(journal); err != nil {
		return err
	}
	if err := checkReadInputs(journal.ReadInputs); err != nil {
		return err
	}
	delete(engine.nsCache, journal.TransactionID)
	if guard := engine.guards[journal.TransactionID]; guard != nil {
		return guard(index, journal.Targets[index].LivePath)
	}
	proof := journal.BoundaryProof
	if proof == nil {
		return nil
	}
	if len(proof.Targets) == 0 {
		return fmt.Errorf("boundary_identity_unreadable: boundary proof has no recorded targets")
	}
	target := journal.Targets[index]
	var stagingKind string
	switch target.Kind {
	case KindBytes:
		stagingKind = staging.KindBytes
	case KindEntry:
		stagingKind = staging.KindEntry
	default:
		return fmt.Errorf("boundary_identity_unreadable: unknown target kind %q", target.Kind)
	}
	return staging.RecheckDurableOne(staging.Target{LivePath: target.LivePath, Kind: stagingKind}, *proof)
}

// namespaceRecheckPresent reports whether the transaction carries a
// per-write recheck: an in-memory guard, a durable proof, or both. Only
// then is the canonical cache allowed; legacy journals walk every save.
func (engine *Engine) namespaceRecheckPresent(journal *Journal) bool {
	if engine.guards[journal.TransactionID] != nil {
		return true
	}
	return journal.BoundaryProof != nil
}

// resolveCanonical walks one path without caching, through the test seam
// when one is installed.
func (engine *Engine) resolveCanonical(path string) (string, error) {
	if engine.canonicalResolver != nil {
		return engine.canonicalResolver(path)
	}
	return canonicalNamespacePath(path)
}

// resolveTargetPath canonicalizes one target path without caching. It
// mirrors canonicalNamespaceTargetPath exactly; the parent walk goes
// through the same test seam as resolveCanonical.
func (engine *Engine) resolveTargetPath(path string, entry bool) (string, error) {
	if !entry {
		return engine.resolveCanonical(path)
	}
	if path == "" || !validText(path) || !filepath.IsAbs(path) {
		return "", fmt.Errorf("path is not valid absolute filesystem text")
	}
	absolute := filepath.Clean(path)
	parent := filepath.Dir(absolute)
	if parent == absolute {
		return absolute, nil
	}
	resolvedParent, err := engine.resolveCanonical(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(absolute)), nil
}

// cachedCanonicalPath returns the cached resolution for the exact input
// path, walking and storing it on the first use in the epoch.
func (engine *Engine) cachedCanonicalPath(transactionID, path string) (string, error) {
	if engine.nsCache == nil {
		engine.nsCache = map[string]map[string]canonicalCacheEntry{}
	}
	cache := engine.nsCache[transactionID]
	if cache == nil {
		cache = map[string]canonicalCacheEntry{}
		engine.nsCache[transactionID] = cache
	}
	if entry, ok := cache[path]; ok {
		return entry.resolved, entry.err
	}
	resolved, err := engine.resolveCanonical(path)
	cache[path] = canonicalCacheEntry{resolved: resolved, err: err}
	return resolved, err
}

// cachedCanonicalTargetPath canonicalizes one target path with the parent
// walk served from the transaction's cache. It mirrors
// canonicalNamespaceTargetPath exactly.
func (engine *Engine) cachedCanonicalTargetPath(transactionID, path string, entry bool) (string, error) {
	if !entry {
		return engine.cachedCanonicalPath(transactionID, path)
	}
	if path == "" || !validText(path) || !filepath.IsAbs(path) {
		return "", fmt.Errorf("path is not valid absolute filesystem text")
	}
	absolute := filepath.Clean(path)
	parent := filepath.Dir(absolute)
	if parent == absolute {
		return absolute, nil
	}
	resolvedParent, err := engine.cachedCanonicalPath(transactionID, parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(absolute)), nil
}

func (engine *Engine) recoverPendingBackup(target *TargetRecord) error {
	backupDigest, err := target.digest(target.BackupPath)
	if err != nil {
		return err
	}
	if backupDigest == DigestAbsent {
		return nil
	}
	liveDigest, err := target.digest(target.LivePath)
	if err != nil {
		return err
	}
	if liveDigest != DigestAbsent {
		return corruptionf("target %s/%s has both a pending backup and live bytes", target.Class, target.Identifier)
	}
	if target.PreimageDigest != "" && backupDigest != target.PreimageDigest {
		return corruptionf("pending backup for %s/%s has unknown bytes", target.Class, target.Identifier)
	}
	if target.ExpectedGeneration != "" {
		if err := verifyGenerationAt(target, target.BackupPath); err != nil {
			return err
		}
	}
	target.BackupDigest = backupDigest
	target.State = StateBackedUp
	return nil
}

func verifyPreimage(target *TargetRecord) error {
	if target.PreimageDigest != "" {
		current, err := target.digest(target.LivePath)
		if err != nil {
			return err
		}
		if current != target.PreimageDigest {
			return corruptionf("target %s/%s preimage digest %s, want %s", target.Class, target.Identifier, current, target.PreimageDigest)
		}
		return nil
	}
	return verifyGenerationAt(target, target.LivePath)
}

func verifyGenerationAt(target *TargetRecord, root string) error {
	path := root
	if target.GenerationPath != "" {
		path = filepath.Join(root, filepath.FromSlash(target.GenerationPath))
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 1024*1024 {
		return corruptionf("target %s/%s generation is unavailable or unsafe", target.Class, target.Identifier)
	}
	file, err := os.Open(path) // #nosec G304 -- path is constrained to the selected live target
	if err != nil {
		return err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(info, after) || !after.Mode().IsRegular() {
		_ = file.Close()
		return corruptionf("target %s/%s generation changed while opening", target.Class, target.Identifier)
	}
	payload, readErr := io.ReadAll(io.LimitReader(file, 1024*1024+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}
	if len(payload) > 1024*1024 {
		return corruptionf("target %s/%s generation exceeds the size limit", target.Class, target.Identifier)
	}
	if string(payload) != target.ExpectedGeneration {
		return corruptionf("target %s/%s generation does not match", target.Class, target.Identifier)
	}
	return nil
}

func (engine *Engine) rollback(journal *Journal) error {
	if journal.Phase != PhaseRollbackCleanup {
		journal.Phase = PhaseRollingBack
		if err := engine.saveJournal(journal); err != nil {
			return err
		}
		for index := len(journal.Targets) - 1; index >= 0; index-- {
			if err := engine.rollbackTarget(journal, index); err != nil {
				return err
			}
		}
		journal.Phase = PhaseRollbackCleanup
		if err := engine.saveJournal(journal); err != nil {
			return err
		}
	}
	if err := engine.removePreparedSidecars(journal); err != nil {
		return err
	}
	return engine.removeJournalDurably(journal)
}

func (engine *Engine) rollbackTarget(journal *Journal, index int) error {
	target := &journal.Targets[index]
	if target.Kind == KindExchange {
		return engine.rollbackExchange(journal, index)
	}
	if target.State == StatePending {
		if backup, err := target.digest(target.BackupPath); err != nil {
			return err
		} else if backup == DigestAbsent {
			return nil
		}
		target.State = StateBackedUp
	}
	if target.State == StateRolledBack {
		return nil
	}
	current, err := target.digest(target.LivePath)
	if err != nil {
		return err
	}
	rollbackDigest, err := target.digest(target.RollbackPath)
	if err != nil {
		return err
	}
	backupDigest, err := target.digest(target.BackupPath)
	if err != nil {
		return err
	}
	// Recovery may observe the preimage already restored but StateRolledBack
	// not yet durable. Recognize only the exact recorded backup digest and only
	// after the backup path has disappeared; unknown current bytes still fail.
	if current != DigestAbsent && target.BackupDigest != "" && current == target.BackupDigest && backupDigest == DigestAbsent {
		if (rollbackDigest == target.DesiredDigest && rollbackDigest != DigestAbsent) || target.DesiredDigest == DigestAbsent {
			target.State = StateRolledBack
			if err := engine.saveJournal(journal); err != nil {
				return err
			}
			return engine.emit(journal, index, PointTargetRolledBack)
		}
	}
	if rollbackDigest != DigestAbsent {
		if current != DigestAbsent {
			return corruptionf("target %s/%s has both live and rollback bytes", target.Class, target.Identifier)
		}
		if rollbackDigest != target.DesiredDigest {
			if existing, err := target.digest(target.LivePath); err != nil {
				return err
			} else if existing != DigestAbsent {
				return corruptionf("rollback refused to overwrite current bytes for %s/%s", target.Class, target.Identifier)
			}
			if err := engine.renameNoReplace(target.RollbackPath, target.LivePath); err != nil {
				return errors.Join(corruptionf("rollback target %s/%s has unknown bytes", target.Class, target.Identifier), err)
			}
			return corruptionf("rollback target %s/%s desired digest mismatch", target.Class, target.Identifier)
		}
	} else if current != DigestAbsent {
		if current != target.DesiredDigest {
			return corruptionf("rollback refused unknown current bytes for %s/%s", target.Class, target.Identifier)
		}
		if err := engine.renameNoReplace(target.LivePath, target.RollbackPath); err != nil {
			return err
		}
		rollbackDigest, err = target.digest(target.RollbackPath)
		if err != nil {
			return err
		}
		if rollbackDigest != target.DesiredDigest {
			if existing, existingErr := target.digest(target.LivePath); existingErr != nil {
				return existingErr
			} else if existing != DigestAbsent {
				return corruptionf("rollback captured unknown bytes for %s/%s and current bytes appeared", target.Class, target.Identifier)
			}
			if restoreErr := engine.renameNoReplace(target.RollbackPath, target.LivePath); restoreErr != nil {
				return errors.Join(corruptionf("rollback captured unknown bytes for %s/%s", target.Class, target.Identifier), restoreErr)
			}
			return corruptionf("rollback captured unknown bytes for %s/%s", target.Class, target.Identifier)
		}
	} else if target.State == StateCommitted && target.DesiredDigest != DigestAbsent {
		return corruptionf("committed target %s/%s disappeared before rollback", target.Class, target.Identifier)
	}

	if target.BackupDigest == "" {
		target.BackupDigest = backupDigest
	}
	if backupDigest != target.BackupDigest {
		return corruptionf("backup for %s/%s changed before rollback", target.Class, target.Identifier)
	}
	if backupDigest != DigestAbsent {
		if existing, err := target.digest(target.LivePath); err != nil {
			return err
		} else if existing != DigestAbsent {
			return corruptionf("rollback refused to overwrite current bytes for %s/%s", target.Class, target.Identifier)
		}
		if err := engine.renameNoReplace(target.BackupPath, target.LivePath); err != nil {
			return err
		}
		if err := syncTree(target.LivePath); err != nil {
			return err
		}
	}
	if err := engine.emit(journal, index, PointAfterRestore); err != nil {
		return err
	}
	target.State = StateRolledBack
	if err := engine.saveJournal(journal); err != nil {
		return err
	}
	return engine.emit(journal, index, PointTargetRolledBack)
}

func (engine *Engine) cleanupCommitted(journal *Journal) error {
	for index := range journal.Targets {
		target := &journal.Targets[index]
		current, err := target.digest(target.LivePath)
		if err != nil {
			return err
		}
		if current != target.DesiredDigest {
			return corruptionf("cleanup refused changed target %s/%s", target.Class, target.Identifier)
		}
	}
	if err := engine.resumeRecordedRemoval(journal); err != nil {
		return err
	}
	for _, removal := range committedRemovalCandidates(journal) {
		if err := engine.removeRecordedSidecar(journal, removal); err != nil {
			return err
		}
	}
	return engine.removeJournalDurably(journal)
}

func (engine *Engine) removePreparedSidecars(journal *Journal) error {
	if err := engine.resumeRecordedRemoval(journal); err != nil {
		return err
	}
	for _, removal := range rollbackRemovalCandidates(journal) {
		if err := engine.removeRecordedSidecar(journal, removal); err != nil {
			return err
		}
	}
	return nil
}

type removalCandidate struct {
	targetIndex int
	kind        TargetKind
	path        string
	digest      string
}

func committedRemovalCandidates(journal *Journal) []removalCandidate {
	removals := make([]removalCandidate, 0, len(journal.Targets)*3)
	for index := len(journal.Targets) - 1; index >= 0; index-- {
		target := &journal.Targets[index]
		removals = appendRemovalCandidate(removals, index, target.Kind, target.BackupPath, target.BackupDigest)
		removals = appendRemovalCandidate(removals, index, target.Kind, target.RollbackPath, target.DesiredDigest)
		removals = appendRemovalCandidate(removals, index, target.Kind, target.StagedPath, target.DesiredDigest)
	}
	return removals
}

func rollbackRemovalCandidates(journal *Journal) []removalCandidate {
	removals := make([]removalCandidate, 0, len(journal.Targets)*3)
	for index := len(journal.Targets) - 1; index >= 0; index-- {
		target := &journal.Targets[index]
		removals = appendRemovalCandidate(removals, index, target.Kind, target.StagedPath, target.DesiredDigest)
		removals = appendRemovalCandidate(removals, index, target.Kind, target.BackupPath, target.BackupDigest)
		removals = appendRemovalCandidate(removals, index, target.Kind, target.RollbackPath, target.DesiredDigest)
	}
	return removals
}

func appendRemovalCandidate(removals []removalCandidate, targetIndex int, kind TargetKind, path, digest string) []removalCandidate {
	if path == "" {
		return removals
	}
	return append(removals, removalCandidate{targetIndex: targetIndex, kind: kind, path: path, digest: digest})
}

func findRemovalCandidate(journal *Journal, path string) (removalCandidate, bool) {
	for _, removal := range committedRemovalCandidates(journal) {
		if removal.path == path {
			return removal, true
		}
	}
	return removalCandidate{}, false
}

func (engine *Engine) resumeRecordedRemoval(journal *Journal) error {
	if journal.RemovalPath == "" {
		return nil
	}
	removal, found := findRemovalCandidate(journal, journal.RemovalPath)
	if !found {
		return journalf("removal path is not a canonical transaction sidecar")
	}
	return engine.finishRecordedRemoval(journal, removal)
}

func (engine *Engine) removeRecordedSidecar(journal *Journal, removal removalCandidate) error {
	if journal.RemovalPath != "" {
		return corruptionf("transaction %s has unfinished removal %s before %s", journal.TransactionID, journal.RemovalPath, removal.path)
	}
	present, err := validateRemovalStart(removal.kind, removal.path, removal.digest)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	entries, err := captureRemovalEntries(removal.kind, removal.path, removal.digest)
	if err != nil {
		return err
	}
	journal.RemovalPath = removal.path
	journal.RemovalDigest = removal.digest
	journal.RemovalEntries = entries
	if err := engine.saveJournal(journal); err != nil {
		journal.RemovalPath = ""
		journal.RemovalDigest = ""
		journal.RemovalEntries = nil
		return err
	}
	return engine.finishRecordedRemoval(journal, removal)
}

func (engine *Engine) finishRecordedRemoval(journal *Journal, removal removalCandidate) error {
	if err := engine.checkOwnership(); err != nil {
		return err
	}
	if journal.RemovalPath != removal.path {
		return corruptionf("transaction %s removal ownership does not match %s", journal.TransactionID, removal.path)
	}
	if err := removeDurablyWithEntries(
		removal.kind,
		removal.path,
		journal.RemovalDigest,
		journal.RemovalEntries,
		func() error { return engine.emit(journal, removal.targetIndex, PointAfterCleanupRename) },
		func() error { return engine.emit(journal, removal.targetIndex, PointDuringCleanupRemoval) },
		engine.checkOwnership,
	); err != nil {
		return err
	}
	entries := journal.RemovalEntries
	digest := journal.RemovalDigest
	discarded := false
	stagingActive := false
	stagingCreated := false
	stagingBytes := int64(0)
	stagingPrefixDigest := ""
	stagingWriteBytes := int64(0)
	stagingWriteDigest := ""
	if journal.Phase == PhasePreparing {
		discarded = journal.Targets[removal.targetIndex].StagingDiscarded
		stagingActive = journal.Targets[removal.targetIndex].StagingActive
		stagingCreated = journal.Targets[removal.targetIndex].StagingCreated
		stagingBytes = journal.Targets[removal.targetIndex].StagingBytes
		stagingPrefixDigest = journal.Targets[removal.targetIndex].StagingPrefixDigest
		stagingWriteBytes = journal.Targets[removal.targetIndex].StagingWriteBytes
		stagingWriteDigest = journal.Targets[removal.targetIndex].StagingWriteDigest
		journal.Targets[removal.targetIndex].StagingDiscarded = true
		journal.Targets[removal.targetIndex].StagingActive = false
		journal.Targets[removal.targetIndex].StagingCreated = false
		journal.Targets[removal.targetIndex].StagingBytes = 0
		journal.Targets[removal.targetIndex].StagingPrefixDigest = ""
		journal.Targets[removal.targetIndex].StagingWriteBytes = 0
		journal.Targets[removal.targetIndex].StagingWriteDigest = ""
	}
	journal.RemovalPath = ""
	journal.RemovalDigest = ""
	journal.RemovalEntries = nil
	if err := engine.saveJournal(journal); err != nil {
		if journal.Phase == PhasePreparing {
			journal.Targets[removal.targetIndex].StagingDiscarded = discarded
			journal.Targets[removal.targetIndex].StagingActive = stagingActive
			journal.Targets[removal.targetIndex].StagingCreated = stagingCreated
			journal.Targets[removal.targetIndex].StagingBytes = stagingBytes
			journal.Targets[removal.targetIndex].StagingPrefixDigest = stagingPrefixDigest
			journal.Targets[removal.targetIndex].StagingWriteBytes = stagingWriteBytes
			journal.Targets[removal.targetIndex].StagingWriteDigest = stagingWriteDigest
		}
		journal.RemovalPath = removal.path
		journal.RemovalDigest = digest
		journal.RemovalEntries = entries
		return err
	}
	return nil
}

func (engine *Engine) emit(journal *Journal, targetIndex int, point Point) error {
	if err := engine.checkOwnership(); err != nil {
		return err
	}
	event := Event{Point: point, TransactionID: journal.TransactionID, TargetIndex: targetIndex}
	if targetIndex >= 0 {
		event.Class = journal.Targets[targetIndex].Class
		event.Identifier = journal.Targets[targetIndex].Identifier
		event.LivePath = journal.Targets[targetIndex].LivePath
	}
	if engine.hooks.Observe != nil {
		engine.hooks.Observe(event)
	}
	if engine.hooks.Fault != nil {
		return errors.Join(engine.hooks.Fault(event), engine.checkOwnership())
	}
	return engine.checkOwnership()
}

// ReferencedBuildKeys returns the sorted union from every live journal. GC can
// therefore retain in-flight artifacts without understanding current projects.
func (engine *Engine) ReferencedBuildKeys(lock HomeLock) ([]string, error) {
	if err := requireHomeLock(lock); err != nil {
		return nil, err
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	ids, err := engine.journalIDs()
	if err != nil {
		return nil, err
	}
	set := make(map[string]struct{})
	for _, id := range ids {
		journal, err := engine.loadJournal(id)
		if err != nil {
			return nil, err
		}
		for _, key := range journal.ReferencedBuildKeys {
			set[key] = struct{}{}
		}
	}
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare([]byte(keys[i]), []byte(keys[j])) < 0 })
	return keys, nil
}

func cloneJournal(journal *Journal) *Journal {
	clone := *journal
	clone.ReferencedBuildKeys = append([]string(nil), journal.ReferencedBuildKeys...)
	clone.RemovalEntries = append([]RemovalEntry(nil), journal.RemovalEntries...)
	clone.Targets = append([]TargetRecord(nil), journal.Targets...)
	for index := range clone.Targets {
		clone.Targets[index].StagingEntries = append([]RemovalEntry(nil), journal.Targets[index].StagingEntries...)
	}
	clone.BoundaryProof = cloneDurableProof(journal.BoundaryProof)
	return &clone
}

func cloneDurableProof(proof *staging.DurableSnapshot) *staging.DurableSnapshot {
	if proof == nil {
		return nil
	}
	clone := &staging.DurableSnapshot{
		Targets:  make(map[string]staging.DurableTarget, len(proof.Targets)),
		Admitted: make(map[string]string, len(proof.Admitted)),
	}
	for canonical, token := range proof.Admitted {
		clone.Admitted[canonical] = token
	}
	for live, record := range proof.Targets {
		ancestors := make(map[string]string, len(record.Ancestors))
		for ancestor, token := range record.Ancestors {
			ancestors[ancestor] = token
		}
		clone.Targets[live] = staging.DurableTarget{Canonical: record.Canonical, Ancestors: ancestors}
	}
	return clone
}

func (engine *Engine) checkCommit(journal *Journal) error {
	if engine.commitCheck == nil {
		return nil
	}
	snapshot := cloneJournal(journal)
	return engine.commitCheck(engine.commitLock, *snapshot)
}

// Ownership is independent of forward policy: a current owner may restore a
// rejected artifact transaction, whereas a stale owner must not mutate even a
// rollback journal or cleanup sidecar. Legacy test witnesses retain AssertHeld.
func (engine *Engine) checkOwnership() error {
	if engine.commitLock == nil {
		return nil
	}
	if witness, ok := engine.commitLock.(interface{ Held() managerlock.Held }); ok {
		return witness.Held().Validate(filepath.Dir(filepath.Dir(filepath.Dir(engine.journalRoot))))
	}
	return requireHomeLock(engine.commitLock)
}

func (engine *Engine) renameNoReplace(source, destination string) error {
	if err := engine.checkOwnership(); err != nil {
		return err
	}
	return durableRenameNoReplace(source, destination)
}
