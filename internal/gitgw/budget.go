package gitgw

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	// defaultFSFreeReserveBytes keeps at least 64 MiB of free filesystem space
	// untouched by Git mirror writes so a colocated namespace store still has
	// room to commit snapshot updates (DefaultMaxSnapshotBytes is 16 MiB).
	defaultFSFreeReserveBytes int64 = 64 << 20
)

var (
	errMirrorBudgetExceeded = errors.New("git mirror disk budget exceeded")
	errMirrorFSHeadroom     = errors.New("insufficient free disk space on git mirror volume")
)

func isMirrorBudgetError(err error) bool {
	return errors.Is(err, errMirrorBudgetExceeded) || errors.Is(err, errMirrorFSHeadroom)
}

func mirrorBudgetUserMessage(err error) string {
	if errors.Is(err, errMirrorFSHeadroom) {
		return "gateway: insufficient free disk space in git mirror volume"
	}
	return "gateway: git mirror disk budget exceeded; raise limits.mirror_repo_disk or limits.mirror_disk"
}

func (h *Handler) effectiveFSFreeReserve() int64 {
	if h.fsFreeReserve < 0 {
		return 0
	}
	if h.fsFreeReserve > 0 {
		return h.fsFreeReserve
	}
	return defaultFSFreeReserveBytes
}

func (h *Handler) fsAvailableBytes() (int64, bool) {
	if h.statfsAvail != nil {
		return h.statfsAvail(h.mirrorsDir)
	}
	return defaultStatfsAvailableBytes(h.mirrorsDir)
}

func (h *Handler) checkFilesystemHeadroom(needed int64) error {
	avail, ok := h.fsAvailableBytes()
	if !ok {
		return nil
	}
	if avail-needed < h.effectiveFSFreeReserve() {
		return errMirrorFSHeadroom
	}
	return nil
}

// cleanupStaleInitDirs removes orphaned .init-* temporary directories left in
// mirrorsDir by a previous crashed initial mirror clone. Must be called only
// while holding the exclusive data-dir lock at Handler startup.
func cleanupStaleInitDirs(mirrorsDir string) error {
	stale, err := readDirMatching(mirrorsDir, func(name string) bool {
		return strings.HasPrefix(name, ".init-")
	})
	if err != nil {
		return fmt.Errorf("list stale mirror init dirs: %w", err)
	}
	for _, dir := range stale {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("remove stale mirror init dir: %w", err)
		}
	}
	return nil
}

// measureMirrorsUsage sums on-disk regular-file and symlink bytes across
// mirrorsDir, returning focusPath's usage (including its .needs-prune marker
// when focusPath is <id>.git) separately from all other entries in mirrorsDir.
// Vanished entries from concurrent operations on other repos are skipped.
func measureMirrorsUsage(mirrorsDir, focusPath string) (focusBytes, otherBytes int64, err error) {
	entries, err := os.ReadDir(mirrorsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	focusBase := ""
	dirtyBase := ""
	if focusPath != "" {
		focusBase = filepath.Base(focusPath)
		if idPart, ok := strings.CutSuffix(focusBase, ".git"); ok && idPart != "" {
			dirtyBase = idPart + ".needs-prune"
		}
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == ".gateway.lock" {
			continue
		}
		size, err := treeSizeBytes(filepath.Join(mirrorsDir, name))
		if err != nil {
			return 0, 0, err
		}
		if name == focusBase || (dirtyBase != "" && name == dirtyBase) {
			focusBytes += size
		} else {
			otherBytes += size
		}
	}
	return focusBytes, otherBytes, nil
}

func treeSizeBytes(root string) (int64, error) {
	info, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	if !info.IsDir() {
		return info.Size(), nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var total int64
	for _, ent := range entries {
		sub := filepath.Join(root, ent.Name())
		if ent.IsDir() {
			n, err := treeSizeBytes(sub)
			if err != nil {
				return 0, err
			}
			total += n
			continue
		}
		fi, err := ent.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return 0, err
		}
		if fi.IsDir() {
			n, err := treeSizeBytes(sub)
			if err != nil {
				return 0, err
			}
			total += n
			continue
		}
		total += fi.Size()
	}
	return total, nil
}

func refMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// findPresentOIDsInMirrorLocked checks which target OIDs in upstreamRefs
// already exist in mirrorPath with a complete reachable object graph, returning
// the set of locally available OIDs and whether every ref in upstreamRefs is
// locally available. Caller must hold repoEntry.mu.Lock().
func (h *Handler) findPresentOIDsInMirrorLocked(
	ctx context.Context,
	mirrorPath string,
	beforeRefs map[string]string,
	upstreamRefs map[string]string,
) (present map[string]bool, allPresent bool, err error) {
	present = make(map[string]bool, len(upstreamRefs))
	existingTips := make(map[string]struct{}, len(beforeRefs))
	for _, oid := range beforeRefs {
		if isHexOID(oid) && !IsZeroOID(oid) {
			existingTips[oid] = struct{}{}
		}
	}

	var checkBatch bytes.Buffer
	var candidates int
	seenCandidate := make(map[string]struct{})
	for _, oid := range upstreamRefs {
		if _, ok := existingTips[oid]; ok {
			present[oid] = true
			continue
		}
		if _, ok := seenCandidate[oid]; ok {
			continue
		}
		seenCandidate[oid] = struct{}{}
		candidates++
		checkBatch.WriteString(oid)
		checkBatch.WriteByte('\n')
	}
	if candidates == 0 {
		return present, true, nil
	}

	args := append(h.baseGitArgs(false), "--no-replace-objects", "-C", mirrorPath, "cat-file", "--batch-check=%(objectname) %(objecttype)")
	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv()
	cmd.Stdin = &checkBatch
	stderr := newTailBuffer(h.diagLimit())
	cmd.Stderr = stderr
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	proc, err := startGitProcess(ctx, cmd, h.lockFile())
	if err != nil {
		return nil, false, err
	}

	var found []string
	sc := bufio.NewScanner(outPipe)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		oid, typ, ok := strings.Cut(line, " ")
		if !ok || typ == "missing" || !isHexOID(oid) {
			continue
		}
		found = append(found, oid)
	}
	scanErr := sc.Err()
	waitErr := proc.Wait()
	if scanErr != nil {
		return nil, false, scanErr
	}
	if waitErr != nil {
		return nil, false, fmt.Errorf("batch-check mirror objects: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}

	if len(found) > 0 {
		ok, err := h.oidsConnectedInMirrorLocked(ctx, mirrorPath, found)
		if err != nil {
			return nil, false, err
		}
		if ok {
			for _, oid := range found {
				present[oid] = true
			}
		} else {
			for _, oid := range found {
				connOK, err := h.oidsConnectedInMirrorLocked(ctx, mirrorPath, []string{oid})
				if err != nil {
					return nil, false, err
				}
				if connOK {
					present[oid] = true
				}
			}
		}
	}

	allPresent = true
	for _, oid := range upstreamRefs {
		if !present[oid] {
			allPresent = false
			break
		}
	}
	return present, allPresent, nil
}

func (h *Handler) oidsConnectedInMirrorLocked(ctx context.Context, mirrorPath string, oids []string) (bool, error) {
	if len(oids) == 0 {
		return true, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var stdin bytes.Buffer
	for _, oid := range oids {
		stdin.WriteString(oid)
		stdin.WriteByte('\n')
	}
	args := append(h.baseGitArgs(false), "--no-replace-objects", "-C", mirrorPath, "rev-list", "--quiet", "--objects", "--not", "--all", "--not", "--stdin")
	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv()
	cmd.Stdin = &stdin
	stderr := newTailBuffer(h.diagLimit())
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	proc, err := startGitProcess(ctx, cmd, h.lockFile())
	if err != nil {
		return false, err
	}
	if waitErr := proc.Wait(); waitErr != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return false, nil
	}
	return true, nil
}

// buildOverBudgetTargetRefs computes the local ref map to apply while a mirror
// is over budget: deleted upstream refs and refs whose new upstream OID is not
// present locally are omitted (deleted from the mirror so stale or rewritten
// history is never served and GC can scrub unreachable objects), while refs
// whose upstream OID already exists locally are updated or created at that
// exact checked OID without downloading new objects.
func buildOverBudgetTargetRefs(
	beforeRefs map[string]string,
	upstreamRefs map[string]string,
	present map[string]bool,
) map[string]string {
	target := make(map[string]string, len(upstreamRefs))
	for ref, oldOID := range beforeRefs {
		if !strings.HasPrefix(ref, "refs/heads/") && !strings.HasPrefix(ref, "refs/tags/") {
			target[ref] = oldOID
		}
	}
	for ref, newOID := range upstreamRefs {
		if present[newOID] {
			target[ref] = newOID
		}
	}
	return target
}

func (h *Handler) runUpdateRefTransactionLocked(ctx context.Context, mirrorPath string, ops [][]byte) error {
	if len(ops) == 0 {
		return nil
	}
	var stdin bytes.Buffer
	stdin.WriteString("start\x00")
	for _, op := range ops {
		stdin.Write(op)
	}
	stdin.WriteString("commit\x00")

	args := append(h.baseGitArgs(false), "-C", mirrorPath, "update-ref", "--no-deref", "--stdin", "-z")
	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv()
	cmd.Stdin = &stdin
	out := newTailBuffer(h.diagLimit())
	cmd.Stdout = out
	cmd.Stderr = out
	proc, err := startGitProcess(ctx, cmd, h.lockFile())
	if err != nil {
		return fmt.Errorf("update mirror refs: %w", err)
	}
	if err := proc.Wait(); err != nil {
		return fmt.Errorf("update mirror refs: %w (%s)", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// applyMirrorRefsAtomicallyLocked applies the exact checked ref deletions,
// updates, and creations from beforeRefs -> targetRefs locally via
// `git update-ref --no-deref --stdin -z` without opening an upstream fetch
// session or re-resolving remote refs. Caller must hold repoEntry.mu.Lock()
// with `.needs-prune` persisted on disk.
func (h *Handler) applyMirrorRefsAtomicallyLocked(
	ctx context.Context,
	mirrorPath string,
	beforeRefs map[string]string,
	targetRefs map[string]string,
) (changed bool, err error) {
	if refMapsEqual(beforeRefs, targetRefs) {
		return false, nil
	}
	var (
		deleteRefs []string
		updateRefs []string
		createRefs []string
	)
	for ref := range beforeRefs {
		if _, ok := targetRefs[ref]; !ok {
			deleteRefs = append(deleteRefs, ref)
		}
	}
	for ref, newOID := range targetRefs {
		oldOID, ok := beforeRefs[ref]
		if !ok {
			createRefs = append(createRefs, ref)
		} else if oldOID != newOID {
			updateRefs = append(updateRefs, ref)
		}
	}
	slices.Sort(deleteRefs)
	slices.Sort(updateRefs)
	slices.Sort(createRefs)

	var deleteOps, writeOps [][]byte
	for _, ref := range deleteRefs {
		var b bytes.Buffer
		b.WriteString("delete ")
		b.WriteString(ref)
		b.WriteByte(0)
		b.WriteString(beforeRefs[ref])
		b.WriteByte(0)
		deleteOps = append(deleteOps, b.Bytes())
	}
	for _, ref := range updateRefs {
		var b bytes.Buffer
		b.WriteString("update ")
		b.WriteString(ref)
		b.WriteByte(0)
		b.WriteString(targetRefs[ref])
		b.WriteByte(0)
		b.WriteString(beforeRefs[ref])
		b.WriteByte(0)
		writeOps = append(writeOps, b.Bytes())
	}
	for _, ref := range createRefs {
		var b bytes.Buffer
		b.WriteString("create ")
		b.WriteString(ref)
		b.WriteByte(0)
		b.WriteString(targetRefs[ref])
		b.WriteByte(0)
		writeOps = append(writeOps, b.Bytes())
	}

	combined := make([][]byte, 0, len(deleteOps)+len(writeOps))
	combined = append(combined, deleteOps...)
	combined = append(combined, writeOps...)
	if err := h.runUpdateRefTransactionLocked(ctx, mirrorPath, combined); err != nil {
		// Git's files ref backend cannot lock `refs/heads/x/y` in the same
		// transaction that deletes `refs/heads/x` (or vice versa); fall back to
		// committing deletions first and creations/updates second while still
		// holding the exclusive mirror lock and `.needs-prune` marker.
		if len(deleteOps) > 0 && len(createRefs) > 0 {
			if dErr := h.runUpdateRefTransactionLocked(ctx, mirrorPath, deleteOps); dErr != nil {
				return false, dErr
			}
			if wErr := h.runUpdateRefTransactionLocked(ctx, mirrorPath, writeOps); wErr != nil {
				return false, wErr
			}
			return true, nil
		}
		return false, err
	}
	return true, nil
}

// reclaimIdleMirrorsUsage runs full GC on any other unlocked mirrors in
// h.mirrorsDir that have pending dirty recovery or uncompacted growth so
// aggregate mirror_disk usage reflects live reachable objects before refusing
// an operation on skipRepoID.
func (h *Handler) reclaimIdleMirrorsUsage(ctx context.Context, skipRepoID int64) {
	entries, err := os.ReadDir(h.mirrorsDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		idStr, ok := strings.CutSuffix(ent.Name(), ".git")
		if !ok || idStr == "" {
			continue
		}
		otherID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || otherID <= 0 || otherID == skipRepoID {
			continue
		}
		otherEntry := h.repoEntry(otherID)
		if !otherEntry.mu.TryLock() {
			continue
		}
		otherMP := h.mirrorPath(otherID)
		otherBytes, sizeErr := treeSizeBytes(otherMP)
		dirty := h.mirrorDirtyLocked(otherID, otherEntry)
		needsGC := sizeErr == nil && (dirty || !otherEntry.overBudgetGCed || otherBytes != otherEntry.overBudgetGCBytes || h.mirrorNeedsFullGCLocked(otherMP))
		if needsGC {
			if mErr := h.markMirrorDirtyLocked(otherID, otherEntry); mErr == nil {
				gcCtx, cancel := context.WithTimeout(ctx, h.gcTimeout)
				gcErr := h.fullGCMirrorLocked(gcCtx, otherMP)
				cancel()
				if gcErr == nil {
					_ = h.clearMirrorDirtyLocked(otherID, otherEntry)
					otherEntry.initialized = true
					if newBytes, sErr := treeSizeBytes(otherMP); sErr == nil {
						otherEntry.overBudgetGCed = true
						otherEntry.overBudgetGCBytes = newBytes
					}
				}
			}
		}
		otherEntry.mu.Unlock()
	}
}
