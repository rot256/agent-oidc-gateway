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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

var errDataDirLocked = errors.New("gitgw: data directory is already in use by another gateway instance")

// activeDataDirs prevents two in-process Handler instances from sharing the
// same canonical data directory concurrently; tryFlockExclusive extends that
// single-owner invariant across OS processes.
var (
	activeDataDirsMu sync.Mutex
	activeDataDirs   = make(map[string]struct{})
)

func acquireDataDirLock(canonDataDir string) (*os.File, func(), error) {
	activeDataDirsMu.Lock()
	if _, held := activeDataDirs[canonDataDir]; held {
		activeDataDirsMu.Unlock()
		return nil, nil, errDataDirLocked
	}
	activeDataDirs[canonDataDir] = struct{}{}
	activeDataDirsMu.Unlock()

	lockPath := filepath.Join(canonDataDir, "mirrors-id", ".gateway.lock")
	lockFile, unlockFlock, err := tryFlockExclusive(lockPath)
	if err != nil {
		activeDataDirsMu.Lock()
		delete(activeDataDirs, canonDataDir)
		activeDataDirsMu.Unlock()
		return nil, nil, err
	}
	var once sync.Once
	return lockFile, func() {
		once.Do(func() {
			unlockFlock()
			activeDataDirsMu.Lock()
			delete(activeDataDirs, canonDataDir)
			activeDataDirsMu.Unlock()
		})
	}, nil
}

type repoEntry struct {
	mu          sync.RWMutex
	initialized bool        // guarded by mu (written under Lock, read under Lock/RLock)
	needsPrune  atomic.Bool // true when reachability-loss scrubbing must finish before serving
}

func (h *Handler) repoEntry(repoID int64) *repoEntry {
	key := h.mirrorPath(repoID)
	h.repoMu.Lock()
	defer h.repoMu.Unlock()
	e, ok := h.repoEntries[key]
	if !ok {
		e = &repoEntry{}
		h.repoEntries[key] = e
	}
	return e
}

func (h *Handler) repoLock(repoID int64) *sync.RWMutex {
	return &h.repoEntry(repoID).mu
}

func (h *Handler) baseGitArgs(includeHooks bool) []string {
	hooksPath := "/dev/null"
	if includeHooks {
		hooksPath = h.hooksDir
	}
	return []string{
		"-c", "core.logAllRefUpdates=false",
		"-c", "protocol.allow=never",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "protocol.ssh.allow=always",
		"-c", "credential.helper=",
		"-c", "transfer.fsckObjects=true",
		"-c", "transfer.advertiseObjectInfo=false",
		"-c", "fetch.fsckObjects=true",
		"-c", "receive.fsckObjects=true",
		"-c", "receive.denyDeletes=true",
		"-c", fmt.Sprintf("receive.denyNonFastForwards=%t", !h.push.ForceOwnPrefix),
		"-c", "receive.advertisePushOptions=false",
		"-c", "uploadpack.allowFilter=false",
		"-c", "uploadpack.allowAnySHA1InWant=false",
		"-c", "uploadpack.allowReachableSHA1InWant=false",
		"-c", "uploadpack.allowTipSHA1InWant=false",
		"-c", "uploadpackfilter.allow=false",
		"-c", "uploadpackfilter.blob:none.allow=true",
		"-c", "uploadpackfilter.blob:limit.allow=true",
		"-c", "uploadpackfilter.tree.allow=true",
		"-c", "uploadpackfilter.combine.allow=true",
		"-c", "gc.auto=0",
		"-c", "gc.cruftPacks=false",
		"-c", "core.hooksPath=" + hooksPath,
	}
}

func (h *Handler) cleanGitEnv(extra ...string) []string {
	env := make([]string, 0, 6+len(extra))
	env = append(env,
		"PATH="+h.gitPathEnv,
		"HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	)
	env = append(env, extra...)
	return env
}

func escapeGitConfigString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func (h *Handler) writeFixedMirrorConfig(mirrorPath string) error {
	cfg := fmt.Sprintf(`[core]
	repositoryformatversion = 0
	filemode = true
	bare = true
	logAllRefUpdates = false
	hooksPath = "%s"
[receive]
	denyDeletes = true
	denyNonFastForwards = %t
	advertisePushOptions = false
	fsckObjects = true
[uploadpack]
	allowFilter = false
	allowAnySHA1InWant = false
	allowReachableSHA1InWant = false
	allowTipSHA1InWant = false
[uploadpackfilter]
	allow = false
[uploadpackfilter "blob:none"]
	allow = true
[uploadpackfilter "blob:limit"]
	allow = true
[uploadpackfilter "tree"]
	allow = true
[uploadpackfilter "combine"]
	allow = true
[transfer]
	fsckObjects = true
	advertiseObjectInfo = false
[fetch]
	fsckObjects = true
[credential]
	helper =
[protocol]
	allow = never
[protocol "file"]
	allow = never
[protocol "ext"]
	allow = never
[protocol "ssh"]
	allow = always
[gc]
	auto = 0
	cruftPacks = false
`, escapeGitConfigString(h.hooksDir), !h.push.ForceOwnPrefix)

	tmp, err := os.CreateTemp(mirrorPath, ".config-*")
	if err != nil {
		return fmt.Errorf("create temp mirror config: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(cfg); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write mirror config: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod mirror config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close mirror config: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(mirrorPath, "config")); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace mirror config: %w", err)
	}
	return nil
}

func (h *Handler) mirrorPath(repoID int64) string {
	return filepath.Join(h.mirrorsDir, strconv.FormatInt(repoID, 10)+".git")
}

func (h *Handler) dirtyMarkerPath(repoID int64) string {
	return filepath.Join(h.mirrorsDir, strconv.FormatInt(repoID, 10)+".needs-prune")
}

// mirrorDirtyLocked reports whether the mirror has pending reachability-loss or
// interrupted-operation scrubbing (`.needs-prune`) that must finish before serving.
// Caller must hold entry.mu.Lock() or entry.mu.RLock().
func (h *Handler) mirrorDirtyLocked(repoID int64, entry *repoEntry) bool {
	if !entry.initialized || entry.needsPrune.Load() {
		return true
	}
	_, err := os.Stat(h.dirtyMarkerPath(repoID))
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

// markMirrorDirtyLocked persists `.needs-prune` on disk and in memory before any
// mutating mirror operation. Clearing `.needs-prune` guarantees reachability-loss
// scrubbing: objects made unreachable by upstream ref deletions or rewrites,
// force-pushes, or interrupted operations have been removed by full GC, and
// routine push quarantine/loose artifacts have been pruned. Unreferenced extra
// objects embedded inside an accepted non-forced push packfile are reclaimed
// lazily by periodic GC rather than eager repack.
func (h *Handler) markMirrorDirtyLocked(repoID int64, entry *repoEntry) error {
	entry.needsPrune.Store(true)
	if err := os.MkdirAll(h.mirrorsDir, 0o700); err != nil {
		return fmt.Errorf("create mirror dir for dirty marker: %w", err)
	}
	f, err := os.OpenFile(h.dirtyMarkerPath(repoID), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create mirror dirty marker: %w", err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return fmt.Errorf("sync mirror dirty marker: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close mirror dirty marker: %w", closeErr)
	}
	return nil
}

func (h *Handler) clearMirrorDirtyLocked(repoID int64, entry *repoEntry) error {
	if err := os.Remove(h.dirtyMarkerPath(repoID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove mirror dirty marker: %w", err)
	}
	entry.needsPrune.Store(false)
	return nil
}

type defaultHead struct{ ref, oid string }

// ensureAndRefreshMirrorLocked initializes (if needed) and refreshes the bare
// mirror for owner/repo from upstream. It persists a dirty marker before any
// mutating refresh command and clears it only after verifying that no objects
// became unreachable or after pruning unreachable objects under the exclusive
// per-repo lock. Caller must hold repoEntry(repoID).mu.Lock().
func (h *Handler) ensureAndRefreshMirrorLocked(ctx context.Context, repoID int64, owner, repo string) (string, defaultHead, error) {
	entry := h.repoEntry(repoID)
	mp := h.mirrorPath(repoID)
	if _, err := os.Stat(filepath.Join(mp, "HEAD")); err == nil {
		wasDirty := h.mirrorDirtyLocked(repoID, entry)
		if err := h.markMirrorDirtyLocked(repoID, entry); err != nil {
			return "", defaultHead{}, err
		}
		if err := h.writeFixedMirrorConfig(mp); err != nil {
			return "", defaultHead{}, err
		}
		beforeRefs, err := h.snapshotMirrorRefs(ctx, mp)
		if err != nil {
			return "", defaultHead{}, err
		}
		head, err := h.refreshDirFromUpstream(ctx, mp, owner, repo)
		if err != nil {
			return "", defaultHead{}, err
		}
		afterRefs, err := h.snapshotMirrorRefs(ctx, mp)
		if err != nil {
			return "", defaultHead{}, err
		}
		if wasDirty || h.refsLostReachability(ctx, mp, beforeRefs, afterRefs) || h.mirrorNeedsFullGCLocked(mp) {
			gcCtx, cancelGC := context.WithTimeout(ctx, h.gcTimeout)
			pruneErr := h.fullGCMirrorLocked(gcCtx, mp)
			cancelGC()
			if pruneErr != nil {
				h.log.Warn("git_mirror_prune_failed",
					"repo", strings.ToLower(owner+"/"+repo),
					"repo_id", repoID,
					"error", pruneErr.Error(),
				)
				return "", defaultHead{}, pruneErr
			}
		}
		if err := h.clearMirrorDirtyLocked(repoID, entry); err != nil {
			return "", defaultHead{}, err
		}
		entry.initialized = true
		return mp, head, nil
	}

	mirrorRoot := filepath.Dir(mp)
	if err := os.MkdirAll(mirrorRoot, 0o700); err != nil {
		return "", defaultHead{}, fmt.Errorf("create mirror root: %w", err)
	}
	tmpDir, err := os.MkdirTemp(mirrorRoot, ".init-*")
	if err != nil {
		return "", defaultHead{}, fmt.Errorf("create temp mirror dir: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	initArgs := append(h.baseGitArgs(false), "init", "--bare", "--quiet", tmpDir)
	if out, err := h.runGitCombined(ctx, initArgs, nil); err != nil {
		return "", defaultHead{}, fmt.Errorf("git init bare mirror: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := h.writeFixedMirrorConfig(tmpDir); err != nil {
		return "", defaultHead{}, err
	}
	head, err := h.refreshDirFromUpstream(ctx, tmpDir, owner, repo)
	if err != nil {
		return "", defaultHead{}, err
	}
	if err := os.Rename(tmpDir, mp); err != nil {
		return "", defaultHead{}, fmt.Errorf("install bare mirror: %w", err)
	}
	cleanupTmp = false
	if err := h.clearMirrorDirtyLocked(repoID, entry); err != nil {
		return "", defaultHead{}, err
	}
	entry.initialized = true
	return mp, head, nil
}

func (h *Handler) snapshotMirrorRefs(ctx context.Context, mirrorPath string) (map[string]string, error) {
	cmdCtx, cancelCmd := context.WithCancel(ctx)
	defer cancelCmd()

	args := append(h.baseGitArgs(false), "-C", mirrorPath, "for-each-ref", "--format=%(objectname) %(refname)")
	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv()
	stderr := newTailBuffer(h.diagLimit())
	cmd.Stderr = stderr
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("list mirror refs: %w", err)
	}
	proc, err := startGitProcess(cmdCtx, cmd, h.lockFile())
	if err != nil {
		return nil, fmt.Errorf("list mirror refs: %w", err)
	}

	byteLimit := h.refSnapshotByteLimit()
	recordLimit := h.refSnapshotRecordLimit()
	refs := make(map[string]string)
	sc := bufio.NewScanner(newByteLimitReader(outPipe, byteLimit))
	sc.Buffer(make([]byte, 0, 4096), maxRefSnapshotLineBytes)
	for sc.Scan() {
		oid, ref, ok := strings.Cut(sc.Text(), " ")
		if !ok || !isHexOID(oid) || ref == "" {
			continue
		}
		if _, exists := refs[ref]; !exists && len(refs) >= recordLimit {
			cancelCmd()
			_ = proc.Wait()
			return nil, fmt.Errorf("list mirror refs: exceeded %d ref limit", recordLimit)
		}
		refs[ref] = oid
	}
	if err := sc.Err(); err != nil {
		cancelCmd()
		_ = proc.Wait()
		if errors.Is(err, errOutputLimitExceeded) {
			return nil, fmt.Errorf("list mirror refs: output exceeded %d-byte limit", byteLimit)
		}
		return nil, fmt.Errorf("list mirror refs: %w", err)
	}
	if err := proc.Wait(); err != nil {
		return nil, fmt.Errorf("list mirror refs: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return refs, nil
}

func (h *Handler) objectType(ctx context.Context, mirrorPath, oid string) (string, error) {
	args := append(h.baseGitArgs(false), "-C", mirrorPath, "cat-file", "-t", oid)
	out, err := h.runGitStdout(ctx, args, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (h *Handler) refsLostReachability(ctx context.Context, mirrorPath string, before, after map[string]string) bool {
	for ref, oldOID := range before {
		newOID, ok := after[ref]
		if !ok {
			return true
		}
		if newOID == oldOID {
			continue
		}
		// Only branch refs whose old and new objects are both commits can use
		// the fast-forward ancestry shortcut. Replaced annotated tags can peel
		// to the same commit while leaving the old tag object unreachable.
		if !strings.HasPrefix(ref, "refs/heads/") {
			return true
		}
		oldType, err := h.objectType(ctx, mirrorPath, oldOID)
		if err != nil || oldType != "commit" {
			return true
		}
		newType, err := h.objectType(ctx, mirrorPath, newOID)
		if err != nil || newType != "commit" {
			return true
		}
		args := append(h.baseGitArgs(false), "-C", mirrorPath, "merge-base", "--is-ancestor", oldOID, newOID)
		if _, err := h.runGitCombined(ctx, args, nil); err != nil {
			return true
		}
	}
	return false
}

func readDirMatching(dir string, match func(name string) bool) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var matched []string
	for _, entry := range entries {
		name := entry.Name()
		if match(name) {
			matched = append(matched, filepath.Join(dir, name))
		}
	}
	return matched, nil
}

func isLowerHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func countLooseObjectsUpTo(objectsDir string, limit int) int {
	fanout, err := os.ReadDir(objectsDir)
	if err != nil {
		return 0
	}
	count := 0
	for _, dir := range fanout {
		name := dir.Name()
		if len(name) != 2 || !isLowerHexByte(name[0]) || !isLowerHexByte(name[1]) {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(objectsDir, name))
		if err != nil {
			continue
		}
		count += len(entries)
		if count >= limit {
			return count
		}
	}
	return count
}

func (h *Handler) mirrorNeedsFullGCLocked(mirrorPath string) bool {
	packLimit := h.fullGCPackLimit
	if packLimit <= 0 {
		packLimit = defaultFullGCPackLimit
	}
	if packLimit < 2 {
		packLimit = 2
	}
	packDir := filepath.Join(mirrorPath, "objects", "pack")
	packs, err := readDirMatching(packDir, func(name string) bool {
		return strings.HasSuffix(name, ".pack")
	})
	if err == nil && len(packs) >= packLimit {
		return true
	}

	looseLimit := h.fullGCLooseLimit
	if looseLimit <= 0 {
		looseLimit = defaultFullGCLooseLimit
	}
	return countLooseObjectsUpTo(filepath.Join(mirrorPath, "objects"), looseLimit) >= looseLimit
}

func removeMainPackKeepFilesLocked(mirrorPath string) error {
	packDir := filepath.Join(mirrorPath, "objects", "pack")
	keepFiles, err := readDirMatching(packDir, func(name string) bool {
		return strings.HasSuffix(name, ".keep")
	})
	if err != nil {
		return fmt.Errorf("list mirror keep files: %w", err)
	}
	for _, keep := range keepFiles {
		if err := os.Remove(keep); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale keep file: %w", err)
		}
	}
	return verifyNoMirrorKeepFilesLocked(packDir)
}

func (h *Handler) cleanupMirrorTempStateLocked(mirrorPath string) error {
	// Under the exclusive per-repo lock (in-process RWMutex + OS-level flock)
	// and after process-group termination of Git children, no Git process is
	// using this mirror. Use literal os.ReadDir (never filepath.Glob) so data
	// directories containing glob metacharacters such as "cache[1]" cannot
	// bypass .keep or quarantine cleanup or verification.
	if err := removeMainPackKeepFilesLocked(mirrorPath); err != nil {
		return err
	}
	objectsDir := filepath.Join(mirrorPath, "objects")
	incomingDirs, err := readDirMatching(objectsDir, func(name string) bool {
		return strings.HasPrefix(name, "incoming-") || strings.HasPrefix(name, "tmp_objdir-")
	})
	if err != nil {
		return fmt.Errorf("list mirror quarantine dirs: %w", err)
	}
	for _, dir := range incomingDirs {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("remove stale quarantine dir: %w", err)
		}
	}
	if err := os.Remove(filepath.Join(mirrorPath, "FETCH_HEAD")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove mirror FETCH_HEAD: %w", err)
	}
	return nil
}

func verifyNoMirrorKeepFilesLocked(packDir string) error {
	remainingKeeps, err := readDirMatching(packDir, func(name string) bool {
		return strings.HasSuffix(name, ".keep")
	})
	if err != nil {
		return fmt.Errorf("verify mirror keep files removed: %w", err)
	}
	if len(remainingKeeps) > 0 {
		return fmt.Errorf("mirror retained %d .keep pack marker(s) after prune", len(remainingKeeps))
	}
	return nil
}

func (h *Handler) expireMirrorReflogsLocked(ctx context.Context, mirrorPath string) error {
	reflogArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all")
	if out, err := h.runGitCombined(ctx, reflogArgs, nil); err != nil {
		return fmt.Errorf("expire mirror reflogs: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// pruneLooseObjectsLocked removes stale temporary/quarantine artifacts,
// expires reflogs, and runs fast `git prune --expire=now` without recompressing
// existing packfiles. Used after routine non-forced pushes.
func (h *Handler) pruneLooseObjectsLocked(ctx context.Context, mirrorPath string) error {
	if err := h.cleanupMirrorTempStateLocked(mirrorPath); err != nil {
		return err
	}
	if err := h.expireMirrorReflogsLocked(ctx, mirrorPath); err != nil {
		return err
	}
	pruneArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "prune", "--expire=now")
	if out, err := h.runGitCombined(ctx, pruneArgs, nil); err != nil {
		return fmt.Errorf("prune mirror: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return verifyNoMirrorKeepFilesLocked(filepath.Join(mirrorPath, "objects", "pack"))
}

// fullGCMirrorLocked repacks reachable objects and prunes all unreachable
// packed and loose objects (`git gc --prune=now`). Used when refs lose
// reachability (force-push, upstream branch/tag deletion or rewrite), after
// an interrupted/dirty mirror state, or when packfile count reaches the limit.
func (h *Handler) fullGCMirrorLocked(ctx context.Context, mirrorPath string) error {
	if err := h.cleanupMirrorTempStateLocked(mirrorPath); err != nil {
		return err
	}
	if err := h.expireMirrorReflogsLocked(ctx, mirrorPath); err != nil {
		return err
	}
	gcArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "-c", "gc.cruftPacks=false", "-c", "gc.pruneExpire=now", "gc", "--prune=now", "--quiet")
	if out, err := h.runGitCombined(ctx, gcArgs, nil); err != nil {
		return fmt.Errorf("gc mirror: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return verifyNoMirrorKeepFilesLocked(filepath.Join(mirrorPath, "objects", "pack"))
}

func (h *Handler) refreshDirFromUpstream(ctx context.Context, mirrorPath, owner, repo string) (defaultHead, error) {
	upstreamURL := "git@upstream.invalid:" + owner + "/" + repo + ".git"
	expectedCmd := "git-upload-pack '" + owner + "/" + repo + ".git'"

	// 1. Discover upstream default branch symref (HEAD).
	var head defaultHead
	err := h.withUpstreamSSHLimited(ctx, expectedCmd, int64(h.refSnapshotByteLimit()), func(sockPath, token string) error {
		args := append(h.baseGitArgs(false), "ls-remote", "--symref", upstreamURL, "HEAD")
		env := h.upstreamSSHEnv(sockPath, token)
		out, err := h.runGitStdoutLimited(ctx, h.lsRemoteStdoutLimit(), args, env)
		if err != nil {
			return err
		}
		head = parseLSRemoteDefaultHead(out)
		return nil
	})
	if err != nil {
		return defaultHead{}, fmt.Errorf("upstream ls-remote: %w", err)
	}

	// 2. Fetch all branches and tags into the bare mirror.
	err = h.withUpstreamSSH(ctx, expectedCmd, func(sockPath, token string) error {
		args := append(h.baseGitArgs(false),
			"-C", mirrorPath,
			"fetch", "--atomic", "--prune", "--no-auto-gc", "--quiet",
			upstreamURL,
			"+refs/heads/*:refs/heads/*",
			"+refs/tags/*:refs/tags/*",
		)
		env := h.upstreamSSHEnv(sockPath, token)
		if out, err := h.runGitCombined(ctx, args, env); err != nil {
			return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
	if err != nil {
		return defaultHead{}, fmt.Errorf("upstream fetch: %w", err)
	}

	// 3. Point mirror HEAD at upstream's current default branch.
	if head.ref != "" && head.oid != "" {
		// The separate fetch must agree with the advertised default tip.
		args := append(h.baseGitArgs(false), "-C", mirrorPath, "rev-parse", "--verify", "--quiet", head.ref+"^{commit}")
		out, err := h.runGitStdout(ctx, args, nil)
		if err != nil || strings.TrimSpace(string(out)) != head.oid {
			return defaultHead{}, nil
		}
		args = append(h.baseGitArgs(false), "-C", mirrorPath, "symbolic-ref", "HEAD", head.ref)
		if out, err := h.runGitCombined(ctx, args, nil); err != nil {
			return defaultHead{}, fmt.Errorf("update mirror HEAD: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	return head, nil
}

func parseLSRemoteDefaultHead(out []byte) defaultHead {
	var head defaultHead
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		value, target, ok := strings.Cut(sc.Text(), "\t")
		if !ok || target != "HEAD" {
			continue
		}
		if ref, ok := strings.CutPrefix(value, "ref: "); ok && ValidHeadsRef(ref) {
			head.ref = ref
		} else if isHexOID(value) && !IsZeroOID(value) {
			head.oid = value
		}
	}
	return head
}

func (h *Handler) upstreamSSHEnv(sockPath, token string, extra ...string) []string {
	env := make([]string, 0, 5+len(extra))
	env = append(env,
		"GIT_SSH="+h.sshShimPath,
		"GIT_SSH_VARIANT=simple",
		envGitHelper+"="+helperSSHShim,
		envSSHSock+"="+sockPath,
		envSSHToken+"="+token,
	)
	env = append(env, extra...)
	return env
}

func (h *Handler) lockFile() *os.File {
	if h.handlerState == nil {
		return nil
	}
	return h.dataDirLockFile
}

func (h *Handler) runGitCombined(ctx context.Context, args []string, extraEnv []string) ([]byte, error) {
	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv(extraEnv...)
	buf := newTailBuffer(h.diagLimit())
	cmd.Stdout = buf
	cmd.Stderr = buf
	proc, err := startGitProcess(ctx, cmd, h.lockFile())
	if err != nil {
		return nil, err
	}
	err = proc.Wait()
	return buf.Bytes(), err
}

func (h *Handler) runGitStdout(ctx context.Context, args []string, extraEnv []string) ([]byte, error) {
	return h.runGitStdoutLimited(ctx, maxSmallGitStdoutBytes, args, extraEnv)
}

func (h *Handler) runGitStdoutLimited(ctx context.Context, maxStdoutBytes int, args []string, extraEnv []string) ([]byte, error) {
	cmdCtx, cancelCmd := context.WithCancel(ctx)
	defer cancelCmd()

	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv(extraEnv...)
	stdout := &limitCancelWriter{
		limit:  maxStdoutBytes,
		cancel: cancelCmd,
	}
	stderr := newTailBuffer(h.diagLimit())
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	proc, err := startGitProcess(cmdCtx, cmd, h.lockFile())
	if err != nil {
		return nil, err
	}
	waitErr := proc.Wait()
	if stdout.Exceeded() {
		return nil, fmt.Errorf("%w: stdout exceeded %d bytes", errOutputLimitExceeded, maxStdoutBytes)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("%w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// validateAndPushUpstreamLocked enforces push policy inside the gateway
// process and pushes the exact validated ref updates to upstream before
// allowing git-receive-pack to update the mirror's refs (§6.3, §6.4).
// Caller must hold repoEntry(repoID).mu.Lock() until receive-pack exits.
func (h *Handler) validateAndPushUpstreamLocked(
	ctx context.Context,
	sessionID string,
	branchPrefix agentpki.BranchPrefix,
	owner, repo, mirrorPath string,
	head defaultHead,
	repoID int64,
	req hookRequest,
) (updates []RefUpdate, outcome string, reason string, forced bool, resp hookResponse) {
	repoSlug := strings.ToLower(owner + "/" + repo)

	updates, err := ParsePreReceiveInput(strings.NewReader(req.Stdin))
	if err != nil {
		return nil, "rejected", "malformed_ref_updates", false, hookResponse{
			Allow:   false,
			Message: "gateway: " + err.Error(),
		}
	}

	var quarantineEnv []string
	if req.ObjectDir != "" {
		quarantineEnv = append(quarantineEnv, "GIT_OBJECT_DIRECTORY="+req.ObjectDir)
	}
	if req.AlternateObjectDir != "" {
		quarantineEnv = append(quarantineEnv, "GIT_ALTERNATE_OBJECT_DIRECTORIES="+req.AlternateObjectDir)
	}

	anyForced := false
	for _, u := range updates {
		// 1. Only refs/heads/agent/<name>/... allowed (no main, tags, notes, or other identities).
		if err := ValidateAgentBranchRef(branchPrefix, u.Ref); err != nil {
			return updates, "rejected", "disallowed_ref", false, hookResponse{
				Allow:   false,
				Message: "gateway: " + err.Error(),
			}
		}

		// 2. No deletes.
		if IsZeroOID(u.NewOID) {
			return updates, "rejected", "delete_denied", false, hookResponse{
				Allow:   false,
				Message: "gateway: branch deletion is not allowed",
			}
		}

		// 3. Target object must be a commit.
		typeArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "cat-file", "-t", u.NewOID)
		typeOut, err := h.runGitStdout(ctx, typeArgs, quarantineEnv)
		if err != nil || strings.TrimSpace(string(typeOut)) != "commit" {
			return updates, "rejected", "non_commit_target", false, hookResponse{
				Allow:   false,
				Message: "gateway: target object must be a commit",
			}
		}

		// 4. Branch creation vs existing ref update checks.
		baseOID := u.OldOID
		refForced := false
		if IsZeroOID(u.OldOID) {
			// Verify ref does not currently exist in the mirror.
			existArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "rev-parse", "--verify", "--quiet", u.Ref)
			if _, err := h.runGitStdout(ctx, existArgs, nil); err == nil {
				return updates, "rejected", "ref_already_exists", false, hookResponse{
					Allow:   false,
					Message: "gateway: ref already exists; fetch and retry",
				}
			}

			if head.ref == "" || head.oid == "" {
				return updates, "rejected", "missing_default_branch", false, hookResponse{
					Allow:   false,
					Message: "gateway: upstream default branch could not be verified",
				}
			}
			baseOID = head.oid
			ancArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "merge-base", "--is-ancestor", head.oid, u.NewOID)
			if _, err := h.runGitCombined(ctx, ancArgs, quarantineEnv); err != nil {
				return updates, "rejected", "not_descendant_of_default", false, hookResponse{
					Allow:   false,
					Message: "gateway: new branch must descend from the current default branch",
				}
			}
		} else {
			curArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "rev-parse", "--verify", "--quiet", u.Ref)
			curOut, err := h.runGitStdout(ctx, curArgs, nil)
			if err != nil || strings.TrimSpace(string(curOut)) != u.OldOID {
				return updates, "rejected", "stale_old_oid", false, hookResponse{
					Allow:   false,
					Message: "gateway: ref moved concurrently; fetch and retry",
				}
			}

			ffArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "merge-base", "--is-ancestor", u.OldOID, u.NewOID)
			if _, err := h.runGitCombined(ctx, ffArgs, quarantineEnv); err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
					return updates, "rejected", "ancestry_check_failed", false, hookResponse{
						Message: "gateway: could not verify branch ancestry",
					}
				}
				if !h.push.ForceOwnPrefix {
					return updates, "rejected", "non_fast_forward", false, hookResponse{
						Message: "gateway: non-fast-forward update is not allowed",
					}
				}
				refForced = true
				anyForced = true
			}
		}

		// 5. Inspect introduced commits before issuing any upstream push.
		path, err := h.protectedPushPath(ctx, mirrorPath, repoSlug, baseOID, u.NewOID, refForced, quarantineEnv)
		if err != nil {
			return updates, "rejected", "path_check_failed", false, hookResponse{
				Message: "gateway: could not verify protected paths",
			}
		}
		if path != "" {
			return updates, "rejected", "protected_path", false, hookResponse{
				Message: fmt.Sprintf("gateway: %s touches protected path %q", u.Ref, path),
			}
		}
	}

	// All policy checks passed. Push the exact ref updates to upstream with
	// explicit refspecs (never '+') and --force-with-lease expected-old guards.
	upstreamURL := "git@upstream.invalid:" + owner + "/" + repo + ".git"
	expectedCmd := "git-receive-pack '" + owner + "/" + repo + ".git'"

	pushArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "push", "--atomic", "--no-follow-tags")
	for _, u := range updates {
		if IsZeroOID(u.OldOID) {
			// Empty expected OID asserts the ref does not exist upstream.
			pushArgs = append(pushArgs, "--force-with-lease="+u.Ref+":")
		} else {
			pushArgs = append(pushArgs, "--force-with-lease="+u.Ref+":"+u.OldOID)
		}
	}
	pushArgs = append(pushArgs, upstreamURL)
	for _, u := range updates {
		pushArgs = append(pushArgs, u.NewOID+":"+u.Ref)
	}

	// Re-check session liveness and github:write grant right before pushing upstream.
	if _, live := h.auth.SessionLive(sessionID); !live {
		return updates, "denied", "session_not_live", false, hookResponse{
			Allow:   false,
			Message: "gateway: session ended",
		}
	}
	branches := make([]string, len(updates))
	for i, u := range updates {
		branches[i] = strings.TrimPrefix(u.Ref, "refs/heads/")
	}
	auth, err := h.auth.AuthorizeGitPush(ctx, sessionID, owner, repo, branches...)
	if errors.Is(err, credservice.ErrRepositoryIdentity) || (err == nil && auth.RepoID != repoID) {
		return updates, "denied", "repo_identity_unverified", false, hookResponse{
			Message: "gateway: GitHub repository identity does not match the grant",
		}
	}
	if err != nil {
		msg := "gateway: " + err.Error()
		if _, target, ok := strings.Cut(err.Error(), "missing github:write "); ok && target != "" {
			msg += "; run: gw request github:write=" + target
		}
		return updates, "denied", "access_denied", false, hookResponse{
			Message: msg,
		}
	}
	if auth.BranchPrefix != branchPrefix {
		return updates, "denied", "branch_prefix_mismatch", false, hookResponse{
			Message: "gateway: identity branch prefix changed; retry",
		}
	}

	if !h.configStillCurrent(repoSlug, true) {
		return updates, "denied", "config_changed", false, hookResponse{
			Message: "gateway: Git configuration changed; retry",
		}
	}

	err = h.withUpstreamSSH(ctx, expectedCmd, func(sockPath, token string) error {
		env := h.upstreamSSHEnv(sockPath, token, quarantineEnv...)
		out, err := h.runGitCombined(ctx, pushArgs, env)
		if err != nil {
			return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
	if err != nil {
		client := auth.Client
		if client == "" {
			client = gitAuditClientFromContext(ctx)
		}
		h.logWarn(client, "git_upstream_push_failed",
			"session", sessionID,
			"repo", repoSlug,
			"refs", formatRefUpdates(updates),
		)
		return updates, "upstream_error", "upstream_push_failed", false, hookResponse{
			Allow:   false,
			Message: "gateway: upstream rejected push",
		}
	}

	return updates, "ok", "", anyForced, hookResponse{Allow: true}
}

func formatRefUpdates(updates []RefUpdate) []string {
	if len(updates) == 0 {
		return nil
	}
	out := make([]string, len(updates))
	for i, u := range updates {
		out[i] = u.LogString()
	}
	return out
}
