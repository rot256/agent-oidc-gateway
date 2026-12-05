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

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func (h *Handler) repoLock(repoID int64) *sync.Mutex {
	h.repoMuLock.Lock()
	defer h.repoMuLock.Unlock()
	m, ok := h.repoLocks[repoID]
	if !ok {
		m = &sync.Mutex{}
		h.repoLocks[repoID] = m
	}
	return m
}

func (h *Handler) baseGitArgs(includeHooks bool) []string {
	hooksPath := "/dev/null"
	if includeHooks {
		hooksPath = h.hooksDir
	}
	return []string{
		"-c", "protocol.allow=never",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "protocol.ssh.allow=always",
		"-c", "credential.helper=",
		"-c", "transfer.fsckObjects=true",
		"-c", "fetch.fsckObjects=true",
		"-c", "receive.fsckObjects=true",
		"-c", "receive.denyDeletes=true",
		"-c", fmt.Sprintf("receive.denyNonFastForwards=%t", !h.push.ForceOwnPrefix),
		"-c", "receive.advertisePushOptions=false",
		"-c", "gc.auto=0",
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
	hooksPath = "%s"
[receive]
	denyDeletes = true
	denyNonFastForwards = %t
	advertisePushOptions = false
	fsckObjects = true
[transfer]
	fsckObjects = true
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

type defaultHead struct{ ref, oid string }

// ensureAndRefreshMirrorLocked initializes (if needed) and refreshes the bare
// mirror for owner/repo from upstream. Caller must hold repoLock(repoID).Lock().
func (h *Handler) ensureAndRefreshMirrorLocked(ctx context.Context, repoID int64, owner, repo string) (string, defaultHead, error) {
	mp := h.mirrorPath(repoID)
	if _, err := os.Stat(filepath.Join(mp, "HEAD")); err == nil {
		if err := h.writeFixedMirrorConfig(mp); err != nil {
			return "", defaultHead{}, err
		}
		head, err := h.refreshDirFromUpstream(ctx, mp, owner, repo)
		if err != nil {
			return "", defaultHead{}, err
		}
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
	return mp, head, nil
}

func (h *Handler) refreshDirFromUpstream(ctx context.Context, mirrorPath, owner, repo string) (defaultHead, error) {
	upstreamURL := "git@upstream.invalid:" + owner + "/" + repo + ".git"
	expectedCmd := "git-upload-pack '" + owner + "/" + repo + ".git'"

	// 1. Discover upstream default branch symref (HEAD).
	var head defaultHead
	err := h.withUpstreamSSH(ctx, expectedCmd, func(sockPath, token string) error {
		args := append(h.baseGitArgs(false), "ls-remote", "--symref", upstreamURL, "HEAD")
		env := h.upstreamSSHEnv(sockPath, token)
		out, err := h.runGitStdout(ctx, args, env)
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
			"fetch", "--prune", "--no-auto-gc", "--quiet",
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

func (h *Handler) runGitCombined(ctx context.Context, args []string, extraEnv []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, h.gitBin, args...)
	cmd.Env = h.cleanGitEnv(extraEnv...)
	return cmd.CombinedOutput()
}

func (h *Handler) runGitStdout(ctx context.Context, args []string, extraEnv []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, h.gitBin, args...)
	cmd.Env = h.cleanGitEnv(extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// validateAndPushUpstreamLocked enforces push policy inside the gateway
// process and pushes the exact validated ref updates to upstream before
// allowing git-receive-pack to update the mirror's refs (§6.3, §6.4).
// Caller must hold repoLock(repoID).Lock() until receive-pack exits.
func (h *Handler) validateAndPushUpstreamLocked(
	ctx context.Context,
	sessionID, owner, repo, mirrorPath string,
	head defaultHead,
	repoID int64,
	req hookRequest,
) (updates []RefUpdate, outcome string, reason string, resp hookResponse) {
	repoSlug := strings.ToLower(owner + "/" + repo)

	updates, err := ParsePreReceiveInput(strings.NewReader(req.Stdin))
	if err != nil {
		return nil, "rejected", "malformed_ref_updates", hookResponse{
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

	for _, u := range updates {
		// 1. Only refs/heads/agent/<session-id>/... allowed (no main, tags, notes, or other sessions).
		if err := ValidateAgentBranchRef(sessionID, u.Ref); err != nil {
			return updates, "rejected", "disallowed_ref", hookResponse{
				Allow:   false,
				Message: "gateway: " + err.Error(),
			}
		}

		// 2. No deletes.
		if IsZeroOID(u.NewOID) {
			return updates, "rejected", "delete_denied", hookResponse{
				Allow:   false,
				Message: "gateway: branch deletion is not allowed",
			}
		}

		// 3. Target object must be a commit.
		typeArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "cat-file", "-t", u.NewOID)
		typeOut, err := h.runGitStdout(ctx, typeArgs, quarantineEnv)
		if err != nil || strings.TrimSpace(string(typeOut)) != "commit" {
			return updates, "rejected", "non_commit_target", hookResponse{
				Allow:   false,
				Message: "gateway: target object must be a commit",
			}
		}

		// 4. Branch creation vs existing ref update checks.
		baseOID := u.OldOID
		forced := false
		if IsZeroOID(u.OldOID) {
			// Verify ref does not currently exist in the mirror.
			existArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "rev-parse", "--verify", "--quiet", u.Ref)
			if _, err := h.runGitStdout(ctx, existArgs, nil); err == nil {
				return updates, "rejected", "ref_already_exists", hookResponse{
					Allow:   false,
					Message: "gateway: ref already exists; fetch and retry",
				}
			}

			if head.ref == "" || head.oid == "" {
				return updates, "rejected", "missing_default_branch", hookResponse{
					Allow:   false,
					Message: "gateway: upstream default branch could not be verified",
				}
			}
			baseOID = head.oid
			ancArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "merge-base", "--is-ancestor", head.oid, u.NewOID)
			if _, err := h.runGitCombined(ctx, ancArgs, quarantineEnv); err != nil {
				return updates, "rejected", "not_descendant_of_default", hookResponse{
					Allow:   false,
					Message: "gateway: new branch must descend from the current default branch",
				}
			}
		} else {
			curArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "rev-parse", "--verify", "--quiet", u.Ref)
			curOut, err := h.runGitStdout(ctx, curArgs, nil)
			if err != nil || strings.TrimSpace(string(curOut)) != u.OldOID {
				return updates, "rejected", "stale_old_oid", hookResponse{
					Allow:   false,
					Message: "gateway: ref moved concurrently; fetch and retry",
				}
			}

			ffArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "merge-base", "--is-ancestor", u.OldOID, u.NewOID)
			if _, err := h.runGitCombined(ctx, ffArgs, quarantineEnv); err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
					return updates, "rejected", "ancestry_check_failed", hookResponse{
						Message: "gateway: could not verify branch ancestry",
					}
				}
				if !h.push.ForceOwnPrefix {
					return updates, "rejected", "non_fast_forward", hookResponse{
						Message: "gateway: non-fast-forward update is not allowed",
					}
				}
				forced = true
			}
		}

		// 5. Inspect introduced commits before issuing any upstream push.
		path, err := h.protectedPushPath(ctx, mirrorPath, repoSlug, baseOID, u.NewOID, forced, quarantineEnv)
		if err != nil {
			return updates, "rejected", "path_check_failed", hookResponse{
				Message: "gateway: could not verify protected paths",
			}
		}
		if path != "" {
			return updates, "rejected", "protected_path", hookResponse{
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
		return updates, "denied", "session_not_live", hookResponse{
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
		return updates, "denied", "repo_identity_unverified", hookResponse{
			Message: "gateway: GitHub repository identity does not match the grant",
		}
	}
	if err != nil {
		return updates, "denied", "access_denied", hookResponse{
			Message: "gateway: " + err.Error(),
		}
	}

	if !h.configStillCurrent(repoSlug, true) {
		return updates, "denied", "config_changed", hookResponse{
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
		h.log.Warn("git_upstream_push_failed",
			"session", sessionID,
			"repo", repoSlug,
			"refs", formatRefUpdates(updates),
		)
		return updates, "upstream_error", "upstream_push_failed", hookResponse{
			Allow:   false,
			Message: "gateway: upstream rejected push",
		}
	}

	return updates, "ok", "", hookResponse{Allow: true}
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
