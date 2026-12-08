package gitgw

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// protectedPushPath checks every commit reachable from tip but not base. For a
// new branch, base is the default branch, not an arbitrary upstream ref. A
// commit on a different upstream branch does not exempt it from this policy.
// Separate merge diffs check every parent, including changes made by conflict
// resolution. In a rewrite, also check the net change: a rewind could remove
// a protected path without introducing any commits.
func (h *Handler) protectedPushPath(ctx context.Context, mirror, repo, base, tip string, forced bool, env []string) (string, error) {
	prefixes := h.repos[repo].ProtectedPaths
	denyGitHubDir := h.push.EffectiveDenyGitHubDir()
	if len(prefixes) == 0 && !denyGitHubDir {
		return "", nil
	}

	matches := func(path string) bool {
		if denyGitHubDir {
			first, _, _ := strings.Cut(path, "/")
			if strings.EqualFold(first, ".github") {
				return true
			}
		}
		for _, prefix := range prefixes {
			if hasPathPrefixFold(path, prefix) {
				return true
			}
		}
		return false
	}

	// Read raw NUL-delimited tree entry names. Disabling rename detection
	// exposes both the deletion and addition. Gitlinks and symlinks are
	// compared as entries at their own path, never dereferenced.
	args := append(h.baseGitArgs(false), "--no-replace-objects", "-C", mirror)
	diffFlags := []string{"--name-only", "-z", "--no-renames", "--ignore-submodules=none"}
	logArgs := append(append([]string(nil), args...), "log", "--format=", "--diff-merges=separate", "--root")
	logArgs = append(append(logArgs, diffFlags...), tip, "^"+base, "--")
	if path, err := h.firstProtectedPath(ctx, logArgs, env, matches); path != "" || err != nil || !forced {
		return path, err
	}
	diffArgs := append(args, "diff-tree", "-r")
	diffArgs = append(append(diffArgs, diffFlags...), base, tip, "--")
	return h.firstProtectedPath(ctx, diffArgs, env, matches)
}

func (h *Handler) firstProtectedPath(ctx context.Context, args, env []string, matches func(string) bool) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv(env...)
	stderr := newTailBuffer(h.diagLimit())
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	proc, err := startGitProcess(ctx, cmd, h.lockFile())
	if err != nil {
		return "", err
	}
	scan := bufio.NewScanner(out)
	scan.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, 0); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return 0, nil, fmt.Errorf("unterminated Git path")
		}
		return 0, nil, nil
	})
	for scan.Scan() {
		if path := scan.Text(); path != "" && matches(path) {
			cancel()
			_ = proc.Wait()
			return path, nil
		}
	}
	if err := scan.Err(); err != nil {
		cancel()
		_ = proc.Wait()
		return "", err
	}
	if err := proc.Wait(); err != nil {
		return "", fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return "", nil
}

func hasPathPrefixFold(path, prefix string) bool {
	prefix = strings.Trim(prefix, "/")
	if prefix == "" {
		return false
	}
	for {
		pComp, pRest, pMore := strings.Cut(prefix, "/")
		cComp, cRest, cMore := strings.Cut(path, "/")
		if !strings.EqualFold(cComp, pComp) {
			return false
		}
		if !pMore {
			return true
		}
		if !cMore {
			return false
		}
		prefix = pRest
		path = cRest
	}
}
