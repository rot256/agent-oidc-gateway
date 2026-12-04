package gitgw

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	envHookSock  = "GW_HOOK_SOCK"
	envHookToken = "GW_HOOK_TOKEN"
)

type hookRequest struct {
	Token              string `json:"token"`
	Stdin              string `json:"stdin"`
	ObjectDir          string `json:"object_dir,omitempty"`
	AlternateObjectDir string `json:"alternate_object_dir,omitempty"`
}

type hookResponse struct {
	Allow   bool   `json:"allow"`
	Message string `json:"message,omitempty"`
}

// MaybeRunHelper dispatches the gateway binary when invoked by git as the
// pre-receive hook or the single-use upstream SSH shim. Callers (cmd/gateway
// main and test TestMain) invoke this before normal startup.
func MaybeRunHelper(args []string) (exitCode int, handled bool) {
	switch os.Getenv(envGitHelper) {
	case helperSSHShim:
		return runSSHShim(args), true
	case helperPreReceive:
		return runPreReceiveHook(), true
	}
	if len(args) > 0 {
		switch filepath.Base(args[0]) {
		case "git-ssh-shim":
			if os.Getenv(envSSHSock) != "" {
				return runSSHShim(args), true
			}
		case "pre-receive":
			if os.Getenv(envHookSock) != "" {
				return runPreReceiveHook(), true
			}
		}
	}
	return 0, false
}

func runPreReceiveHook() int {
	sockPath := os.Getenv(envHookSock)
	token := os.Getenv(envHookToken)
	if sockPath == "" || token == "" {
		fmt.Fprintln(os.Stderr, "gateway: pre-receive hook missing socket or token")
		return 1
	}

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxPreReceiveBytes+1))
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway: failed to read ref updates")
		return 1
	}
	if len(raw) > maxPreReceiveBytes {
		fmt.Fprintln(os.Stderr, "gateway: ref update list exceeds limit")
		return 1
	}

	conn, err := net.DialTimeout("unix", sockPath, 10*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway: pre-receive hook could not contact gateway")
		return 1
	}
	defer conn.Close()

	reqBytes, err := json.Marshal(hookRequest{
		Token:              token,
		Stdin:              string(raw),
		ObjectDir:          os.Getenv("GIT_OBJECT_DIRECTORY"),
		AlternateObjectDir: os.Getenv("GIT_ALTERNATE_OBJECT_DIRECTORIES"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway: failed to encode hook request")
		return 1
	}
	if err := writeFrame(conn, frameInit, reqBytes); err != nil {
		fmt.Fprintln(os.Stderr, "gateway: failed to send hook request")
		return 1
	}

	typ, respBytes, err := readFrame(conn)
	if err != nil || typ != frameInit {
		fmt.Fprintln(os.Stderr, "gateway: failed to read hook response")
		return 1
	}
	var resp hookResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		fmt.Fprintln(os.Stderr, "gateway: malformed hook response")
		return 1
	}
	if resp.Message != "" {
		msg := resp.Message
		if !strings.HasSuffix(msg, "\n") {
			msg += "\n"
		}
		_, _ = io.WriteString(os.Stderr, msg)
	}
	if resp.Allow {
		return 0
	}
	return 1
}

// startHookServer starts a single-use private Unix socket for one
// git-receive-pack invocation's pre-receive hook callback.
func (h *Handler) startHookServer(
	ctx context.Context,
	mirrorPath string,
	onHook func(context.Context, hookRequest) hookResponse,
) (sockPath, token string, cleanup func(), err error) {
	token, err = randomHex(32)
	if err != nil {
		return "", "", nil, fmt.Errorf("generate hook token: %w", err)
	}
	sockID, err := randomHex(8)
	if err != nil {
		return "", "", nil, fmt.Errorf("generate hook socket name: %w", err)
	}
	sockPath = filepath.Join(h.sockDir, "h-"+sockID+".sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return "", "", nil, fmt.Errorf("listen hook socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return "", "", nil, fmt.Errorf("chmod hook socket: %w", err)
	}

	srvCtx, cancelSrv := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		stopAccept := context.AfterFunc(srvCtx, func() { _ = ln.Close() })
		conn, err := ln.Accept()
		stopAccept()
		// Single-use: close listener immediately after accepting one hook call.
		_ = ln.Close()
		if err != nil {
			return
		}
		defer conn.Close()

		stopConn := context.AfterFunc(srvCtx, func() { _ = conn.Close() })
		defer stopConn()

		sendResp := func(resp hookResponse) {
			b, err := json.Marshal(resp)
			if err != nil {
				return
			}
			_ = writeFrame(conn, frameInit, b)
		}

		_ = conn.SetReadDeadline(time.Now().Add(h.dialTimeout))
		typ, payload, err := readFrame(conn)
		if err != nil || typ != frameInit {
			sendResp(hookResponse{Allow: false, Message: "gateway: invalid hook handshake"})
			return
		}
		_ = conn.SetReadDeadline(time.Time{})

		var req hookRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			sendResp(hookResponse{Allow: false, Message: "gateway: malformed hook request"})
			return
		}
		if subtle.ConstantTimeCompare([]byte(req.Token), []byte(token)) != 1 {
			h.log.Warn("git_hook_rejected", "reason", "invalid_token")
			sendResp(hookResponse{Allow: false, Message: "gateway: unauthorized hook invocation"})
			return
		}
		if !validQuarantineDir(mirrorPath, req.ObjectDir) || !validAlternateObjectDirs(mirrorPath, req.AlternateObjectDir) {
			h.log.Warn("git_hook_rejected", "reason", "invalid_object_dir")
			sendResp(hookResponse{Allow: false, Message: "gateway: invalid git object directory"})
			return
		}

		resp := onHook(srvCtx, req)
		sendResp(resp)
	}()

	cleanup = func() {
		cancelSrv()
		_ = ln.Close()
		wg.Wait()
		_ = os.Remove(sockPath)
	}
	return sockPath, token, cleanup, nil
}

func validQuarantineDir(mirrorPath, dir string) bool {
	if dir == "" {
		return true
	}
	return pathWithin(mirrorPath, dir)
}

func validAlternateObjectDirs(mirrorPath, raw string) bool {
	if raw == "" {
		return true
	}
	for _, part := range filepath.SplitList(raw) {
		if part == "" || !pathWithin(mirrorPath, part) {
			return false
		}
	}
	return true
}

func pathWithin(base, target string) bool {
	absBase, err := filepath.Abs(base)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
