package gitgw

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

type rawExecResult struct {
	stdout   string
	stderr   string
	exitCode int
}

// runRawExec invokes h.HandleExec over an in-memory framed channel, optionally
// waiting for a receive-pack advertisement flush ("0000") before sending stdin.
func runRawExec(t *testing.T, h *Handler, req sshgw.GitExecRequest, waitForFlush bool, stdin []byte) rawExecResult {
	t.Helper()
	return runRawExecWithAdvertisementHook(t, h, req, waitForFlush, stdin, nil)
}

func runRawExecWithAdvertisementHook(t *testing.T, h *Handler, req sshgw.GitExecRequest, waitForFlush bool, stdin []byte, afterAdvertisement func()) rawExecResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	server, client := net.Pipe()
	req.Channel = &frameChannel{conn: server}
	req.Transport = server

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.HandleExec(ctx, req)
	}()

	var (
		outBuf    bytes.Buffer
		errBuf    bytes.Buffer
		exitCode  = -1
		flushOnce sync.Once
		flushSeen = make(chan struct{})
		readDone  = make(chan struct{})
	)
	go func() {
		defer close(readDone)
		for {
			typ, payload, err := readFrame(client)
			if err != nil {
				return
			}
			switch typ {
			case frameStdout:
				outBuf.Write(payload)
				if waitForFlush && bytes.Equal(payload, []byte("0000")) {
					flushOnce.Do(func() { close(flushSeen) })
				}
			case frameStderr:
				errBuf.Write(payload)
			case frameExit:
				if len(payload) == 4 {
					exitCode = int(binary.BigEndian.Uint32(payload))
				}
			}
		}
	}()

	if waitForFlush {
		select {
		case <-flushSeen:
			if afterAdvertisement != nil {
				afterAdvertisement()
			}
		case <-done:
		case <-ctx.Done():
			t.Fatal("timed out waiting for advertisement flush")
		}
	}
	if len(stdin) > 0 {
		_ = writeFrame(client, frameStdin, stdin)
	}
	_ = writeFrame(client, frameStdinEOF, nil)

	<-done
	_ = client.Close()
	<-readDone

	return rawExecResult{
		stdout:   outBuf.String(),
		stderr:   errBuf.String(),
		exitCode: exitCode,
	}
}

type rejectStubAuth struct {
	mu           sync.Mutex
	live         bool
	sessDone     chan struct{}
	grantDone    chan struct{}
	readErr      error
	pushAdmitErr error
	pushRefErr   error
	repoID       int64
	prefix       string
	revokeBefore bool
	// revokeOnCall, when positive, ends the grant (closes grantDone and
	// fails AuthorizeSession with a missing grant) from that call on.
	revokeOnCall int
	calls        int
}

func (a *rejectStubAuth) SessionLive(string) (<-chan struct{}, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.live {
		return nil, false
	}
	return a.sessDone, true
}

func (a *rejectStubAuth) AuthorizeSession(_ context.Context, sid string, _ grants.Pair) (*credservice.AuthorizationResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.revokeOnCall > 0 && a.calls >= a.revokeOnCall {
		if a.calls == a.revokeOnCall {
			close(a.grantDone)
		}
		return nil, &credservice.MissingGrantError{}
	}
	if a.readErr != nil {
		return nil, a.readErr
	}
	return &credservice.AuthorizationResult{
		SessionID: sid,
		GrantID:   "grant-read",
		RepoID:    a.repoID,
		ExpiresAt: time.Now().Add(time.Hour),
		Done:      a.grantDone,
	}, nil
}

func (a *rejectStubAuth) AuthorizeGitPush(_ context.Context, sid, _, _ string, refs ...grants.Target) (*credservice.AuthorizationResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(refs) == 0 {
		if a.pushAdmitErr != nil {
			return nil, a.pushAdmitErr
		}
	} else {
		if a.revokeBefore {
			revoked := make(chan struct{})
			close(revoked)
			return &credservice.AuthorizationResult{
				SessionID:    sid,
				GrantID:      "grant-write-branch",
				RepoID:       a.repoID,
				BranchPrefix: enrolled.BranchPrefix(&testing.T{}, a.prefix),
				ExpiresAt:    time.Now().Add(time.Hour),
				Done:         revoked,
			}, nil
		}
		if a.pushRefErr != nil {
			return nil, a.pushRefErr
		}
	}
	return &credservice.AuthorizationResult{
		SessionID:    sid,
		GrantID:      "grant-write",
		RepoID:       a.repoID,
		BranchPrefix: enrolled.BranchPrefix(&testing.T{}, a.prefix),
		ExpiresAt:    time.Now().Add(time.Hour),
		Done:         a.grantDone,
	}, nil
}

func TestExecRejectionPaths(t *testing.T) {
	e := newConcEnv(t, "alice")
	repoSlug := concOwner + "/" + concRepo
	repoID := githubrepo.ID(repoSlug)
	prefix := enrolled.BranchPrefix(t, "alice")
	oidNew := e.commit(e.mainOID, "reject test commit")
	oidOld := e.mainOID

	makeCmd := func(oldOID, newOID, ref, caps string) []byte {
		line := oldOID + " " + newOID + " " + ref
		if caps != "" {
			line += "\x00" + caps
		}
		return []byte(testPktLine(line+"\n") + "0000")
	}

	type testCase struct {
		name       string
		setup      func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte)
		wantExit   int
		wantStdout string
		wantStderr string
		checkLog   func(t *testing.T, res rawExecResult, logText string)
	}

	newHandler := func(t *testing.T, auth Authorizer, customize ...func(*Config)) (*Handler, *sshtest.SyncBuffer) {
		t.Helper()
		var buf sshtest.SyncBuffer
		cfg := Config{
			SSHKeyPEM:    e.up.ownerPEM,
			UpstreamAddr: e.up.addr,
			UpstreamUser: "git",
			HostKeys:     []string{e.up.hostKey},
		}
		for _, fn := range customize {
			fn(&cfg)
		}
		h, err := New(cfg, auth, auditlog.New(&buf, 200))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h, &buf
	}

	newLiveAuth := func() *rejectStubAuth {
		return &rejectStubAuth{
			live:      true,
			sessDone:  make(chan struct{}),
			grantDone: make(chan struct{}),
			repoID:    repoID,
			prefix:    "alice",
		}
	}

	cases := []testCase{
		{
			name: "shutting_down",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				h, buf := newHandler(t, newLiveAuth())
				_ = h.Close()
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: shutting down",
		},
		{
			name: "invalid_command",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				h, buf := newHandler(t, newLiveAuth())
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "sh -c id",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: invalid git command",
		},
		{
			name: "lfs_authenticate",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				h, buf := newHandler(t, newLiveAuth())
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-lfs-authenticate " + repoSlug + ".git download",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: Git LFS is not supported; git fetch and push work, LFS objects do not",
			checkLog: func(t *testing.T, _ rawExecResult, logText string) {
				if !strings.Contains(logText, `"reason":"lfs_unsupported"`) {
					t.Errorf("audit log missing reason lfs_unsupported:\n%s", logText)
				}
			},
		},
		{
			name: "lfs_transfer",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				h, buf := newHandler(t, newLiveAuth())
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-lfs-transfer " + repoSlug + ".git upload",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: Git LFS is not supported; git fetch and push work, LFS objects do not",
		},
		{
			name: "invalid_git_protocol",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				h, buf := newHandler(t, newLiveAuth())
				return h, buf, sshgw.GitExecRequest{
					SessionID:   "s1",
					Command:     "git-upload-pack '" + repoSlug + ".git'",
					GitProtocol: "version=2;id",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: invalid GIT_PROTOCOL",
		},
		{
			name: "session_ended",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.live = false
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: session ended",
		},
		{
			name: "missing_read_grant",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = &credservice.MissingGrantError{}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: access denied: missing github:contents:read " + repoSlug + "; run: bx add 'github:contents:read=" + repoSlug + "'",
		},
		{
			name: "missing_write_grant",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushAdmitErr = &credservice.MissingGrantError{}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: access denied: missing github:contents:write " + repoSlug + "; run: bx add 'github:contents:write=" + repoSlug + "'",
		},
		{
			name: "standing_limit",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = credservice.ErrStandingLimit
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: standing access limit reached: every standing access record of this identity is in use; retry when one of its operations or bearers ends",
		},
		{
			name: "auto_decide_rate_limit",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = &credservice.AutoDecideRateLimitError{RetryAfter: 12 * time.Second}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: Automatic decider is rate limited, retry after 12 s.",
		},
		{
			name: "standing_limit_push_admission",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushAdmitErr = credservice.ErrStandingLimit
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: standing access limit reached",
		},
		{
			name: "max_sessions",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = credservice.ErrActiveIdentityLimit
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: this client has too many active identities; release unused access and retry",
		},
		{
			name: "config_changed_at_check",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = credservice.ErrConfigChanged
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: Git configuration changed; retry",
		},
		{
			name: "session_ended_at_check",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = credservice.ErrInvalidSession
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: session ended",
		},
		{
			name: "access_denied_without_pair",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = credservice.ErrAccessDenied
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: access denied\n",
		},
		{
			name: "check_failed",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = errors.New("lookup failed")
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: could not check access; retry",
		},
		{
			name: "repo_not_found",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = &credservice.RepositoryError{Repository: strings.ToLower(repoSlug), Cause: credservice.RepositoryNotFound}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "ERROR: Repository not found.",
		},
		{
			name: "repo_lookup_failed",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = &credservice.RepositoryError{Repository: strings.ToLower(repoSlug), Cause: credservice.RepositoryLookupFailed}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: could not check GitHub repository " + repoSlug + " with GitHub; retry",
		},
		{
			name: "repo_identity_changed",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.readErr = &credservice.RepositoryError{Repository: strings.ToLower(repoSlug), Cause: credservice.RepositoryIdentityChanged}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: GitHub repository " + repoSlug + " is no longer the repository the grant was approved for (deleted and recreated, or another repository took its name); remove the grant with bx rm and request it again with bx add",
		},
		{
			name: "push_disallowed_namespace",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				h, buf := newHandler(t, newLiveAuth())
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(zeroOID, oidNew, "refs/notes/commits", "report-status")
			},
			wantExit:   0,
			wantStdout: "ng refs/notes/commits Bastion: ref \"refs/notes/commits\" is not under refs/heads/ or refs/tags/",
		},
		{
			name: "push_delete_denied",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: grants.Pair{
						Permission: "github:contents:write",
						Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: concOwner, Repo: concRepo, Branch: prefix.String() + "feat", AllowDelete: true},
					},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(oidOld, zeroOID, "refs/heads/"+prefix.String()+"feat", "report-status")
			},
			wantExit:   0,
			wantStdout: "ng refs/heads/" + prefix.String() + "feat Bastion: access denied: missing github:contents:write " + repoSlug + "@" + prefix.String() + "feat delete; run: bx add 'github:contents:write=" + repoSlug + "@" + prefix.String() + "feat delete'",
		},
		{
			name: "push_tag_denied",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: grants.Pair{
						Permission: "github:contents:write",
						Target:     grants.Target{Kind: grants.TargetRepoTag, Owner: concOwner, Repo: concRepo, Tag: "v1.0.0"},
					},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(zeroOID, oidNew, "refs/tags/v1.0.0", "report-status")
			},
			wantExit:   0,
			wantStdout: "ng refs/tags/v1.0.0 Bastion: access denied: missing github:contents:write " + repoSlug + "@tag:v1.0.0; run: bx add 'github:contents:write=" + repoSlug + "@tag:v1.0.0'",
		},
		{
			name: "push_tag_update_denied",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: grants.Pair{
						Permission: "github:contents:write",
						Target:     grants.Target{Kind: grants.TargetRepoTag, Owner: concOwner, Repo: concRepo, Tag: "v1.0.0", AllowUpdate: true},
					},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(oidOld, oidNew, "refs/tags/v1.0.0", "report-status")
			},
			wantExit:   0,
			wantStdout: "ng refs/tags/v1.0.0 Bastion: access denied: missing github:contents:write " + repoSlug + "@tag:v1.0.0 update; run: bx add 'github:contents:write=" + repoSlug + "@tag:v1.0.0 update'",
		},
		{
			name: "push_tag_with_single_quote_and_shell_chars_escaped",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: grants.Pair{
						Permission: "github:contents:write",
						Target:     grants.Target{Kind: grants.TargetRepoTag, Owner: concOwner, Repo: concRepo, Tag: "team's-fix$(id)`x`"},
					},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(zeroOID, oidNew, "refs/tags/team's-fix$(id)`x`", "report-status")
			},
			wantExit:   0,
			wantStdout: `ng refs/tags/team's-fix$(id)` + "`x`" + ` Bastion: access denied: missing github:contents:write ` + repoSlug + `@tag:team's-fix$(id)` + "`x`" + `; run: bx add 'github:contents:write=` + repoSlug + `@tag:team'\''s-fix$(id)` + "`x`" + `'`,
		},
		{
			name: "push_missing_branch_grant_with_hint",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: grants.Pair{
						Permission: "github:contents:write",
						Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: concOwner, Repo: concRepo, Branch: "main"},
					},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(oidOld, oidNew, "refs/heads/main", "report-status-v2")
			},
			wantExit:   0,
			wantStdout: "ng refs/heads/main Bastion: access denied: missing github:contents:write " + repoSlug + "@main; run: bx add 'github:contents:write=" + repoSlug + "@main'",
			checkLog: func(t *testing.T, _ rawExecResult, logs string) {
				if got := lastPushLog(t, logs); got.Reason != "access_denied" || strings.Contains(logs, `"repo":`) {
					t.Errorf("unconfirmed repo or wrong denial reason in push audit:\n%s", logs)
				}
			},
		},
		{
			// Policy refuses Contents write on main for this agent; the
			// refusal says to ask the human and names the agent's own
			// branches as the allowed alternative.
			name: "push_refused_branch_names_alternative",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				main := grants.Pair{
					Permission: "github:contents:write",
					Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: concOwner, Repo: concRepo, Branch: "main"},
				}
				own := main
				own.Target.Branch = prefix.String() + "*"
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: main, Pairs: []grants.Pair{main},
					Advice: []credservice.PairAdvice{{Refused: true, Alternative: own}},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(oidOld, oidNew, "refs/heads/main", "report-status-v2")
			},
			wantExit: 0,
			wantStdout: "ng refs/heads/main Bastion: access denied: missing github:contents:write " + repoSlug +
				"@main; Bastion policy does not allow it: ask the human, or use github:contents:write " + repoSlug + "@" + prefix.String() +
				"* instead (run: bx add 'github:contents:write=" + repoSlug + "@" + prefix.String() + "*')",
		},
		{
			name: "push_refused_without_alternative",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				tag := grants.Pair{
					Permission: "github:contents:write",
					Target:     grants.Target{Kind: grants.TargetRepoTag, Owner: concOwner, Repo: concRepo, Tag: "v1.0.0"},
				}
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: tag, Pairs: []grants.Pair{tag}, Advice: []credservice.PairAdvice{{Refused: true}},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(zeroOID, oidNew, "refs/tags/v1.0.0", "report-status-v2")
			},
			wantExit:   0,
			wantStdout: "ng refs/tags/v1.0.0 Bastion: access denied: missing github:contents:write " + repoSlug + "@tag:v1.0.0; Bastion policy does not allow it: ask the human",
		},
		{
			name: "push_no_report_status_fallback",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushRefErr = &credservice.MissingGrantError{
					Pair: grants.Pair{
						Permission: "github:contents:write",
						Target:     grants.Target{Kind: grants.TargetRepoTag, Owner: concOwner, Repo: concRepo, Tag: "v1.0.0"},
					},
				}
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(zeroOID, oidNew, "refs/tags/v1.0.0", "")
			},
			wantExit:   1,
			wantStderr: "Bastion: access denied: missing github:contents:write " + repoSlug + "@tag:v1.0.0",
		},
		{
			name: "push_ref_standing_limit",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.pushRefErr = credservice.ErrStandingLimit
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(zeroOID, oidNew, "refs/heads/main", "")
			},
			wantExit:   1,
			wantStderr: "Bastion: standing access limit reached",
		},
		{
			name: "push_unknown_section_push_cert",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				h, buf := newHandler(t, newLiveAuth())
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, []byte(testPktLine("push-cert\x00report-status\n") + "0000")
			},
			wantExit:   1,
			wantStderr: "Bastion: unsupported push protocol section: push certificates are not supported",
		},
		{
			name: "push_grant_revoked_before_forwarding",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.revokeBefore = true
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makeCmd(zeroOID, oidNew, "refs/heads/"+prefix.String()+"feat", "report-status")
			},
			// The grant backing the ref ended after it was checked: the
			// agent's connection is dropped, as when it ends during the
			// push; no refusal or exit status reaches it. The log keeps
			// the reason.
			wantExit: -1,
			checkLog: func(t *testing.T, res rawExecResult, logText string) {
				if strings.Contains(res.stdout, "ng refs/heads/") || res.stderr != "" {
					t.Errorf("the agent got a refusal: stdout %q stderr %q", res.stdout, res.stderr)
				}
				if !strings.Contains(logText, `"reason":"grant_ended"`) {
					t.Errorf("audit log missing reason grant_ended:\n%s", logText)
				}
				if strings.Contains(logText, `"msg":"git_relay_failed"`) {
					t.Errorf("audit logged a delivery failure after the deliberate disconnect:\n%s", logText)
				}
			},
		},
		{
			name: "upstream_connect_failure_with_log_id",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				// Use a wrong host key so handshake fails deterministically.
				_, wrongHostPub := sshtest.GenerateEd25519KeyPair(t)
				h, buf := newHandler(t, newLiveAuth(), func(cfg *Config) {
					cfg.HostKeys = []string{wrongHostPub}
				})
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: could not connect to GitHub (log ",
			checkLog: func(t *testing.T, res rawExecResult, logText string) {
				re := regexp.MustCompile(`Bastion: could not connect to GitHub \(log ([0-9a-f]{8})\)`)
				m := re.FindStringSubmatch(res.stderr)
				if len(m) != 2 {
					t.Fatalf("stderr %q missing 8-hex log id", res.stderr)
				}
				logID := m[1]
				if !strings.Contains(logText, `"log_id":"`+logID+`"`) {
					t.Errorf("audit log missing matching log_id %q:\n%s", logID, logText)
				}
				if !strings.Contains(logText, `"stage":"hostkey_mismatch"`) {
					t.Errorf("audit log missing stage hostkey_mismatch:\n%s", logText)
				}
				// The log line keeps the underlying error (item 15); the
				// agent's message does not.
				if !strings.Contains(logText, `"error":"upstream ssh handshake: ssh: handshake failed: upstream ssh host key mismatch"`) {
					t.Errorf("audit log missing the underlying error:\n%s", logText)
				}
				if strings.Contains(res.stderr, "ssh:") || strings.Contains(res.stderr, "mismatch") {
					t.Errorf("stderr %q includes the underlying error", res.stderr)
				}
			},
		},
		{
			// Admitted, but the grant has ended before the relay starts:
			// the connection is dropped, as the watcher would, with no
			// refusal or exit status.
			name: "grant_ended_before_relay",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				close(auth.grantDone)
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit: -1,
			checkLog: func(t *testing.T, res rawExecResult, logText string) {
				if res.stderr != "" || !strings.Contains(logText, `"reason":"grant_ended"`) {
					t.Errorf("stderr %q, log:\n%s", res.stderr, logText)
				}
			},
		},
		{
			// The grant ends between admission and the fetch's repository
			// re-check: dropped, not "repository identity does not match".
			name: "grant_ended_at_identity_check",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				auth := newLiveAuth()
				auth.revokeOnCall = 2
				h, buf := newHandler(t, auth)
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit: -1,
			checkLog: func(t *testing.T, res rawExecResult, _ string) {
				if res.stderr != "" {
					t.Errorf("the agent got a refusal: %q", res.stderr)
				}
			},
		},
		{
			name: "upstream_refuses_login",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				otherKey, _ := sshtest.GenerateEd25519KeyPair(t)
				h, buf := newHandler(t, newLiveAuth(), func(cfg *Config) {
					cfg.SSHKeyPEM = otherKey
				})
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: could not connect to GitHub (log ",
			checkLog: func(t *testing.T, _ rawExecResult, logText string) {
				if !strings.Contains(logText, `"stage":"auth"`) {
					t.Errorf("audit log missing stage auth:\n%s", logText)
				}
			},
		},
		{
			name: "upstream_host_key_of_another_type",
			setup: func(t *testing.T) (*Handler, *sshtest.SyncBuffer, sshgw.GitExecRequest, bool, []byte) {
				// GitHub presents an Ed25519 key; pin only an ECDSA one, so
				// host key algorithm negotiation fails before any key check.
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				pub, err := ssh.NewPublicKey(&priv.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				h, buf := newHandler(t, newLiveAuth(), func(cfg *Config) {
					cfg.HostKeys = []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))}
				})
				return h, buf, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-upload-pack '" + repoSlug + ".git'",
				}, false, nil
			},
			wantExit:   1,
			wantStderr: "Bastion: could not connect to GitHub (log ",
			checkLog: func(t *testing.T, _ rawExecResult, logText string) {
				if !strings.Contains(logText, `"stage":"hostkey_mismatch"`) {
					t.Errorf("audit log missing stage hostkey_mismatch:\n%s", logText)
				}
			},
		},
	}

	beforeRefs := refsOf(t, e.upRepo)
	beforeLog := len(e.upstreamPushLog())

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, logBuf, req, waitFlush, stdin := tc.setup(t)
			res := runRawExec(t, h, req, waitFlush, stdin)
			if res.exitCode != tc.wantExit {
				t.Errorf("exitCode = %d, want %d (stdout=%q stderr=%q)", res.exitCode, tc.wantExit, res.stdout, res.stderr)
			}
			if tc.wantStdout != "" && !strings.Contains(res.stdout, tc.wantStdout) {
				t.Errorf("stdout = %q, want substring %q", res.stdout, tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(res.stderr, tc.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", res.stderr, tc.wantStderr)
			}
			if tc.checkLog != nil {
				tc.checkLog(t, res, logBuf.String())
			}
		})
	}

	if got := len(e.upstreamPushLog()); got != beforeLog {
		t.Fatalf("rejected execs mutated upstream push log: got %d, want %d", got, beforeLog)
	}
	if after := refsOf(t, e.upRepo); len(after) != len(beforeRefs) {
		t.Fatalf("rejected execs mutated upstream refs: got %v, want %v", after, beforeRefs)
	}
}

func TestGitPushDenialZWJBranchUsesEscapedDisplayAndJSONHint(t *testing.T) {
	e := newConcEnv(t, "alice")
	repoSlug := concOwner + "/" + concRepo
	repoID := githubrepo.ID(repoSlug)
	zwjBranch := "a\u200db"
	wantTarget := repoSlug + "@" + zwjBranch
	wantEscaped := repoSlug + `@a\u200db`

	makePushCmd := func(caps string) []byte {
		line := zeroOID + " " + e.mainOID + " refs/heads/" + zwjBranch
		if caps != "" {
			line += "\x00" + caps
		}
		return []byte(testPktLine(line+"\n") + "0000")
	}

	newZWJHandler := func(t *testing.T) *Handler {
		t.Helper()
		auth := &rejectStubAuth{
			live:      true,
			sessDone:  make(chan struct{}),
			grantDone: make(chan struct{}),
			repoID:    repoID,
			prefix:    "alice",
			pushRefErr: &credservice.MissingGrantError{
				Pair: grants.Pair{
					Permission: "github:contents:write",
					Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: concOwner, Repo: concRepo, Branch: zwjBranch},
				},
			},
		}
		h, err := New(Config{
			SSHKeyPEM:    e.up.ownerPEM,
			UpstreamAddr: e.up.addr,
			UpstreamUser: "git",
			HostKeys:     []string{e.up.hostKey},
		}, auth, auditlog.New(&sshtest.SyncBuffer{}, 200))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}

	checkDenialMessage := func(t *testing.T, denial string) {
		t.Helper()
		if strings.ContainsRune(denial, '\u200d') {
			t.Fatalf("denial text emitted raw ZWJ U+200D: %q", denial)
		}
		if strings.Contains(denial, "run: bx add") {
			t.Fatalf("ZWJ branch denial emitted a shell command: %q", denial)
		}
		wantMissing := "Bastion: access denied: missing github:contents:write " + wantEscaped
		if !strings.Contains(denial, wantMissing) {
			t.Fatalf("denial missing escaped display name %q: %q", wantMissing, denial)
		}
		wantWarn := "target contains invisible characters (no shell command): github:contents:write=" + wantEscaped
		if !strings.Contains(denial, wantWarn) {
			t.Fatalf("denial missing invisible-character hint %q: %q", wantWarn, denial)
		}
		const jsonMarker = "use bx add --json - with "
		idx := strings.Index(denial, jsonMarker)
		if idx < 0 {
			t.Fatalf("denial missing JSON fallback marker: %q", denial)
		}
		jsonPart := strings.TrimSpace(denial[idx+len(jsonMarker):])
		if strings.ContainsRune(jsonPart, '\u200d') {
			t.Fatalf("JSON fallback emitted raw ZWJ instead of \\u200d escape: %q", jsonPart)
		}
		if !strings.Contains(jsonPart, `\u200d`) {
			t.Fatalf("JSON fallback missing \\u200d escape: %q", jsonPart)
		}
		var parsed struct {
			Pairs []struct {
				Permission string `json:"permission"`
				Target     string `json:"target"`
			} `json:"pairs"`
		}
		if err := strictjson.Unmarshal([]byte(jsonPart), &parsed); err != nil {
			t.Fatalf("unmarshal JSON fallback %q: %v", jsonPart, err)
		}
		if len(parsed.Pairs) != 1 || parsed.Pairs[0].Permission != "github:contents:write" || parsed.Pairs[0].Target != wantTarget {
			t.Fatalf("decoded JSON fallback = %+v, want [{github:contents:write %q}]", parsed.Pairs, wantTarget)
		}
	}

	t.Run("report_status_v2", func(t *testing.T) {
		h := newZWJHandler(t)
		res := runRawExec(t, h, sshgw.GitExecRequest{
			SessionID: "s1",
			Command:   "git-receive-pack '" + repoSlug + ".git'",
		}, true, makePushCmd("report-status-v2"))
		if res.exitCode != 0 {
			t.Fatalf("exitCode = %d, want 0 (stdout=%q stderr=%q)", res.exitCode, res.stdout, res.stderr)
		}
		ngPrefix := "ng refs/heads/" + zwjBranch + " "
		idx := strings.Index(res.stdout, ngPrefix)
		if idx < 0 {
			t.Fatalf("stdout missing ng line for ZWJ ref: %q", res.stdout)
		}
		denial := res.stdout[idx+len(ngPrefix):]
		if nl := strings.IndexByte(denial, '\n'); nl >= 0 {
			denial = denial[:nl]
		}
		checkDenialMessage(t, denial)
	})

	t.Run("no_report_status_stderr_fallback", func(t *testing.T) {
		h := newZWJHandler(t)
		res := runRawExec(t, h, sshgw.GitExecRequest{
			SessionID: "s1",
			Command:   "git-receive-pack '" + repoSlug + ".git'",
		}, true, makePushCmd(""))
		if res.exitCode != 1 {
			t.Fatalf("exitCode = %d, want 1 (stdout=%q stderr=%q)", res.exitCode, res.stdout, res.stderr)
		}
		checkDenialMessage(t, res.stderr)
	})
}

func TestGitPushDenialInvalidUTF8Branch(t *testing.T) {
	e := newConcEnv(t, "alice")
	repoSlug := concOwner + "/" + concRepo
	repoID := githubrepo.ID(repoSlug)

	cases := []struct {
		name        string
		branch      string
		wantEscaped string
	}{
		{
			name:        "raw_0xff",
			branch:      "topic/\xff",
			wantEscaped: repoSlug + `@topic/\xff`,
		},
		{
			name:        "raw_0xff_and_zwj",
			branch:      "topic/\xff\u200d",
			wantEscaped: repoSlug + `@topic/\xff\u200d`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			makePushCmd := func(caps string) []byte {
				line := zeroOID + " " + e.mainOID + " refs/heads/" + tc.branch
				if caps != "" {
					line += "\x00" + caps
				}
				return []byte(testPktLine(line+"\n") + "0000")
			}

			newDeniedHandler := func(t *testing.T) *Handler {
				t.Helper()
				auth := &rejectStubAuth{
					live:      true,
					sessDone:  make(chan struct{}),
					grantDone: make(chan struct{}),
					repoID:    repoID,
					prefix:    "alice",
					pushRefErr: &credservice.MissingGrantError{
						Pair: grants.Pair{
							Permission: "github:contents:write",
							Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: concOwner, Repo: concRepo, Branch: tc.branch},
						},
					},
				}
				h, err := New(Config{
					SSHKeyPEM:    e.up.ownerPEM,
					UpstreamAddr: e.up.addr,
					UpstreamUser: "git",
					HostKeys:     []string{e.up.hostKey},
				}, auth, auditlog.New(&sshtest.SyncBuffer{}, 200))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				t.Cleanup(func() { _ = h.Close() })
				return h
			}

			checkDenialMessage := func(t *testing.T, denial string) {
				t.Helper()
				if !utf8.ValidString(denial) {
					t.Fatalf("denial text emitted raw invalid UTF-8 bytes: %q", denial)
				}
				if strings.ContainsRune(denial, utf8.RuneError) {
					t.Fatalf("denial text emitted U+FFFD replacement character: %q", denial)
				}
				if strings.ContainsRune(denial, '\u200d') {
					t.Fatalf("denial text emitted raw ZWJ U+200D: %q", denial)
				}
				if strings.Contains(denial, "run: bx add") {
					t.Fatalf("invalid UTF-8 branch denial emitted a shell command: %q", denial)
				}
				if strings.Contains(denial, "bx add --json") || strings.Contains(denial, "{") {
					t.Fatalf("invalid UTF-8 branch denial emitted a JSON fallback: %q", denial)
				}
				wantMissing := "Bastion: access denied: missing github:contents:write " + tc.wantEscaped
				if !strings.Contains(denial, wantMissing) {
					t.Fatalf("denial missing escaped display name %q: %q", wantMissing, denial)
				}
				wantHint := "branch name is not valid UTF-8 and cannot be requested through bx; rename the branch: github:contents:write=" + tc.wantEscaped
				if !strings.Contains(denial, wantHint) {
					t.Fatalf("denial missing invalid-UTF-8 guidance %q: %q", wantHint, denial)
				}
			}

			t.Run("report_status_v2", func(t *testing.T) {
				h := newDeniedHandler(t)
				res := runRawExec(t, h, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makePushCmd("report-status-v2"))
				if res.exitCode != 0 {
					t.Fatalf("exitCode = %d, want 0 (stdout=%q stderr=%q)", res.exitCode, res.stdout, res.stderr)
				}
				ngPrefix := "ng refs/heads/" + tc.branch + " "
				idx := strings.Index(res.stdout, ngPrefix)
				if idx < 0 {
					t.Fatalf("stdout missing ng line for invalid UTF-8 ref: %q", res.stdout)
				}
				denial := res.stdout[idx+len(ngPrefix):]
				if nl := strings.IndexByte(denial, '\n'); nl >= 0 {
					denial = denial[:nl]
				}
				checkDenialMessage(t, denial)
			})

			t.Run("no_report_status_stderr_fallback", func(t *testing.T) {
				h := newDeniedHandler(t)
				res := runRawExec(t, h, sshgw.GitExecRequest{
					SessionID: "s1",
					Command:   "git-receive-pack '" + repoSlug + ".git'",
				}, true, makePushCmd(""))
				if res.exitCode != 1 {
					t.Fatalf("exitCode = %d, want 1 (stdout=%q stderr=%q)", res.exitCode, res.stdout, res.stderr)
				}
				checkDenialMessage(t, res.stderr)
			})
		})
	}
}
