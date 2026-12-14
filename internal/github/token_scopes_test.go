package github

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// The scope check reads X-OAuth-Scopes from GET /rate_limit, which GitHub
// sends for a classic token only, and warns about the documented scopes the
// token lacks, naming what degrades.
func TestCheckTokenScopes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		scopes      *string // X-OAuth-Scopes, nil for none
		want        *TokenScopeReport
		wantErr     error
		wantWarns   []string // scopes warned about
		wantLogHas  []string
		wantLogNone []string
	}{
		{name: "repo and workflow", status: http.StatusOK, scopes: new("repo, workflow"),
			want:      &TokenScopeReport{Classic: true, Scopes: []string{"repo", "workflow"}, MissingRecommended: []string{"read:org"}, MissingOptional: []string{"read:project"}},
			wantWarns: []string{"read:org"},
			wantLogHas: []string{`"msg":"github_token_scope_missing"`, `"scope":"read:org"`, "GitHub refuses the team reviewers",
				`"scope":"read:project"`, `"optional":true`, `"scopes":"repo,workflow"`}},
		{name: "everything", status: http.StatusOK, scopes: new("admin:org, project, repo, workflow"),
			want:        &TokenScopeReport{Classic: true, Scopes: []string{"admin:org", "project", "repo", "workflow"}},
			wantLogNone: []string{"github_token_scope_missing"}},
		{name: "read:discussion covers team reviewers", status: http.StatusOK, scopes: new("read:discussion, project, repo, workflow"),
			want:        &TokenScopeReport{Classic: true, Scopes: []string{"project", "read:discussion", "repo", "workflow"}},
			wantLogHas:  []string{`"scopes":"project,read:discussion,repo,workflow"`},
			wantLogNone: []string{"github_token_scope_missing"}},
		{name: "write:discussion covers team reviewers", status: http.StatusOK, scopes: new("write:discussion, project, repo, workflow"),
			want:        &TokenScopeReport{Classic: true, Scopes: []string{"project", "repo", "workflow", "write:discussion"}},
			wantLogHas:  []string{`"scopes":"project,repo,workflow,write:discussion"`},
			wantLogNone: []string{"github_token_scope_missing"}},
		{name: "unknown header values not logged", status: http.StatusOK, scopes: new("repo, workflow, ghp_unexpected_token_echo, custom:unknown"),
			want:        &TokenScopeReport{Classic: true, Scopes: []string{"repo", "workflow"}, MissingRecommended: []string{"read:org"}, MissingOptional: []string{"read:project"}},
			wantWarns:   []string{"read:org"},
			wantLogHas:  []string{`"scopes":"repo,workflow"`, `"scope":"read:org"`},
			wantLogNone: []string{"ghp_unexpected_token_echo", "custom:unknown"}},
		{name: "no scopes", status: http.StatusOK, scopes: new(""),
			want:      &TokenScopeReport{Classic: true, MissingRecommended: []string{"repo", "read:org"}, MissingOptional: []string{"read:project", "workflow"}},
			wantWarns: []string{"repo", "read:org"}},
		{name: "fine-grained", status: http.StatusOK,
			want:        &TokenScopeReport{Classic: false},
			wantLogHas:  []string{`"msg":"github_token_scopes"`, `"classic":false`},
			wantLogNone: []string{"github_token_scope_missing"}},
		{name: "refused", status: http.StatusUnauthorized, wantErr: errScopeLookup,
			wantLogHas: []string{`"msg":"github_token_scopes_unchecked"`, `"status":401`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			var paths []string
			svc := reviewProvider(newLiveManager(t), auditlog.New(&logs, 20), func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.Method+" "+r.URL.Path)
				resp := jsonResponse(r, tc.status, map[string]any{"resources": map[string]any{}})
				if tc.scopes != nil {
					resp.Header.Set("X-OAuth-Scopes", *tc.scopes)
				}
				return resp, nil
			})
			got, err := svc.CheckTokenScopes(context.Background())
			if !errors.Is(err, tc.wantErr) || (tc.want == nil) != (got == nil) ||
				got != nil && (got.Classic != tc.want.Classic || !slices.Equal(got.Scopes, tc.want.Scopes) ||
					!slices.Equal(got.MissingRecommended, tc.want.MissingRecommended) || !slices.Equal(got.MissingOptional, tc.want.MissingOptional)) {
				t.Fatalf("CheckTokenScopes = %+v, %v; want %+v, %v", got, err, tc.want, tc.wantErr)
			}
			if !slices.Equal(paths, []string{"GET /rate_limit"}) {
				t.Fatalf("requests %q, want one GET /rate_limit", paths)
			}
			out := logs.String()
			warns := 0
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, `"level":"WARN"`) && strings.Contains(line, "github_token_scope_missing") {
					warns++
				}
			}
			if warns != len(tc.wantWarns) {
				t.Fatalf("%d warnings, want %d for %q:\n%s", warns, len(tc.wantWarns), tc.wantWarns, out)
			}
			for _, want := range tc.wantLogHas {
				if !strings.Contains(out, want) {
					t.Fatalf("log lacks %q:\n%s", want, out)
				}
			}
			for _, unwanted := range tc.wantLogNone {
				if strings.Contains(out, unwanted) {
					t.Fatalf("log has %q:\n%s", unwanted, out)
				}
			}
			if strings.Contains(out, liveGitHubToken) {
				t.Fatal("log contains the token")
			}
		})
	}
}

type rotatableTokenAuth struct {
	mu    sync.RWMutex
	token string
}

func (a *rotatableTokenAuth) IsLocked() bool { return false }
func (a *rotatableTokenAuth) Authorize(context.Context, credservice.Identity, grants.Pair) (*credservice.AuthorizationResult, error) {
	return nil, errors.New("not implemented")
}
func (a *rotatableTokenAuth) Capabilities(context.Context, credservice.Identity) (*credservice.CapabilitiesResult, error) {
	return nil, errors.New("not implemented")
}
func (a *rotatableTokenAuth) Config() *config.Config {
	a.mu.RLock()
	tok := a.token
	a.mu.RUnlock()
	return &config.Config{
		GitHub: githubpolicy.GitHubConfig{
			Token: secret.New(tok),
		},
	}
}
func (a *rotatableTokenAuth) setToken(tok string) {
	a.mu.Lock()
	a.token = tok
	a.mu.Unlock()
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Rotating the GitHub token while an older scope check is still in flight must
// cancel the superseded check and suppress its late response so stale warnings
// for the previous token are never logged after the new token completes.
func TestStartTokenScopeCheckCancelsAndSuppressesStaleResponse(t *testing.T) {
	const oldToken = "ghp_old_restricted_token"
	const newToken = "ghp_new_full_token"

	auth := &rotatableTokenAuth{token: oldToken}
	var logs syncLogBuffer
	oldStarted := make(chan struct{})
	oldCanceled := make(chan struct{})
	releaseOld := make(chan struct{})
	oldFinished := make(chan struct{})
	newFinished := make(chan struct{})

	svc := NewService(auth, auditlog.New(&logs, 20), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.Header.Get("Authorization") {
			case "Bearer " + oldToken:
				close(oldStarted)
				<-r.Context().Done()
				close(oldCanceled)
				// Even if a transport finishes returning a 200 response after
				// cancellation / rotation, the service must suppress logging it.
				<-releaseOld
				defer close(oldFinished)
				resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
				resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
				return resp, nil
			case "Bearer " + newToken:
				defer close(newFinished)
				resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
				resp.Header.Set("X-OAuth-Scopes", "admin:org, project, repo, workflow")
				return resp, nil
			default:
				t.Errorf("unexpected authorization header")
				return jsonResponse(r, http.StatusUnauthorized, map[string]any{}), nil
			}
		}),
	}))
	defer svc.StopTokenScopeChecks()

	svc.StartTokenScopeCheck()
	<-oldStarted

	auth.setToken(newToken)
	svc.StartTokenScopeCheck()

	select {
	case <-oldCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("superseded token scope check was not canceled")
	}
	select {
	case <-newFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("new token scope check did not complete")
	}
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), `"scopes":"admin:org,project,repo,workflow"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("new token scope check did not log:\n%s", logs.String())
		}
	}

	// Release the old response after the new check already logged.
	close(releaseOld)
	<-oldFinished
	// Give the old goroutine time to exit and confirm no stale lines appear.
	time.Sleep(50 * time.Millisecond)

	out := logs.String()
	if strings.Contains(out, "github_token_scope_missing") || strings.Contains(out, `"scopes":"repo,workflow"`) || strings.Contains(out, "github_token_scopes_unchecked") {
		t.Fatalf("stale scope response leaked into logs after rotation:\n%s", out)
	}
	if !strings.Contains(out, `"scopes":"admin:org,project,repo,workflow"`) {
		t.Fatalf("missing new token scope log:\n%s", out)
	}
}

// Even when CheckTokenScopes is invoked directly (without StartTokenScopeCheck)
// and completes out of order after the token rotated, the stale result must not
// be logged.
func TestCheckTokenScopesOutOfOrderDirectCallSuppressed(t *testing.T) {
	const oldToken = "ghp_direct_old"
	const newToken = "ghp_direct_new"

	auth := &rotatableTokenAuth{token: oldToken}
	var logs syncLogBuffer
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})

	svc := NewService(auth, auditlog.New(&logs, 20), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") == "Bearer "+oldToken {
				close(oldStarted)
				<-releaseOld
				resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
				resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
				return resp, nil
			}
			resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
			resp.Header.Set("X-OAuth-Scopes", "admin:org, project, repo, workflow")
			return resp, nil
		}),
	}))

	oldErrCh := make(chan error, 1)
	go func() {
		_, err := svc.CheckTokenScopes(context.Background())
		oldErrCh <- err
	}()
	<-oldStarted

	auth.setToken(newToken)
	if _, err := svc.CheckTokenScopes(context.Background()); err != nil {
		t.Fatalf("new CheckTokenScopes: %v", err)
	}
	close(releaseOld)
	if err := <-oldErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("stale CheckTokenScopes err = %v, want context.Canceled", err)
	}
	out := logs.String()
	if strings.Contains(out, "github_token_scope_missing") || strings.Contains(out, `"scopes":"repo,workflow"`) {
		t.Fatalf("stale response logged after token rotation:\n%s", out)
	}
}

// StopTokenScopeChecks cancels an in-flight background scope check on shutdown
// and prevents it from logging a transport error.
func TestStopTokenScopeChecksCancelsOnShutdown(t *testing.T) {
	auth := &rotatableTokenAuth{token: "ghp_shutdown_token"}
	var logs syncLogBuffer
	started := make(chan struct{})
	canceled := make(chan struct{})

	svc := NewService(auth, auditlog.New(&logs, 20), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			close(started)
			<-r.Context().Done()
			close(canceled)
			return nil, r.Context().Err()
		}),
	}))

	svc.StartTokenScopeCheck()
	<-started
	svc.StopTokenScopeChecks()

	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight scope check was not canceled on shutdown")
	}
	time.Sleep(30 * time.Millisecond)
	if out := logs.String(); out != "" {
		t.Fatalf("canceled shutdown scope check logged unexpectedly:\n%s", out)
	}
}

type blockingScopeLogWriter struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	blockMatch   string
	blockedOnce  bool
	writeBlocked chan struct{}
	unblockWrite chan struct{}
}

func (w *blockingScopeLogWriter) Write(p []byte) (int, error) {
	shouldBlock := false
	w.mu.Lock()
	if !w.blockedOnce && w.blockMatch != "" && strings.Contains(string(p), w.blockMatch) {
		w.blockedOnce = true
		shouldBlock = true
	}
	w.mu.Unlock()
	if shouldBlock {
		close(w.writeBlocked)
		<-w.unblockWrite
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *blockingScopeLogWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// A slow or blocked log sink must never stall config reload
// (StartTokenScopeCheck) or shutdown (StopTokenScopeChecks), and once a
// rotation supersedes an in-progress scope check any remaining obsolete events
// from the old check must be dropped before dispatch.
func TestStartTokenScopeCheckReloadDoesNotWaitOnSlowWriter(t *testing.T) {
	const oldToken = "ghp_slow_writer_old"
	const newToken = "ghp_slow_writer_new"

	auth := &rotatableTokenAuth{token: oldToken}
	writer := &blockingScopeLogWriter{
		blockMatch:   `"scope":"read:org"`,
		writeBlocked: make(chan struct{}),
		unblockWrite: make(chan struct{}),
	}
	newReqDone := make(chan struct{})

	svc := NewService(auth, auditlog.New(writer, 50), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
			switch r.Header.Get("Authorization") {
			case "Bearer " + oldToken:
				resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
			case "Bearer " + newToken:
				resp.Header.Set("X-OAuth-Scopes", "admin:org, project, repo, workflow")
				defer close(newReqDone)
			default:
				t.Errorf("unexpected authorization header")
			}
			return resp, nil
		}),
	}))
	defer func() {
		select {
		case <-writer.unblockWrite:
		default:
			close(writer.unblockWrite)
		}
		svc.StopTokenScopeChecks()
	}()

	svc.StartTokenScopeCheck()
	select {
	case <-writer.writeBlocked:
	case <-time.After(5 * time.Second):
		t.Fatal("old scope check never reached blocked log writer")
	}

	// Rotate the token and trigger a new scope check while the old check is
	// still blocked inside log sink I/O. Reload must return promptly without
	// waiting on the slow writer.
	auth.setToken(newToken)
	reloadDone := make(chan struct{})
	go func() {
		svc.StartTokenScopeCheck()
		close(reloadDone)
	}()
	select {
	case <-reloadDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("StartTokenScopeCheck blocked waiting on slow log writer")
	}

	// The new check's HTTP request must also run immediately while the old
	// write is still blocked.
	select {
	case <-newReqDone:
	case <-time.After(5 * time.Second):
		t.Fatal("new scope check did not complete HTTP request while old writer was blocked")
	}

	// Release the blocked writer; remaining obsolete events from the old check
	// (read:project and the old scopes summary) must be dropped, while the new
	// check logs its summary.
	close(writer.unblockWrite)

	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(writer.String(), `"scopes":"admin:org,project,repo,workflow"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("new scope check did not log:\n%s", writer.String())
		}
	}
	time.Sleep(50 * time.Millisecond)

	out := writer.String()
	if strings.Contains(out, `"scope":"read:project"`) || strings.Contains(out, `"scopes":"repo,workflow"`) {
		t.Fatalf("obsolete events from superseded check were not dropped:\n%s", out)
	}
	if !strings.Contains(out, `"scopes":"admin:org,project,repo,workflow"`) {
		t.Fatalf("missing new token scope summary:\n%s", out)
	}
}

func TestStopTokenScopeChecksDoesNotWaitOnSlowWriter(t *testing.T) {
	auth := &rotatableTokenAuth{token: "ghp_stop_slow_writer"}
	writer := &blockingScopeLogWriter{
		blockMatch:   `"scope":"read:org"`,
		writeBlocked: make(chan struct{}),
		unblockWrite: make(chan struct{}),
	}

	svc := NewService(auth, auditlog.New(writer, 50), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
			resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
			return resp, nil
		}),
	}))
	defer func() {
		select {
		case <-writer.unblockWrite:
		default:
			close(writer.unblockWrite)
		}
	}()

	svc.StartTokenScopeCheck()
	select {
	case <-writer.writeBlocked:
	case <-time.After(5 * time.Second):
		t.Fatal("scope check never reached blocked log writer")
	}

	stopDone := make(chan struct{})
	go func() {
		svc.StopTokenScopeChecks()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("StopTokenScopeChecks blocked waiting on slow log writer")
	}

	close(writer.unblockWrite)
	time.Sleep(50 * time.Millisecond)

	out := writer.String()
	if strings.Contains(out, `"scope":"read:project"`) || strings.Contains(out, `"scopes":"repo,workflow"`) {
		t.Fatalf("obsolete events after shutdown were not dropped:\n%s", out)
	}
}

// pausableTokenAuth wraps rotatableTokenAuth and pauses one specific Config()
// call after snapshotting the current config, reproducing a scheduler pause
// between reading the config and emitting a scope-check event.
type pausableTokenAuth struct {
	rotatableTokenAuth
	pauseMu       sync.Mutex
	calls         int
	pauseOnCall   int
	paused        chan struct{}
	resume        chan struct{}
}

func (a *pausableTokenAuth) Config() *config.Config {
	cfg := a.rotatableTokenAuth.Config()
	a.pauseMu.Lock()
	a.calls++
	shouldPause := a.calls == a.pauseOnCall
	a.pauseMu.Unlock()
	if shouldPause {
		close(a.paused)
		<-a.resume
	}
	return cfg
}

// Schedule A: the old check snapshots the old config inside Config() and pauses
// before emitting any event; the token rotates and the new check logs its
// summary; then the old check resumes. The old check must not emit any warning
// after the replacement token's summary.
func TestStartTokenScopeCheckPausedConfigProviderDuringRotation(t *testing.T) {
	const oldToken = "ghp_paused_cfg_old"
	const newToken = "ghp_paused_cfg_new"

	auth := &pausableTokenAuth{
		rotatableTokenAuth: rotatableTokenAuth{token: oldToken},
		pauseOnCall:        2, // 1st Config() starts old HTTP req; 2nd Config() validates before logging.
		paused:             make(chan struct{}),
		resume:             make(chan struct{}),
	}
	var logs syncLogBuffer

	svc := NewService(auth, auditlog.New(&logs, 50), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
			switch r.Header.Get("Authorization") {
			case "Bearer " + oldToken:
				resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
			case "Bearer " + newToken:
				resp.Header.Set("X-OAuth-Scopes", "admin:org, project, repo, workflow")
			default:
				t.Errorf("unexpected authorization header")
			}
			return resp, nil
		}),
	}))
	defer func() {
		select {
		case <-auth.resume:
		default:
			close(auth.resume)
		}
		svc.StopTokenScopeChecks()
	}()

	svc.StartTokenScopeCheck()
	select {
	case <-auth.paused:
	case <-time.After(5 * time.Second):
		t.Fatal("old scope check never reached second Config() call")
	}

	// Rotate the token and wait for the replacement token's summary to log.
	auth.setToken(newToken)
	svc.StartTokenScopeCheck()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), `"scopes":"admin:org,project,repo,workflow"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("replacement token scope check did not log:\n%s", logs.String())
		}
	}

	// Resume the paused snapshot read from the old check.
	close(auth.resume)
	time.Sleep(50 * time.Millisecond)

	out := logs.String()
	if strings.Contains(out, "github_token_scope_missing") || strings.Contains(out, `"scopes":"repo,workflow"`) {
		t.Fatalf("stale warning from paused old check followed replacement summary:\n%s", out)
	}
	if !strings.Contains(out, `"scopes":"admin:org,project,repo,workflow"`) {
		t.Fatalf("missing replacement token summary:\n%s", out)
	}
}

// Schedule B: the check snapshots the config and pauses before logging;
// StopTokenScopeChecks runs and returns; then the paused check resumes.
// No warning may be emitted after StopTokenScopeChecks returns.
func TestStopTokenScopeChecksSuppressesPausedConfigProviderAfterStop(t *testing.T) {
	auth := &pausableTokenAuth{
		rotatableTokenAuth: rotatableTokenAuth{token: "ghp_paused_cfg_stop"},
		pauseOnCall:        2,
		paused:             make(chan struct{}),
		resume:             make(chan struct{}),
	}
	var logs syncLogBuffer

	svc := NewService(auth, auditlog.New(&logs, 50), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
			resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
			return resp, nil
		}),
	}))
	defer func() {
		select {
		case <-auth.resume:
		default:
			close(auth.resume)
		}
	}()

	svc.StartTokenScopeCheck()
	select {
	case <-auth.paused:
	case <-time.After(5 * time.Second):
		t.Fatal("scope check never reached second Config() call")
	}

	svc.StopTokenScopeChecks()

	close(auth.resume)
	time.Sleep(50 * time.Millisecond)

	if out := logs.String(); out != "" {
		t.Fatalf("paused check emitted log after StopTokenScopeChecks returned:\n%s", out)
	}
}
