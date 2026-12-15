package github

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// The scope check reads X-OAuth-Scopes from GET /rate_limit, which GitHub
// sends for a classic token only, and warns about the documented scopes the
// token lacks, naming what degrades. Every record identifies the configured
// credential and config generation without logging the token or any hash.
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
			wantLogHas: []string{`"msg":"github_token_scope_missing"`, `"credential":"github_token"`, `"config_generation":1`, `"scope":"read:org"`, "GitHub refuses the team reviewers",
				`"scope":"read:project"`, `"optional":true`, `"scopes":"repo,workflow"`}},
		{name: "everything", status: http.StatusOK, scopes: new("admin:org, project, repo, workflow"),
			want:        &TokenScopeReport{Classic: true, Scopes: []string{"admin:org", "project", "repo", "workflow"}},
			wantLogHas:  []string{`"credential":"github_token"`, `"config_generation":1`},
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
			wantLogHas:  []string{`"msg":"github_token_scopes"`, `"credential":"github_token"`, `"config_generation":1`, `"classic":false`},
			wantLogNone: []string{"github_token_scope_missing"}},
		{name: "refused", status: http.StatusUnauthorized, wantErr: errScopeLookup,
			wantLogHas: []string{`"msg":"github_token_scopes_unchecked"`, `"credential":"github_token"`, `"config_generation":1`, `"status":401`}},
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
			for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
				if line == "" {
					continue
				}
				var rec struct {
					Credential       string `json:"credential"`
					ConfigGeneration uint64 `json:"config_generation"`
				}
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatalf("unmarshal log line %q: %v", line, err)
				}
				if rec.Credential != githubTokenCredentialName || rec.ConfigGeneration != 1 {
					t.Fatalf("log line lacks self-describing attribution (credential=%q gen=%d): %s", rec.Credential, rec.ConfigGeneration, line)
				}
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
			if strings.Contains(out, liveGitHubToken) || strings.Contains(out, sha256Hex(liveGitHubToken)) {
				t.Fatal("log contains the token or its hash")
			}
		})
	}
}

type rotatableTokenAuth struct {
	mu    sync.RWMutex
	token string
	gen   uint64
}

func newRotatableTokenAuth(tok string) *rotatableTokenAuth {
	return &rotatableTokenAuth{token: tok, gen: 1}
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
	gen := a.gen
	a.mu.RUnlock()
	return &config.Config{
		Generation: gen,
		GitHub: githubpolicy.GitHubConfig{
			Token: secret.New(tok),
		},
	}
}
func (a *rotatableTokenAuth) setToken(tok string) {
	a.mu.Lock()
	a.token = tok
	a.gen++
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

// Rotating the GitHub token while an older background scope check is in flight
// cancels the older check's context and starts a new check whose log records
// carry the new config_generation.
func TestStartTokenScopeCheckCancelsOldAndAttributesNewGeneration(t *testing.T) {
	const oldToken = "ghp_old_restricted_token"
	const newToken = "ghp_new_full_token"

	auth := newRotatableTokenAuth(oldToken)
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

	// Release the canceled old request so the single worker drops its response
	// and immediately runs the coalesced replacement check.
	close(releaseOld)
	<-oldFinished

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
	time.Sleep(30 * time.Millisecond)

	out := logs.String()
	if strings.Contains(out, "github_token_scope_missing") || strings.Contains(out, `"scopes":"repo,workflow"`) || strings.Contains(out, "github_token_scopes_unchecked") {
		t.Fatalf("canceled old scope check logged after cancellation:\n%s", out)
	}
	if !strings.Contains(out, `"credential":"github_token","config_generation":2,"classic":true,"scopes":"admin:org,project,repo,workflow"`) {
		t.Fatalf("missing attributed new token scope log:\n%s", out)
	}
	for _, secretVal := range []string{oldToken, newToken, sha256Hex(oldToken), sha256Hex(newToken)} {
		if strings.Contains(out, secretVal) {
			t.Fatalf("log leaked token material or hash:\n%s", out)
		}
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
// (StartTokenScopeCheck). The replacement check is scheduled immediately
// without waiting on the blocked writer, and logs with config_generation 2
// once the writer resumes; the canceled old check stops before emitting
// further lines and its in-flight warning carries config_generation 1.
func TestStartTokenScopeCheckReloadDoesNotWaitOnSlowWriter(t *testing.T) {
	const oldToken = "ghp_slow_writer_old"
	const newToken = "ghp_slow_writer_new"

	auth := newRotatableTokenAuth(oldToken)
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

	// Release the blocked writer so the single worker exits the canceled old
	// check and runs the coalesced generation-2 check.
	close(writer.unblockWrite)

	select {
	case <-newReqDone:
	case <-time.After(5 * time.Second):
		t.Fatal("new scope check did not run after slow writer unblocked")
	}

	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(writer.String(), `"scopes":"admin:org,project,repo,workflow"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("new scope check did not log:\n%s", writer.String())
		}
	}
	time.Sleep(50 * time.Millisecond)

	out := writer.String()
	if !strings.Contains(out, `"credential":"github_token","config_generation":1,"scope":"read:org"`) {
		t.Fatalf("in-flight old warning lacked generation-1 attribution:\n%s", out)
	}
	if strings.Contains(out, `"scope":"read:project"`) || strings.Contains(out, `"scopes":"repo,workflow"`) {
		t.Fatalf("canceled old check continued logging after writer unblocked:\n%s", out)
	}
	if !strings.Contains(out, `"credential":"github_token","config_generation":2,"classic":true,"scopes":"admin:org,project,repo,workflow"`) {
		t.Fatalf("missing generation-2 summary:\n%s", out)
	}
}

// Even when an uncanceled direct CheckTokenScopes call finishes after a token
// rotation has already logged generation 2, every record it logs carries the
// credential name and config_generation (1) of the snapshot it inspected, so
// old warnings are accurately attributed rather than misattributed.
func TestCheckTokenScopesSelfDescribingAttributionAcrossRotation(t *testing.T) {
	const oldToken = "ghp_direct_old"
	const newToken = "ghp_direct_new"

	auth := newRotatableTokenAuth(oldToken)
	var logs syncLogBuffer
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})

	svc := NewService(auth, auditlog.New(&logs, 50), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
			if r.Header.Get("Authorization") == "Bearer "+oldToken {
				close(oldStarted)
				<-releaseOld
				resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
				return resp, nil
			}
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
	if err := <-oldErrCh; err != nil {
		t.Fatalf("old CheckTokenScopes err = %v, want nil", err)
	}

	var sawGen1Warn, sawGen1Summary, sawGen2Summary bool
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var rec struct {
			Msg              string `json:"msg"`
			Credential       string `json:"credential"`
			ConfigGeneration uint64 `json:"config_generation"`
			Scope            string `json:"scope"`
			Scopes           string `json:"scopes"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		if rec.Credential != githubTokenCredentialName {
			t.Fatalf("unexpected credential %q in %s", rec.Credential, line)
		}
		switch {
		case rec.Msg == "github_token_scope_missing" && rec.Scope == "read:org":
			if rec.ConfigGeneration != 1 {
				t.Fatalf("old missing-scope warning attributed to gen %d, want 1: %s", rec.ConfigGeneration, line)
			}
			sawGen1Warn = true
		case rec.Msg == "github_token_scopes" && rec.Scopes == "repo,workflow":
			if rec.ConfigGeneration != 1 {
				t.Fatalf("old summary attributed to gen %d, want 1: %s", rec.ConfigGeneration, line)
			}
			sawGen1Summary = true
		case rec.Msg == "github_token_scopes" && rec.Scopes == "admin:org,project,repo,workflow":
			if rec.ConfigGeneration != 2 {
				t.Fatalf("new summary attributed to gen %d, want 2: %s", rec.ConfigGeneration, line)
			}
			sawGen2Summary = true
		}
	}
	if !sawGen1Warn || !sawGen1Summary || !sawGen2Summary {
		t.Fatalf("missing expected attributed records (gen1Warn=%v gen1Summary=%v gen2Summary=%v):\n%s",
			sawGen1Warn, sawGen1Summary, sawGen2Summary, logs.String())
	}
}

// Direct synchronous CheckTokenScopes logs in the caller's goroutine, respects
// the caller's context, returns ctx.Err() if logging is cut short mid-check,
// and has no shared queue that can trap canceled callers.
func TestCheckTokenScopesDirectRespectsContextCancellation(t *testing.T) {
	auth := newRotatableTokenAuth("ghp_direct_cancel")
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

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := svc.CheckTokenScopes(ctx)
		errCh <- err
	}()

	select {
	case <-writer.writeBlocked:
	case <-time.After(5 * time.Second):
		t.Fatal("direct check never reached blocked log writer")
	}

	// Many already-canceled direct callers must return context.Canceled
	// immediately without queueing behind the stalled writer.
	for range 32 {
		cctx, ccancel := context.WithCancel(context.Background())
		ccancel()
		if _, err := svc.CheckTokenScopes(cctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled direct CheckTokenScopes err = %v, want context.Canceled", err)
		}
	}

	// Cancel the in-flight caller while its first write is blocked, then
	// release the writer. Logging must stop before read:project / summary and
	// return context.Canceled.
	cancel()
	close(writer.unblockWrite)

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cut-short direct CheckTokenScopes err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("direct CheckTokenScopes did not return after unblock")
	}

	out := writer.String()
	if strings.Contains(out, `"scope":"read:project"`) || strings.Contains(out, `"scopes":"repo,workflow"`) {
		t.Fatalf("direct check continued logging after ctx cancellation:\n%s", out)
	}
}

// StopTokenScopeChecks cancels an in-flight background scope check and waits
// for it to return when it exits promptly on cancellation.
func TestStopTokenScopeChecksCancelsAndWaitsForExit(t *testing.T) {
	auth := newRotatableTokenAuth("ghp_shutdown_token")
	var logs syncLogBuffer
	started := make(chan struct{})
	exited := make(chan struct{})

	svc := NewService(auth, auditlog.New(&logs, 20), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			close(started)
			<-r.Context().Done()
			defer close(exited)
			return nil, r.Context().Err()
		}),
	}))

	svc.StartTokenScopeCheck()
	<-started
	svc.StopTokenScopeChecks()

	select {
	case <-exited:
	default:
		t.Fatal("StopTokenScopeChecks returned before canceled in-flight check exited")
	}
	if out := logs.String(); out != "" {
		t.Fatalf("canceled shutdown scope check logged unexpectedly:\n%s", out)
	}
}

// When a background scope check is blocked in an uninterruptible log sink write
// longer than the stop bound, StopTokenScopeChecks returns once the bound
// expires rather than hanging indefinitely; after the writer unblocks, the
// canceled check drops remaining lines and its in-flight line stays attributed.
func TestStopTokenScopeChecksBoundedWaitOnSlowWriter(t *testing.T) {
	auth := newRotatableTokenAuth("ghp_stop_slow_writer")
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
		svc.stopTokenScopeChecks(context.Background(), 100*time.Millisecond)
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(1 * time.Second):
		t.Fatal("stopTokenScopeChecks did not honor its wait bound on a blocked log writer")
	}

	// Subsequent Stop calls must be instant no-ops and never wait again.
	secondStart := time.Now()
	svc.StopTokenScopeChecks()
	svc.StopTokenScopeChecksContext(context.Background())
	if elapsed := time.Since(secondStart); elapsed > 50*time.Millisecond {
		t.Fatalf("repeated StopTokenScopeChecks waited %v, want instant no-op", elapsed)
	}

	close(writer.unblockWrite)
	time.Sleep(50 * time.Millisecond)

	out := writer.String()
	if !strings.Contains(out, `"credential":"github_token","config_generation":1,"scope":"read:org"`) {
		t.Fatalf("in-flight record lacked attribution:\n%s", out)
	}
	if strings.Contains(out, `"scope":"read:project"`) || strings.Contains(out, `"scopes":"repo,workflow"`) {
		t.Fatalf("canceled check continued logging after writer unblocked:\n%s", out)
	}
}

// StopTokenScopeChecksContext honors a tighter caller context deadline instead
// of waiting out the full 2s stop timeout.
func TestStopTokenScopeChecksContextHonorsDeadline(t *testing.T) {
	auth := newRotatableTokenAuth("ghp_stop_ctx_deadline")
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

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	svc.StopTokenScopeChecksContext(ctx)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("StopTokenScopeChecksContext took %v with a 150ms context, want <= 500ms", elapsed)
	}
}

// Rapid reloads while the log sink is stalled must coalesce onto a single
// background worker: at most one check is ever blocked on the sink, superseded
// intermediate generations are skipped completely, and once the sink resumes
// only the latest generation runs and logs with its exact config_generation.
func TestStartTokenScopeCheckCoalesces128StartsOnSlowWriter(t *testing.T) {
	auth := newRotatableTokenAuth("ghp_coalesce_1")
	writer := &blockingScopeLogWriter{
		blockMatch:   `"scope":"read:org"`,
		writeBlocked: make(chan struct{}),
		unblockWrite: make(chan struct{}),
	}
	var totalReqs atomic.Int32
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	svc := NewService(auth, auditlog.New(writer, 200), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			totalReqs.Add(1)

			resp := jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}})
			if r.Header.Get("Authorization") == "Bearer ghp_coalesce_128" {
				resp.Header.Set("X-OAuth-Scopes", "admin:org, project, repo, workflow")
			} else {
				resp.Header.Set("X-OAuth-Scopes", "repo, workflow")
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
		t.Fatal("initial scope check never reached blocked log writer")
	}

	// Trigger 127 more starts while the single check is stalled in the writer.
	for i := 2; i <= 128; i++ {
		auth.setToken(fmt.Sprintf("ghp_coalesce_%d", i))
		done := make(chan struct{})
		go func() {
			svc.StartTokenScopeCheck()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("StartTokenScopeCheck #%d blocked waiting on slow log writer", i)
		}
	}

	// While gen 1 is still blocked in the writer, no extra background checks
	// may have started HTTP requests or piled up on the writer.
	time.Sleep(30 * time.Millisecond)
	if got := totalReqs.Load(); got != 1 {
		t.Fatalf("total HTTP requests while writer stalled = %d, want 1 (at most 1 background check)", got)
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent background checks = %d, want 1", got)
	}

	// Unblock the writer: gen 1 exits before its remaining lines, intermediate
	// generations 2..127 are skipped, and gen 128 runs once and logs cleanly.
	close(writer.unblockWrite)

	wantLatest := `"credential":"github_token","config_generation":128,"classic":true,"scopes":"admin:org,project,repo,workflow"`
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(writer.String(), wantLatest); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("latest generation 128 did not log:\n%s", writer.String())
		}
	}
	time.Sleep(50 * time.Millisecond)

	if got := totalReqs.Load(); got != 2 {
		t.Fatalf("total HTTP requests after release = %d, want 2 (gen 1 + coalesced gen 128)", got)
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent background checks = %d, want 1", got)
	}

	out := writer.String()
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var rec struct {
			Credential       string `json:"credential"`
			ConfigGeneration uint64 `json:"config_generation"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		if rec.Credential != githubTokenCredentialName {
			t.Fatalf("unexpected credential %q: %s", rec.Credential, line)
		}
		if rec.ConfigGeneration != 1 && rec.ConfigGeneration != 128 {
			t.Fatalf("superseded intermediate generation %d was not skipped: %s", rec.ConfigGeneration, line)
		}
	}
}

type blockingConfigAuth struct {
	stubAuth
	entered chan struct{}
	release chan struct{}
	locked  bool
}

func (a *blockingConfigAuth) Config() *config.Config {
	close(a.entered)
	<-a.release
	if a.locked {
		return nil
	}
	return a.stubAuth.Config()
}

// If ctx is canceled while CheckTokenScopes is reading the config snapshot,
// it must return ctx.Err() without dispatching an HTTP request or reporting
// ErrLocked.
func TestCheckTokenScopesCanceledDuringConfigLookup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		locked bool
	}{
		{name: "unlocked_config", locked: false},
		{name: "locked_nil_config", locked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := &blockingConfigAuth{
				stubAuth: stubAuth{cfg: &config.Config{
					Generation: 1,
					GitHub:     githubpolicy.GitHubConfig{Token: secret.New("ghp_cancel_lookup")},
				}},
				entered: make(chan struct{}),
				release: make(chan struct{}),
				locked:  tc.locked,
			}
			var httpCalls atomic.Int32
			var logBuf bytes.Buffer
			svc := NewService(auth, auditlog.New(&logBuf, 20), WithHTTPClient(&http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					httpCalls.Add(1)
					return jsonResponse(r, http.StatusOK, map[string]any{"resources": map[string]any{}}), nil
				}),
			}))

			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				_, err := svc.CheckTokenScopes(ctx)
				errCh <- err
			}()

			<-auth.entered
			cancel()
			close(auth.release)

			err := <-errCh
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("CheckTokenScopes err = %v, want context.Canceled", err)
			}
			if got := httpCalls.Load(); got != 0 {
				t.Fatalf("httpCalls = %d, want 0", got)
			}
			if logBuf.Len() != 0 {
				t.Fatalf("unexpected log output:\n%s", logBuf.String())
			}
		})
	}
}
