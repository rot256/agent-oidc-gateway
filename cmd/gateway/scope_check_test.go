package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// stubGitHubHTTPClient intercepts GitHub API calls in gateway tests so no
// fixture ever attempts to contact real https://api.github.com.
func stubGitHubHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/rate_limit" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"resources":{}}`)),
					Request:    r,
				}, nil
			}
			t.Errorf("unexpected outbound GitHub API call in gateway test: %s %s", r.Method, r.URL.String())
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"message":"not found"}`)),
				Request:    r,
			}, nil
		}),
	}
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestGatewayTokenScopeCheckLifecycle verifies that the gateway performs zero
// scope checks while locked, on failed reloads, or on unchanged reloads; runs
// exactly one check on unlock and one per published config reload; and cancels
// an in-flight check on shutdown.
func TestGatewayTokenScopeCheckLifecycle(t *testing.T) {
	const pass = "scope-lifecycle-passphrase"
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	var plain string
	encInitial, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{testSymRecipient}}, 0, map[string]string{testSymRecipient: pass}, func(in []byte) []byte {
		plain = string(in)
		return in
	})

	var (
		mu       sync.Mutex
		requests []string
		blockCh  chan struct{}
		started  chan struct{}
		canceled chan struct{}
	)
	var reqCount atomic.Int32

	ghClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet || r.URL.Path != "/rate_limit" {
				t.Errorf("unexpected GitHub request: %s %s", r.Method, r.URL.String())
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}
			auth := r.Header.Get("Authorization")
			mu.Lock()
			requests = append(requests, auth)
			blk := blockCh
			st := started
			can := canceled
			mu.Unlock()
			reqCount.Add(1)

			if blk != nil {
				close(st)
				select {
				case <-r.Context().Done():
					close(can)
					return nil, r.Context().Err()
				case <-blk:
				}
			}

			scopes := "repo, workflow"
			if auth == "Bearer ghp_rotated_full" {
				scopes = "admin:org, project, repo, workflow"
			}
			hdr := make(http.Header)
			hdr.Set("Content-Type", "application/json")
			hdr.Set("X-OAuth-Scopes", scopes)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(`{"resources":{}}`)),
				Request:    r,
			}, nil
		}),
	}

	var logs syncBuf
	gw, err := startGateway(gatewayOptions{
		rawYAML:           encInitial,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  ghClient,
		log:               auditlog.New(&logs, 200),
	})
	if err != nil {
		t.Fatalf("startGateway locked: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = gw.shutdown(ctx)
	}()

	// 1. Locked startup: no /rate_limit request.
	time.Sleep(50 * time.Millisecond)
	if n := reqCount.Load(); n != 0 {
		t.Fatalf("locked startup made %d /rate_limit requests, want 0", n)
	}

	// 2. Unlock: exactly one /rate_limit request for the initial token.
	if err := gw.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(pass)}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); reqCount.Load() < 1 || !strings.Contains(logs.String(), `"credential":"github_token","config_generation":1,"classic":true,"scopes":"repo,workflow"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("unlock did not complete scope check (count=%d):\n%s", reqCount.Load(), logs.String())
		}
	}
	if n := reqCount.Load(); n != 1 {
		t.Fatalf("after unlock: %d /rate_limit requests, want 1", n)
	}

	// 3. Failed reload: no extra /rate_limit request.
	if err := gw.svc.Reload([]byte("not: [valid: sops")); err == nil {
		t.Fatal("failed reload unexpectedly succeeded")
	}
	time.Sleep(50 * time.Millisecond)
	if n := reqCount.Load(); n != 1 {
		t.Fatalf("failed reload made %d /rate_limit requests, want 1", n)
	}

	// 4. Unchanged reload (same plaintext): no extra /rate_limit request.
	encSame := encryptGatewayFixture(t, []byte(plain), [][]string{{testSymRecipient}}, 0, map[string]string{testSymRecipient: pass})
	if err := gw.svc.Reload(encSame); err != nil {
		t.Fatalf("unchanged reload: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := reqCount.Load(); n != 1 {
		t.Fatalf("unchanged reload made %d /rate_limit requests, want 1", n)
	}

	// 5. Published reload (rotated token): one extra /rate_limit request with the new token.
	rotatedPlain := strings.Replace(plain, "token: ghp_test", "token: ghp_rotated_full", 1)
	encRotated := encryptGatewayFixture(t, []byte(rotatedPlain), [][]string{{testSymRecipient}}, 0, map[string]string{testSymRecipient: pass})
	if err := gw.svc.Reload(encRotated); err != nil {
		t.Fatalf("rotated reload: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); reqCount.Load() < 2 || !strings.Contains(logs.String(), `"credential":"github_token","config_generation":2,"classic":true,"scopes":"admin:org,project,repo,workflow"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("published reload did not complete scope check (count=%d):\n%s", reqCount.Load(), logs.String())
		}
	}
	mu.Lock()
	gotReqs := append([]string(nil), requests...)
	mu.Unlock()
	if len(gotReqs) != 2 || gotReqs[0] != "Bearer ghp_test" || gotReqs[1] != "Bearer ghp_rotated_full" {
		t.Fatalf("scope check requests = %q, want [Bearer ghp_test, Bearer ghp_rotated_full]", gotReqs)
	}

	// 6. Shutdown cancels an in-flight scope check promptly.
	mu.Lock()
	blockCh = make(chan struct{})
	started = make(chan struct{})
	canceled = make(chan struct{})
	mu.Unlock()
	rotated2 := strings.Replace(plain, "token: ghp_test", "token: ghp_shutdown_pending", 1)
	encRotated2 := encryptGatewayFixture(t, []byte(rotated2), [][]string{{testSymRecipient}}, 0, map[string]string{testSymRecipient: pass})
	if err := gw.svc.Reload(encRotated2); err != nil {
		t.Fatalf("second rotated reload: %v", err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("third scope check did not start")
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gw.shutdown(shutCtx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not cancel in-flight scope check")
	}
}

type blockingGatewayLogWriter struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	blockMatch   string
	blockedOnce  bool
	writeBlocked chan struct{}
	unblockWrite chan struct{}
}

func (w *blockingGatewayLogWriter) Write(p []byte) (int, error) {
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

// Gateway shutdown must stop token scope checks at most once and honor its
// shutdown context deadline (never paying the stop wait twice).
func TestGatewayShutdownStopsScopeChecksOnceWithinContext(t *testing.T) {
	const pass = "scope-shutdown-budget-passphrase"
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encInitial, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{testSymRecipient}}, 0, map[string]string{testSymRecipient: pass})

	ghClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("Content-Type", "application/json")
			hdr.Set("X-OAuth-Scopes", "repo, workflow")
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(`{"resources":{}}`)),
				Request:    r,
			}, nil
		}),
	}

	writer := &blockingGatewayLogWriter{
		blockMatch:   `"scope":"read:org"`,
		writeBlocked: make(chan struct{}),
		unblockWrite: make(chan struct{}),
	}
	defer func() {
		select {
		case <-writer.unblockWrite:
		default:
			close(writer.unblockWrite)
		}
	}()

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encInitial,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  ghClient,
		log:               auditlog.New(writer, 200),
	})
	if err != nil {
		t.Fatalf("startGateway: %v", err)
	}
	if err := gw.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(pass)}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	select {
	case <-writer.writeBlocked:
	case <-time.After(5 * time.Second):
		t.Fatal("scope check never blocked in log writer")
	}

	// Shutdown with a 1s context must return within that budget (and never
	// spend 2s + 2s = 4s across two Stop calls).
	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	if err := gw.shutdown(shutCtx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("shutdown took %v with a 1s context, want <= 1.5s", elapsed)
	}
}
