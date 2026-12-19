package gwclient

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCommandRotationExistingOnly(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	env := gw.env(filepath.Join(work, ".bx"))
	opts := SessionOptions{Cwd: work, Getenv: env, Now: gw.Now}
	run := func() bool {
		ctx, stop := WithCommandRotation(t.Context())
		defer stop()
		return MaintainExisting(ctx, opts)
	}
	if run() || gw.enrollHits.Load() != 0 {
		t.Fatal("renewal bootstrapped an identity")
	}
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: env, Now: gw.Now}); err != nil {
		t.Fatal(err)
	}
	gw.Advance(14 * time.Minute)
	hits := gw.requestHits.Load()
	if !run() || gw.requestHits.Load() != hits {
		t.Fatal("short command contacted Baxter before the deadline")
	}
	gw.Advance(time.Minute)
	if !run() || gw.renewHits.Load() != 1 || gw.capsHits.Load() != 1 {
		t.Fatal("overdue identity was not rotated and confirmed during startup")
	}
	gw.Advance(8 * 24 * time.Hour)
	if run() || gw.enrollHits.Load() != 1 {
		t.Fatal("renewal replaced an expired identity")
	}
}

func TestCommandRotationLiveClient(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	env := gw.env(filepath.Join(work, ".bx"))
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: env, Now: gw.Now}); err != nil {
		t.Fatal(err)
	}
	gw.Advance(15*time.Minute - 500*time.Millisecond)
	ctx, stop := WithCommandRotation(t.Context())
	defer stop()
	confirmed := make(chan struct{}, 1)
	gw.intercept(func(w http.ResponseWriter, req *http.Request, next http.Handler) {
		next.ServeHTTP(w, req)
		if req.URL.Path == RouteCapabilities {
			select {
			case confirmed <- struct{}{}:
			default:
			}
		}
	})
	s, err := OpenGatewaySession(ctx, SessionOptions{Cwd: work, Getenv: env, Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old := s.generation()
	use := func(ctx context.Context) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, gw.origin+"/gw/v1/test-auth", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := s.HTTPClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request returned %d", resp.StatusCode)
		}
	}
	use(ctx)
	gw.Advance(500 * time.Millisecond)
	select {
	case <-confirmed:
	case <-time.After(5 * time.Second):
		t.Fatal("timer missed the existing certificate's deadline")
	}
	if gw.svc.CheckLeaf(old.LeafCert) == nil || gw.renewHits.Load() != 1 {
		t.Fatal("background rotation did not retire previous key")
	}
	use(ctx)
	stop()
	select {
	case <-s.rotation.done:
	default:
		t.Fatal("renewal outlived its command")
	}
}

func TestCommandRotationStopsOnReplacement(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	dir := filepath.Join(work, ".bx")
	env := gw.env(dir)
	initOpts := InitOptions{Cwd: work, Getenv: env, Now: gw.Now}
	if _, err := Init(t.Context(), initOpts); err != nil {
		t.Fatal(err)
	}
	gw.Advance(15*time.Minute - 500*time.Millisecond)
	ctx, stop := WithCommandRotation(t.Context())
	defer stop()
	if !MaintainExisting(ctx, SessionOptions{Cwd: work, Getenv: env, Now: gw.Now}) {
		t.Fatal("missing foreground identity")
	}
	if err := os.Rename(dir, dir+"-old"); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(t.Context(), initOpts); err != nil {
		t.Fatal(err)
	}
	gw.Advance(15 * time.Minute)
	select {
	case <-ctx.Value(rotationKey{}).(*commandRotation).done:
	case <-time.After(5 * time.Second):
		t.Fatal("timer still running after replacement")
	}
	if gw.renewHits.Load() != 0 || gw.enrollHits.Load() != 2 {
		t.Fatal("old command renewed or enrolled a different identity")
	}
}
