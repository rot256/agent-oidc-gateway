package gwclient

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// A command owns at most one renewal timer. It stays bound to the workspace,
// enrollment and pinned endpoint selected by that command.
type commandRotation struct {
	ctx     context.Context
	once    sync.Once
	done    chan struct{}
	current atomic.Pointer[LoadedGeneration]
}
type rotationKey struct{}

// WithCommandRotation ties renewal to the foreground command, including tools
// whose preparation closes the session before the child starts.
func WithCommandRotation(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	r := &commandRotation{ctx: ctx, done: make(chan struct{})}
	return context.WithValue(ctx, rotationKey{}, r), func() {
		cancel()
		r.once.Do(func() { close(r.done) })
		<-r.done
	}
}

// MaintainExisting keeps local tools alive under an existing enrollment.
// It never enrolls, replaces an identity or requires a reachable gateway.
func MaintainExisting(ctx context.Context, opts SessionOptions) bool {
	r, _ := ctx.Value(rotationKey{}).(*commandRotation)
	if r == nil {
		return false
	}
	if r.current.Load() != nil {
		return true
	}
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if err != nil {
		return false
	}
	opts.Mode = CallModeWrapper
	// The single-attempt path has no bootstrap or automatic replacement.
	s, err := openGatewaySessionOnce(ctx, opts, ws)
	if err != nil {
		return false
	}
	defer s.Close()
	if s.Renewed {
		_, _ = s.GetCapabilities(ctx)
	}
	return true
}

func (r *commandRotation) attach(s *GatewaySession) {
	g := s.Generation
	r.once.Do(func() {
		r.current.Store(g)
		go r.run(s.Workspace.Path, s.Endpoint, s.nowFn, s.renewPosted)
	})
	current := r.current.Load()
	if current == nil || current.ID != g.ID || current.Record.PrincipalID != g.Record.PrincipalID {
		return
	}
	// A later session in this command may have adopted a concurrent rotation.
	if g.NotBefore.After(current.NotBefore) {
		r.current.CompareAndSwap(current, g)
	}
	s.rotation = r
	s.followRotation(s.HTTPClient, g, 0)
}

func (r *commandRotation) run(path string, ep EndpointConfig, now func() time.Time, attempted bool) {
	defer close(r.done)
	for {
		g := r.current.Load()
		at := now()
		if !at.Before(g.NotAfter) || at.Before(g.NotBefore) || r.ctx.Err() != nil {
			return
		}
		delay := rotationDue(g).Sub(at)
		// A deadline can pass between opening the session and starting
		// this goroutine. Back off only if we already tried the overdue key.
		if delay <= 0 && attempted {
			delay = time.Minute
		}
		timer := time.NewTimer(min(delay, g.NotAfter.Sub(at)))
		select {
		case <-r.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		attempted = true
		if !r.refresh(path, ep, now, g) {
			return
		}
	}
}

func (r *commandRotation) refresh(path string, ep EndpointConfig, now func() time.Time, g *LoadedGeneration) bool {
	ws, err := openValidatedExistingWorkspace(path)
	if err != nil {
		return false
	}
	defer ws.Close()
	cl, err := newSessionMTLSClient(ep, &g.ClientTLSCert, now, tlsutil.PinnedHTTPClientOptions{RequestTimeout: defaultControlTimeout})
	if err != nil {
		return false
	}
	defer cl.CloseIdleConnections()
	next, client, _, renewed, _, fatal, _ := performRenewal(r.ctx, ws, g, ep, cl, now)
	if client != nil && client != cl {
		defer client.CloseIdleConnections()
	}
	if fatal != nil {
		return false
	}
	r.current.CompareAndSwap(g, next)
	if renewed {
		// A compute-only child may make no requests. Confirm the new key now
		// so Baxter retires the old key even during a long offline build.
		_, err = getCapabilities(r.ctx, client, ep.Origin.Canonical)
		if isFatalIdentityError(err) {
			return false
		}
	}
	return true
}

// New requests switch transports after rotation. Already-running requests
// finish on their original connection and are never replayed.
type rotatingTransport struct {
	mu            sync.Mutex
	rotation      *commandRotation
	endpoint      EndpointConfig
	now           func() time.Time
	headerTimeout time.Duration
	key           string
	base          http.RoundTripper
}

func (s *GatewaySession) followRotation(client *http.Client, g *LoadedGeneration, headerTimeout time.Duration) {
	if s.rotation != nil {
		client.Transport = &rotatingTransport{rotation: s.rotation, endpoint: s.Endpoint, now: s.nowFn, headerTimeout: headerTimeout, key: g.Record.LeafSPKI, base: client.Transport}
	}
}

func (t *rotatingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	g := t.rotation.current.Load()
	if t.key != g.Record.LeafSPKI {
		cl, err := newSessionMTLSClient(t.endpoint, &g.ClientTLSCert, t.now, tlsutil.PinnedHTTPClientOptions{ResponseHeaderTimeout: t.headerTimeout})
		if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		(&http.Client{Transport: t.base}).CloseIdleConnections()
		t.base, t.key = cl.Transport, g.Record.LeafSPKI
	}
	base := t.base
	t.mu.Unlock()
	return base.RoundTrip(req)
}

func (t *rotatingTransport) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	(&http.Client{Transport: t.base}).CloseIdleConnections()
}
