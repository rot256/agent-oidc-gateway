package gwclient

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// ToolRelay owns one invocation's loopback endpoint. The zero value needs no
// socket or child file for commands that do not use a forwarding service.
type ToolRelay struct {
	endpoint *localproxy.Endpoint
	release  func()
	mu       sync.RWMutex
	routes   []toolRoute
}

type toolRoute struct {
	paths         []string
	local, remote secret.String
}

func (p *ToolRelay) Active() bool { return p.endpoint != nil }

func (p *ToolRelay) ChildFiles() []*os.File {
	if !p.Active() {
		return nil
	}
	return p.endpoint.ChildFiles()
}

func (p *ToolRelay) Close() {
	if p.Active() {
		p.endpoint.Close()
		p.release()
	}
}

func (p *ToolRelay) start(ctx context.Context, s *GatewaySession, roots []byte) (string, error) {
	return p.startAuthorized(ctx, s, roots, p.authorize)
}

func (p *ToolRelay) startAuthorized(ctx context.Context, s *GatewaySession, roots []byte, authorize func(*http.Request) bool) (string, error) {
	gen := s.generation()
	if gen == nil || p.Active() {
		return "", errors.New("invalid local forwarding session")
	}
	p.release = s.HTTPClient.CloseIdleConnections
	upstream := toolReverseProxy(s)
	until := time.Now().Add(gen.NotAfter.Sub(s.now()))
	// The child handles forwarded signals and may finish in-flight API
	// work during shutdown. Its supervisor calls Close as soon as it exits.
	endpoint, err := localproxy.Start(context.WithoutCancel(ctx), until, roots, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !authorize(r) {
			http.Error(w, "local forwarding authorization required", http.StatusUnauthorized)
			return
		}
		upstream.ServeHTTP(w, r)
	}))
	if err != nil {
		return "", err
	}
	p.endpoint = endpoint
	return endpoint.Origin, nil
}

func toolReverseProxy(s *GatewaySession) *httputil.ReverseProxy {
	host := strings.TrimPrefix(s.Endpoint.Origin.Canonical, "https://")
	return &httputil.ReverseProxy{
		Transport: s.HTTPClient.Transport,
		Rewrite: func(req *httputil.ProxyRequest) {
			req.Out.Host = host
			req.Out.URL.Scheme, req.Out.URL.Host = "https", host
			req.Out.URL.RawQuery = req.In.URL.RawQuery
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Baxter forwarding failed", http.StatusBadGateway)
		},
	}
}

// bind returns a fresh local value, scoped to the specified URL prefixes.
// A named reference may appear under several environment names.
func (p *ToolRelay) bind(remote secret.String, paths ...string) secret.String {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, route := range p.routes {
		if route.remote.Reveal() == remote.Reveal() {
			return route.local
		}
	}
	prefix, n := bearer.ForwardPrefix, 32
	if strings.HasPrefix(remote.Reveal(), bearer.HetznerPrefix) {
		prefix, n = bearer.HetznerPrefix, 45
	}
	local := localToolToken(prefix, n)
	p.routes = append(p.routes, toolRoute{paths, local, remote})
	return local
}

func localToolToken(prefix string, n int) secret.String {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return secret.New(prefix + base64.RawURLEncoding.EncodeToString(raw))
}

// A configured injection template can use a header other than Authorization.
// Match exactly one local value, in a single header. The gateway independently
// verifies the template, the target and the enrolled identity.
func (p *ToolRelay) authorize(r *http.Request) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var field, replacement string
	for _, route := range p.routes {
		for _, path := range route.paths {
			target := r.URL.EscapedPath()
			if target != path && !strings.HasPrefix(target, path+"/") {
				continue
			}
			for name, values := range r.Header {
				for _, value := range values {
					before, after, found := strings.Cut(value, route.local.Reveal())
					if !found {
						continue
					}
					if field != "" || len(values) != 1 || strings.Contains(after, route.local.Reveal()) {
						return false
					}
					field, replacement = name, before+route.remote.Reveal()+after
				}
			}
		}
	}
	if field == "" {
		return false
	}
	r.Header.Set(field, replacement)
	return true
}
