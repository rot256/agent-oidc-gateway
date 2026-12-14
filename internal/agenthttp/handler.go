// Package agenthttp wires the agent listener's control and bearer data routes.
package agenthttp

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy"
)

type Handler struct {
	svc     *credservice.Manager
	log     *auditlog.Logger
	control http.Handler
	github  *github.Service
	forward *tokenproxy.Handler
	hetzner *hcloudproxy.Handler
}

type agentProxyAuth struct {
	*credservice.Manager
}

func (a agentProxyAuth) IsLocked() bool {
	return a.IsAgentLocked()
}

func New(svc *credservice.Manager, log *auditlog.Logger, hetznerOptions ...hcloudproxy.Option) *Handler {
	return NewWithGitHubOptions(svc, log, nil, hetznerOptions...)
}

// NewWithGitHubOptions constructs an agent HTTP handler with optional GitHub
// service options (used by gateway tests to inject a local HTTP client).
func NewWithGitHubOptions(svc *credservice.Manager, log *auditlog.Logger, ghOpts []github.Option, hetznerOptions ...hcloudproxy.Option) *Handler {
	gh := github.NewService(svc, log, ghOpts...)
	proxyAuth := agentProxyAuth{Manager: svc}
	h := &Handler{
		svc:     svc,
		log:     log,
		control: svc.AgentHandler(gh.AgentOperations()),
		github:  gh,
		forward: tokenproxy.NewHandler(proxyAuth, log),
		hetzner: hcloudproxy.NewHandler(proxyAuth, log, hetznerOptions...),
	}
	if svc != nil {
		svc.OnReload(h.ResetTransports)
		svc.OnReload(h.CheckGitHubToken)
	}
	return h
}

// CheckGitHubToken starts an asynchronous check of the active GitHub token's
// scopes (see github.Service.StartTokenScopeCheck), canceling any superseded
// check. The gateway calls it when it starts or is unlocked with a config, and
// after each published reload.
func (h *Handler) CheckGitHubToken() {
	h.github.StartTokenScopeCheck()
}

	// StopTokenScopeChecks cancels any in-flight GitHub token scope check and
// prevents new background checks from starting during shutdown, waiting at
// most until ctx ends or the scope-check stop bound expires. Subsequent calls
// are no-ops.
func (h *Handler) StopTokenScopeChecks(ctx context.Context) {
	h.github.StopTokenScopeChecksContext(ctx)
}

// NewServer applies the production defaults for the agent listener. Authorized
// data routes replace the control deadlines with their authority deadline.
func NewServer(h *Handler) *http.Server {
	var log *auditlog.Logger
	if h != nil {
		log = h.log
	}
	return &http.Server{
		Handler:           h,
		ErrorLog:          log.HTTPServerErrorLogger("agent"),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
}

func (h *Handler) writeProxyUnavailable(w http.ResponseWriter) bool {
	if h.svc == nil {
		return false
	}
	switch {
	case h.svc.IsClosing():
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, errcode.Body(errcode.ShuttingDown, "The gateway is shutting down.")+"\n")
		return true
	case h.svc.IsAgentFenced():
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, errcode.Body(errcode.StoreFenced, "The namespace store is fenced pending operator verification.")+"\n")
		return true
	default:
		return false
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origW := w
	tw := auditlog.NewResponseTracker(w)
	w = tw
	defer func() {
		auditlog.FinishHTTPPanic(tw, recover(), func(stack []string) {
			if h.log != nil {
				h.log.Error("http_handler_panic", "server", "agent", "stack", stack)
			}
		})
	}()

	// Match the prefix without ServeMux's cleaning redirects so the proxies
	// validate the original escaped URL.
	w.Header().Set("Cache-Control", "no-store")
	switch p := r.URL.Path; {
	case strings.HasPrefix(p, "/fwd/"):
		if h.writeProxyUnavailable(w) {
			return
		}
		h.forward.ServeHTTP(w, r)
	case strings.HasPrefix(p, "/hcloud/"), strings.HasPrefix(p, "/hetzner/"):
		if h.writeProxyUnavailable(w) {
			return
		}
		// Apply MaxBytesReader with the server's unwrapped ResponseWriter so
		// net/http's requestTooLarge hook prevents draining past cap+1 and
		// closes the connection promptly on HTTP/1.1 chunked uploads.
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(origW, r.Body, h.hetzner.RequestBodyLimit())
		}
		h.hetzner.ServeHTTP(w, r)
	default:
		h.control.ServeHTTP(w, r)
	}
}

func (h *Handler) CloseIdleConnections() {
	h.github.CloseIdleConnections()
	h.forward.CloseIdleConnections()
	h.hetzner.CloseIdleConnections()
}

// ResetTransports drops cached upstream transports so removed or rotated CAs
// do not accumulate across config reloads.
func (h *Handler) ResetTransports() {
	h.forward.ResetTransports()
	h.hetzner.ResetTransports()
}
