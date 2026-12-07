// Package agenthttp wires the agent listener's control and bearer data routes.
package agenthttp

import (
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy"
)

type Handler struct {
	control http.Handler
	forward *tokenproxy.Handler
	hetzner *hcloudproxy.Handler
}

func New(svc *credservice.Manager, log *auditlog.Logger, hetznerOptions ...hcloudproxy.Option) *Handler {
	return &Handler{
		control: svc.AgentHandler(),
		forward: tokenproxy.NewHandler(svc, log),
		hetzner: hcloudproxy.NewHandler(svc, log, hetznerOptions...),
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Match the prefix without ServeMux's cleaning redirects. The proxies
	// validate the original escaped URL and reject misplaced credentials.
	w.Header().Set("Cache-Control", "no-store")
	switch p := r.URL.Path; {
	case strings.HasPrefix(p, "/fwd/"):
		h.forward.ServeHTTP(w, r)
	case strings.HasPrefix(p, "/hcloud/"), strings.HasPrefix(p, "/hetzner/"):
		h.hetzner.ServeHTTP(w, r)
	default:
		h.control.ServeHTTP(w, r)
	}
}

func (h *Handler) CloseIdleConnections() {
	h.forward.CloseIdleConnections()
	h.hetzner.CloseIdleConnections()
}
