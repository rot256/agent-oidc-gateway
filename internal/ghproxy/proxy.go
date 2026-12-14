// Package ghproxy contains a standalone GitHub policy proxy experiment.
package ghproxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

const maxBuffered = 64 << 20

var (
	errUnmapped = errors.New("unmapped GitHub operation")
	errInvalid  = errors.New("invalid GitHub request")
	errTooLarge = errors.New("GitHub request exceeds 64 MiB policy buffer")
	errRedirect = errors.New("GitHub redirect unavailable")
)

type missingGrant struct{ pair grantval.Pair }

func (e missingGrant) Error() string {
	return "missing grant. Run gw add " + e.pair.Permission + "=" + e.pair.Target.String()
}

// grants tracks one test identity. Replacing the grants cancels its in-flight
// proxy requests. Existing connections acquire the new state on their next request.
type grants struct {
	mu     sync.Mutex
	pairs  []grantval.Pair
	epoch  context.Context
	revoke context.CancelFunc
}

func (g *grants) replace(pairs []grantval.Pair) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.revoke != nil {
		g.revoke()
	}
	g.pairs = append([]grantval.Pair(nil), pairs...)
	g.epoch, g.revoke = context.WithCancel(context.Background())
}

func (g *grants) use(r *http.Request) (*http.Request, []grantval.Pair, func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(g.epoch, cancel)
	return r.WithContext(ctx), g.pairs, func() { stop(); cancel() }
}

type proxy struct {
	standIn, upstreamToken string
	api, git               *url.URL
	transport              http.RoundTripper
	schema                 *schema
	grants                 grants
	audit                  func(operation, decision string)
	inspect                func(document string) // Experiment only. Never log live caller input.
	mergeTarget            func(context.Context, string) (grantval.Target, error)
	repoTarget             grantval.Target
	repoNodeID             string
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := func() bool {
		if user, token, ok := r.BasicAuth(); ok && user == "x-access-token" {
			return sameToken(token, p.standIn)
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "token ")
		if !ok {
			token, ok = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		return ok && sameToken(token, p.standIn)
	}
	if !auth() || len(r.Header.Values("Authorization")) != 1 {
		p.record("other", "unauthenticated")
		if r.Host == "github.com" {
			w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
		}
		refuse(w, http.StatusUnauthorized, "gateway authentication required")
		return
	}
	r, held, finish := p.grants.use(r)
	defer finish()
	host := r.Host
	if r.TLS != nil && host != r.TLS.ServerName {
		p.record("other", "invalid_origin")
		refuse(w, http.StatusForbidden, "gateway origin refused")
		return
	}
	var (
		op       string
		target   *url.URL
		required []grantval.Pair
		err      error
	)
	switch host {
	case "api.github.com", "gateway.test":
		target = p.api
		if host == "gateway.test" {
			if path, ok := strings.CutPrefix(r.URL.Path, "/api/v3"); ok && strings.HasPrefix(path, "/") && r.URL.RawPath == "" {
				r.URL.Path = path
			} else if r.URL.Path == "/api/graphql" && r.URL.RawPath == "" {
				r.URL.Path = "/graphql"
			} else {
				err = errUnmapped
			}
		}
		if err == nil {
			if r.URL.Path == "/graphql" && r.Method == http.MethodPost && r.URL.RawQuery == "" {
				op, required, err = p.graphql(r, held)
			} else {
				op, required, err = rest(r)
			}
		}
	case "github.com":
		target = p.git
		op, required, err = gitRequest(r, held)
	default:
		err = errUnmapped
	}
	if err == nil {
		err = authorize(held, required)
	}
	if err == nil && r.Context().Err() != nil {
		err = context.Canceled
	}
	if err != nil {
		status, reason := http.StatusForbidden, "unmapped"
		var missing missingGrant
		switch {
		case errors.As(err, &missing):
			reason = "missing_grant"
		case errors.Is(err, errInvalid):
			status, reason = http.StatusBadRequest, "invalid"
		case errors.Is(err, errTooLarge):
			status, reason = http.StatusRequestEntityTooLarge, "body_too_large"
		case errors.Is(err, context.Canceled):
			reason = "revoked"
		}
		p.record(op, reason)
		refuse(w, status, err.Error())
		return
	}
	p.record(op, "admitted")
	upstream := &httputil.ReverseProxy{
		Transport: p.transport,
		Rewrite: func(req *httputil.ProxyRequest) {
			req.SetURL(target)
			// A narrow header allowlist keeps caller-supplied method overrides
			// and authentication from changing the authorized operation.
			req.Out.Header = make(http.Header)
			for _, name := range []string{"Accept", "Content-Type", "Content-Encoding", "Git-Protocol", "Range", "User-Agent", "X-Github-Api-Version"} {
				for _, value := range req.In.Header.Values(name) {
					req.Out.Header.Add(name, value)
				}
			}
			if host == "github.com" {
				req.Out.SetBasicAuth("x-access-token", p.upstreamToken)
			} else {
				req.Out.Header.Set("Authorization", "Bearer "+p.upstreamToken)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				return errRedirect
			}
			resp.Header.Del("Set-Cookie")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			reason, message := "upstream_error", "GitHub connection failed"
			if errors.Is(err, errRedirect) {
				reason, message = "redirect", errRedirect.Error()
			}
			p.record(op, reason)
			refuse(w, http.StatusBadGateway, message)
		},
	}
	upstream.ServeHTTP(w, r)
}

func (p *proxy) record(operation, decision string) {
	if p.audit != nil {
		if operation == "" {
			operation = "other"
		}
		p.audit(operation, decision)
	}
}

func sameToken(got, expected string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func refuse(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

func require(perm string, target grantval.Target) grantval.Pair {
	return grantval.Pair{Permission: perm, Target: target}
}

func authorize(held, required []grantval.Pair) error {
	for _, want := range required {
		ok := false
		for _, have := range held {
			if githubpolicy.Covers(have, want) {
				ok = true
				break
			}
		}
		if !ok {
			return missingGrant{want}
		}
	}
	return nil
}

func bufferJSON(r *http.Request, v any) error {
	if r.Header.Get("Content-Encoding") != "" || r.Body == nil {
		return errInvalid
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBuffered+1))
	if err != nil {
		return errInvalid
	}
	if len(b) > maxBuffered {
		return errTooLarge
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return errInvalid
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errInvalid
	}
	return nil
}

func replaceJSON(r *http.Request, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return errInvalid
	}
	r.Body = structReadCloser{Reader: bytes.NewReader(b), Closer: r.Body}
	r.ContentLength = int64(len(b))
	r.Header.Set("Content-Type", "application/json")
	return nil
}

type structReadCloser struct {
	io.Reader
	io.Closer
}
