package gwclient

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const awsLocalID = "BXLOCALREQUEST"

// PrepareAWSCLI and PrepareRun use the same local endpoint and authentication.
// Neither opens the enrollment until a service request actually needs it.
func (relay *ToolRelay) PrepareAWSCLI(ctx context.Context, opts SessionOptions, parent []string) ([]string, error) {
	return relay.startAWS(ctx, opts, parent, true, nil, nil)
}

// startAWS also accepts the existing routes of a mixed bx run invocation.
// That keeps one trust file, certificate and agent identity per command.
func (relay *ToolRelay) startAWS(ctx context.Context, opts SessionOptions, parent []string, cli bool, session *GatewaySession, roots []byte) ([]string, error) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	opts.Mode = CallModeWrapper
	until := time.Now().Add(24 * time.Hour)
	var forward http.Handler
	if session != nil {
		until = time.Now().Add(session.generation().NotAfter.Sub(session.now()))
		forward = toolReverseProxy(session)
	}
	open := sync.OnceValues(func() (http.Handler, error) {
		s := session
		if s == nil {
			var err error
			s, err = OpenGatewaySession(ctx, opts)
			if err != nil {
				return nil, err
			}
			timer := time.AfterFunc(s.generation().NotAfter.Sub(s.now()), cancel)
			context.AfterFunc(ctx, func() { timer.Stop(); _ = s.Close() })
		}
		proxy := toolReverseProxy(s)
		proxy.ModifyResponse = func(resp *http.Response) error {
			if advice := resp.Header.Get(aws.AdviceHeader); advice != "" && opts.Warnings != nil && resp.Request.Method == http.MethodHead {
				fmt.Fprintln(opts.Warnings, "bx aws:", SanitizeDisplayText(advice))
			}
			resp.Header.Del(aws.AdviceHeader)
			return nil
		}
		return proxy, nil
	})
	local := localToolToken("bxaws_", 32)
	endpoint, err := localproxy.Start(ctx, until, roots, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forward != nil && len(r.Header.Values("X-Amz-Security-Token")) == 0 && relay.authorize(r) {
			forward.ServeHTTP(w, r)
			return
		}
		service, region, ok := localAWSIdentity(r, local)
		if !ok {
			aws.WriteProxyError(w, service, http.StatusUnauthorized, "Local AWS authentication required.")
			return
		}
		path, err := aws.ProxyPath(service, region, r.URL.Path)
		if err != nil {
			aws.WriteProxyError(w, service, http.StatusBadRequest, "Unsupported AWS service or region. See bx docs aws.")
			return
		}
		dest, err := open()
		if err != nil {
			aws.WriteProxyError(w, service, http.StatusForbidden, FormatClientError(err))
			return
		}
		r.URL.Path, r.URL.RawPath = path, ""
		r.Header.Set("User-Agent", BinaryName+"/"+buildinfo.Version)
		dest.ServeHTTP(w, r)
	}))
	if err != nil {
		cancel()
		return nil, err
	}
	relay.endpoint = endpoint
	relay.release = func() {
		cancel()
		if session != nil {
			session.HTTPClient.CloseIdleConnections()
		}
	}
	return awsEnvironment(parent, cli, endpoint.Origin, local), nil
}

// The local client’s temporary session value authenticates to the loopback listener.
// Only the service and region survive from its local signing scope. The
// gateway maps the actual method, path, query and body to the required grant.
func localAWSIdentity(r *http.Request, local secret.String) (service, region string, ok bool) {
	auth, tokens := r.Header.Values("Authorization"), r.Header.Values("X-Amz-Security-Token")
	if len(auth) != 1 || len(tokens) != 1 || subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(local.Reveal())) != 1 {
		return "", "", false
	}
	scope, _, found := strings.Cut(auth[0], ",")
	parts := strings.Split(scope, "/")
	if !found || len(parts) != 5 || parts[0] != "AWS4-HMAC-SHA256 Credential="+awsLocalID || parts[4] != "aws4_request" {
		return "", "", false
	}
	for _, k := range []string{"Authorization", "X-Amz-Security-Token", "X-Amz-Content-Sha256", "X-Amz-Date", "Date", "Proxy-Authorization", "Cookie", "Amz-Sdk-Invocation-Id", "Amz-Sdk-Request"} {
		r.Header.Del(k)
	}
	return parts[3], parts[2], true
}
