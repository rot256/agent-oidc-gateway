// Package wire defines the hosts and agent endpoints for GitHub CONNECT.
package wire

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
)

const Route = "/gw/v1/github/proxy"
const CheckRoute = Route + "/check"

const (
	HostHeader              = "X-Gateway-Github-Host"
	MethodHeader            = "X-Gateway-Github-Method"
	TargetHeader            = "X-Gateway-Github-Target"
	ModeHeader              = "X-Gateway-Github-Mode"
	ErrorHeader             = "X-Gateway-Error"
	TokenGrantMissingHeader = "X-Gateway-Github-Token-Grant-Missing"
)

const (
	TokenGrantMissingMessage = "Missing GitHub token grant."
	TokenGrantAdvice         = "Run gw add github:token."
)

const ScopedReads = "scoped-reads"

const (
	APIHost    = "api.github.com"
	GitHost    = "github.com"
	UploadHost = "uploads.github.com"
)

var (
	ErrHost      = errors.New("GitHub proxy only serves github.com, api.github.com and uploads.github.com on port 443")
	ErrConnect   = errors.New("GitHub proxy requires an HTTP/1.1 CONNECT request with an authority and no body")
	ErrNotMapped = errors.New("GitHub proxy operation is not enabled")
)

var hosts = []string{APIHost, GitHost, UploadHost}

func AllowedHost(host string) bool { return slices.Contains(hosts, host) }

// ConnectHost validates the raw CONNECT authority. Go takes r.Host from
// that authority and discards the separate Host header on parsed requests.
func ConnectHost(r *http.Request) (string, error) {
	if r.Method != http.MethodConnect || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		r.URL == nil || r.URL.Scheme != "" || r.URL.Host == "" || r.URL.Path != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil ||
		r.URL.Fragment != "" || r.RequestURI != r.URL.Host {
		return "", ErrConnect
	}
	host, port, _ := strings.Cut(strings.ToLower(r.URL.Host), ":")
	if port != "443" || !AllowedHost(host) {
		return "", ErrHost
	}
	return host, nil
}

func MatchesHost(authority, host string) bool {
	return strings.EqualFold(authority, host) || strings.EqualFold(authority, host+":443")
}

func Reject(w http.ResponseWriter, status int, code errcode.Code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(ErrorHeader, code.String())
	w.WriteHeader(status)
	_, _ = w.Write([]byte(errcode.Body(code, message) + "\n"))
}
