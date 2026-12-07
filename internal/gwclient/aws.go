package gwclient

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/http/httpproxy"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
)

const (
	EnvAWSTarget   = "GW_AWS_TARGET"
	EnvAWSTemplate = "GW_AWS_TEMPLATE"
	EnvAWSSourceIP = "GW_AWS_SOURCE_IP"
	awsSelection   = "aws-selection.json"
)

var (
	ErrAWSUsage = errors.New("invalid AWS selection")
	ErrAWSGrant = errors.New("no matching AWS grant; use \"gw request aws:assume=TARGET\"")
)

// AWSSelection identifies one exact grant selector, including its source IP.
type AWSSelection struct {
	Target   string `json:"target"`
	SourceIP string `json:"source_ip,omitempty"`
}

func ParseAWSSelection(target, ip string) (AWSSelection, error) {
	t, err := aws.ParseTarget(target)
	if err != nil {
		return AWSSelection{}, fmt.Errorf("%w: use a template or template@arn", ErrAWSUsage)
	}
	if ip != "" {
		addr, err := aws.ParseAgentSourceIP(ip)
		if err != nil {
			return AWSSelection{}, fmt.Errorf("%w: use a public IPv4 or IPv6 source address", ErrAWSUsage)
		}
		ip = addr.String()
	}
	return AWSSelection{Target: t.String(), SourceIP: ip}, nil
}

// SetAWSSelection stores a workspace choice without making a gateway request.
func SetAWSSelection(ctx context.Context, opts SessionOptions, sel AWSSelection) error {
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if err != nil {
		return err
	}
	defer ws.Close()
	lock, err := ws.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	if sel == (AWSSelection{}) {
		if err := syscall.Unlinkat(ws.dirFD, awsSelection); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syscall.Fsync(ws.dirFD)
	}
	sel, err = ParseAWSSelection(sel.Target, sel.SourceIP)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(sel)
	if err != nil {
		return err
	}
	return writeFileAtomicAt(ws.dirFD, awsSelection, raw)
}

func (w *Workspace) awsSelection() (AWSSelection, error) {
	var sel AWSSelection
	raw, err := readPrivateFileAt(w.dirFD, awsSelection, maxMetadataBytes)
	if errors.Is(err, os.ErrNotExist) {
		return sel, nil
	}
	if err != nil || json.Unmarshal(raw, &sel) != nil {
		return sel, errors.New("could not read AWS selection; set it again with \"gw use aws\"")
	}
	return ParseAWSSelection(sel.Target, sel.SourceIP)
}

func awsEnvSelection(getenv GetenvFunc) (AWSSelection, error) {
	target := getenv(EnvAWSTarget)
	legacy := getenv(EnvAWSTemplate)
	if target != "" && legacy != "" && target != legacy {
		return AWSSelection{}, fmt.Errorf("%w: set only one of %s and %s", ErrAWSUsage, EnvAWSTarget, EnvAWSTemplate)
	}
	if target == "" {
		target = legacy
	}
	ip := getenv(EnvAWSSourceIP)
	if target == "" {
		if ip != "" {
			return AWSSelection{}, fmt.Errorf("%w: %s requires %s or %s", ErrAWSUsage, EnvAWSSourceIP, EnvAWSTarget, EnvAWSTemplate)
		}
		return AWSSelection{}, nil
	}
	return ParseAWSSelection(target, ip)
}

func (s *GatewaySession) selectAWS(ctx context.Context, requested AWSSelection) (AWSSelection, error) {
	if requested.Target == "" {
		var err error
		requested, err = s.Workspace.awsSelection()
		if err != nil {
			return AWSSelection{}, err
		}
	}
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return AWSSelection{}, err
	}
	var matches []AWSSelection
	for _, grant := range caps.LiveGrants {
		if grant.Permission != aws.Permission || (grant.ExpiresAt != nil && !s.now().Before(*grant.ExpiresAt)) {
			continue
		}
		sel, err := ParseAWSSelection(grant.Target, grant.SourceIP)
		if err != nil {
			return AWSSelection{}, errors.New("invalid AWS grant in gateway response")
		}
		if requested.Target != "" && requested.Target != sel.Target ||
			requested.SourceIP != "" && requested.SourceIP != sel.SourceIP {
			continue
		}
		if !slices.Contains(matches, sel) {
			matches = append(matches, sel)
		}
	}
	switch len(matches) {
	case 0:
		return AWSSelection{}, ErrAWSGrant
	case 1:
	default:
		options := make([]string, 0, len(matches))
		for _, sel := range matches {
			options = append(options, strings.TrimSpace(sel.Target+" "+sel.SourceIP))
		}
		slices.Sort(options)
		return AWSSelection{}, fmt.Errorf("%w: choose one with \"gw use aws TARGET [IP]\": %s", ErrAWSUsage, strings.Join(options, ", "))
	}
	return matches[0], nil
}

// AWSCredentialProcess is the versioned AWS credential_process protocol, not the
// gateway wire response. Expiration is the gateway's actual effective deadline.
type AWSCredentialProcess struct {
	Version         int       `json:"Version"`
	AccessKeyID     string    `json:"AccessKeyId"`
	SecretAccessKey string    `json:"SecretAccessKey"`
	SessionToken    string    `json:"SessionToken"`
	Expiration      time.Time `json:"Expiration"`
}

func (s *GatewaySession) fetchAWSCredentials(ctx context.Context, sel AWSSelection) (AWSCredentialProcess, error) {
	var creds aws.Credentials
	err := doJSONPost(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical+"/gw/v1/aws/credentials", "", sel, &creds)
	if err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) {
			switch {
			case remote.Status == http.StatusForbidden && remote.Code == "grant_missing":
				return AWSCredentialProcess{}, ErrAWSGrant
			case remote.Status == http.StatusConflict && remote.Code == "grant_expiring":
				return AWSCredentialProcess{}, errors.New("the AWS grant expires too soon; request a longer grant")
			default:
				return AWSCredentialProcess{}, remote
			}
		}
		if err := ctx.Err(); err != nil {
			return AWSCredentialProcess{}, err
		}
		return AWSCredentialProcess{}, errors.New("could not fetch AWS credentials")
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" || creds.Token == "" || !s.now().Before(creds.Expiration) {
		return AWSCredentialProcess{}, errors.New("gateway returned missing or expired AWS credentials")
	}
	return AWSCredentialProcess{1, creds.AccessKeyID, creds.SecretAccessKey, creds.Token, creds.Expiration.UTC()}, nil
}

const awsIPURL = "https://checkip.amazonaws.com/"

// AWSPublicIPv4 looks up the caller's public IPv4 without using gateway state.
// A proxy's own connection to checkip determines the reported address.
func AWSPublicIPv4(ctx context.Context) (string, error) {
	transport := awsIPTransport(httpproxy.FromEnvironment(), (&net.Dialer{}).DialContext, "checkip.amazonaws.com:443")
	defer transport.CloseIdleConnections()
	return lookupAWSPublicIPv4(ctx, transport, awsIPURL)
}

func awsIPTransport(proxy *httpproxy.Config, dial func(context.Context, string, string) (net.Conn, error), target string) *http.Transport {
	selectProxy := proxy.ProxyFunc()
	return &http.Transport{
		Proxy:           func(r *http.Request) (*url.URL, error) { return selectProxy(r.URL) },
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Don't restrict the proxy connection itself to IPv4.
			if addr == target {
				network = "tcp4"
			}
			return dial(ctx, network, addr)
		},
	}
}

func lookupAWSPublicIPv4(ctx context.Context, transport http.RoundTripper, endpoint string) (string, error) {
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("could not look up public IPv4; supply the source IP explicitly")
	}
	defer resp.Body.Close()
	const maxIPBytes = 64
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxIPBytes+1))
	addr, parseErr := aws.ParseAgentSourceIP(strings.TrimSpace(string(raw)))
	if err != nil || len(raw) > maxIPBytes || resp.StatusCode != http.StatusOK || parseErr != nil || !addr.Is4() {
		return "", errors.New("could not determine public IPv4; supply the source IP explicitly")
	}
	return addr.String(), nil
}
