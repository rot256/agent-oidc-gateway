package gwclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
)

const (
	EnvAWSTarget   = "GW_AWS_TARGET"
	EnvAWSTemplate = "GW_AWS_TEMPLATE"
	EnvAWSSourceIP = "GW_AWS_SOURCE_IP"
)

var (
	ErrAWSUsage = errors.New("invalid AWS selection")
	ErrAWSGrant = errors.New("no matching AWS grant; use \"gw request aws:assume=TARGET\"")
)

// AWSSelection identifies one exact grant selector, including its source IP.
// A zero selection asks the gateway to combine the live grants.
type AWSSelection struct {
	Target   string `json:"target,omitempty"`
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

func awsEnvSelection(getenv GetenvFunc) (AWSSelection, error) {
	target, legacy := getenv(EnvAWSTarget), getenv(EnvAWSTemplate)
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
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return AWSSelection{}, err
	}
	return matchAWSSelection(requested, caps.LiveGrants, s.now())
}

func matchAWSSelection(requested AWSSelection, grants []RequestPairResult, now time.Time) (AWSSelection, error) {
	var matches []AWSSelection
	for _, grant := range grants {
		if grant.Permission != aws.Permission || (grant.ExpiresAt != nil && !now.Before(*grant.ExpiresAt)) {
			continue
		}
		sel, err := ParseAWSSelection(grant.Target, grant.SourceIP)
		if err != nil {
			return AWSSelection{}, errors.New("invalid AWS grant in gateway response")
		}
		if requested.Target != sel.Target ||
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
		return AWSSelection{}, fmt.Errorf("%w: set GW_AWS_TARGET and, if needed, GW_AWS_SOURCE_IP (%s)", ErrAWSUsage, strings.Join(options, ", "))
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
			case remote.Status == http.StatusConflict && (remote.Code == "aws_target_required" || remote.Code == "aws_policy_too_large"):
				return AWSCredentialProcess{}, awsTargetConflict(remote)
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

func awsTargetConflict(remote *RemoteAPIError) error {
	message := "The live AWS grants cannot be combined."
	if remote.Code == "aws_policy_too_large" {
		message = "The combined AWS policy exceeds the STS size limit."
	}
	var options []string
	for _, candidate := range remote.awsCandidates {
		sel, err := ParseAWSSelection(candidate.Target, candidate.SourceIP)
		if err != nil {
			continue
		}
		option := sel.Target
		if sel.SourceIP != "" {
			option += " (" + EnvAWSSourceIP + "=" + sel.SourceIP + ")"
		}
		options = append(options, option)
	}
	if len(options) == 0 {
		return fmt.Errorf("%s Set %s to select a grant", message, EnvAWSTarget)
	}
	if remote.awsOmittedCandidates > 0 {
		return fmt.Errorf("%s Set %s to one of %s. Run gw caps to see all live grants (%d more choices)",
			message, EnvAWSTarget, strings.Join(options, ", "), remote.awsOmittedCandidates)
	}
	return fmt.Errorf("%s Set %s to one of %s", message, EnvAWSTarget, strings.Join(options, ", "))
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
