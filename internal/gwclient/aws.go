package gwclient

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"golang.org/x/sys/unix"
)

const (
	EnvAWSTarget   = "BX_AWS_TARGET"
	EnvAWSSourceIP = "BX_AWS_SOURCE_IP"
)

var (
	ErrAWSUsage = errors.New("invalid AWS selection")
	ErrAWSGrant = errors.New("no matching AWS grant")
	// errAWSNoGrant is a missing AWS grant with no target selected, when
	// the templates policy allows are unknown: there is no one pair to name.
	errAWSNoGrant = safeSentinel(ErrAWSGrant, "; add aws:assume for a template bx caps --full lists")
	// ErrAWSSourceIP reports that Bxtion does not allow AWS credentials
	// for the reported public source IP.
	ErrAWSSourceIP = errors.New("this public source IP is blocked from obtaining AWS credentials; ask the Bxtion owner")
	// ErrAWSSourceIPLookup reports that the public source IP that standing
	// AWS access needs could not be found.
	ErrAWSSourceIPLookup = errors.New("could not find your public IP for AWS credentials; set BX_AWS_SOURCE_IP")
	// errAWSSourceIPRequired is Bxtion asking for the public source IP
	// that standing AWS access binds credentials to.
	errAWSSourceIPRequired = errors.New("AWS source IP required")
)

// awsSourceIPFilePrefix names the per-generation files that record, for one
// AWS selection, the public source IP that standing access bound its last
// credentials to. The selection's target is hashed into the name.
const awsSourceIPFilePrefix = "aws-source-ip-"

func awsSourceIPFile(target string) string {
	sum := sha256.Sum256([]byte(target))
	return awsSourceIPFilePrefix + hex.EncodeToString(sum[:16])
}

// awsNoGrant says what to do without any AWS grant and no target selected,
// given the configured templates and standing rules from the capabilities
// listing: the templates policy allows the agent, the resource-restricted
// targets it allows on templates it refuses without a restriction (named
// as standing access where a standing rule covers them), to ask the human
// when it allows neither, or that Bxtion has no AWS templates.
func awsNoGrant(templates []AWSTemplateCapability, standing []RuleSummary) error {
	var allowed, restricted []string
	for _, t := range templates {
		if !t.Refused {
			allowed = append(allowed, t.Name)
			continue
		}
		for _, target := range t.AllowedTargets {
			use := standingUseText
			if !standingAWSTarget(standing, target) {
				use = grantval.FormatRequestHint([]grantval.HintPair{{Permission: aws.Permission, Target: target}})
			}
			restricted = append(restricted, EscapeDisplayName(aws.Permission+"="+target)+" ("+use+")")
		}
	}
	switch {
	case len(templates) == 0:
		return safeSentinel(ErrAWSGrant, "; Bxtion has no AWS templates configured")
	case len(allowed) == 0 && len(restricted) == 0:
		return safeSentinel(ErrAWSGrant, "; Bxtion policy does not allow an AWS grant: ask the human")
	case len(allowed) == 0:
		return safeSentinel(ErrAWSGrant, "; Bxtion policy allows aws:assume only with a resource restriction: "+strings.Join(restricted, ", "))
	}
	msg := "; add aws:assume for one of the templates " + EscapeDisplayName(strings.Join(allowed, ", ")) + " (bx caps --full shows their terms)"
	if len(restricted) > 0 {
		msg += ", or with a resource restriction: " + strings.Join(restricted, ", ")
	}
	return safeSentinel(ErrAWSGrant, msg)
}

// AWSSelection identifies one exact grant selector, including its source IP.
// A zero selection asks Bxtion to combine the live grants.
type AWSSelection struct {
	Target   string `json:"target,omitempty"`
	SourceIP string `json:"source_ip,omitempty"`
}

func ParseAWSSelection(target, ip string) (AWSSelection, error) {
	t, err := aws.ParseTarget(target)
	if err != nil {
		return AWSSelection{}, safeSentinel(ErrAWSUsage, ": use a template or template@arn")
	}
	if ip != "" {
		addr, err := aws.ParseAgentSourceIP(ip)
		if err != nil {
			return AWSSelection{}, safeSentinel(ErrAWSUsage, ": use a public IPv4 or IPv6 source address")
		}
		ip = addr.String()
	}
	return AWSSelection{Target: t.String(), SourceIP: ip}, nil
}

func awsEnvSelection(getenv GetenvFunc) (AWSSelection, error) {
	target, ip := getenv(EnvAWSTarget), getenv(EnvAWSSourceIP)
	if target == "" {
		if ip == "" {
			return AWSSelection{}, nil
		}
		// The source IP for the one target standing access names.
		addr, err := aws.ParseAgentSourceIP(ip)
		if err != nil {
			return AWSSelection{}, safeSentinel(ErrAWSUsage, ": use a public IPv4 or IPv6 source address")
		}
		return AWSSelection{SourceIP: addr.String()}, nil
	}
	return ParseAWSSelection(target, ip)
}

// selectAWSReadOnly resolves an AWS selector against live capabilities without
// persisting advisory enrollment metadata, so callers holding a shared
// workspace lock never upgrade to an exclusive lock.
func (s *GatewaySession) selectAWSReadOnly(ctx context.Context, requested AWSSelection) (AWSSelection, error) {
	if err := s.requireInitialized(); err != nil {
		return AWSSelection{}, err
	}
	caps, err := getCapabilities(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical)
	if err != nil {
		return AWSSelection{}, err
	}
	return matchAWSSelection(requested, caps.LiveGrants, caps.AWSTemplates, caps.Standing, s.now())
}

// matchAWSSelection picks the live AWS grant requested selects. Without
// one, the missing pair is marked refused when policy refuses the agent
// the template (templates is the capabilities listing), so gw says to ask
// the human instead of printing a gw add command. A target with a resource
// restriction is never marked: a rule may allow that resource alone.
func matchAWSSelection(requested AWSSelection, grants []RequestPairResult, templates []AWSTemplateCapability, standing []RuleSummary, now time.Time) (AWSSelection, error) {
	var matches []AWSSelection
	for _, grant := range grants {
		if grant.Permission != aws.Permission || (grant.ExpiresAt != nil && !now.Before(*grant.ExpiresAt)) {
			continue
		}
		sel, err := ParseAWSSelection(grant.Target, grant.SourceIP)
		if err != nil {
			return AWSSelection{}, errors.New("invalid AWS grant in Bxtion response")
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
		if requested.Target == "" {
			return AWSSelection{}, awsNoGrant(templates, standing)
		}
		need := GrantNeed{Permission: aws.Permission, Target: requested.Target, SourceIP: requested.SourceIP}
		if i := slices.IndexFunc(templates, func(t AWSTemplateCapability) bool {
			return t.Refused && t.Name == requested.Target
		}); i >= 0 {
			need.Refused = true
			if alts := templates[i].AllowedTargets; len(alts) > 0 {
				need.Alternative = &GrantNeed{Permission: aws.Permission, Target: alts[0], SourceIP: requested.SourceIP,
					Standing: standingAWSTarget(standing, alts[0])}
			}
		}
		return AWSSelection{}, newMissingGrantError(ErrAWSGrant, "", []GrantNeed{need})
	case 1:
	default:
		options := make([]string, 0, len(matches))
		for _, sel := range matches {
			options = append(options, strings.TrimSpace(sel.Target+" "+sel.SourceIP))
		}
		slices.Sort(options)
		return AWSSelection{}, safeSentinel(ErrAWSUsage, fmt.Sprintf(": set BX_AWS_TARGET and, if needed, BX_AWS_SOURCE_IP (%s)", strings.Join(options, ", ")))
	}
	return matches[0], nil
}

// AWSCredentialProcess is the versioned AWS credential_process protocol, not the
// Bxtion wire response. Expiration is Bxtion's actual effective deadline.
type AWSCredentialProcess struct {
	Version         int           `json:"Version"`
	AccessKeyID     string        `json:"AccessKeyId"`
	SecretAccessKey secret.String `json:"SecretAccessKey"`
	SessionToken    secret.String `json:"SessionToken"`
	Expiration      time.Time     `json:"Expiration"`
	// reportedSourceIP is the address gw reported that standing access
	// bound the credentials to; it is not part of the protocol.
	reportedSourceIP string
}

// MarshalWireJSON encodes AWSCredentialProcess with plaintext credentials for
// the AWS CLI credential_process stdout protocol. Standard json.Marshal redacts them.
func (c AWSCredentialProcess) MarshalWireJSON() ([]byte, error) {
	return strictjson.Marshal(struct {
		Version         int       `json:"Version"`
		AccessKeyID     string    `json:"AccessKeyId"`
		SecretAccessKey string    `json:"SecretAccessKey"`
		SessionToken    string    `json:"SessionToken"`
		Expiration      time.Time `json:"Expiration"`
	}{
		Version:         c.Version,
		AccessKeyID:     c.AccessKeyID,
		SecretAccessKey: c.SecretAccessKey.Reveal(),
		SessionToken:    c.SessionToken.Reveal(),
		Expiration:      c.Expiration,
	})
}

func (s *GatewaySession) fetchAWSCredentials(ctx context.Context, sel AWSSelection) (AWSCredentialProcess, error) {
	var creds aws.Credentials
	err := doJSONPost(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical+"/gw/v1/aws/credentials", "", sel, &creds)
	if err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) {
			switch {
			case remote.isMissingGrant() && len(remote.Need) > 0:
				return AWSCredentialProcess{}, newMissingGrantError(ErrAWSGrant, "", remote.Need)
			case remote.isMissingGrant():
				return AWSCredentialProcess{}, errAWSNoGrant
			case remote.Status == http.StatusConflict && remote.Code == errcode.GrantExpiring.String():
				return AWSCredentialProcess{}, safeError("the AWS grant expires too soon; request a longer grant")
			case remote.Status == http.StatusConflict && (remote.Code == errcode.AWSTargetRequired.String() || remote.Code == errcode.AWSPolicyTooLarge.String()):
				return AWSCredentialProcess{}, awsTargetConflict(remote)
			case remote.Status == http.StatusBadRequest && remote.Code == errcode.SourceIPRequired.String():
				return AWSCredentialProcess{}, errAWSSourceIPRequired
			default:
				return AWSCredentialProcess{}, remote
			}
		}
		if err := ctx.Err(); err != nil {
			return AWSCredentialProcess{}, err
		}
		return AWSCredentialProcess{}, safeError("could not fetch AWS credentials")
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey.IsEmpty() || creds.Token.IsEmpty() || !s.now().Before(creds.Expiration) {
		return AWSCredentialProcess{}, safeError("Bxtion returned missing or expired AWS credentials")
	}
	out := AWSCredentialProcess{Version: 1, AccessKeyID: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey, SessionToken: creds.Token, Expiration: creds.Expiration.UTC()}
	if creds.ReportedSourceIP != "" {
		addr, err := aws.ParseAgentSourceIP(creds.ReportedSourceIP)
		if err != nil {
			return AWSCredentialProcess{}, safeError("Bxtion returned an invalid AWS source IP")
		}
		out.reportedSourceIP = addr.String()
	}
	return out, nil
}

// fetchAWSWithSourceIP fetches credentials for sel. When standing access
// asks for the public source IP it binds credentials to, it finds the
// address and resubmits once. It records, for the selection's target, the
// address the credentials are bound to. The exchange prints nothing; only a
// refused address or a failed lookup is an error.
func (s *GatewaySession) fetchAWSWithSourceIP(ctx context.Context, sel AWSSelection, opts SessionOptions) (AWSCredentialProcess, error) {
	target := sel.Target
	creds, err := s.fetchAWSCredentials(ctx, sel)
	if errors.Is(err, errAWSSourceIPRequired) && sel.SourceIP == "" {
		ip, lookupErr := detectAWSSourceIP(ctx, opts)
		if lookupErr != nil {
			return AWSCredentialProcess{}, lookupErr
		}
		sel.SourceIP = ip
		creds, err = s.fetchAWSCredentials(ctx, sel)
	}
	if errors.Is(err, errAWSSourceIPRequired) {
		return AWSCredentialProcess{}, ErrAWSSourceIP
	}
	if err == nil {
		s.recordAWSSourceIP(target, creds.reportedSourceIP)
	}
	return creds, err
}

func detectAWSSourceIP(ctx context.Context, opts SessionOptions) (string, error) {
	detect := opts.DetectSourceIP
	if detect == nil {
		detect = PublicIPv4
	}
	ip, err := detect(ctx, defaultGetenv(opts.Getenv))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", ErrAWSSourceIPLookup
	}
	addr, err := aws.ParseAgentSourceIP(ip)
	if err != nil {
		return "", ErrAWSSourceIPLookup
	}
	return addr.String(), nil
}

// recordAWSSourceIP notes, for the selection's target, the address
// standing access bound its credentials to, or forgets it when they are
// bound to none gw reported. It is advisory: a failure only means a later
// AWS refusal is not rechecked.
func (s *GatewaySession) recordAWSSourceIP(target, ip string) {
	g := s.generation()
	if g == nil || s.Workspace == nil {
		return
	}
	genFD, err := s.Workspace.openGenerationDir(g.ID)
	if err != nil {
		return
	}
	defer syscall.Close(genFD)
	if ip == "" {
		_ = unix.Unlinkat(genFD, awsSourceIPFile(target), 0)
		return
	}
	_ = writeFileAtomicAt(genFD, awsSourceIPFile(target), []byte(ip+"\n"))
}

// RecordedAWSSourceIP returns the public source IP that standing AWS access
// last bound credentials for the selection in the environment to, in the
// current generation. With none, or with GW_AWS_SOURCE_IP set (the agent
// chose the address), there is nothing to recheck.
func RecordedAWSSourceIP(ctx context.Context, opts SessionOptions) (string, bool) {
	getenv := defaultGetenv(opts.Getenv)
	if getenv(EnvAWSSourceIP) != "" {
		return "", false
	}
	sel, err := awsEnvSelection(getenv)
	if err != nil {
		return "", false
	}
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if err != nil {
		return "", false
	}
	defer ws.Close()
	genID, err := ws.CurrentGenerationID()
	if err != nil {
		return "", false
	}
	genFD, err := ws.openGenerationDir(genID)
	if err != nil {
		return "", false
	}
	defer syscall.Close(genFD)
	raw, err := readPrivateFileAt(genFD, awsSourceIPFile(sel.Target), 64)
	if err != nil {
		return "", false
	}
	addr, err := aws.ParseAgentSourceIP(strings.TrimSpace(string(raw)))
	if err != nil {
		return "", false
	}
	return addr.String(), true
}

// RecheckAWSSourceIP runs after an AWS command failed whose selection's
// credentials standing access bound to recorded. It finds the public source
// IP once and, when it changed, reports it for the same selection so the
// next command's credentials are bound to it. It prints nothing and ignores
// every failure: the command's own failure is what the agent sees.
func RecheckAWSSourceIP(ctx context.Context, opts SessionOptions, recorded string) {
	getenv := defaultGetenv(opts.Getenv)
	if getenv(EnvAWSSourceIP) != "" {
		return
	}
	sel, err := awsEnvSelection(getenv)
	if err != nil {
		return
	}
	ip, err := detectAWSSourceIP(ctx, opts)
	if err != nil || ip == recorded {
		return
	}
	opts.Mode = CallModeWrapper
	opts.Notices = io.Discard
	opts.Warnings = io.Discard
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return
	}
	defer s.Close()
	target := sel.Target
	sel.SourceIP = ip
	if creds, err := s.fetchAWSCredentials(ctx, sel); err == nil {
		s.recordAWSSourceIP(target, creds.reportedSourceIP)
	}
}

func awsTargetConflict(remote *RemoteAPIError) error {
	message := "The live AWS grants cannot be combined."
	if remote.Code == errcode.AWSPolicyTooLarge.String() {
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
		return safeError(fmt.Sprintf("%s Set %s to select a grant", message, EnvAWSTarget))
	}
	if remote.awsOmittedCandidates > 0 {
		return safeError(fmt.Sprintf("%s Set %s to one of %s. Run bx caps --full to see all live grants (%d more choices)",
			message, EnvAWSTarget, strings.Join(options, ", "), remote.awsOmittedCandidates))
	}
	return safeError(fmt.Sprintf("%s Set %s to one of %s", message, EnvAWSTarget, strings.Join(options, ", ")))
}

const (
	defaultPublicIPv4URL       = "https://checkip.amazonaws.com/"
	defaultPublicIPv4Timeout   = 10 * time.Second
	maxPublicIPv4ResponseBytes = 64
)

type publicIPv4Options struct {
	endpoint   string
	directAddr string
	rootCAs    *x509.CertPool
	timeout    time.Duration
	onDial     func(network, addr string)
}

// PublicIPv4 looks up the caller's public IPv4 egress address without using
// Bxtion state, honoring HTTPS_PROXY, NO_PROXY, and GW_PROXY_CA_FILE.
// When routed through a proxy, the proxy's connection to checkip determines
// the reported address.
func PublicIPv4(ctx context.Context, getenv GetenvFunc) (string, error) {
	return lookupPublicIPv4(ctx, getenv, publicIPv4Options{})
}

// publicIPLookupError is a failed public IPv4 lookup: what failed, in
// gw's own words. The cause (a transport error, say) is kept for errors.Is
// but never shown.
func publicIPLookupError(what string, cause error) error {
	return safeWrap("could not look up this machine's public IPv4 address: "+what, cause)
}

func lookupPublicIPv4(ctx context.Context, getenv GetenvFunc, opts publicIPv4Options) (string, error) {
	endpoint := opts.endpoint
	if endpoint == "" {
		endpoint = defaultPublicIPv4URL
	}
	u, err := url.Parse(endpoint)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Hostname() == "" {
		return "", publicIPLookupError("invalid lookup URL", err)
	}
	service := u.Hostname()

	timeout := opts.timeout
	if timeout <= 0 {
		timeout = defaultPublicIPv4Timeout
	}
	// proxyProblem names a proxy setting that cannot work.
	proxyProblem := func(err error) (string, bool) {
		switch {
		case errors.Is(err, tlsutil.ErrInvalidProxyURL):
			return tlsutil.ErrInvalidProxyURL.Error(), true
		case errors.Is(err, tlsutil.ErrInvalidProxyCAFile):
			return tlsutil.ErrInvalidProxyCAFile.Error(), true
		}
		return "", false
	}
	pd, err := newProxyDialer(getenv, timeout)
	if err != nil {
		if what, ok := proxyProblem(err); ok {
			return "", publicIPLookupError(what, err)
		}
		return "", publicIPLookupError("the HTTPS proxy settings are invalid", err)
	}
	via := ""
	if pd.UsesProxy(net.JoinHostPort(service, cmp.Or(u.Port(), "443"))) {
		via = " through the HTTPS proxy"
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			network := "tcp4"
			if pd.UsesProxy(addr) {
				network = "tcp"
			} else if opts.directAddr != "" {
				addr = opts.directAddr
			}
			if opts.onDial != nil {
				opts.onDial(network, addr)
			}
			return pd.DialContext(dCtx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    opts.rootCAs,
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", publicIPLookupError("invalid lookup URL", err)
	}
	// failed classifies an error talking to the lookup service.
	failed := func(err error) error {
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			return context.Canceled
		case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
			return publicIPLookupError(service+" did not answer in time", context.DeadlineExceeded)
		}
		if what, ok := proxyProblem(err); ok {
			return publicIPLookupError(what, err)
		}
		if refused := (*tlsutil.ProxyConnectRefusedError)(nil); errors.As(err, &refused) {
			return publicIPLookupError(fmt.Sprintf("the HTTPS proxy refused the connection to %s (HTTP %d)", service, refused.StatusCode), err)
		}
		return publicIPLookupError("could not reach "+service+via, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", failed(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", publicIPLookupError(fmt.Sprintf("%s answered HTTP %d", service, resp.StatusCode), nil)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPublicIPv4ResponseBytes+1))
	if err != nil {
		return "", failed(err)
	}
	if len(raw) > maxPublicIPv4ResponseBytes {
		return "", publicIPLookupError(service+" sent an answer larger than an address", nil)
	}

	trimmed := strings.TrimSpace(string(raw))
	addr, err := aws.ParseAgentSourceIP(trimmed)
	if err == nil && addr.Is4() {
		return addr.String(), nil
	}
	if parsed, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
		if !parsed.Is4() {
			return "", publicIPLookupError(service+" returned an IPv6 address", nil)
		}
		return "", publicIPLookupError(service+" returned a non-public IPv4 address", nil)
	}
	return "", publicIPLookupError(service+" did not return an IPv4 address", nil)
}
