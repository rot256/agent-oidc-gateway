package aws_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/docs"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	testAWSRole     = "arn:aws:iam::123456789012:role/example-role"
	testAWSResource = "arn:aws:s3:::example-bucket/report.txt"
	testAWSPolicy   = `{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-bucket/*","Condition":{"Bool":{"aws:SecureTransport":"true"}}},
    {"Effect":"Allow","Action":"sts:GetScopedCredentials","Resource":"*"}
  ]
}
`
)

func TestAWSGrantCredentials(t *testing.T) {
	ctx := t.Context()
	start := time.Now().UTC().Truncate(time.Second)
	var seconds atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(seconds.Load()) * time.Second) }

	calls := make(chan stsfake.Call, 32)
	var block atomic.Bool
	started := make(chan struct{})
	unblock := make(chan struct{})
	fake := stsfake.NewServer(t, clock, func(r *http.Request, call stsfake.Call) bool {
		calls <- call
		if call.Form.Get("Action") == "AssumeRole" && block.Load() {
			close(started)
			select {
			case <-unblock:
			case <-r.Context().Done():
				return false
			}
		}
		return true
	})
	defer close(unblock)
	t.Setenv("AWS_ENDPOINT_URL_STS", fake.URL)

	cfg := &config.Config{
		Lifetimes: config.LifetimesConfig{
			Access:      config.Duration(40 * time.Minute),
			SessionIdle: config.Duration(time.Hour),
		},
		AWS: aws.Config{
			Region: "us-east-1", AccessKeyID: "example-gateway-key", SecretAccessKey: "example-gateway-secret",
			Templates: map[string]aws.Template{
				"example-role": {
					RoleARN: testAWSRole, ExternalID: "example-external-id", SessionPolicy: testAWSPolicy,
					MaxDurationSeconds: 1000, AllowedRegions: []string{"us-east-1"}, Description: "Example read access",
					SourceIPFromAgent: true, SourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"},
				},
				"other-role": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, MaxDurationSeconds: 3600},
			},
		},
		CredentialGroups: map[string][]string{
			"aws-read": {"aws:assume example-role@" + testAWSResource, "aws:assume other-role"},
			"api":      {"token:use auto-api"},
		},
		Access: map[string]*config.AccessEntry{
			"aws-read": {Principals: []string{"user:approver-1"}},
			"api":      {None: true},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"auto-api": {Value: "example-forwarding-secret", Destinations: []string{"https://auto.example.com"}},
		},
	}

	var audit bytes.Buffer
	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(&audit, 100), credservice.WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	caps, err := mgr.Capabilities(ctx, "", "")
	if err != nil || len(caps.AWSTemplates) != 2 || caps.AWSTemplates[0].Description != "Example read access" {
		t.Fatalf("AWS capabilities: %v", err)
	}
	doc, err := docs.TopicWithCatalog("aws:example-role", docs.Catalog{AWSTemplates: caps.AWSTemplates})
	if err != nil || !strings.Contains(doc, "Example read access") || !strings.Contains(doc, aws.Endpoint+"example-role") {
		t.Fatalf("AWS template docs: %v", err)
	}

	request := func(target string) *credservice.RequestAccessResult {
		t.Helper()
		noRefresh := false
		pair := credservice.PairInput{Permission: aws.Permission, Target: target}
		if strings.HasPrefix(target, "example-role") {
			pair.SourceIP = "2606:2800:0220::7"
		}
		req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Refresh: &noRefresh, Pairs: []credservice.PairInput{pair}})
		if err != nil || req.Status != credservice.RequestPending || len(req.Tokens) != 0 {
			t.Fatalf("request AWS access: %+v, %v", req, err)
		}
		return req
	}
	approve := func(req *credservice.RequestAccessResult) (string, credservice.IssuedToken) {
		t.Helper()
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		approved, err := mgr.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), req.RequestID, "approver-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		status, err := mgr.AccessStatus(ctx, credservice.AccessStatusInput{SessionKey: req.SessionKey, RequestID: req.RequestID})
		if err != nil || len(status.Tokens) != 1 {
			t.Fatalf("read AWS token: %+v, %v", status, err)
		}
		return approved.GrantID, status.Tokens[0]
	}
	get := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", token)
		req.Header.Set("X-Forwarded-For", "93.184.216.34")
		out := httptest.NewRecorder()
		mgr.ServeAWSCredentials(out, req)
		return out
	}
	assertStatus := func(path, token string, want int) *httptest.ResponseRecorder {
		t.Helper()
		got := get(path, token)
		if got.Code != want {
			t.Fatalf("AWS endpoint status %d, want %d: %s", got.Code, want, got.Body)
		}
		return got
	}
	nextCall := func() stsfake.Call {
		t.Helper()
		select {
		case c := <-calls:
			return c
		default:
			t.Fatal("expected STS request")
			return stsfake.Call{}
		}
	}

	target := "example-role@" + testAWSResource
	requestA := request(target)
	requestB := request("other-role")
	_, lateToken := approve(request(target))
	if _, err := mgr.ApproveRequest(ctx, requestA.RequestID, "stranger", nil); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("unauthorized approve: %v", err)
	}
	if _, err := mgr.ApproveRequest(ctx, request("example-role").RequestID, "approver-1", nil); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("exact-resource ACL allowed a whole template: %v", err)
	}
	grantA, tokenA := approve(requestA)
	grantB, tokenB := approve(requestB)
	if _, err := mgr.AccessStatus(ctx, credservice.AccessStatusInput{SessionKey: requestB.SessionKey, RequestID: requestA.RequestID}); !errors.Is(err, credservice.ErrRequestNotFound) {
		t.Fatalf("session B fetched session A's access status: %v", err)
	}
	path := aws.Endpoint + "example-role"
	if tokenA.AWSTarget != target || tokenA.Destination != path || tokenA.SourceIP != "2606:2800:220::7" || !strings.HasPrefix(tokenA.Token, "gwt_") {
		t.Fatal("approval did not return an AWS endpoint token")
	}
	assertStatus(path, "", http.StatusForbidden)
	assertStatus(path, tokenB.Token, http.StatusForbidden)
	if _, err := mgr.AuthorizeToken(ctx, tokenA.Token, "https://api.example.com"); !errors.Is(err, credservice.ErrInvalidToken) {
		t.Fatalf("AWS token authorized forwarding: %v", err)
	}
	fwd, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Pairs: []credservice.PairInput{{Permission: "token:use", Target: "auto-api@https://auto.example.com"}}})
	if err != nil || len(fwd.Tokens) != 1 {
		t.Fatalf("request forwarding token: %v", err)
	}
	assertStatus(path, fwd.Tokens[0].Token, http.StatusForbidden)

	// Verify the real SDK's default credential chain using a remote HTTPS URL
	// with a test transport that maps its hostname to the local TLS listener.
	server := httptest.NewTLSServer(http.HandlerFunc(mgr.ServeAWSCredentials))
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	transport.TLSClientConfig.ServerName = "example.com" // httptest's certificate
	transport.Proxy = nil
	for _, env := range []string{"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY",
		"AWS_SESSION_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"} {
		t.Setenv(env, "")
	}
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "https://agent.example.com"+path)
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", tokenA.Token)
	clientCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithSharedConfigFiles([]string{}),
		awsconfig.WithSharedCredentialsFiles([]string{}),
		awsconfig.WithEndpointCredentialOptions(func(options *endpointcreds.Options) {
			options.HTTPClient = &http.Client{Transport: transport}
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := clientCfg.Credentials.Retrieve(ctx)
	firstScoped := stsfake.VendCredentials(1, "scoped")
	if err != nil || credentials.AccessKeyID != firstScoped.AccessKeyID ||
		credentials.SecretAccessKey != firstScoped.SecretAccessKey || credentials.SessionToken != firstScoped.SessionToken {
		t.Fatalf("container credentials: %v", err)
	}

	parent, base, child := nextCall(), nextCall(), nextCall()
	sourceIdentity := "gateway-" + grantA
	wantParams := map[string]string{
		"Action": "AssumeRole", "RoleArn": testAWSRole,
		"SourceIdentity": sourceIdentity, "RoleSessionName": "grant-" + grantA[:58],
		"ExternalId": "example-external-id", "DurationSeconds": "1000",
	}
	for name, want := range wantParams {
		if got := parent.Form.Get(name); got != want {
			t.Errorf("AssumeRole %s = %q, want %q", name, got, want)
		}
	}
	firstParent, firstBase := stsfake.VendCredentials(1, "parent"), stsfake.VendCredentials(1, "base")
	if !parent.SignedBy("example-gateway-key", "") ||
		base.Form.Get("Action") != "GetScopedCredentials" || base.Form.Has("DurationSeconds") ||
		!base.SignedBy(firstParent.AccessKeyID, firstParent.SessionToken) ||
		child.Form.Get("Action") != "GetScopedCredentials" || child.Form.Get("DurationSeconds") != "900" ||
		!child.SignedBy(firstBase.AccessKeyID, firstBase.SessionToken) {
		t.Fatal("unexpected STS authentication or scope-down duration")
	}
	for _, scope := range []stsfake.Call{base, child} {
		for _, field := range []string{"RoleArn", "ExternalId", "RoleSessionName", "SourceIdentity"} {
			if scope.Form.Has(field) {
				t.Errorf("scope-down unexpectedly sets inherited field %s", field)
			}
		}
	}
	if parent.Form.Get("Policy") != testAWSPolicy || base.Form.Get("Policy") != testAWSPolicy {
		t.Fatal("template policy changed on its way to STS")
	}
	assertNarrowAWSPolicy(t, child.Form.Get("Policy"), start.Add(40*time.Minute))

	cached := assertStatus(path, "Bearer "+tokenA.Token, http.StatusOK)
	if cached.Header().Get("Cache-Control") != "no-store" || len(calls) != 0 {
		t.Fatal("credential response was not served from the private cache")
	}
	seconds.Store(880)
	refreshed := assertStatus(path, tokenA.Token, http.StatusOK)
	newParent, newBase := stsfake.VendCredentials(2, "parent"), stsfake.VendCredentials(2, "base")
	for _, want := range []struct {
		call       stsfake.Call
		key, token string
	}{
		{parent, "example-gateway-key", ""},
		{base, newParent.AccessKeyID, newParent.SessionToken},
		{child, newBase.AccessKeyID, newBase.SessionToken},
	} {
		got := nextCall()
		if !reflect.DeepEqual(got.Form, want.call.Form) || !got.SignedBy(want.key, want.token) {
			t.Fatal("refresh changed the grant-bound policy or did not use the refreshed chain's signer")
		}
	}
	var fresh struct{ AccessKeyID, SecretAccessKey, Token string }
	wantFresh := stsfake.VendCredentials(2, "scoped")
	if err := json.Unmarshal(refreshed.Body.Bytes(), &fresh); err != nil ||
		fresh.AccessKeyID != wantFresh.AccessKeyID || fresh.SecretAccessKey != wantFresh.SecretAccessKey || fresh.Token != wantFresh.SessionToken {
		t.Fatal("refresh did not return credentials from the new chain")
	}
	assertStatus(tokenB.Destination, tokenB.Token, http.StatusOK)
	if got := nextCall().Form.Get("DurationSeconds"); got != "1520" {
		t.Errorf("AssumeRole should be bounded by remaining grant lifetime: %s", got)
	}
	_ = nextCall()
	_ = nextCall()
	if err := mgr.RevokeGrant(ctx, requestA.SessionID, grantA, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	assertStatus(path, tokenA.Token, http.StatusForbidden)

	// Revoke a grant while STS and other requests under the same token are in flight.
	seconds.Store(1100)
	reqC := request(target)
	grantC, tokenC := approve(reqC)
	block.Store(true)
	var wg sync.WaitGroup
	results := make(chan int, 8)
	for range cap(results) {
		wg.Go(func() { results <- get(path, tokenC.Token).Code })
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("AssumeRole did not start")
	}
	if err := mgr.RevokeGrant(ctx, reqC.SessionID, grantC, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(results)
	for code := range results {
		if code != http.StatusForbidden {
			t.Errorf("in-flight request after revocation returned status %d, want 403", code)
		}
	}
	_ = nextCall()
	if len(calls) != 0 {
		t.Fatal("concurrent requests made more than one AssumeRole call")
	}

	block.Store(false)
	for _, elapsed := range []int64{1500, 2399} {
		seconds.Store(elapsed)
		assertStatus(path, lateToken.Token, http.StatusOK)
		if got := nextCall().Form.Get("DurationSeconds"); got != "900" {
			t.Errorf("AssumeRole at %ds elapsed used duration %s, want 900", elapsed, got)
		}
		_ = nextCall()
		scope := nextCall()
		assertNarrowAWSPolicy(t, scope.Form.Get("Policy"), start.Add(40*time.Minute))
	}
	seconds.Store(2401)
	assertStatus(path, lateToken.Token, http.StatusForbidden)
	assertStatus(tokenB.Destination, tokenB.Token, http.StatusForbidden)

	if grantB == grantA {
		t.Fatal("sessions should have different AWS grants")
	}
	for _, value := range []string{tokenA.Token, tokenB.Token, tokenC.Token, lateToken.Token,
		"example-gateway-key", "example-gateway-secret", "example-external-id",
		"parent-access-key", "parent-secret-key", "parent-session-token",
		"base-access-key", "base-secret-key", "base-session-token",
		"scoped-access-key", "scoped-secret-key", "scoped-session-token"} {
		if strings.Contains(audit.String(), value) {
			t.Fatal("AWS key material leaked to the audit log")
		}
	}
	for _, value := range []string{"aws_credentials_issued", sourceIdentity, requestA.SessionID, grantA,
		"example-role", testAWSRole, start.Add(900 * time.Second).Format(time.RFC3339)} {
		if !strings.Contains(audit.String(), value) {
			t.Errorf("missing AWS audit field value %q", value)
		}
	}
}

func assertNarrowAWSPolicy(t *testing.T, policy string, expiry time.Time) {
	t.Helper()
	var doc struct{ Statement []json.RawMessage }
	if err := json.Unmarshal([]byte(policy), &doc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`{"Effect":"Deny","Action":"sts:*","Resource":"*"}`,
		`"NotResource":"` + testAWSResource + `"`,
		`"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}`,
		`"Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["2606:2800:220::7/128"]}}`,
		`"Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"Null":{"aws:SourceIp":"true"}}`,
		`"DateGreaterThanEquals":{"aws:CurrentTime":["` + expiry.Format(time.RFC3339) + `"]}`,
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("missing policy restriction %s in %s", want, policy)
		}
	}
}
