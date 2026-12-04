package aws_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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

	type call struct {
		form  url.Values
		auth  string
		token string
	}
	calls := make(chan call, 32)
	var block atomic.Bool
	var parentDuration atomic.Int64
	started := make(chan struct{})
	unblock := make(chan struct{})
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse STS request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		calls <- call{r.Form, r.Header.Get("Authorization"), r.Header.Get("X-Amz-Security-Token")}
		action := r.Form.Get("Action")
		duration := int(parentDuration.Load())
		if raw := r.Form.Get("DurationSeconds"); raw != "" {
			var err error
			duration, err = strconv.Atoi(raw)
			if err != nil {
				t.Errorf("parse STS duration: %v", err)
			}
		}
		if action == "AssumeRole" && block.Load() {
			close(started)
			select {
			case <-unblock:
			case <-r.Context().Done():
				return
			}
		}

		var key string
		switch action {
		case "AssumeRole":
			key = "parent"
			parentDuration.Store(int64(duration))
		case "GetScopedCredentials":
			key = "scoped"
			if r.Form.Get("DurationSeconds") == "" {
				key = "base"
			}
		default:
			t.Errorf("unexpected STS operation %q", action)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>%[2]s-access-key</AccessKeyId><SecretAccessKey>%[2]s-secret-key</SecretAccessKey><SessionToken>%[2]s-session-token</SessionToken><Expiration>%[3]s</Expiration></Credentials><SessionTokenUtilization>5</SessionTokenUtilization></%[1]sResult></%[1]sResponse>`,
			action, key, clock().Add(time.Duration(duration)*time.Second).Format(time.RFC3339))
	}))
	defer fake.Close()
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
		Secrets: map[string]config.SecretConfig{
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
		req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Pairs: []credservice.PairInput{{Permission: aws.Permission, Target: target}}})
		if err != nil || req.Status != credservice.RequestPending || len(req.Tokens) != 0 {
			t.Fatalf("request AWS access: %+v, %v", req, err)
		}
		return req
	}
	approve := func(req *credservice.RequestAccessResult) (string, credservice.IssuedToken) {
		t.Helper()
		approved, err := mgr.ApproveRequest(ctx, req.RequestID, "approver-1", nil)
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
	nextCall := func() call {
		t.Helper()
		select {
		case c := <-calls:
			return c
		default:
			t.Fatal("expected STS request")
			return call{}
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
	if tokenA.AWSTarget != target || tokenA.Destination != path || !strings.HasPrefix(tokenA.Token, "gwt_") {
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
	if err != nil || credentials.AccessKeyID != "scoped-access-key" || credentials.SessionToken != "scoped-session-token" {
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
		if got := parent.form.Get(name); got != want {
			t.Errorf("AssumeRole %s = %q, want %q", name, got, want)
		}
	}
	if !strings.Contains(parent.auth, "Credential=example-gateway-key/") ||
		base.form.Get("Action") != "GetScopedCredentials" || base.form.Get("DurationSeconds") != "" ||
		!strings.Contains(base.auth, "Credential=parent-access-key/") || base.token != "parent-session-token" ||
		child.form.Get("Action") != "GetScopedCredentials" || child.form.Get("DurationSeconds") != "900" ||
		!strings.Contains(child.auth, "Credential=base-access-key/") || child.token != "base-session-token" {
		t.Fatal("unexpected STS authentication or scope-down duration")
	}
	if parent.form.Get("Policy") != testAWSPolicy || base.form.Get("Policy") != testAWSPolicy {
		t.Fatal("template policy changed on its way to STS")
	}
	assertNarrowAWSPolicy(t, child.form.Get("Policy"), start.Add(40*time.Minute))

	cached := assertStatus(path, "Bearer "+tokenA.Token, http.StatusOK)
	if cached.Header().Get("Cache-Control") != "no-store" || len(calls) != 0 {
		t.Fatal("credential response was not served from the private cache")
	}
	seconds.Store(880)
	assertStatus(path, tokenA.Token, http.StatusOK)
	_ = nextCall() // Refresh uses another AssumeRole.
	_ = nextCall()
	_ = nextCall()
	assertStatus(tokenB.Destination, tokenB.Token, http.StatusOK)
	if got := nextCall().form.Get("DurationSeconds"); got != "1520" {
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
		if got := nextCall().form.Get("DurationSeconds"); got != "900" {
			t.Errorf("AssumeRole at %ds elapsed used duration %s, want 900", elapsed, got)
		}
		_ = nextCall()
		scope := nextCall()
		assertNarrowAWSPolicy(t, scope.form.Get("Policy"), start.Add(40*time.Minute))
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
		`"DateGreaterThanEquals":{"aws:CurrentTime":["` + expiry.Format(time.RFC3339) + `"]}`,
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("missing policy restriction %s in %s", want, policy)
		}
	}
}
