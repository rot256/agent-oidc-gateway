package aws

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func assertHardenedSTSTransport(t *testing.T, hc any) {
	t.Helper()
	client, ok := hc.(*http.Client)
	if !ok {
		t.Fatalf("HTTPClient type = %T, want *http.Client", hc)
	}
	if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("STS HTTP client must disable redirects")
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport type = %T, want *http.Transport", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("STS transport Proxy must be nil")
	}
	wantTLS := tlsutil.OutboundClientConfig()
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != wantTLS.MinVersion ||
		!slices.Equal(tr.TLSClientConfig.CurvePreferences, wantTLS.CurvePreferences) ||
		!slices.Contains(tr.TLSClientConfig.CurvePreferences, tls.X25519MLKEM768) {
		t.Fatalf("unexpected TLSClientConfig: %+v", tr.TLSClientConfig)
	}
}

func TestSTSClientStaticKeysIgnoreHostEnvAndFiles(t *testing.T) {
	var poisonedCalls atomic.Int32
	poisoned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		poisonedCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer poisoned.Close()

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config")
	credsFile := filepath.Join(dir, "credentials")
	if err := os.WriteFile(cfgFile, []byte("[default]\nregion = eu-west-1\nendpoint_url = "+poisoned.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credsFile, []byte("[default]\naws_access_key_id = host-key\naws_secret_access_key = host-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfgFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credsFile)
	t.Setenv("AWS_PROFILE", "default")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_ENDPOINT_URL", poisoned.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", poisoned.URL)
	t.Setenv("HTTPS_PROXY", poisoned.URL)
	t.Setenv("HTTP_PROXY", poisoned.URL)

	v := NewVendor(Config{Region: "us-east-1", AccessKeyID: "gw-key", SecretAccessKey: secret.New("gw-secret")}, nil, time.Now)
	client, err := v.stsClient(t.Context())
	if err != nil {
		t.Fatalf("stsClient: %v", err)
	}
	opts := client.Options()
	if opts.Region != "us-east-1" {
		t.Fatalf("Region = %q, want us-east-1", opts.Region)
	}
	if opts.BaseEndpoint != nil {
		t.Fatalf("BaseEndpoint = %q, want nil", *opts.BaseEndpoint)
	}
	assertHardenedSTSTransport(t, opts.HTTPClient)

	creds, err := opts.Credentials.Retrieve(t.Context())
	if err != nil {
		t.Fatalf("Retrieve static creds: %v", err)
	}
	if creds.AccessKeyID != "gw-key" || creds.SecretAccessKey != "gw-secret" {
		t.Fatalf("unexpected static creds: %+v", creds)
	}
	if poisonedCalls.Load() != 0 {
		t.Fatalf("poisoned host endpoint/proxy was contacted %d times", poisonedCalls.Load())
	}
}

func TestSTSClientDefaultChainContainerCredentialsAndEndpointIsolation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }

	var poisonedCalls atomic.Int32
	poisoned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		poisonedCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer poisoned.Close()

	var containerCalls atomic.Int32
	containerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		containerCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer container-auth-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"AccessKeyId":     "container-key",
			"SecretAccessKey": "container-secret",
			"Token":           "container-token",
			"Expiration":      now.Add(time.Hour).Format(time.RFC3339),
		})
	}))
	defer containerSrv.Close()

	var assumeSignedByContainer atomic.Bool
	stsSrv := stsfake.NewServer(t, clock, func(_ *http.Request, call stsfake.Call) bool {
		if call.Form.Get("Action") == "AssumeRole" && call.SignedBy("container-key", "container-token") {
			assumeSignedByContainer.Store(true)
		}
		return true
	})

	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "missing-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "missing-creds"))
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", containerSrv.URL)
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "Bearer container-auth-token")
	t.Setenv("AWS_ENDPOINT_URL", poisoned.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", poisoned.URL)
	t.Setenv("HTTPS_PROXY", poisoned.URL)
	t.Setenv("HTTP_PROXY", poisoned.URL)

	v := NewVendor(Config{
		Region:         "us-east-1",
		STSEndpointURL: stsSrv.URL,
		Templates: map[string]Template{
			"read": {RoleARN: "arn:aws:iam::123456789012:role/read", SessionPolicy: "{}", SourceIPFromAgent: new(false)},
		},
	}, nil, clock)
	lease := NewLease(Target{Template: "read"}, "")
	var got Credentials
	_, err := v.Vend(t.Context(), lease, "gr_container", func(c *Credentials, _ time.Time) (time.Time, error) {
		if c != nil {
			got = *c
		}
		return now.Add(30 * time.Minute), nil
	})
	if err != nil {
		t.Fatalf("Vend via container credentials: %v", err)
	}
	if got.AccessKeyID == "" || !assumeSignedByContainer.Load() || containerCalls.Load() == 0 {
		t.Fatalf("expected vended credentials via container chain: got=%+v signed=%v calls=%d", got, assumeSignedByContainer.Load(), containerCalls.Load())
	}
	client, err := v.stsClient(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	assertHardenedSTSTransport(t, client.Options().HTTPClient)
	if poisonedCalls.Load() != 0 {
		t.Fatalf("poisoned endpoint/proxy contacted %d times", poisonedCalls.Load())
	}
}

func TestSTSClientDefaultChainContainerCredentialsIgnoresHostProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	// ECS relative URI targets http://169.254.170.2 (non-loopback link-local),
	// and a non-loopback HTTPS full URI targets a remote host; Go's default
	// http.ProxyFromEnvironment routes both through HTTP_PROXY/HTTPS_PROXY.
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{
			name: "ECS relative URI",
			env: map[string]string{
				"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/test-task",
				"AWS_CONTAINER_AUTHORIZATION_TOKEN":      "Bearer task-secret-token",
			},
		},
		{
			name: "non-loopback HTTPS full URI",
			env: map[string]string{
				"AWS_CONTAINER_CREDENTIALS_FULL_URI": "https://container.invalid/creds",
				"AWS_CONTAINER_AUTHORIZATION_TOKEN":  "Bearer task-secret-token",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxyHits.Store(0)
			dir := t.TempDir()
			t.Setenv("AWS_ACCESS_KEY_ID", "")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "")
			t.Setenv("AWS_SESSION_TOKEN", "")
			t.Setenv("AWS_PROFILE", "")
			t.Setenv("AWS_ROLE_ARN", "")
			t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
			t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
			t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "")
			t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "missing-config"))
			t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "missing-creds"))
			t.Setenv("HTTP_PROXY", proxy.URL)
			t.Setenv("HTTPS_PROXY", proxy.URL)
			t.Setenv("NO_PROXY", "")
			for k, val := range tc.env {
				t.Setenv(k, val)
			}

			v := NewVendor(Config{Region: "us-east-1"}, nil, time.Now)
			client, err := v.stsClient(t.Context())
			if err != nil {
				t.Fatalf("stsClient: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			if _, err := client.Options().Credentials.Retrieve(ctx); err == nil {
				t.Fatal("expected Retrieve to fail against unreachable container endpoint")
			}
			if hits := proxyHits.Load(); hits != 0 {
				t.Fatalf("container credentials provider contacted host proxy %d times", hits)
			}
		})
	}
}

func TestSTSClientDefaultChainContainerCredentialsDisablesRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	dir := t.TempDir()
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ROLE_ARN", "")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", redirector.URL)
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "missing-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "missing-creds"))

	v := NewVendor(Config{Region: "us-east-1"}, nil, time.Now)
	client, err := v.stsClient(t.Context())
	if err != nil {
		t.Fatalf("stsClient: %v", err)
	}
	if _, err := client.Options().Credentials.Retrieve(t.Context()); err == nil {
		t.Fatal("expected Retrieve to reject container credential redirect")
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("container credentials provider followed redirect %d times", hits)
	}
}

func TestSTSClientDefaultChainWebIdentityIgnoresAmbientSTSEndpoint(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	var poisonedCalls atomic.Int32
	poisoned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		poisonedCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer poisoned.Close()

	var webIdentityCalls atomic.Int32
	explicitSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" || r.Form.Get("WebIdentityToken") != "oidc-jwt-fixture" {
			t.Errorf("unexpected STS action/token: %v", r.Form)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		webIdentityCalls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>irsa-ak</AccessKeyId><SecretAccessKey>irsa-sk</SecretAccessKey><SessionToken>irsa-st</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
			now.Add(time.Hour).Format(time.RFC3339))
	}))
	defer explicitSTS.Close()

	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokPath, []byte("oidc-jwt-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "missing-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "missing-creds"))
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/irsa-gateway")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokPath)
	t.Setenv("AWS_ENDPOINT_URL", poisoned.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", poisoned.URL)
	t.Setenv("HTTPS_PROXY", poisoned.URL)
	t.Setenv("HTTP_PROXY", poisoned.URL)

	v := NewVendor(Config{Region: "us-east-1", STSEndpointURL: explicitSTS.URL}, nil, func() time.Time { return now })
	client, err := v.stsClient(t.Context())
	if err != nil {
		t.Fatalf("stsClient: %v", err)
	}
	creds, err := client.Options().Credentials.Retrieve(t.Context())
	if err != nil {
		t.Fatalf("Retrieve web identity creds: %v", err)
	}
	if creds.AccessKeyID != "irsa-ak" || creds.SecretAccessKey != "irsa-sk" || creds.SessionToken != "irsa-st" {
		t.Fatalf("unexpected web identity creds: %+v", creds)
	}
	if webIdentityCalls.Load() != 1 {
		t.Fatalf("webIdentityCalls = %d, want 1", webIdentityCalls.Load())
	}
	if poisonedCalls.Load() != 0 {
		t.Fatalf("poisoned endpoint/proxy contacted %d times", poisonedCalls.Load())
	}
}

func TestSTSClientDefaultChainProfileRegionAndEndpointIsolation(t *testing.T) {
	var poisonedCalls atomic.Int32
	poisoned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		poisonedCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer poisoned.Close()

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config")
	credsFile := filepath.Join(dir, "credentials")
	if err := os.WriteFile(cfgFile, []byte("[profile custom]\nregion = eu-west-1\nendpoint_url = "+poisoned.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credsFile, []byte("[custom]\naws_access_key_id = profile-key\naws_secret_access_key = profile-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfgFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credsFile)
	t.Setenv("AWS_PROFILE", "custom")
	t.Setenv("AWS_ENDPOINT_URL", poisoned.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", poisoned.URL)
	t.Setenv("HTTPS_PROXY", poisoned.URL)
	t.Setenv("HTTP_PROXY", poisoned.URL)

	// Leaving aws.region unset must honor the SDK profile region instead of forcing us-east-1.
	v := NewVendor(Config{}, nil, time.Now)
	client, err := v.stsClient(t.Context())
	if err != nil {
		t.Fatalf("stsClient: %v", err)
	}
	opts := client.Options()
	if opts.Region != "eu-west-1" {
		t.Fatalf("Region = %q, want eu-west-1 from profile", opts.Region)
	}
	if opts.BaseEndpoint != nil {
		t.Fatalf("BaseEndpoint = %q, want nil (profile and env endpoint_url must be ignored)", *opts.BaseEndpoint)
	}
	assertHardenedSTSTransport(t, opts.HTTPClient)

	creds, err := opts.Credentials.Retrieve(t.Context())
	if err != nil {
		t.Fatalf("Retrieve profile creds: %v", err)
	}
	if creds.AccessKeyID != "profile-key" || creds.SecretAccessKey != "profile-secret" {
		t.Fatalf("unexpected profile creds: %+v", creds)
	}
	if poisonedCalls.Load() != 0 {
		t.Fatalf("poisoned endpoint/proxy contacted %d times", poisonedCalls.Load())
	}

	// Explicit aws.region overrides profile region.
	v2 := NewVendor(Config{Region: "us-gov-west-1"}, nil, time.Now)
	c2, err := v2.stsClient(t.Context())
	if err != nil {
		t.Fatalf("stsClient explicit region: %v", err)
	}
	if c2.Options().Region != "us-gov-west-1" {
		t.Fatalf("explicit Region = %q, want us-gov-west-1", c2.Options().Region)
	}
	if !strings.EqualFold(c2.Options().Region, "us-gov-west-1") {
		t.Fatalf("unexpected region %q", c2.Options().Region)
	}
}

func TestSTSClientDefaultChainAssumeRoleProfileIgnoresAmbientSTSEndpoint(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	var poisonedCalls atomic.Int32
	poisoned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		poisonedCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer poisoned.Close()

	var assumeRoleCalls atomic.Int32
	explicitSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("Action") != "AssumeRole" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=src-key/") {
			t.Errorf("unexpected STS AssumeRole request: action=%q auth=%q", r.Form.Get("Action"), r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		assumeRoleCalls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>assumed-ak</AccessKeyId><SecretAccessKey>assumed-sk</SecretAccessKey><SessionToken>assumed-st</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
			now.Add(time.Hour).Format(time.RFC3339))
	}))
	defer explicitSTS.Close()

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config")
	credsFile := filepath.Join(dir, "credentials")
	cfgContent := "[profile base]\nregion = eu-central-1\nendpoint_url = " + poisoned.URL + "\n\n" +
		"[profile chained]\nregion = eu-central-1\nrole_arn = arn:aws:iam::123456789012:role/gateway-base\nsource_profile = base\nendpoint_url = " + poisoned.URL + "\n"
	if err := os.WriteFile(cfgFile, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credsFile, []byte("[base]\naws_access_key_id = src-key\naws_secret_access_key = src-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfgFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credsFile)
	t.Setenv("AWS_PROFILE", "chained")
	t.Setenv("AWS_ENDPOINT_URL", poisoned.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", poisoned.URL)
	t.Setenv("HTTPS_PROXY", poisoned.URL)
	t.Setenv("HTTP_PROXY", poisoned.URL)

	v := NewVendor(Config{STSEndpointURL: explicitSTS.URL}, nil, func() time.Time { return now })
	client, err := v.stsClient(t.Context())
	if err != nil {
		t.Fatalf("stsClient: %v", err)
	}
	if client.Options().Region != "eu-central-1" {
		t.Fatalf("Region = %q, want eu-central-1", client.Options().Region)
	}
	creds, err := client.Options().Credentials.Retrieve(t.Context())
	if err != nil {
		t.Fatalf("Retrieve chained profile creds: %v", err)
	}
	if creds.AccessKeyID != "assumed-ak" || creds.SecretAccessKey != "assumed-sk" || creds.SessionToken != "assumed-st" {
		t.Fatalf("unexpected chained profile creds: %+v", creds)
	}
	if assumeRoleCalls.Load() != 1 {
		t.Fatalf("assumeRoleCalls = %d, want 1", assumeRoleCalls.Load())
	}
	if poisonedCalls.Load() != 0 {
		t.Fatalf("poisoned endpoint/proxy contacted %d times", poisonedCalls.Load())
	}
}

func TestConfigSTSEndpointValidationAndCredentialSummaries(t *testing.T) {
	if err := (Config{STSEndpointURL: "https://sts.us-east-1.amazonaws.com"}).Validate(); err != nil {
		t.Fatalf("Validate valid HTTPS sts_endpoint_url: %v", err)
	}
	if err := (Config{STSEndpointURL: "http://127.0.0.1:8080"}).Validate(); err == nil {
		t.Fatal("Validate accepted plain HTTP sts_endpoint_url")
	}

	loadedAt := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	if got := CredentialSummaries(Config{}, loadedAt); got != nil {
		t.Fatalf("empty config CredentialSummaries = %+v, want nil", got)
	}
	staticRows := CredentialSummaries(Config{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: secret.New("secret")}, loadedAt)
	if len(staticRows) != 1 || staticRows[0].Name != "aws_access_key" || staticRows[0].Type != "aws-access-key" || !staticRows[0].LoadedAt.Equal(loadedAt) {
		t.Fatalf("static CredentialSummaries = %+v", staticRows)
	}
	chainRows := CredentialSummaries(Config{Templates: map[string]Template{"read": {}}}, loadedAt)
	if len(chainRows) != 1 || chainRows[0].Name != "aws_sts" || chainRows[0].Type != "aws-credential-chain" {
		t.Fatalf("chain CredentialSummaries = %+v", chainRows)
	}
}

func TestCredentialsSelfRedactAndMarshalWireJSON(t *testing.T) {
	const (
		secretKey    = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		sessionToken = "FwoGZXIvYXdzEBYaDExampleSessionToken"
	)
	creds := Credentials{
		AccessKeyID:     "ASIAEXAMPLE",
		SecretAccessKey: secret.New(secretKey),
		Token:           secret.New(sessionToken),
		Expiration:      time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC),
	}
	jb, err := json.Marshal(creds)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"%v":           fmt.Sprintf("%v", creds),
		"%+v":          fmt.Sprintf("%+v", creds),
		"%#v":          fmt.Sprintf("%#v", creds),
		"json.Marshal": string(jb),
	} {
		if strings.Contains(out, secretKey) || strings.Contains(out, sessionToken) {
			t.Errorf("%s leaked credentials: %s", name, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s missing [REDACTED]: %s", name, out)
		}
	}
	wire, err := creds.MarshalWireJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded Credentials
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SecretAccessKey.Reveal() != secretKey || decoded.Token.Reveal() != sessionToken {
		t.Fatalf("MarshalWireJSON round-trip mismatch")
	}
}
