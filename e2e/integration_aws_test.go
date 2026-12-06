//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

const (
	integrationAWSResource   = "arn:aws:s3:::example-bucket/report.txt"
	integrationAWSTarget     = "report@" + integrationAWSResource
	integrationAWSOther      = "other"
	integrationAWSRole       = "arn:aws:iam::123456789012:role/example-report"
	integrationAWSKey        = "fixture-vending-access-key"
	integrationAWSSecret     = "fixture-vending-secret-key"
	integrationAWSExternalID = "fixture-vending-external-id"
	integrationAWSPolicy     = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-bucket/*"},{"Effect":"Allow","Action":"sts:GetScopedCredentials","Resource":"*"}]}`
)

func configureIntegrationAWS(t *testing.T, f *integration) integrationScenario {
	t.Helper()
	calls := make(chan stsfake.Call, 16)
	fake := stsfake.NewServer(t, time.Now, func(r *http.Request, call stsfake.Call) bool {
		select {
		case calls <- call:
			return true
		case <-r.Context().Done():
			return false
		}
	})
	t.Setenv("AWS_ENDPOINT_URL_STS", fake.URL)
	f.private = append(f.private, integrationAWSKey, integrationAWSSecret, integrationAWSExternalID,
		"parent-access-key", "parent-secret-key", "parent-session-token", "base-access-key", "base-secret-key", "base-session-token")
	f.logOnly = append(f.logOnly, "scoped-access-key", "scoped-secret-key", "scoped-session-token")

	template := aws.Template{
		RoleARN: integrationAWSRole, ExternalID: integrationAWSExternalID, SessionPolicy: integrationAWSPolicy,
		MaxDurationSeconds: 1000, AllowedRegions: []string{"us-east-1"},
	}
	locked := template
	locked.SourceIPs = []string{"2606:2800:0220::/48", "93.184.216.0/24"}
	return integrationScenario{
		config: map[string]any{"aws": aws.Config{
			Region: "us-east-1", AccessKeyID: integrationAWSKey, SecretAccessKey: integrationAWSSecret,
			Templates: map[string]aws.Template{"report": locked, integrationAWSOther: template},
		}},
		browserApproval: []mcpserver.PairArg{awsPair(integrationAWSTarget), awsPair(integrationAWSOther)},
		exercise: func(t *testing.T, first, second *mcp.ClientSession) {
			t.Run("AWS credential vending", func(t *testing.T) {
				checkIntegrationAWS(t, f, first, second, calls)
			})
		},
	}
}

func awsPair(target string) mcpserver.PairArg {
	return mcpserver.PairArg{Permission: aws.Permission, Target: target}
}

func checkIntegrationAWS(t *testing.T, f *integration, first, second *mcp.ClientSession, calls <-chan stsfake.Call) {
	t.Helper()
	primary, token := requestAWS(t, f, first, integrationAWSTarget, "report")
	form := loadIntegrationForm(t, f.pocket.aliceCtx, f.uiURL+"/", `form[action="/revoke/grant"]`, primary.id, aws.Permission)
	fields, err := url.ParseQuery(form.Body)
	if err != nil || len(fields.Get("grant_id")) < 58 {
		t.Fatal("AWS grant was missing from the revoke form")
	}
	capsBefore := f.capabilities(t, primary)
	if len(capsBefore.LiveGrants) != 1 {
		t.Fatal("expected one live AWS grant")
	}
	before, err := time.Parse(time.RFC3339, capsBefore.LiveGrants[0].ExpiresAt)
	if err != nil {
		t.Fatalf("parse pre-vend grant expiry %q: %v", capsBefore.LiveGrants[0].ExpiresAt, err)
	}
	// The default AWS grant is sliding (refresh: true), so vending credentials
	// extends LiveGrants[0].ExpiresAt when wall time crosses a second boundary.
	// Verify the vended credential expiry lies within [before, after] and matches
	// the final scoped STS policy deadline verbatim.
	vendedExpiry := f.checkAWSCredentials(t, token.Destination, token.Token, http.StatusOK, 1)
	capsAfter := f.capabilities(t, primary)
	if len(capsAfter.LiveGrants) != 1 {
		t.Fatal("expected one live AWS grant after vend")
	}
	after, err := time.Parse(time.RFC3339, capsAfter.LiveGrants[0].ExpiresAt)
	if err != nil {
		t.Fatalf("parse post-vend grant expiry %q: %v", capsAfter.LiveGrants[0].ExpiresAt, err)
	}
	if vendedExpiry.Before(before) || vendedExpiry.After(after) {
		t.Fatalf("vended AWS credential expiry %s outside live grant window [%s, %s]",
			vendedExpiry.Format(time.RFC3339), before.Format(time.RFC3339), after.Format(time.RFC3339))
	}
	checkSTSChain(t, calls, fields.Get("grant_id"), vendedExpiry.Format(time.RFC3339))

	other, otherToken := requestAWS(t, f, second, integrationAWSOther, integrationAWSOther)
	f.checkAWSCredentials(t, otherToken.Destination, otherToken.Token, http.StatusOK, 2)
	for range 3 {
		nextSTSCall(t, calls)
	}
	f.checkAWSCredentials(t, token.Destination, otherToken.Token, http.StatusForbidden, 0)

	f.clickRevokeGrant(t, primary.id, aws.Permission)
	f.checkAWSCredentials(t, token.Destination, token.Token, http.StatusForbidden, 0)
	f.checkAWSCredentials(t, otherToken.Destination, otherToken.Token, http.StatusOK, 2)
	if len(calls) != 0 {
		t.Error("denied or cached credential fetch unexpectedly contacted STS")
	}
	f.release(t, primary)
	f.release(t, other)
}

func requestAWS(t *testing.T, f *integration, client *mcp.ClientSession, target, template string) (*integrationSession, mcpserver.IssuedTokenOutput) {
	t.Helper()
	req := integrationTool[mcpserver.RequestAccessOutput](t, f, client, "request_access", mcpserver.RequestAccessArgs{
		Pairs: []mcpserver.PairArg{awsPair(target)},
	})
	if req.Status != "pending" || req.RequestID == "" || req.SessionKey == "" || len(req.Tokens) != 0 {
		t.Fatal("AWS credentials require browser approval")
	}
	f.approve(t, req)
	out := integrationTool[mcpserver.AccessStatusOutput](t, f, client, "access_status", mcpserver.AccessStatusArgs{
		SessionKey: req.SessionKey, Request: req.RequestID,
	})
	if out.Status != "approved" || len(out.Tokens) != 1 || out.Tokens[0].AWSTarget != target ||
		out.Tokens[0].Destination != aws.Endpoint+template || !strings.HasPrefix(out.Tokens[0].Token, "gwt_") {
		t.Fatal("approval did not return a token for the expected AWS target")
	}
	session := &integrationSession{client: client, key: req.SessionKey, id: strings.TrimSuffix(strings.TrimPrefix(req.BranchPrefix, "agent/"), "/")}
	return session, out.Tokens[0]
}

func (f *integration) checkAWSCredentials(t *testing.T, path, token string, wantStatus, wantVend int) time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 12*time.Second)
	defer cancel()
	client := f.pki.httpClient(t, "gateway.internal")
	var status int
	provider := endpointcreds.New("https://"+f.agentAddr+path, func(o *endpointcreds.Options) {
		o.AuthorizationToken = token
		o.HTTPClient = awsHTTPClientFunc(func(req *http.Request) (*http.Response, error) {
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			status = resp.StatusCode
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			headers := fmt.Sprint(resp.Header, resp.Trailer)
			f.record(headers + "\n" + string(body))
			f.checkLeaks(t, "AWS credential response headers", headers, f.logOnly)
			if wantStatus != http.StatusOK {
				f.checkLeaks(t, "denied AWS credential response", string(body), f.logOnly)
			}
			if err != nil {
				return nil, err
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return resp, nil
		})
	})
	// A fresh provider goes through the gateway even if previous credentials
	// are still usable by a caller that cached them.
	creds, err := provider.Retrieve(ctx)
	if status != wantStatus {
		t.Fatalf("AWS credential endpoint returned HTTP %d, want %d", status, wantStatus)
	}
	if wantStatus == http.StatusOK {
		want := stsfake.VendCredentials(wantVend, "scoped")
		if err != nil || creds.AccessKeyID != want.AccessKeyID || creds.SecretAccessKey != want.SecretAccessKey ||
			creds.SessionToken != want.SessionToken || !creds.CanExpire || !creds.Expires.After(time.Now()) {
			t.Fatal("AWS SDK did not receive expiring scoped STS credentials")
		}
		return creds.Expires.UTC()
	} else if err == nil || creds.HasKeys() {
		t.Fatal("AWS SDK returned credentials for a denied request")
	}
	return time.Time{}
}

type awsHTTPClientFunc func(*http.Request) (*http.Response, error)

func (f awsHTTPClientFunc) Do(req *http.Request) (*http.Response, error) { return f(req) }

func nextSTSCall(t *testing.T, calls <-chan stsfake.Call) stsfake.Call {
	t.Helper()
	select {
	case call := <-calls:
		return call
	default:
		t.Fatal("expected an STS request")
		return stsfake.Call{}
	}
}

func checkSTSChain(t *testing.T, calls <-chan stsfake.Call, grantID, expiresAt string) {
	t.Helper()
	parent, base, scoped := nextSTSCall(t, calls), nextSTSCall(t, calls), nextSTSCall(t, calls)
	for key, value := range map[string]string{
		"Action": "AssumeRole", "RoleArn": integrationAWSRole, "ExternalId": integrationAWSExternalID,
		"SourceIdentity": "gateway-" + grantID, "RoleSessionName": "grant-" + grantID[:58],
		"DurationSeconds": "900", "Policy": integrationAWSPolicy,
	} {
		if parent.Form.Get(key) != value {
			t.Errorf("unexpected AssumeRole %s", key)
		}
	}
	firstParent, firstBase := stsfake.VendCredentials(1, "parent"), stsfake.VendCredentials(1, "base")
	if !parent.SignedBy(integrationAWSKey, "") ||
		base.Form.Get("Action") != "GetScopedCredentials" || base.Form.Has("DurationSeconds") ||
		base.Form.Get("Policy") != integrationAWSPolicy ||
		!base.SignedBy(firstParent.AccessKeyID, firstParent.SessionToken) ||
		scoped.Form.Get("Action") != "GetScopedCredentials" ||
		!scoped.SignedBy(firstBase.AccessKeyID, firstBase.SessionToken) {
		t.Error("unexpected STS scope-down chain")
	}
	duration, err := strconv.Atoi(scoped.Form.Get("DurationSeconds"))
	// AssumeRole returns 900 seconds here. The scoped call leaves a five-second
	// margin and also loses any time spent between the two upstream calls.
	if err != nil || duration < 880 || duration > 895 {
		t.Errorf("unexpected final STS duration: %d seconds", duration)
	}
	for _, want := range []string{
		`{"Effect":"Deny","Action":"sts:*","Resource":"*"}`,
		`"NotResource":"` + integrationAWSResource + `"`,
		`"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}`,
		`"Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["93.184.216.0/24","2606:2800:220::/48"]}}`,
		`"Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"Null":{"aws:SourceIp":"true"}}`,
		`"DateGreaterThanEquals":{"aws:CurrentTime":["` + expiresAt + `"]}`,
	} {
		if !strings.Contains(scoped.Form.Get("Policy"), want) {
			t.Error("final STS policy missing restriction", want)
		}
	}
}
