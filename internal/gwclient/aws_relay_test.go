package gwclient

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
)

func TestAWSRelayEnrollmentFollowsFirstRequest(t *testing.T) {
	gw := startTestGateway(t, time.Now().UTC())
	opts := SessionOptions{Cwd: t.TempDir(), Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}
	var calls atomic.Int32
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if !strings.HasPrefix(r.URL.Path, aws.ProxyRoute) {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != aws.ProxyRoute+"s3/us-east-1/example-bucket/object" || r.ProtoMajor != 3 || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("wrong service, path or transport")
		}
		for _, name := range []string{"Authorization", "X-Amz-Security-Token", "Cookie", "X-Amz-Date", "X-Amz-Content-Sha256"} {
			if r.Header.Get(name) != "" {
				t.Errorf("local %s left the relay", name)
			}
		}
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	type invocation struct {
		client        *http.Client
		origin, local string
	}
	start := func(cli bool) invocation {
		t.Helper()
		relay := testToolRelay(t)
		parent := []string{"AWS_PROFILE=ambient", "AWS_CONFIG_FILE=/file", "AWS_ACCESS_KEY_ID=ambient", "AWS_SESSION_TOKEN=ambient", "AWS_REGION=us-east-1", "AWS_ENDPOINT_URL_S3=https://example.invalid", "HOME=/caller"}
		var env []string
		var err error
		if cli {
			env, err = relay.PrepareAWSCLI(t.Context(), opts, parent)
		} else {
			env, err = relay.PrepareRun(t.Context(), opts, "/bin/true", []string{"true"}, parent)
		}
		if err != nil {
			t.Fatal(err)
		}
		vars := map[string]string{}
		for _, pair := range env {
			k, v, _ := strings.Cut(pair, "=")
			if _, exists := vars[k]; exists {
				t.Errorf("duplicate %s", k)
			}
			vars[k] = v
		}
		if vars["AWS_ACCESS_KEY_ID"] != awsLocalID || vars["AWS_PROFILE"] != "" || vars["AWS_SESSION_TOKEN"] == "" || vars["AWS_SESSION_TOKEN"] == "ambient" ||
			vars["AWS_REGION"] != "us-east-1" || vars["AWS_ENDPOINT_URL_S3"] != "" || vars["AWS_CONFIG_FILE"] != "/dev/null" || vars["AWS_CA_BUNDLE"] != localproxy.ChildCAPath ||
			(vars["HOME"] == "/caller") == cli {
			t.Fatal("unexpected AWS environment")
		}
		return invocation{relayTestClient(t, relay), vars["AWS_ENDPOINT_URL"], vars["AWS_SESSION_TOKEN"]}
	}
	request := func(p invocation) error {
		r, err := http.NewRequestWithContext(t.Context(), "GET", p.origin+"/example-bucket/object", nil)
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+awsLocalID+"/20261208/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=fixture")
		r.Header.Set("X-Amz-Security-Token", p.local)
		r.Header.Set("Cookie", "local=fixture")
		r.Header.Set("X-Amz-Date", "20261208T100000Z")
		r.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		resp, err := p.client.Do(r)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("local response status %d", resp.StatusCode)
		}
		return nil
	}
	cli, sdk := start(true), start(false)
	if cli.origin == sdk.origin || cli.local == sdk.local || gw.requestHits.Load() != 0 {
		t.Fatal("expected independent command relays with lazy enrollment")
	}
	var wg sync.WaitGroup
	for _, p := range []invocation{cli, sdk} {
		for range 4 {
			wg.Go(func() {
				if err := request(p); err != nil {
					t.Error(err)
				}
			})
		}
	}
	wg.Wait()
	if calls.Load() != 8 || gw.enrollHits.Load() != 1 {
		t.Fatalf("service calls=%d, enrollments=%d", calls.Load(), gw.enrollHits.Load())
	}
	gw.Advance(7 * 24 * time.Hour)
	next := start(false)
	if gw.enrollHits.Load() != 1 {
		t.Fatal("starting the SDK replaced the identity before use")
	}
	if err := request(next); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 9 || gw.enrollHits.Load() != 2 {
		t.Fatalf("after certificate expiry: service calls=%d, enrollments=%d", calls.Load(), gw.enrollHits.Load())
	}
}
