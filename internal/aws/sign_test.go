package aws

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

func leaseSigner(t *testing.T, now func() time.Time, handle func(*http.Request, stsfake.Call) bool) *Signer {
	t.Helper()
	srv := stsfake.NewServer(t, now, handle)
	return NewSigner(Config{
		RoleARN: "arn:aws:iam::123456789012:role/reader", Region: "us-east-1",
		STSEndpointURL: srv.URL, AccessKeyID: "fixture-issuer", SecretAccessKey: secret.New("fixture-issuer-key"),
	}, now)
}

func TestSigningLeaseReusesOneRolePerGrant(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	var elapsed atomic.Int64
	now := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	var calls atomic.Int32
	signer := leaseSigner(t, now, func(_ *http.Request, c stsfake.Call) bool {
		calls.Add(1)
		if c.Form.Get("DurationSeconds") != "900" || c.Form.Get("RoleSessionName") != "grant-gr_read" || c.Form.Get("SourceIdentity") != "gateway-gr_read" {
			t.Error("wrong role session parameters")
		}
		return true
	})
	parse := func(method, path string) *Call {
		t.Helper()
		c, err := (Config{}).ParseCall(nativeRequest(method, "s3/us-east-1/example-bucket/"+path, ""))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	read := parse("GET", "one")
	lease := NewSigningLease("gr_read", read.Permission, read.Target)
	deadline := start.Add(time.Hour)
	for _, other := range []*Call{parse("DELETE", "one"), parse("GET", "two")} {
		if err := lease.Sign(t.Context(), signer, other, deadline); err == nil {
			t.Fatal("unrelated operation used the read grant")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("mismatched requests reached STS")
	}
	// All readers renew together, once at first use and once at expiry.
	for i, d := range []time.Duration{0, 14 * time.Minute, 15 * time.Minute} {
		elapsed.Store(int64(d))
		expected := []int{1, 1, 2}[i]
		key := stsfake.RoleCredentials(expected)
		var wg sync.WaitGroup
		for range 12 {
			c := parse("GET", "one")
			wg.Go(func() {
				if err := lease.Sign(t.Context(), signer, c, deadline); err != nil {
					t.Errorf("sign at %v: %v", d, err)
					return
				}
				signed := stsfake.Call{Authorization: c.request.Header.Get("Authorization"), SecurityToken: c.request.Header.Get("X-Amz-Security-Token")}
				if !signed.SignedBy(key.AccessKeyID, key.SessionToken) {
					t.Errorf("wrong session after %v", d)
				}
			})
		}
		wg.Wait()
		if got := calls.Load(); int(got) != expected {
			t.Fatalf("after %v: %d role requests, want %d", d, got, expected)
		}
	}
}

func TestSigningLeaseFollowsEarlierDeadline(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	var elapsed atomic.Int64
	now := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	cutoffs := make(chan string, 3)
	signer := leaseSigner(t, now, func(_ *http.Request, call stsfake.Call) bool {
		var p policy
		if err := json.Unmarshal([]byte(call.Form.Get("Policy")), &p); err != nil {
			t.Error(err)
			return false
		}
		cutoff := ""
		for _, stmt := range p.Statement {
			if v := stmt.Condition["DateGreaterThanEquals"]["aws:CurrentTime"]; stmt.Effect == "Deny" && v != "" {
				cutoff = v
			}
		}
		cutoffs <- cutoff
		return true
	})
	c, err := (Config{}).ParseCall(nativeRequest("POST", "sts/us-east-1/", "Action=GetCallerIdentity&Version=2011-06-15"))
	if err != nil {
		t.Fatal(err)
	}
	lease := NewSigningLease("gr_read", c.Permission, c.Target)
	for _, seconds := range []int{1200, 45} {
		deadline := start.Add(time.Duration(seconds) * time.Second)
		if err := lease.Sign(t.Context(), signer, c, deadline); err != nil {
			t.Fatal(err)
		}
		want := start.Add(time.Duration(min(seconds, 900)) * time.Second).Format(time.RFC3339)
		select {
		case got := <-cutoffs:
			if got != want {
				t.Fatalf("policy cutoff %s, want %s", got, want)
			}
		default:
			t.Fatal("earlier deadline did not replace the role session")
		}
	}
	elapsed.Store(int64(45 * time.Second))
	if err := lease.Sign(t.Context(), signer, c, now()); err == nil || len(cutoffs) != 0 {
		t.Fatal("expired grant tried to renew or sign")
	}
}

func TestSigningLeaseCancellation(t *testing.T) {
	started := make(chan struct{})
	signer := leaseSigner(t, time.Now, func(r *http.Request, _ stsfake.Call) bool {
		close(started)
		<-r.Context().Done()
		return false
	})
	get := func() *Call {
		t.Helper()
		c, err := (Config{}).ParseCall(nativeRequest("GET", "s3/us-east-1/example-bucket/one", ""))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first, second := get(), get()
	lease := NewSigningLease("gr_read", first.Permission, first.Target)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline := time.Now().Add(time.Hour)
	result := make(chan error, 1)
	go func() { result <- lease.Sign(ctx, signer, first, deadline) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("role request never started")
	}
	waiting, stop := context.WithCancel(ctx)
	stop()
	if err := lease.Sign(waiting, signer, second, deadline); err == nil || ctx.Err() != nil {
		t.Fatal("cancelled waiter did not leave the queue promptly")
	}
	cancel()
	if err := <-result; err == nil || first.request.Header.Get("Authorization") != "" || second.request.Header.Get("Authorization") != "" {
		t.Fatal("cancelled request was signed")
	}
}
