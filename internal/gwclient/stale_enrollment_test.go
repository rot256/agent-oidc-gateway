package gwclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

// TestRotatedClientCAReportsRejectedEnrollment: after the gateway's client
// CA is rotated over real TLS, under the same subject name (the default) or
// a new one, a request with the old enrollment is refused by the gateway,
// and gw says the enrollment is no longer accepted and to run gw init: not
// "could not reach gateway", and not the bootstrap-token message of a 401
// the gateway sends when no client certificate arrives. gw init then
// replaces it.
func TestRotatedClientCAReportsRejectedEnrollment(t *testing.T) {
	for _, caName := range []string{"test-gw client CA", "rotated client CA"} {
		t.Run(caName, func(t *testing.T) {
			gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
			workDir := t.TempDir()
			gwDir := filepath.Join(workDir, ".gw")
			first, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "rot", Getenv: gw.env(gwDir), Now: gw.Now})
			if err != nil {
				t.Fatal(err)
			}
			freshCA, err := agentpki.GenerateCA(caName, gw.Now(), 365*24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			gw.reload(freshCA, nil, 7*24*time.Hour, 30*24*time.Hour)

			sess, err := OpenGatewaySession(context.Background(), SessionOptions{
				Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = sess.GetCapabilities(context.Background())
			sess.Close()
			const want = `the gateway no longer accepts this workspace's enrollment (tls: unknown certificate authority); run "gw init" to enroll again`
			if !errors.Is(err, ErrEnrollmentRejected) || !IsAuthenticationError(err) || FormatClientError(err) != want {
				t.Fatalf("capabilities with a rotated client CA: %v, shown as %q", err, FormatClientError(err))
			}

			gw.Advance(time.Hour)
			second, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "rot", Getenv: gw.env(gwDir), Now: gw.Now})
			if err != nil || !second.Replaced || second.Generation == first.Generation {
				t.Fatalf("gw init after the rotation: %+v, %v", second, err)
			}
		})
	}
}

// TestUnreadableEnrollmentIsReportedAndReplaced: an enrollment record gw
// cannot decode (gw v0.2 kept enrollment_expires_at in it) is reported as
// such with the fix, not as "gateway operation failed", and gw init
// replaces it.
func TestUnreadableEnrollmentIsReportedAndReplaced(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	first, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "old", Getenv: gw.env(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(gwDir, gensDirName, first.Generation, recordFilename)
	raw, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, bytes.Replace(raw, []byte("{"), []byte(`{"enrollment_expires_at":"2027-01-01T00:00:00Z",`), 1), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = OpenGatewaySession(context.Background(), SessionOptions{
		Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now,
	})
	var unreadable *UnreadableEnrollmentError
	const want = `this workspace's enrollment cannot be read (written by another gw version, or damaged); run "gw init" to enroll again`
	if !errors.As(err, &unreadable) || FormatClientError(err) != want {
		t.Fatalf("session over an unreadable enrollment: %v, shown as %q", err, FormatClientError(err))
	}

	gw.Advance(time.Hour)
	second, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "old", Getenv: gw.env(gwDir), Now: gw.Now})
	if err != nil || !second.Replaced || second.Generation == first.Generation {
		t.Fatalf("gw init over an unreadable enrollment: %+v, %v", second, err)
	}
	if _, err := os.Stat(filepath.Join(gwDir, gensDirName, first.Generation)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unreadable generation left behind: %v", err)
	}
}

// TestUnexpectedFailuresStaySpecific: local state failures other than an
// unreadable enrollment are not reported as gateway failures.
func TestUnexpectedFailuresStaySpecific(t *testing.T) {
	err := &UnreadableEnrollmentError{Err: errors.New("generation leaf SPKI digest mismatch")}
	if got := FormatClientError(err); strings.Contains(got, "gateway operation failed") {
		t.Fatalf("FormatClientError = %q", got)
	}
}

// A gateway that rejects the enrollment while gw wait polls (its client CA
// rotated) is not an outage: gw wait says to run gw init at once instead
// of retrying for its outage budget.
func TestWaitReportsRejectedEnrollmentAtOnce(t *testing.T) {
	for _, caName := range []string{"test-gw client CA", "rotated client CA"} {
		t.Run(caName, func(t *testing.T) {
			gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
			workDir := t.TempDir()
			gwDir := filepath.Join(workDir, ".gw")
			if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "rot", Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
				t.Fatal(err)
			}
			freshCA, err := agentpki.GenerateCA(caName, gw.Now(), 365*24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			gw.reload(freshCA, nil, 7*24*time.Hour, 30*24*time.Hour)

			sess, err := OpenGatewaySession(context.Background(), SessionOptions{
				Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			policy := defaultWaitBackoffPolicy()
			policy.maxOutageBudget = 5 * time.Second
			policy.outageInitBackoff = 10 * time.Millisecond
			policy.outageMaxBackoff = 50 * time.Millisecond
			start := time.Now()
			_, err = sess.waitStatusWithPolicy(t.Context(), RoutePendingRequests, "aaaaaaaa", strings.Repeat("a", 64), MaxWaitPollSeconds, policy)
			elapsed := time.Since(start)
			const want = `the gateway no longer accepts this workspace's enrollment (tls: unknown certificate authority); run "gw init" to enroll again`
			if !errors.Is(err, ErrEnrollmentRejected) || FormatClientError(err) != want || elapsed > time.Second {
				t.Fatalf("wait = %v (shown as %q) after %v, want the rejected enrollment at once, not after the %v outage budget",
					err, FormatClientError(err), elapsed, policy.maxOutageBudget)
			}
		})
	}
}
