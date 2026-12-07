package gwclient

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHCloudCacheRefreshMargin(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ ttl, margin time.Duration }{
		{2 * time.Hour, 10 * time.Minute}, {time.Minute, 6 * time.Second},
	} {
		b := cachedBearer{
			ID: strings.Repeat("a", 64), ExpiresAt: now.Add(tc.ttl),
			IssuedAt: now, Grants: "original grants",
		}
		refresh := b.ExpiresAt.Add(-tc.margin)
		if !b.reusable(refresh.Add(-time.Nanosecond), "original grants") || b.reusable(refresh, "original grants") ||
			b.reusable(now, "changed grants") || b.reusable(now.Add(-time.Second), "original grants") {
			t.Fatalf("incorrect refresh boundary for TTL %s", tc.ttl)
		}
	}
}

func TestHCloudConfigPublicationCancelsWhileLocked(t *testing.T) {
	w := createValidTestWorkspace(t, filepath.Join(t.TempDir(), ".gw"))
	defer w.Close()
	lock, err := w.LockExclusiveContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := w.putGeneratedConfig(ctx, strings.Repeat("a", 32), "hcloud-ca", []byte("fixture"), ConfigLimits{})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("publication did not return context deadline: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled publication did not return while the workspace was locked")
	}
}

func TestHCloudLocalCommand(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{nil, true},
		{[]string{}, true},
		{[]string{"-h"}, true},
		{[]string{"--help"}, true},
		{[]string{"version"}, true},
		{[]string{"help"}, true},
		{[]string{"help", "server"}, true},
		{[]string{"completion", "bash"}, true},
		{[]string{"context", "list"}, true},
		{[]string{"config", "list"}, true},
		{[]string{"--quiet", "version"}, false},
		{[]string{"--version"}, false},
		{[]string{"-h", "server"}, false},
		{[]string{"--help", "server"}, false},
		{[]string{"--help=true"}, false},
		{[]string{"server", "list"}, false},
		{[]string{"server", "list", "--help"}, false},
		{[]string{"server", "ssh", "--help"}, false},
		{[]string{"server", "ssh", "--help", "--help=false", "10"}, false},
		{[]string{"server", "ssh", "10", "-h"}, false},
		{[]string{"server", "create", "--name", "-h", "--image", "debian-12", "--type", "cx23"}, false},
	} {
		if got := HCloudLocalCommand(tc.args); got != tc.want {
			t.Fatalf("HCloudLocalCommand(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
}
