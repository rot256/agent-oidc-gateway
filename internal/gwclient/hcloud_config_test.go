package gwclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHCloudServiceCAIsAdditive(t *testing.T) {
	dir := t.TempDir()
	service := writeTestServerCertPEM(t, dir, "gateway.pem", true)
	custom := writeTestServerCertPEM(t, dir, "custom.pem", true)
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	want := append(read(custom), read(service)...)
	if err := os.WriteFile(service, append(read(service), []byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{EnvServiceCAFile: service, "SSL_CERT_FILE": custom}
	bundle, err := hcloudCABundle(makeMapGetenv(settings))
	if err != nil || !bytes.Equal(bundle, want) {
		t.Fatal("expected caller roots and only public gateway certificate material")
	}
	refreshed := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(refreshed, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	settings["SSL_CERT_FILE"] = refreshed
	if bundle, err := hcloudCABundle(makeMapGetenv(settings)); err != nil || !bytes.Equal(bundle, want) {
		t.Fatal("refreshing from a generated bundle changed its contents")
	}
	settings["SSL_CERT_FILE"] = "/dev/null"
	if bundle, err := hcloudCABundle(makeMapGetenv(settings)); err != nil || !bytes.Equal(bundle, want[len(read(custom)):]) {
		t.Fatal("/dev/null should provide an empty caller root file")
	}
	settings[EnvServiceCAFile] = "system"
	if bundle, err := hcloudCABundle(makeMapGetenv(settings)); err != nil || bundle != nil {
		t.Fatal("system mode should use the client's trust settings directly")
	}
	settings[EnvServiceCAFile] = filepath.Join(dir, "missing.pem")
	if _, err := hcloudCABundle(makeMapGetenv(settings)); err == nil {
		t.Fatal("accepted a missing gateway service CA")
	}
}

func TestHCloudCacheRefreshMargin(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ ttl, margin time.Duration }{
		{2 * time.Hour, 10 * time.Minute}, {time.Minute, 6 * time.Second},
	} {
		b := cachedHCloudBearer{
			hcloudBearer: hcloudBearer{ID: strings.Repeat("a", 64), Token: "gwh_" + strings.Repeat("a", 60), ExpiresAt: now.Add(tc.ttl)},
			IssuedAt:     now, Grants: "original grants",
		}
		refresh := b.ExpiresAt.Add(-tc.margin)
		if !b.reusable(refresh.Add(-time.Nanosecond), "original grants") || b.reusable(refresh, "original grants") ||
			b.reusable(now, "changed grants") || b.reusable(now.Add(-time.Second), "original grants") {
			t.Fatalf("incorrect refresh boundary for TTL %s", tc.ttl)
		}
	}
}

func TestHCloudExportRefusesShellTracing(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	const marker = "HETZNER_EXPORT_TOKEN_SENTINEL"
	wiring := HCloudWiring{token: marker, cloudEndpoint: "cloud-url", storageEndpoint: "storage-url"}
	path := filepath.Join(t.TempDir(), "hcloud.env")
	if err := os.WriteFile(path, wiring.shellScript(), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"-x", "-v", "-xv"} {
		cmd := exec.CommandContext(t.Context(), bash, mode, "-c", `. "$1"`, "shell", path)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if bytes.Contains(out, []byte(marker)) || !errors.As(err, &exit) || exit.ExitCode() != 1 ||
			!bytes.Contains(out, []byte("Disable shell tracing")) {
			t.Fatalf("sourcing under %s did not safely refuse", mode)
		}
	}
	cmd := exec.CommandContext(t.Context(), bash, "--noprofile", "--norc", "-c",
		`export HCLOUD_HTTP_TIMEOUT=invalid HETZNER_FUTURE_TOKEN=inherited
. "$1" && [ -z "${HCLOUD_HTTP_TIMEOUT+x}${HETZNER_FUTURE_TOKEN+x}" ] && printf '%s' "$HCLOUD_TOKEN"`, "shell", path)
	if out, err := cmd.Output(); err != nil || string(out) != marker {
		t.Fatal("untraced export did not replace inherited settings")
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
