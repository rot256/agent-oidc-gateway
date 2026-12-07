package gwclient

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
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
	bundle, err := serviceCABundle(makeMapGetenv(settings))
	if err != nil || !bytes.Equal(bundle, want) {
		t.Fatal("expected caller roots and only public gateway certificate material")
	}
	refreshed := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(refreshed, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	settings["SSL_CERT_FILE"] = refreshed
	if bundle, err := serviceCABundle(makeMapGetenv(settings)); err != nil || !bytes.Equal(bundle, want) {
		t.Fatal("refreshing from a generated bundle changed its contents")
	}
	settings["SSL_CERT_FILE"] = "/dev/null"
	if bundle, err := serviceCABundle(makeMapGetenv(settings)); err != nil || !bytes.Equal(bundle, want[len(read(custom)):]) {
		t.Fatal("/dev/null should provide an empty caller root file")
	}
	settings[EnvServiceCAFile] = "system"
	if bundle, err := serviceCABundle(makeMapGetenv(settings)); err != nil || bundle != nil {
		t.Fatal("system mode should use the client's trust settings directly")
	}
	settings[EnvServiceCAFile] = filepath.Join(dir, "missing.pem")
	if _, err := serviceCABundle(makeMapGetenv(settings)); err == nil {
		t.Fatal("accepted a missing gateway service CA")
	}
}
