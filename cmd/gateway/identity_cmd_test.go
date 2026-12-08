package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
)

func TestIdentityCLI_InitCA(t *testing.T) {
	// Bare init-ca MUST refuse to dump private key to stdout by default.
	var out, errBuf bytes.Buffer
	if code := runIdentitySubcommand("init-ca", nil, &out, &errBuf); code == 0 {
		t.Fatal("bare init-ca succeeded without --cert-out/--key-out or --stdout-sops")
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("bare init-ca emitted private key")
	}

	// Explicit --stdout-sops works on non-TTY buffer.
	out.Reset()
	errBuf.Reset()
	code := runIdentitySubcommand("init-ca", []string{"--cn", "prod client CA", "--stdout-sops"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init-ca --stdout-sops failed (%d): %s", code, errBuf.String())
	}
	text := out.String()
	if !strings.Contains(text, "# issuer_spki: sha256:") ||
		!strings.Contains(text, "# gateway-bootstrap\nca_cert: |") ||
		!strings.Contains(text, "ca_key: |") {
		t.Fatalf("unexpected init-ca --stdout-sops stdout:\n%s", text)
	}

	// Default 0600 file output mode writes valid ML-DSA-65 client CA and prints public metadata only.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	out.Reset()
	errBuf.Reset()
	code = runIdentitySubcommand("init-ca", []string{"--cert-out", certPath, "--key-out", keyPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init-ca file mode failed (%d): %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatalf("file mode leaked private key to stdout: %s", out.String())
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.ParseAndValidateCA(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("generated CA failed validation: %v", err)
	}
	if !strings.Contains(out.String(), "issuer_spki: "+ca.SPKIDigest) {
		t.Fatalf("stdout missing issuer_spki %s: %s", ca.SPKIDigest, out.String())
	}

	// Refuses to overwrite existing files.
	out.Reset()
	errBuf.Reset()
	if code := runIdentitySubcommand("init-ca", []string{"--cert-out", certPath, "--key-out", keyPath}, &out, &errBuf); code == 0 {
		t.Fatal("init-ca overwrote existing CA files")
	}
}

func TestIdentityCLI_InitAndVerifyNamespace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ns")
	var out, errBuf bytes.Buffer

	code := runIdentitySubcommand("init-namespace", []string{"--dir", dir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init-namespace failed (%d): %s", code, errBuf.String())
	}
	rep, err := namestore.Verify(dir)
	if err != nil {
		t.Fatalf("Verify after init-namespace: %v", err)
	}
	if !strings.Contains(out.String(), "namespace_id: "+rep.NamespaceID) {
		t.Fatalf("init-namespace output missing namespace_id: %s", out.String())
	}

	s, err := namestore.Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 6, 1, 12, 0, 0, 123456789, time.UTC)
	nonce, _ := agentpki.RandomNonce()
	if _, err := s.Reserve(namestore.ReserveParams{
		Client:     "client-a",
		Slug:       "ws",
		LeafSPKI:   "sha256:" + strings.Repeat("a", 64),
		IssuerSPKI: "sha256:" + strings.Repeat("b", 64),
		Nonce:      nonce,
	}, func() time.Time { return ts }); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitConfigState(map[string]namestore.ClientCutoffSpec{
		"client-a": {HasCutoff: true, CutoffUnixNano: ts.UnixNano()},
	}); err != nil {
		t.Fatal(err)
	}

	// verify-namespace must fail while writer holds the flock.
	out.Reset()
	errBuf.Reset()
	if code := runIdentitySubcommand("verify-namespace", []string{"--dir", dir}, &out, &errBuf); code == 0 {
		t.Fatal("verify-namespace succeeded while writer was active")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	finalRep, err := namestore.Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runIdentitySubcommand("verify-namespace", []string{
		"--dir", dir,
		"--client", "client-a",
		"--expect-namespace-id", finalRep.NamespaceID,
		"--expect-revision", "2",
		"--expect-sha256", finalRep.SHA256,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("verify-namespace failed (%d): %s", code, errBuf.String())
	}
	got := out.String()
	for _, want := range []string{
		"namespace_id: " + finalRep.NamespaceID,
		"revision: 2",
		"sha256: " + finalRep.SHA256,
		"fenced: false",
		"slugs: 1",
		"enrollments: 1",
		"compacted_enrollments: 0",
		"snapshot_bytes: ",
		"client_introduced_slugs.client-a: 1",
		"client: client-a",
		"introduced_slugs: 1",
		"watermark: 2026-06-01T12:00:00.123456789Z",
		"cutoff: 2026-06-01T12:00:00.123456789Z",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("verify-namespace output missing %q:\n%s", want, got)
		}
	}

	// Partial checkpoint check (--expect-namespace-id alone) MUST fail.
	out.Reset()
	errBuf.Reset()
	if code := runIdentitySubcommand("verify-namespace", []string{
		"--dir", dir,
		"--expect-namespace-id", finalRep.NamespaceID,
	}, &out, &errBuf); code == 0 {
		t.Fatal("verify-namespace accepted partial checkpoint")
	}

	// Stale revision mismatch MUST fail.
	out.Reset()
	errBuf.Reset()
	if code := runIdentitySubcommand("verify-namespace", []string{
		"--dir", dir,
		"--expect-namespace-id", finalRep.NamespaceID,
		"--expect-revision", "1",
		"--expect-sha256", finalRep.SHA256,
	}, &out, &errBuf); code == 0 {
		t.Fatal("verify-namespace accepted mismatched revision")
	}
}

func TestVerifyNamespaceBase01ab1deFixtures(t *testing.T) {
	fixtures := []struct {
		name           string
		snapPath       string
		checkpointPath string
		client         string
	}{
		{
			name:           "rev0_init",
			snapPath:       "../../internal/namestore/testdata/base-01ab1de/init-snapshot.json",
			checkpointPath: "../../internal/namestore/testdata/base-01ab1de/init-checkpoint.txt",
		},
		{
			name:           "rev2_active",
			snapPath:       "../../internal/namestore/testdata/base-01ab1de/active-snapshot.json",
			checkpointPath: "../../internal/namestore/testdata/base-01ab1de/active-checkpoint.txt",
			client:         "client-a",
		},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			rawCP, err := os.ReadFile(fx.checkpointPath)
			if err != nil {
				t.Fatalf("read checkpoint: %v", err)
			}
			var nsID, rev, sha string
			for line := range strings.SplitSeq(string(rawCP), "\n") {
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				switch strings.TrimSpace(k) {
				case "namespace_id":
					nsID = strings.TrimSpace(v)
				case "revision":
					rev = strings.TrimSpace(v)
				case "sha256":
					sha = strings.TrimSpace(v)
				}
			}
			rawSnap, err := os.ReadFile(fx.snapPath)
			if err != nil {
				t.Fatalf("read snapshot: %v", err)
			}
			dir := filepath.Join(t.TempDir(), "ns")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, namestore.LockFilename), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, namestore.SnapshotFilename), rawSnap, 0o600); err != nil {
				t.Fatal(err)
			}

			args := []string{
				"--dir", dir,
				"--expect-namespace-id", nsID,
				"--expect-revision", rev,
				"--expect-sha256", sha,
			}
			if fx.client != "" {
				args = append(args, "--client", fx.client)
			}
			var out, errBuf bytes.Buffer
			if code := runIdentitySubcommand("verify-namespace", args, &out, &errBuf); code != 0 {
				t.Fatalf("verify-namespace on base 01ab1de fixture failed (%d): %s", code, errBuf.String())
			}
			if !strings.Contains(out.String(), "sha256: "+sha) {
				t.Fatalf("verify-namespace output missing sha256 %s:\n%s", sha, out.String())
			}
			if fx.client != "" && !strings.Contains(out.String(), "client_introduced_slugs."+fx.client+": 1") {
				t.Fatalf("verify-namespace output missing per-client introduced_slugs:\n%s", out.String())
			}
		})
	}
}
