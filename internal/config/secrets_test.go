package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testSelfSignedCAPEM(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-upstream-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func configWithSecretsYAML(t *testing.T, secretsBlock string) []byte {
	t.Helper()
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	start := strings.Index(base, "secrets:\n")
	end := strings.Index(base, "limits:\n")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("sampleConfigYAML layout changed")
	}
	return []byte(base[:start] + secretsBlock + base[end:])
}

func indentPEM(pemStr, prefix string) string {
	lines := strings.Split(strings.TrimRight(pemStr, "\n"), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestParseStrict_SecretsPerDestinationCAAndQueryInject(t *testing.T) {
	caPEM := testSelfSignedCAPEM(t)
	secretsYAML := `secrets:
  example-api:
    value: sk-example-value
    destinations:
      - https://API.Example.com:443
      - origin: https://internal.example.internal:8443
        ca: |
` + indentPEM(caPEM, "          ") + `    inject:
      header: Authorization
      format: "Bearer {}"
  query-api:
    value: qk-example-value
    destinations: [https://search.example.com]
    upgrade: true
    inject:
      query: api_key
`
	cfg, err := ParseStrict(configWithSecretsYAML(t, secretsYAML))
	if err != nil {
		t.Fatalf("ParseStrict failed: %v", err)
	}

	sec := cfg.Secrets["example-api"]
	if len(sec.Destinations) != 2 || sec.Destinations[0] != "https://api.example.com" || sec.Destinations[1] != "https://internal.example.internal:8443" {
		t.Fatalf("unexpected canonical destinations: %v", sec.Destinations)
	}
	if sec.Upgrade {
		t.Fatalf("example-api upgrade should default to false")
	}
	if got := sec.CAForDestination("https://api.example.com"); got != "" {
		t.Fatalf("public destination should not have CA, got %q", got)
	}
	if got := sec.CAForDestination("https://internal.example.internal:8443"); strings.TrimSpace(got) != strings.TrimSpace(caPEM) {
		t.Fatalf("private destination CA mismatch")
	}

	qsec := cfg.Secrets["query-api"]
	if qsec.Inject.Query != "api_key" || qsec.Inject.Format != "{}" {
		t.Fatalf("query inject = %+v, want query=api_key format={}", qsec.Inject)
	}
	if !qsec.Upgrade {
		t.Fatalf("query-api upgrade = false, want true")
	}
}

func TestParseStrict_SecretsValidationErrors(t *testing.T) {
	caPEM := testSelfSignedCAPEM(t)
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "invalid secret name",
			yaml: `secrets:
  BadName:
    value: val
    destinations: [https://api.example.com]
    inject: { header: Authorization, format: "Bearer {}" }
`,
			wantErr: "invalid secret name",
		},
		{
			name: "duplicate canonical destinations",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com, https://API.EXAMPLE.COM:443]
    inject: { header: Authorization, format: "Bearer {}" }
`,
			wantErr: "duplicate origin",
		},
		{
			name: "http destination rejected",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [http://api.example.com]
    inject: { header: Authorization, format: "Bearer {}" }
`,
			wantErr: "https://host[:port]",
		},
		{
			name: "unknown field in destination object",
			yaml: `secrets:
  example-api:
    value: val
    destinations:
      - origin: https://api.example.com
        unknown_key: true
    inject: { header: Authorization, format: "Bearer {}" }
`,
			wantErr: "unknown_key",
		},
		{
			name: "invalid CA PEM",
			yaml: `secrets:
  example-api:
    value: val
    destinations:
      - origin: https://127.0.0.1:8443
        ca: "not a pem certificate"
    inject: { header: x-api-key, format: "{}" }
`,
			wantErr: "invalid PEM",
		},
		{
			name: "CA for unlisted destination",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    destination_cas:
      https://other.example.internal:8443: |
` + indentPEM(caPEM, "        ") + `    inject: { header: x-api-key, format: "{}" }
`,
			wantErr: "unlisted destination",
		},
		{
			name: "both header and query inject",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { header: Authorization, query: key, format: "{}" }
`,
			wantErr: "exactly one of header or query",
		},
		{
			name: "forbidden inject header",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { header: Host, format: "{}" }
`,
			wantErr: "cannot be used for secret injection",
		},
		{
			name: "invalid inject header name",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { header: "Bad Header", format: "{}" }
`,
			wantErr: "invalid HTTP header name",
		},
		{
			name: "invalid query param name",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { query: "key=bad" }
`,
			wantErr: "invalid query parameter name",
		},
		{
			name: "multiple placeholders in format",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { header: x-api-key, format: "{}:{}" }
`,
			wantErr: "exactly once",
		},
		{
			name: "newline in header secret value",
			yaml: `secrets:
  example-api:
    value: "line1\nline2"
    destinations: [https://api.example.com]
    inject: { header: x-api-key, format: "{}" }
`,
			wantErr: "CR or LF",
		},
		{
			name: "unenforced paths field rejected",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { header: Authorization, format: "Bearer {}" }
    paths: { deny: ["/v1/files"] }
`,
			wantErr: "paths",
		},
		{
			name: "unenforced profile field rejected",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { header: Authorization, format: "Bearer {}" }
    profile: inference
`,
			wantErr: "profile",
		},
		{
			name: "unenforced models field rejected",
			yaml: `secrets:
  example-api:
    value: val
    destinations: [https://api.example.com]
    inject: { header: Authorization, format: "Bearer {}" }
    models: [model-a]
`,
			wantErr: "models",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrict(configWithSecretsYAML(t, tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseStrict error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseStrict_CredentialDescriptions(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	boxesStart := strings.Index(base, "boxes:\n")
	limitsStart := strings.Index(base, "limits:\n")
	if boxesStart < 0 || limitsStart < 0 || limitsStart <= boxesStart {
		t.Fatal("sampleConfigYAML layout changed")
	}

	custom := `boxes:
  box1:
    host: box1.example.internal:22
    host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBox1HostKey"
    description: |
      Linux build host.

      Run tests with: ssh box1+agent@gateway.internal make test
    accounts:
      agent:
        key: test-box-agent-ssh-key
  box2:
    host: box2.example.internal:22
    host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBox2HostKey"
    accounts:
      agent:
        key: test-box2-agent-ssh-key
secrets:
  example-api:
    value: sk-example-value
    description: |
      Search API token.
      Set EXAMPLE_BASE_URL=https://gateway.internal/fwd/https/api.example.com/v1
      Caveat: rate-limited to 60 req/min.
    destinations: [https://api.example.com]
    inject:
      header: Authorization
      format: "Bearer {}"
  plain-api:
    value: sk-plain-value
    destinations: [https://plain.example.com]
    inject:
      header: X-Api-Key
      format: "{}"
`

	cfg, err := ParseStrict([]byte(base[:boxesStart] + custom + base[limitsStart:]))
	if err != nil {
		t.Fatalf("ParseStrict failed: %v", err)
	}

	wantBoxDesc := "Linux build host.\n\nRun tests with: ssh box1+agent@gateway.internal make test\n"
	if got := cfg.Boxes["box1"].Description; got != wantBoxDesc {
		t.Errorf("box1 description = %q, want %q", got, wantBoxDesc)
	}
	if got := cfg.Boxes["box2"].Description; got != "" {
		t.Errorf("box2 description = %q, want empty", got)
	}

	wantSecDesc := "Search API token.\nSet EXAMPLE_BASE_URL=https://gateway.internal/fwd/https/api.example.com/v1\nCaveat: rate-limited to 60 req/min.\n"
	if got := cfg.Secrets["example-api"].Description; got != wantSecDesc {
		t.Errorf("example-api description = %q, want %q", got, wantSecDesc)
	}
	if got := cfg.Secrets["plain-api"].Description; got != "" {
		t.Errorf("plain-api description = %q, want empty", got)
	}
}
