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
