package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestHelpFiltersWrappersByCachedCapabilities(t *testing.T) {
	const uncachedNote = `All tool wrappers are shown until capabilities are cached by "gw init" or "gw caps".`
	wrapperLines := map[string]string{
		"aws":    "  aws [<aws args>]",
		"ssh":    "  ssh [<ssh args>]",
		"hcloud": "  hcloud [<hcloud args>]",
		"git":    "  git [<git args>]",
		"gh":     "  gh [<gh args>]",
	}

	assertHelpWrappers := func(t *testing.T, helpText string, want map[string]bool, wantUncachedNote bool) {
		t.Helper()
		for name, prefix := range wrapperLines {
			got := strings.Contains(helpText, prefix)
			if got != want[name] {
				t.Fatalf("wrapper %q present=%v, want %v in help:\n%s", name, got, want[name], helpText)
			}
		}
		hasNote := strings.Contains(helpText, uncachedNote)
		if hasNote != wantUncachedNote {
			t.Fatalf("uncached note present=%v, want %v in help:\n%s", hasNote, wantUncachedNote, helpText)
		}
		for _, core := range []string{"  init ", "  request ", "  status ", "  release ", "  caps ", "  docs ", "  tokenize ", "  run ", "  --help ", "  --version "} {
			if !strings.Contains(helpText, core) {
				t.Fatalf("core command %q missing from help:\n%s", core, helpText)
			}
		}
	}

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	workDir := filepath.Join(dir, "workspace")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Before init (no workspace): show all wrappers with the one-line note.
	emptyEnv := func(string) string { return "" }
	for _, argv := range [][]string{{"--help"}, {"help"}} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), argv, workDir, emptyEnv, &out, &errOut, func() time.Time { return baseNow }); code != exitOK || errOut.Len() != 0 {
			t.Fatalf("uncached gw %v: code=%d err=%q", argv, code, errOut.String())
		}
		assertHelpWrappers(t, out.String(), map[string]bool{
			"aws": true, "ssh": true, "hcloud": true, "git": true, "gh": true,
		}, true)
	}

	// Set up an enrollment + configurable capabilities gateway.
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatalf("namestore.Init: %v", err)
	}
	ca, err := agentpki.GenerateCA("help-cache CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-time.Hour),
		NotAfter:              baseNow.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	token := "gwc_help_cache_test_bootstrap_token_0123456___A"
	svc := enroll.NewService(enroll.WithClock(func() time.Time { return baseNow }))
	ln, err := tlsutil.ListenAgent("127.0.0.1:0", tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}, tlsutil.AgentTLSOptions{
		ClientCAs: svc.ClientCAPool,
		Time:      func() time.Time { return baseNow },
	})
	if err != nil {
		t.Fatalf("ListenAgent: %v", err)
	}
	origin := "https://" + ln.Addr().String()
	if err := svc.Unlock(enroll.RuntimeConfig{
		AdvertisedOrigin: origin,
		Clients: map[string]config.ClientConfig{
			"dev": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir,
			NamespaceID:  rep.NamespaceID,
			CACert:       string(ca.CertPEM),
			CAKey:        string(ca.KeyPEM),
		},
	}); err != nil {
		t.Fatalf("svc.Unlock: %v", err)
	}

	var currentCaps atomic.Value
	var capsRequests atomic.Int64
	currentCaps.Store(gwclient.CapabilitiesResponse{
		AWSTemplates: []gwclient.AWSTemplateCapability{{Name: "readonly"}},
		GitHubScope:  "any repository the owner can reach",
		Permissions: []gwclient.PermissionCapability{
			{Permission: "aws:assume"},
			{Permission: "github:read"},
		},
		Lifetimes: gwclient.LifetimesCapability{Default: "1h", Maximum: "24h", Options: []string{"default"}},
	})

	enrollHandler := svc.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc(gwclient.RouteCapabilities, func(w http.ResponseWriter, r *http.Request) {
		capsRequests.Add(1)
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		resp := currentCaps.Load().(gwclient.CapabilitiesResponse)
		resp.Name = r.TLS.PeerCertificates[0].Subject.CommonName
		resp.Client = "dev"
		resp.PrincipalID = "pid_help_cache"
		resp.NotBefore = r.TLS.PeerCertificates[0].NotBefore
		resp.NotAfter = r.TLS.PeerCertificates[0].NotAfter
		resp.EnrollmentExpiresAt = baseNow.Add(30 * 24 * time.Hour)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.Handle("/", enrollHandler)

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = svc.Close()
	})

	env := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: token,
	}
	getenv := func(k string) string { return env[k] }

	// 2. gw init populates the capabilities cache (AWS + GH enabled; SSH, Git, Hetzner disabled).
	var initOut, initErr bytes.Buffer
	if code := run(context.Background(), []string{"init", "--name", "help-app"}, workDir, getenv, &initOut, &initErr, func() time.Time { return baseNow }); code != exitOK {
		t.Fatalf("gw init: code=%d err=%q", code, initErr.String())
	}
	delete(env, gwclient.EnvClientToken)

	beforeHelpHits := capsRequests.Load()
	for _, argv := range [][]string{{"--help"}, {"help"}} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), argv, workDir, emptyEnv, &out, &errOut, func() time.Time { return baseNow }); code != exitOK || errOut.Len() != 0 {
			t.Fatalf("cached gw %v: code=%d err=%q", argv, code, errOut.String())
		}
		assertHelpWrappers(t, out.String(), map[string]bool{
			"aws": true, "ssh": false, "hcloud": false, "git": false, "gh": true,
		}, false)
	}
	if capsRequests.Load() != beforeHelpHits {
		t.Fatalf("--help contacted gateway: hits=%d -> %d", beforeHelpHits, capsRequests.Load())
	}

	// 3. Reconfigure gateway to enable SSH + Git + Hetzner and disable AWS; gw caps refreshes cache.
	currentCaps.Store(gwclient.CapabilitiesResponse{
		SSHCertificateLifetime: "15m0s",
		GitHubScope:            "any repository the owner can reach",
		HetznerProjects:        []gwclient.HetznerProjectCapability{{Name: "staging"}},
		Lifetimes:              gwclient.LifetimesCapability{Default: "1h", Maximum: "24h", Options: []string{"default"}},
	})
	var capsOut, capsErr bytes.Buffer
	if code := run(context.Background(), []string{"caps"}, workDir, getenv, &capsOut, &capsErr, func() time.Time { return baseNow }); code != exitOK {
		t.Fatalf("gw caps: code=%d err=%q", code, capsErr.String())
	}

	beforeHelpHits = capsRequests.Load()
	var refreshedHelp bytes.Buffer
	if code := run(context.Background(), []string{"--help"}, workDir, emptyEnv, &refreshedHelp, &capsErr, func() time.Time { return baseNow }); code != exitOK {
		t.Fatalf("refreshed gw --help: code=%d", code)
	}
	assertHelpWrappers(t, refreshedHelp.String(), map[string]bool{
		"aws": false, "ssh": true, "hcloud": true, "git": true, "gh": true,
	}, false)
	if capsRequests.Load() != beforeHelpHits {
		t.Fatalf("refreshed --help contacted gateway")
	}

	// 4. Gateway with no wrapped tool services (only token/raw secrets) omits all 5 wrappers.
	currentCaps.Store(gwclient.CapabilitiesResponse{
		Secrets:   []gwclient.SecretCapability{{Name: "api-key", Raw: true}},
		Lifetimes: gwclient.LifetimesCapability{Default: "1h", Maximum: "24h", Options: []string{"default"}},
	})
	capsOut.Reset()
	capsErr.Reset()
	if code := run(context.Background(), []string{"caps"}, workDir, getenv, &capsOut, &capsErr, func() time.Time { return baseNow }); code != exitOK {
		t.Fatalf("gw caps (none): code=%d err=%q", code, capsErr.String())
	}
	var noneHelp bytes.Buffer
	if code := run(context.Background(), []string{"--help"}, workDir, emptyEnv, &noneHelp, &capsErr, func() time.Time { return baseNow }); code != exitOK {
		t.Fatalf("none gw --help: code=%d", code)
	}
	assertHelpWrappers(t, noneHelp.String(), map[string]bool{
		"aws": false, "ssh": false, "hcloud": false, "git": false, "gh": false,
	}, false)

	// 5. Incomplete, duplicate-key, unknown-field, or corrupt capabilities.json
	// records never hide wrappers and fall back offline to all wrappers + note.
	genIDBytes, err := os.ReadFile(filepath.Join(workDir, ".gw", "current"))
	if err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(workDir, ".gw", "gens", strings.TrimSpace(string(genIDBytes)), "capabilities.json")
	for _, badPayload := range []string{
		`{corrupt`,
		`{"version":1,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false,"gh":false}}`,
		`{"version":2,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"configured":false}}`,
		`{"version":3}`,
		`{"version":3,"services":null,"signing":{}}`,
		`{"version":3,"services":{},"signing":{}}`,
		`{"version":3,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false},"signing":{}}`,
		`{"version":3,"services":{"aws":null,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{}}`,
		`{"version":3,"services":{"aws":true,"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{}}`,
		`{"version":3,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false,"gh":false,"extra":true},"signing":{}}`,
		`{"version":3,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false,"gh":false}}`,
		`{"version":3,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"configured":false}}`,
		`{"version":4,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{}}`,
	} {
		if err := os.WriteFile(cacheFile, []byte(badPayload), 0o600); err != nil {
			t.Fatal(err)
		}
		var fallbackHelp, fallbackErr bytes.Buffer
		if code := run(context.Background(), []string{"--help"}, workDir, emptyEnv, &fallbackHelp, &fallbackErr, func() time.Time { return baseNow }); code != exitOK || fallbackErr.Len() != 0 {
			t.Fatalf("fallback gw --help for %q: code=%d err=%q", badPayload, code, fallbackErr.String())
		}
		assertHelpWrappers(t, fallbackHelp.String(), map[string]bool{
			"aws": true, "ssh": true, "hcloud": true, "git": true, "gh": true,
		}, true)
	}
}
