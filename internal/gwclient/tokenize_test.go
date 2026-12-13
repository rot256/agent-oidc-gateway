package gwclient

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseStoredRunReferences(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	storedRef := "gwref:stored/" + hex32
	env := []string{
		"STORED=" + storedRef,
		"RAW=gwref:raw/deploy-key",
		"LITERAL=prefix " + storedRef,
	}
	forward, refs, err := parseRunReferences(env)
	if err != nil || len(forward) != 0 || len(refs) != 2 {
		t.Fatalf("parseRunReferences = (%v, %v, %v)", forward, refs, err)
	}
	if refs[0].name != "STORED" || refs[0].item.Stored != hex32 || refs[0].item.Secret != "" {
		t.Fatalf("unexpected stored ref item: %+v", refs[0])
	}
	if refs[1].name != "RAW" || refs[1].item.Secret != "deploy-key" || refs[1].item.Stored != "" {
		t.Fatalf("unexpected raw ref item: %+v", refs[1])
	}

	in, err := preflightRawRequest(refs, makeMapGetenv(map[string]string{EnvAllowMissing: "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := planRawEnvironment("/bin/prog", []string{"/bin/prog", storedRef}, env, refs, &in); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(in.payload), "STORED") {
		t.Fatal("raw redeem payload included variable name")
	}

	// With allow_missing, a stored item may be missing because the secret
	// is gone (stored_missing) or because no grant covers it
	// (grant_missing).
	for _, code := range []string{"stored_missing", "grant_missing"} {
		partial := `{"results":[{"index":0,"error":{"code":"` + code + `"}},{"index":1,"value":"raw-val"}]}`
		values, err := decodeRawValues(in, []byte(partial))
		if err != nil || values[0] != nil || values[1] == nil || *values[1] != "raw-val" {
			t.Fatalf("decodeRawValues(%s) = (%+v, %v)", code, values, err)
		}
	}
	// A raw item is never reported as stored_missing.
	wrongCode := `{"results":[{"index":0,"error":{"code":"grant_missing"}},{"index":1,"error":{"code":"stored_missing"}}]}`
	if _, err := decodeRawValues(in, []byte(wrongCode)); !errors.Is(err, errRawReply) {
		t.Fatalf("expected errRawReply for stored_missing on a raw item, got %v", err)
	}
}

func TestInvalidStoredRunReferences(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	for _, value := range []string{
		"gwref:stored",
		"gwref:stored/",
		"gwref:stored/bad",
		"gwref:stored/" + hex32[:31],
		"gwref:stored/" + strings.ToUpper(hex32),
		"gwref:stored/" + hex32 + "#gr_" + strings.Repeat("a", 64),
		"gwref:stored/" + hex32 + "/trailing",
		"gwref:stored/secret-" + hex32,
		"gwref:own/" + hex32,
	} {
		_, _, err := parseRunReferences([]string{"MY_VAR=" + value})
		if !errors.Is(err, ErrRunUsage) || !strings.Contains(err.Error(), `"MY_VAR"`) || strings.Contains(err.Error(), "gwref:") {
			t.Errorf("expected safe usage error for %q, got %v", value, err)
		}
	}
}

func TestParseStoredReferenceHelper(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	if got, err := ParseStoredReference("gwref:stored/" + hex32); err != nil || got != hex32 {
		t.Fatalf("ParseStoredReference = (%q, %v), want %q", got, err, hex32)
	}
	for _, bad := range []string{
		"",
		hex32,
		"gwref:raw/foo",
		"gwref:own/" + hex32,
		"gwref:stored/bad",
		"gwref:stored/gwref:stored/" + hex32,
	} {
		if _, err := ParseStoredReference(bad); err == nil {
			t.Errorf("ParseStoredReference(%q) = nil, want error", bad)
		}
	}
}

func TestDisableCoreDumps(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatalf("reset PR_SET_DUMPABLE=1: %v", err)
	}
	if err := DisableCoreDumps(); err != nil {
		t.Fatalf("DisableCoreDumps: %v", err)
	}
	disabled, err := CoreDumpsDisabled()
	if err != nil || !disabled {
		t.Fatalf("CoreDumpsDisabled = (%v, %v), want (true, nil)", disabled, err)
	}

	orig := setDumpable
	t.Cleanup(func() { setDumpable = orig })
	setDumpable = func() error { return errors.New("prctl denied") }
	if err := DisableCoreDumps(); err == nil || !strings.Contains(err.Error(), "disable core dumps") {
		t.Fatalf("expected failure when prctl fails, got %v", err)
	}
}

func TestRenewalWarningScrubsMultilineSecret(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	origHandler := gw.server.Handler
	var injectRenew503 atomic.Bool
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gw/v1/renew" && injectRenew503.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"store_unavailable","message":"retry later"}}`))
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	env := map[string]string{
		EnvOrigin:      gw.origin,
		EnvServerCert:  gw.pinFile,
		EnvClientToken: gw.token,
		EnvDir:         filepath.Join(workDir, ".gw"),
	}
	if _, err := Init(t.Context(), InitOptions{
		Cwd:    workDir,
		Slug:   "renew-warn",
		Getenv: makeMapGetenv(env),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Advance 25h so NeedsRenewal triggers and inject an advisory 503.
	injectRenew503.Store(true)
	gw.Advance(25 * time.Hour)

	// Advisory renewal failure emits a gateway-authored diagnostic without raw transport errors.
	var warnBuf bytes.Buffer
	sess, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   makeMapGetenv(map[string]string{EnvOrigin: gw.origin, EnvServerCert: gw.pinFile}),
		Now:      gw.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession advisory renewal: %v", err)
	}
	_ = sess.Close()
	if !strings.Contains(warnBuf.String(), "warning: certificate renewal failed (gateway error (503 store_unavailable): gateway namespace store is unavailable)") {
		t.Fatalf("unexpected renewal warning: %q", warnBuf.String())
	}

	// FormatClientError never reveals raw transport or syscall error strings.
	const rawCanary = "secret-url-or-path-canary"
	if got := FormatClientError(&url.Error{Op: "Get", URL: "https://gw/" + rawCanary, Err: errors.New(rawCanary)}); strings.Contains(got, rawCanary) || got != "could not reach gateway" {
		t.Fatalf("FormatClientError(url.Error) = %q", got)
	}
	if got := FormatClientError(errors.New("unexpected " + rawCanary)); strings.Contains(got, rawCanary) {
		t.Fatalf("FormatClientError(raw) leaked canary: %q", got)
	}
}

func TestTokenizeClientUserAgentAndUpgradeRequired(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	origHandler := gw.server.Handler
	var lastUA atomic.Value
	var reject426 atomic.Bool
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RouteTokenize || strings.HasPrefix(r.URL.Path, RouteTokenize+"/") {
			lastUA.Store(r.UserAgent())
			if reject426.Load() {
				w.Header().Set("X-Min-Gw-Version", "v9.9.9")
				http.Error(w, "Upgrade gw to v9.9.9 or later.", http.StatusUpgradeRequired)
				return
			}
		}
		origHandler.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	env := map[string]string{
		EnvOrigin:      gw.origin,
		EnvServerCert:  gw.pinFile,
		EnvClientToken: gw.token,
		EnvDir:         filepath.Join(workDir, ".gw"),
	}
	if _, err := Init(t.Context(), InitOptions{
		Cwd:    workDir,
		Slug:   "tok-ua",
		Getenv: makeMapGetenv(env),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	sess, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: makeMapGetenv(map[string]string{EnvOrigin: gw.origin, EnvServerCert: gw.pinFile}),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	reject426.Store(true)
	check := func(label string, err error) {
		t.Helper()
		if ua, _ := lastUA.Load().(string); !strings.HasPrefix(ua, "gw/") {
			t.Fatalf("%s: User-Agent = %q, want gw/...", label, ua)
		}
		if !isUpgradeRequired(err) || !strings.Contains(err.Error(), "Upgrade gw to v9.9.9 or later.") {
			t.Fatalf("%s: err = %v, want 426 upgrade required for v9.9.9", label, err)
		}
	}

	_, err = sess.Tokenize(t.Context(), "secret-val", "")
	check("Tokenize", err)

	err = sess.DeleteTokenized(t.Context(), "gwref:stored/"+strings.Repeat("a", 32))
	check("DeleteTokenized", err)

	_, err = sess.ListTokenized(t.Context())
	check("ListTokenized", err)

	err = sess.DeleteAllTokenized(t.Context())
	check("DeleteAllTokenized", err)
}
