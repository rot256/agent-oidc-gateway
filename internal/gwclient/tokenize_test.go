package gwclient

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseOwnRunReferences(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	ownRef := "gwref:own/" + hex32
	env := []string{
		"OWN=" + ownRef,
		"RAW=gwref:raw/deploy-key",
		"LITERAL=prefix " + ownRef,
	}
	forward, refs, err := parseRunReferences(env)
	if err != nil || len(forward) != 0 || len(refs) != 2 {
		t.Fatalf("parseRunReferences = (%v, %v, %v)", forward, refs, err)
	}
	if refs[0].name != "OWN" || refs[0].item.Own != hex32 || refs[0].item.Secret != "" {
		t.Fatalf("unexpected own ref item: %+v", refs[0])
	}
	if refs[1].name != "RAW" || refs[1].item.Secret != "deploy-key" || refs[1].item.Own != "" {
		t.Fatalf("unexpected raw ref item: %+v", refs[1])
	}

	in, err := preflightRawRequest(refs, makeMapGetenv(map[string]string{EnvAllowMissing: "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := planRawEnvironment("/bin/prog", []string{"/bin/prog", ownRef}, env, refs, &in); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(in.payload), "OWN") {
		t.Fatal("raw redeem payload included variable name")
	}

	// Decoding allow_missing distinguishes own_missing vs grant_missing.
	partial := `{"results":[{"index":0,"error":{"code":"own_missing"}},{"index":1,"value":"raw-val"}]}`
	values, err := decodeRawValues(in, []byte(partial))
	if err != nil || values[0] != nil || values[1] == nil || *values[1] != "raw-val" {
		t.Fatalf("decodeRawValues(own_missing) = (%+v, %v)", values, err)
	}
	// Wrong error code for an own item is rejected.
	wrongCode := `{"results":[{"index":0,"error":{"code":"grant_missing"}},{"index":1,"value":"raw-val"}]}`
	if _, err := decodeRawValues(in, []byte(wrongCode)); !errors.Is(err, errRawReply) {
		t.Fatalf("expected errRawReply for grant_missing on own item, got %v", err)
	}
}

func TestInvalidOwnRunReferences(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	for _, value := range []string{
		"gwref:own",
		"gwref:own/",
		"gwref:own/bad",
		"gwref:own/" + hex32[:31],
		"gwref:own/" + strings.ToUpper(hex32),
		"gwref:own/" + hex32 + "#gr_" + strings.Repeat("a", 64),
		"gwref:own/" + hex32 + "/trailing",
		"gwref:own/secret-" + hex32,
		"gwref:own/a-" + hex32,
	} {
		_, _, err := parseRunReferences([]string{"MY_VAR=" + value})
		if !errors.Is(err, ErrRunUsage) || !strings.Contains(err.Error(), `"MY_VAR"`) || strings.Contains(err.Error(), "gwref:") {
			t.Errorf("expected safe usage error for %q, got %v", value, err)
		}
	}
}

func TestParseOwnReferenceHelper(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	for _, input := range []string{"gwref:own/" + hex32, hex32} {
		got, err := ParseOwnReference(input)
		if err != nil || got != hex32 {
			t.Fatalf("ParseOwnReference(%q) = (%q, %v), want %q", input, got, err, hex32)
		}
	}
	for _, bad := range []string{
		"",
		"gwref:raw/foo",
		"gwref:own/bad",
		"foo",
		"secret-" + hex32,
		"gwref:own/secret-" + hex32,
		"gwref:own/gwref:own/" + hex32,
	} {
		if _, err := ParseOwnReference(bad); err == nil {
			t.Errorf("ParseOwnReference(%q) = nil, want error", bad)
		}
	}
}

func TestScrubSecretsOverlapsAndControlCharacters(t *testing.T) {
	// Overlapping literals and placeholder fragments do not re-expand.
	got := ScrubSecrets("before super-secret-val and [ after", "super-secret-val", "[", "REDACTED")
	if got != "before [REDACTED] and [REDACTED] after" {
		t.Fatalf("ScrubSecrets overlapping = %q", got)
	}
	// Staggered overlapping literals merge into one redaction span.
	if got := ScrubSecrets("xx abcde yy", "ab", "bcde"); got != "xx [REDACTED] yy" {
		t.Fatalf("ScrubSecrets staggered overlap = %q", got)
	}
	// Same-literal overlapping occurrences merge into a single redaction span.
	if got := ScrubSecrets("x ababa y", "aba"); got != "x [REDACTED] y" {
		t.Fatalf("ScrubSecrets same-literal overlap = %q", got)
	}
	// Short literal overlapping a credential prefix must NOT unmask the bearer payload.
	if got := ScrubSecrets("token gwc_secretpayload1234567890 end", "gwc_"); got != "token [REDACTED] end" {
		t.Fatalf("ScrubSecrets prefix overlap leaked bearer: %q", got)
	}
	// Private-key redaction uses the shared logscrub first-header-to-end rule
	// across ScrubSecrets and display sanitizers, even with overlapping literals
	// or embedded ANSI escapes.
	pemText := "prefix -----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY----- suffix"
	if got := ScrubSecrets(pemText, "BEGIN"); got != "prefix [REDACTED PRIVATE KEY]" {
		t.Fatalf("ScrubSecrets PEM overlap = %q", got)
	}
	if got := SanitizeDisplayText(pemText, "BEGIN"); got != "prefix [REDACTED PRIVATE KEY]" {
		t.Fatalf("SanitizeDisplayText PEM overlap = %q", got)
	}
	if got := SanitizeMultilineDisplayText(pemText, "BEGIN"); got != "prefix [REDACTED PRIVATE KEY]" {
		t.Fatalf("SanitizeMultilineDisplayText PEM overlap = %q", got)
	}
	escapedPEM := "before -----BEGIN \x1b[31mPRIVATE KEY-----\nTOPSECRET\nfooter"
	if got := SanitizeDisplayText(escapedPEM, "BEGIN"); got != "before [REDACTED PRIVATE KEY]" {
		t.Fatalf("SanitizeDisplayText escaped PEM = %q", got)
	}
	if got := SanitizeMultilineDisplayText(escapedPEM, "BEGIN"); got != "before [REDACTED PRIVATE KEY]" {
		t.Fatalf("SanitizeMultilineDisplayText escaped PEM = %q", got)
	}
	// Partial literal match before terminal escape must NOT hide the full
	// credential span visible after terminal formatting is stripped.
	escapedCred := "gwc_\x1b[31msecretpayload1234567890 done"
	if got := SanitizeDisplayText(escapedCred, "gwc_"); got != "[REDACTED] done" {
		t.Fatalf("SanitizeDisplayText escaped cred overlap = %q", got)
	}
	if got := SanitizeMultilineDisplayText(escapedCred, "gwc_"); got != "[REDACTED] done" {
		t.Fatalf("SanitizeMultilineDisplayText escaped cred overlap = %q", got)
	}

	// SanitizeDisplayText and SanitizeMultilineDisplayText scrub secrets with
	// newlines, CRLF, tabs, control chars, and embedded ANSI escapes.
	for _, tc := range []struct {
		name   string
		input  string
		secret string
		want   string
	}{
		{"crlf vs lf", "err: line1\r\nline2 done", "line1\nline2", "err: [REDACTED] done"},
		{"ansi inside secret", "err: line1\x1b[31m\nline2 done", "line1\nline2", "err: [REDACTED] done"},
		{"tab secret", "err: part1\tpart2 done", "part1\tpart2", "err: [REDACTED] done"},
		{"control char secret", "err: part1\x01part2 done", "part1\x01part2", "err: [REDACTED] done"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeDisplayText(tc.input, tc.secret); got != tc.want {
				t.Errorf("SanitizeDisplayText = %q, want %q", got, tc.want)
			}
			if got := SanitizeMultilineDisplayText(tc.input, tc.secret); got != tc.want {
				t.Errorf("SanitizeMultilineDisplayText = %q, want %q", got, tc.want)
			}
		})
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
			_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"retry later"}}`))
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	env := map[string]string{
		EnvOrigin:      gw.origin,
		EnvServerCert:  gw.pinFile,
		EnvClientToken: gw.token,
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

	// Multiline+tab secret whose normalized form matches the actual renewal
	// warning emitted by OpenGatewaySession.
	var warnBuf bytes.Buffer
	sess, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:          workDir,
		Mode:         CallModeControl,
		Getenv:       makeMapGetenv(map[string]string{EnvOrigin: gw.origin, EnvServerCert: gw.pinFile}),
		Now:          gw.Now,
		Warnings:     &warnBuf,
		KnownSecrets: []string{"certificate\nrenewal\tfailed"},
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession advisory renewal: %v", err)
	}
	_ = sess.Close()
	if warnBuf.String() != "[REDACTED]\n" {
		t.Fatalf("renewal warning leaked multiline secret: %q", warnBuf.String())
	}

	// Unrelated secret keeps the normal renewal warning intact.
	var safeBuf bytes.Buffer
	sess2, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:          workDir,
		Mode:         CallModeControl,
		Getenv:       makeMapGetenv(map[string]string{EnvOrigin: gw.origin, EnvServerCert: gw.pinFile}),
		Now:          gw.Now,
		Warnings:     &safeBuf,
		KnownSecrets: []string{"unrelated\nmultiline\tsecret"},
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession advisory renewal (unrelated secret): %v", err)
	}
	_ = sess2.Close()
	if !strings.Contains(safeBuf.String(), "warning: certificate renewal failed") {
		t.Fatalf("expected normal renewal warning for unrelated secret, got %q", safeBuf.String())
	}

	// Direct check that raw multiline/CRLF/control secrets embedded in a
	// diagnostic are caught before display normalization.
	const rawSecret = "alpha\nbeta\t\x00gamma"
	if got := FormatSafeDiagnostic("gw: warning: failed near "+rawSecret+" end", rawSecret); got != "[REDACTED]" {
		t.Fatalf("FormatSafeDiagnostic leaked raw multiline secret: %q", got)
	}
	if got := FormatSafeDiagnostic("gw: warning: failed near alpha\r\nbeta\t\x00gamma end", rawSecret); got != "[REDACTED]" {
		t.Fatalf("FormatSafeDiagnostic leaked CRLF variant of multiline secret: %q", got)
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

	_, err = sess.Tokenize(t.Context(), "secret-val")
	check("Tokenize", err)

	err = sess.DeleteTokenized(t.Context(), "gwref:own/"+strings.Repeat("a", 32))
	check("DeleteTokenized", err)

	err = sess.DeleteAllTokenized(t.Context())
	check("DeleteAllTokenized", err)
}
