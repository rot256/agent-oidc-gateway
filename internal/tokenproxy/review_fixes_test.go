package tokenproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

const (
	reviewTok    = "gwt_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	reviewSecret = "REAL/SECRET+do=not&leak-12345"
)

// TestResponseRedaction_RedirectLocationQuerySecret verifies Mythos PoC #1a / Astra #1:
// an upstream trailing-slash redirect preserving a query-injected secret must have
// the secret redacted in Location (both raw and URL-encoded) and emit an alert.
func TestResponseRedaction_RedirectLocationQuerySecret(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	_, origin, caPEM := startTLSServerWithCA(t, mux)

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 50)
	auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{
		reviewTok: {
			SessionID:   "s1",
			GrantID:     "g1",
			SecretName:  "query-sec",
			Destination: origin,
			SecretValue: reviewSecret,
			Inject:      config.InjectConfig{Query: "key", Format: "{}"},
			UpstreamCA:  caPEM,
		},
	}}
	h := NewHandler(auth, log)
	defer h.CloseIdleConnections()

	host := strings.TrimPrefix(origin, "https://")
	req := httptest.NewRequest(http.MethodGet, "/fwd/https/"+host+"/v1/models?key="+reviewTok, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code < 300 || rec.Code >= 400 {
		t.Fatalf("expected 3xx redirect, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if strings.Contains(loc, reviewSecret) || strings.Contains(loc, url.QueryEscape(reviewSecret)) || strings.Contains(loc, url.PathEscape(reviewSecret)) {
		t.Fatalf("Location header leaked real secret: %q", loc)
	}
	if !strings.Contains(loc, redactedPlaceholder) {
		t.Fatalf("Location header missing redaction placeholder: %q", loc)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, `"msg":"token_response_secret_redacted"`) || !strings.Contains(logs, `"alert":true`) || !strings.Contains(logs, `"location":"headers"`) {
		t.Fatalf("expected header redaction alert in log:\n%s", logs)
	}
	if strings.Contains(logs, reviewSecret) || strings.Contains(logs, url.QueryEscape(reviewSecret)) {
		t.Fatalf("audit log leaked secret:\n%s", logs)
	}
}

// TestRefuseTRACEAndCONNECT verifies Mythos PoC #1b: TRACE and CONNECT methods are
// refused outright before reaching upstream.
func TestRefuseTRACEAndCONNECT(t *testing.T) {
	var upstreamHits atomic.Int32
	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "message/http")
		_ = r.Header.Write(w)
	}))

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 50)
	auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{
		reviewTok: {
			SessionID:   "s1",
			GrantID:     "g1",
			SecretName:  "hdr-sec",
			Destination: origin,
			SecretValue: reviewSecret,
			Inject:      config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
			UpstreamCA:  caPEM,
		},
	}}
	h := NewHandler(auth, log)
	defer h.CloseIdleConnections()

	host := strings.TrimPrefix(origin, "https://")
	for _, method := range []string{http.MethodTrace, "trace", http.MethodConnect, "connect"} {
		req := httptest.NewRequest(method, "/fwd/https/"+host+"/", nil)
		req.Header.Set("Authorization", "Bearer "+reviewTok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, rec.Code)
		}
		if strings.Contains(rec.Body.String(), reviewSecret) {
			t.Fatalf("%s response leaked secret", method)
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream received %d hits for TRACE/CONNECT, want 0", upstreamHits.Load())
	}
	if !strings.Contains(logBuf.String(), `"reason":"method_not_allowed"`) {
		t.Fatalf("audit log missing method_not_allowed:\n%s", logBuf.String())
	}
}

// TestResponseRedaction_HeadersTrailersAndStreamedBodyAllEncodings verifies redaction
// across headers, trailers, and streamed response bodies for raw, URL-encoded, and
// standard & URL-safe base64 at all three alignments, including chunk-boundary splits
// and non-blocking SSE streaming.
func TestResponseRedaction_HeadersTrailersAndStreamedBodyAllEncodings(t *testing.T) {
	sec := reviewSecret
	raw := []byte(sec)

	// Build every encoded form that must be redacted.
	variants := []struct {
		name  string
		value string
		core  string // substring that must NEVER survive unredacted
	}{
		{"raw", sec, sec},
		{"url_query", url.QueryEscape(sec), url.QueryEscape(sec)},
		{"url_query_lower", strings.ToLower(url.QueryEscape(sec)), lowercasePercentHex(url.QueryEscape(sec))},
		{"url_path", url.PathEscape(sec), url.PathEscape(sec)},
		{"std_b64_align0", base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw)[:len(base64.RawStdEncoding.EncodeToString(raw))-1]},
		{"std_b64_align1", base64.StdEncoding.EncodeToString(append([]byte("x"), append(raw, 'y')...)), func() string {
			s := base64.RawStdEncoding.EncodeToString(append([]byte{0}, raw...))
			return s[2 : len(s)-1]
		}()},
		{"std_b64_align2", base64.StdEncoding.EncodeToString(append([]byte("xy"), append(raw, 'z')...)), func() string {
			s := base64.RawStdEncoding.EncodeToString(append([]byte{0, 0}, raw...))
			return s[3 : len(s)-1]
		}()},
		{"url_b64_align0", base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw)[:len(base64.RawURLEncoding.EncodeToString(raw))-1]},
		{"url_b64_align1", base64.RawURLEncoding.EncodeToString(append([]byte("A"), append(raw, 'B')...)), func() string {
			s := base64.RawURLEncoding.EncodeToString(append([]byte{0}, raw...))
			return s[2 : len(s)-1]
		}()},
		{"url_b64_align2", base64.RawURLEncoding.EncodeToString(append([]byte("AB"), append(raw, 'C')...)), func() string {
			s := base64.RawURLEncoding.EncodeToString(append([]byte{0, 0}, raw...))
			return s[3 : len(s)-1]
		}()},
	}

	var gotAcceptEncoding atomic.Value
	sseChunk1Ack := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("/echo-all", func(w http.ResponseWriter, r *http.Request) {
		gotAcceptEncoding.Store(r.Header.Get("Accept-Encoding"))
		w.Header().Set("Trailer", "X-Echo-Trailer, X-Echo-Trailer-B64")
		w.Header().Set("Location", "https://api.example.com/next?k="+url.QueryEscape(sec))
		w.Header().Set("X-Echo-Raw", "Authorization: Bearer "+sec)
		w.Header().Set("X-Echo-B64-Align1", base64.StdEncoding.EncodeToString([]byte("Bearer "+sec)))
		w.Header().Set("X-Clean", "keep-me")
		w.WriteHeader(http.StatusOK)

		fl := w.(http.Flusher)
		// Emit every variant split into small 5-byte writes to force chunk-boundary straddling.
		var body bytes.Buffer
		body.WriteString("prefix:")
		for _, v := range variants {
			body.WriteString("[" + v.name + "=" + v.value + "]")
		}
		body.WriteString(":suffix")
		data := body.Bytes()
		for i := 0; i < len(data); i += 5 {
			end := min(len(data), i+5)
			_, _ = w.Write(data[i:end])
			fl.Flush()
		}
		w.Header().Set("X-Echo-Trailer", "leak="+sec)
		w.Header().Set("X-Echo-Trailer-B64", base64.URLEncoding.EncodeToString([]byte("ab"+sec)))
	})
	mux.HandleFunc("/fixed-len", func(w http.ResponseWriter, r *http.Request) {
		payload := "err: bad key " + sec + " end"
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: chunk-1\n\n")
		fl.Flush()
		select {
		case <-sseChunk1Ack:
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
			return
		}
		_, _ = io.WriteString(w, "data: chunk-2 "+sec+"\n\n")
		fl.Flush()
	})

	_, origin, caPEM := startTLSServerWithCA(t, mux)
	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 100)
	auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{
		reviewTok: {
			SessionID:   "s1",
			GrantID:     "g1",
			SecretName:  "redact-sec",
			Destination: origin,
			SecretValue: sec,
			Inject:      config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
			UpstreamCA:  caPEM,
		},
	}}
	proxy := NewHandler(auth, log)
	defer proxy.CloseIdleConnections()
	gw := httptest.NewServer(proxy)
	defer gw.Close()
	host := strings.TrimPrefix(origin, "https://")

	// 1. Headers, streamed body across all encodings & alignments, and trailers.
	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/echo-all", nil)
	req.Header.Set("Authorization", "Bearer "+reviewTok)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	resp, err := gw.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /echo-all: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /echo-all body: %v", err)
	}
	if ae, _ := gotAcceptEncoding.Load().(string); ae != "identity" {
		t.Fatalf("upstream Accept-Encoding = %q, want identity", ae)
	}
	if resp.Header.Get("X-Clean") != "keep-me" {
		t.Fatalf("clean header dropped: %q", resp.Header.Get("X-Clean"))
	}
	for _, hdrName := range []string{"Location", "X-Echo-Raw", "X-Echo-B64-Align1"} {
		val := resp.Header.Get(hdrName)
		if !strings.Contains(val, redactedPlaceholder) {
			t.Errorf("header %s was not redacted: %q", hdrName, val)
		}
		for _, v := range variants {
			if strings.Contains(val, v.core) {
				t.Errorf("header %s still contains %s secret fragment: %q", hdrName, v.name, val)
			}
		}
	}
	bodyStr := string(bodyBytes)
	if !strings.HasPrefix(bodyStr, "prefix:") || !strings.HasSuffix(bodyStr, ":suffix") {
		t.Fatalf("unexpected body framing: %q", bodyStr)
	}
	for _, v := range variants {
		if strings.Contains(bodyStr, v.core) {
			t.Errorf("body leaked %s secret form (%q) in:\n%s", v.name, v.core, bodyStr)
		}
	}
	for _, trName := range []string{"X-Echo-Trailer", "X-Echo-Trailer-B64"} {
		val := resp.Trailer.Get(trName)
		if !strings.Contains(val, redactedPlaceholder) {
			t.Errorf("trailer %s was not redacted: %q", trName, val)
		}
		for _, v := range variants {
			if strings.Contains(val, v.core) {
				t.Errorf("trailer %s leaked %s secret form: %q", trName, v.name, val)
			}
		}
	}

	// 2. Fixed Content-Length upstream response shortened by redaction frames cleanly.
	reqFix, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/fixed-len", nil)
	reqFix.Header.Set("Authorization", "Bearer "+reviewTok)
	respFix, err := gw.Client().Do(reqFix)
	if err != nil {
		t.Fatalf("GET /fixed-len: %v", err)
	}
	fixBody, err := io.ReadAll(respFix.Body)
	respFix.Body.Close()
	if err != nil {
		t.Fatalf("read /fixed-len: %v", err)
	}
	if string(fixBody) != "err: bad key [REDACTED] end" {
		t.Fatalf("/fixed-len body = %q, want %q", string(fixBody), "err: bad key [REDACTED] end")
	}

	// 3. SSE streaming: chunk 1 arrives BEFORE chunk 2 is sent (bounded prefix holdback
	//    never buffers the whole stream or deadlocks SSE), and secret in chunk 2 is redacted.
	reqSSE, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/sse", nil)
	reqSSE.Header.Set("Authorization", "Bearer "+reviewTok)
	respSSE, err := gw.Client().Do(reqSSE)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer respSSE.Body.Close()
	br := bufio.NewReader(respSSE.Body)
	line1, err := br.ReadString('\n')
	if err != nil || line1 != "data: chunk-1\n" {
		t.Fatalf("SSE chunk 1 failed: line=%q err=%v", line1, err)
	}
	close(sseChunk1Ack)
	restSSE, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest SSE: %v", err)
	}
	if strings.Contains(string(restSSE), sec) || !strings.Contains(string(restSSE), "data: chunk-2 [REDACTED]") {
		t.Fatalf("unexpected SSE chunk 2: %q", string(restSSE))
	}

	logs := logBuf.String()
	for _, loc := range []string{`"location":"headers"`, `"location":"body"`, `"location":"trailers"`} {
		if !strings.Contains(logs, loc) {
			t.Errorf("audit log missing redaction alert for %s:\n%s", loc, logs)
		}
	}
	for _, v := range variants {
		if strings.Contains(logs, v.core) {
			t.Fatalf("audit log leaked %s secret form:\n%s", v.name, logs)
		}
	}
}

// TestRevocationStopsInFlightStream verifies Mythos PoC #3 / Astra #2:
// revoking a grant, ending a session, or letting a grant expire immediately aborts
// an in-flight streaming response so no further privileged chunks are delivered.
func TestRevocationStopsInFlightStream(t *testing.T) {
	release := make(chan struct{})
	upstreamAborted := make(chan struct{}, 4)

	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "before-revoke\n")
		fl.Flush()
		select {
		case <-r.Context().Done():
			upstreamAborted <- struct{}{}
			return
		case <-release:
		}
		for i := 0; i < 3; i++ {
			_, _ = io.WriteString(w, "after-revoke privileged data\n")
			fl.Flush()
			time.Sleep(15 * time.Millisecond)
		}
	}))

	cfg := &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1-ui",
		},
		CredentialGroups: map[string][]string{
			"stream-apis": {"token:use stream-api", "token:use short-stream-api"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"stream-apis":              {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		Secrets: map[string]config.SecretConfig{
			"stream-api": {
				Value:          reviewSecret,
				Destinations:   []string{origin},
				DestinationCAs: map[string]string{origin: caPEM},
				Inject:         config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
			},
			"short-stream-api": {
				Value:          reviewSecret,
				Destinations:   []string{origin},
				DestinationCAs: map[string]string{origin: caPEM},
				Inject:         config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
				Lifetime:       config.Duration(200 * time.Millisecond),
			},
		},
		LoadedAt: time.Now().UTC(),
	}

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 100)
	svc, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	proxy := NewHandler(svc, log)
	defer proxy.CloseIdleConnections()
	front := httptest.NewServer(proxy)
	defer front.Close()

	ctx := context.Background()
	host := strings.TrimPrefix(origin, "https://")

	mint := func(secretName string) (sessionKey, sessionID, grantID, tok string) {
		t.Helper()
		reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
			Pairs: []credservice.PairInput{{Permission: "token:use", Target: secretName + "@" + origin}},
		})
		if err != nil {
			t.Fatal(err)
		}
		appRes, err := svc.ApproveRequest(ctx, reqRes.RequestID, "approver-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		stRes, err := svc.AccessStatus(ctx, credservice.AccessStatusInput{
			SessionKey: reqRes.SessionKey,
			RequestID:  reqRes.RequestID,
		})
		if err != nil || len(stRes.Tokens) != 1 {
			t.Fatalf("AccessStatus: err=%v res=%+v", err, stRes)
		}
		return reqRes.SessionKey, reqRes.SessionID, appRes.GrantID, stRes.Tokens[0].Token
	}

	// 1. RevokeGrant mid-stream stops stream immediately with zero post-revoke chunks.
	_, sessID, grantID, tok := mint("stream-api")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/fwd/https/"+host+"/watch", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "before-revoke\n" {
		t.Fatalf("unexpected first line %q err=%v", line, err)
	}

	if err := svc.RevokeGrant(ctx, sessID, grantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	// New request after revoke is 401.
	r2, _ := http.NewRequest(http.MethodGet, front.URL+"/fwd/https/"+host+"/watch", nil)
	r2.Header.Set("Authorization", "Bearer "+tok)
	resp2, err := front.Client().Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("new request after revoke = %d, want 401", resp2.StatusCode)
	}

	// Open stream must terminate promptly BEFORE release is closed.
	restCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(br)
		restCh <- string(b)
	}()
	select {
	case rest := <-restCh:
		if strings.Contains(rest, "after-revoke") {
			t.Fatalf("received privileged data after revocation: %q", rest)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("in-flight stream did not close promptly on grant revocation")
	}

	// 2. Grant expiry mid-stream stops stream promptly even with refreshable grant.
	_, _, _, shortTok := mint("short-stream-api")
	reqExp, _ := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/fwd/https/"+host+"/watch", nil)
	reqExp.Header.Set("Authorization", "Bearer "+shortTok)
	respExp, err := front.Client().Do(reqExp)
	if err != nil {
		t.Fatal(err)
	}
	defer respExp.Body.Close()
	brExp := bufio.NewReader(respExp.Body)
	if line, err := brExp.ReadString('\n'); err != nil || line != "before-revoke\n" {
		t.Fatalf("unexpected first line %q err=%v", line, err)
	}
	expRestCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(brExp)
		expRestCh <- string(b)
	}()
	select {
	case rest := <-expRestCh:
		if strings.Contains(rest, "after-revoke") {
			t.Fatalf("received privileged data after grant expiry: %q", rest)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("in-flight stream did not close promptly on grant expiry")
	}

	close(release)
	if !strings.Contains(logBuf.String(), `"msg":"token_proxy_stream_aborted"`) {
		t.Fatalf("expected token_proxy_stream_aborted log:\n%s", logBuf.String())
	}
}

// TestRevocationDuringPreScanPreventsUpstreamDial verifies Astra #2:
// if a grant is revoked while body PreScan is blocked waiting on client upload
// bytes, the read unblocks promptly and upstream is NEVER dialed.
func TestRevocationDuringPreScanPreventsUpstreamDial(t *testing.T) {
	var upstreamHits atomic.Int32
	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	cfg := &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1-ui",
		},
		CredentialGroups: map[string][]string{
			"upload-apis": {"token:use upload-api"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"upload-apis":              {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		Secrets: map[string]config.SecretConfig{
			"upload-api": {
				Value:          reviewSecret,
				Destinations:   []string{origin},
				DestinationCAs: map[string]string{origin: caPEM},
				Inject:         config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
			},
		},
		LoadedAt: time.Now().UTC(),
	}

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 50)
	svc, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ctx := context.Background()
	reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: "token:use", Target: "upload-api@" + origin}},
	})
	if err != nil || len(reqRes.Tokens) != 1 {
		t.Fatalf("RequestAccess: err=%v res=%+v", err, reqRes)
	}
	tok := reqRes.Tokens[0].Token

	proxy := NewHandler(svc, log)
	defer proxy.CloseIdleConnections()
	front := httptest.NewServer(proxy)
	defer front.Close()
	host := strings.TrimPrefix(origin, "https://")

	// Start a chunked POST that sends 5 bytes then stalls during PreScan.
	pr, pw := io.Pipe()
	defer pw.Close()
	firstChunkSent := make(chan struct{})
	go func() {
		_, _ = pw.Write([]byte("hello"))
		close(firstChunkSent)
	}()

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, front.URL+"/fwd/https/"+host+"/upload", pr)
	req.Header.Set("Authorization", "Bearer "+tok)

	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		r, e := front.Client().Do(req)
		if e != nil {
			errCh <- e
			return
		}
		respCh <- r
	}()

	<-firstChunkSent
	// Allow PreScan to block on the next Read, then revoke the grant.
	time.Sleep(40 * time.Millisecond)
	if err := svc.RevokeGrant(ctx, reqRes.SessionID, reqRes.GrantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	select {
	case resp := <-respCh:
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status after pre-scan revocation = %d, want 403", resp.StatusCode)
		}
	case err := <-errCh:
		// Server closing the stalled upload connection on revoke is also acceptable
		// as long as upstream was never dialed.
		t.Logf("client saw connection error on revoke: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatalf("stalled PreScan did not abort promptly on grant revocation")
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream was dialed %d times after revocation during PreScan", upstreamHits.Load())
	}
}

// TestTokenScanReader_ConcurrentReadAndClose exercises Astra #9 under -race:
// concurrent Close() while Read() is manipulating buffers or blocked on src.Read()
// must not race, panic, or deadlock.
func TestTokenScanReader_ConcurrentReadAndClose(t *testing.T) {
	needle := []byte(reviewTok)
	for i := 0; i < 64; i++ {
		pr, pw := io.Pipe()
		sr := newTokenScanReader(pr, needle, nil)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			chunk := bytes.Repeat([]byte("a"), 1024)
			for j := 0; j < 8; j++ {
				if _, err := pw.Write(chunk); err != nil {
					return
				}
			}
			_ = pw.Close()
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 256)
			for {
				if _, err := sr.Read(buf); err != nil {
					return
				}
			}
		}()

		time.Sleep(time.Duration(i%5) * time.Millisecond)
		_ = sr.Close()
		_ = pw.Close()
		wg.Wait()
	}
}
