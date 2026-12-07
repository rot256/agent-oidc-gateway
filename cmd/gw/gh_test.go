package main

import (
	"archive/zip"
	"bufio"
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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	ghsvc "github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

var ghOracleVersionRe = regexp.MustCompile(`^gh version 2\.46\.0 \(`)

func requireGHOracle(t *testing.T) string {
	t.Helper()
	oracle := os.Getenv("GW_GH_ORACLE")
	if oracle == "" {
		if os.Getenv("GW_REQUIRE_GH_ORACLE") != "" {
			t.Fatal("GW_GH_ORACLE is required")
		}
		t.Skip("set GW_GH_ORACLE to the provisioned gh 2.46.0 binary")
	}
	if !filepath.IsAbs(oracle) {
		t.Fatalf("GW_GH_ORACLE must be an absolute path (got %q)", oracle)
	}
	code, out, errOut := runSubprocess(t, t.TempDir(), []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}, nil, oracle, "--version")
	firstLine, _, _ := strings.Cut(string(out), "\n")
	if code != 0 || !ghOracleVersionRe.MatchString(firstLine) {
		t.Fatalf("unexpected GW_GH_ORACLE version: code=%d out=%q err=%q (want gh version 2.46.0)", code, out, errOut)
	}
	return oracle
}

// gqlSelField and parseTestGQLSelection project a complete GraphQL fixture map
// down to the exact fields and aliases requested by either `gh 2.46.0`
// (`shurcooL/githubv4`, which rejects unrequested fields) or `internal/github`.
type gqlSelField struct {
	alias string
	name  string
	args  string
	sub   []gqlSelField
}

func parseTestGQLSelection(q string) (map[string][]gqlSelField, []gqlSelField) {
	frags := map[string][]gqlSelField{}
	i, n := 0, len(q)
	skipWS := func() {
		for i < n {
			if unicode.IsSpace(rune(q[i])) || q[i] == ',' {
				i++
			} else if q[i] == '#' {
				for i < n && q[i] != '\n' {
					i++
				}
			} else {
				break
			}
		}
	}
	readIdent := func() string {
		skipWS()
		s := i
		for i < n && (unicode.IsLetter(rune(q[i])) || unicode.IsDigit(rune(q[i])) || q[i] == '_') {
			i++
		}
		return q[s:i]
	}
	readParens := func() string {
		skipWS()
		if i >= n || q[i] != '(' {
			return ""
		}
		start := i
		d, inS := 0, false
		for i < n {
			c := q[i]
			i++
			if c == '"' && (i < 2 || q[i-2] != '\\') {
				inS = !inS
			} else if !inS {
				if c == '(' {
					d++
				} else if c == ')' {
					d--
					if d == 0 {
						break
					}
				}
			}
		}
		return q[start:i]
	}
	var parseBlock func() []gqlSelField
	parseBlock = func() []gqlSelField {
		skipWS()
		if i >= n || q[i] != '{' {
			return nil
		}
		i++
		var fs []gqlSelField
		for {
			skipWS()
			if i >= n || q[i] == '}' {
				if i < n {
					i++
				}
				break
			}
			if strings.HasPrefix(q[i:], "...") {
				i += 3
				skipWS()
				w := readIdent()
				if w == "on" {
					typeName := readIdent()
					for _, subF := range parseBlock() {
						if subF.args == "" {
							subF.args = "@on:" + typeName
						}
						fs = append(fs, subF)
					}
				} else if w == "" {
					fs = append(fs, parseBlock()...)
				} else {
					fs = append(fs, gqlSelField{name: "..." + w})
				}
				continue
			}
			id := readIdent()
			if id == "" {
				i++
				continue
			}
			alias, name := id, id
			skipWS()
			if i < n && q[i] == ':' {
				i++
				name = readIdent()
			}
			argStr := readParens()
			skipWS()
			for i < n && q[i] == '@' {
				i++
				_ = readIdent()
				_ = readParens()
				skipWS()
			}
			var sub []gqlSelField
			if i < n && q[i] == '{' {
				sub = parseBlock()
			}
			fs = append(fs, gqlSelField{alias: alias, name: name, args: argStr, sub: sub})
		}
		return fs
	}

	var root []gqlSelField
	for {
		skipWS()
		if i >= n {
			break
		}
		if q[i] == '{' {
			root = append(root, parseBlock()...)
			continue
		}
		kw := readIdent()
		switch kw {
		case "fragment":
			fn := readIdent()
			_ = readIdent()
			_ = readIdent()
			frags[fn] = parseBlock()
		case "query", "mutation":
			skipWS()
			if i < n && q[i] != '(' && q[i] != '{' {
				_ = readIdent()
			}
			_ = readParens()
			root = append(root, parseBlock()...)
		default:
			if kw == "" {
				i++
			}
		}
	}
	return frags, root
}

func projectTestGQL(val any, fields []gqlSelField, frags map[string][]gqlSelField) any {
	if val == nil || len(fields) == 0 {
		return val
	}
	switch v := val.(type) {
	case []any:
		out := make([]any, len(v))
		for idx, e := range v {
			out[idx] = projectTestGQL(e, fields, frags)
		}
		return out
	case map[string]any:
		objType, _ := v["__typename"].(string)
		var exp []gqlSelField
		var expand func([]gqlSelField)
		expand = func(fs []gqlSelField) {
			for _, f := range fs {
				if strings.HasPrefix(f.name, "...") {
					expand(frags[strings.TrimPrefix(f.name, "...")])
					continue
				}
				if strings.HasPrefix(f.args, "@on:") {
					wantType := strings.TrimPrefix(f.args, "@on:")
					if objType != "" && objType != wantType &&
						!(wantType == "Actor" || wantType == "RepositoryOwner") {
						continue
					}
				}
				exp = append(exp, f)
			}
		}
		expand(fields)

		type merged struct {
			name string
			args string
			sub  []gqlSelField
		}
		var order []string
		byA := map[string]*merged{}
		for _, f := range exp {
			m, ok := byA[f.alias]
			if !ok {
				m = &merged{name: f.name, args: f.args}
				byA[f.alias] = m
				order = append(order, f.alias)
			}
			m.sub = append(m.sub, f.sub...)
		}
		out := map[string]any{}
		for _, a := range order {
			m := byA[a]
			if fn, ok := v["__resolve_"+m.name].(func(string, string) any); ok {
				out[a] = projectTestGQL(fn(a, m.args), m.sub, frags)
				continue
			}
			raw, ok := v[a]
			if !ok {
				raw, ok = v[m.name]
			}
			if !ok {
				continue
			}
			out[a] = projectTestGQL(raw, m.sub, frags)
		}
		return out
	default:
		return val
	}
}

const (
	testGHRepo         = "Acme/widgets"
	testGHRepoID       = int64(123)
	testGHGatewayToken = "ghp_gateway_upstream_fixture_token_012345"
	testGHOracleToken  = "ghp_oracle_direct_fixture_token_012345678"
	testGHHeadSHA      = "0123456789abcdef0123456789abcdef01234567"
)

type ghFixtureState struct {
	mu sync.Mutex

	prMode           string // "populated", "empty", "draft", "closed", "merged", "queue", "scrub"
	issueMode        string // "populated", "empty", "closed", "scrub"
	runsMode         string // "populated", "empty"
	multiPage        bool
	customBodyActive bool
	customBody       string
	prHeadRef        string
	prHeadSHA        string
	lastCreatedPR    map[string]any
	lastEditedPR     map[string]any
	lastMergedPR     map[string]any
	lastCreatedIss   map[string]any
	lastIssueState   map[string]any
	lastCommentBody  string
	lastRunsQuery    string

	calls  atomic.Int64
	writes atomic.Int64

	smallLog string
	zipBytes []byte
}

func newGHFixtureState(t *testing.T, prHeadRef string) *ghFixtureState {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w1, err := zw.Create("1_unit.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w1, strings.Repeat("log line before failure\n", 4000)+"##[error] assertion failed in TestWidget\n")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return &ghFixtureState{
		prMode:    "populated",
		issueMode: "populated",
		runsMode:  "populated",
		prHeadRef: prHeadRef,
		prHeadSHA: testGHHeadSHA,
		smallLog:  "--- FAIL: TestUnit (0.02s)\n    widget_test.go:19: unexpected nil\n",
		zipBytes:  zbuf.Bytes(),
	}
}

func (st *ghFixtureState) resetCounters() {
	st.calls.Store(0)
	st.writes.Store(0)
}

type fakeGitHubUpstream struct {
	state    *ghFixtureState
	httpURL  string
	proxyURL string
	caFile   string
}

type notifyCloseConn struct {
	net.Conn
	closeDone func()
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.closeDone()
	return err
}

type singleTLSConnListener struct {
	c         net.Conn
	done      chan struct{}
	closeDone func()
	used      bool
}

func newSingleTLSConnListener(c net.Conn) *singleTLSConnListener {
	done := make(chan struct{})
	return &singleTLSConnListener{
		c:         c,
		done:      done,
		closeDone: sync.OnceFunc(func() { close(done) }),
	}
}

func (l *singleTLSConnListener) Accept() (net.Conn, error) {
	if l.used {
		<-l.done
		return nil, net.ErrClosed
	}
	l.used = true
	return &notifyCloseConn{Conn: l.c, closeDone: l.closeDone}, nil
}

func (l *singleTLSConnListener) Close() error {
	l.closeDone()
	return l.c.Close()
}

func (l *singleTLSConnListener) Addr() net.Addr { return l.c.LocalAddr() }

var fakeLabelAliasRe = regexp.MustCompile(`(l\d+):\s*label\(name:\s*"([^"]+)"\)`)

func startFakeGitHubUpstream(t *testing.T, state *ghFixtureState) *fakeGitHubUpstream {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake-github-ca"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "github-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "api.github.com"},
		DNSNames:     []string{"api.github.com", "github.com"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.serveHTTP(t, w, r)
	})

	// Plain HTTP listener for in-process `github.Service` (`WithAllowInsecureHTTP()`).
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: handler}
	go func() { _ = httpSrv.Serve(httpLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	// CONNECT HTTPS proxy listener for the `gh 2.46.0` oracle subprocess so
	// `gh` talks TLS to `api.github.com` locally without touching the network.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_ = conn.Close()
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				tlsConn := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{tlsCert},
					NextProtos:   []string{"http/1.1"},
				})
				if err := tlsConn.Handshake(); err != nil {
					_ = tlsConn.Close()
					return
				}
				srv := &http.Server{Handler: handler}
				ln := newSingleTLSConnListener(tlsConn)
				_ = srv.Serve(ln)
				_ = tlsConn.Close()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = proxyLn.Close()
		wg.Wait()
	})

	return &fakeGitHubUpstream{
		state:    state,
		httpURL:  "http://" + httpLn.Addr().String(),
		proxyURL: "http://" + proxyLn.Addr().String(),
		caFile:   caFile,
	}
}

func (st *ghFixtureState) serveHTTP(t *testing.T, w http.ResponseWriter, r *http.Request) {
	st.calls.Add(1)
	if r.URL.Path == "/archive.zip" {
		_, _ = w.Write(st.zipBytes)
		return
	}
	auth := r.Header.Get("Authorization")
	if auth != "Bearer "+testGHGatewayToken && auth != "Bearer "+testGHOracleToken && auth != "token "+testGHOracleToken {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}

	rawBody, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	write := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	if r.Method == http.MethodPost && r.URL.Path == "/graphql" {
		st.serveGraphQL(w, rawBody)
		return
	}

	st.mu.Lock()
	prMode := st.prMode
	issMode := st.issueMode
	runsMode := st.runsMode
	headRef := st.prHeadRef
	headSHA := st.prHeadSHA
	st.mu.Unlock()

	baseRepo := map[string]any{
		"id":             testGHRepoID,
		"full_name":      testGHRepo,
		"default_branch": "main",
	}

	restPR := func(num int) map[string]any {
		stateStr := "open"
		draft := false
		merged := false
		switch prMode {
		case "draft":
			draft = true
		case "closed":
			stateStr = "closed"
		case "merged":
			stateStr = "closed"
			merged = true
		}
		hRef := headRef
		hRepo := baseRepo
		if num == 43 {
			hRef = "agent/foreign-99999999/fix"
		} else if num == 44 {
			hRepo = map[string]any{"id": 999, "full_name": "fork/widgets"}
		}
		title := "Fix widget rendering"
		if prMode == "scrub" {
			title = "PR \x1b[31mtitle\x1b[0m gwc_0123456789abcdef0123456789abcdef0123456789A"
		}
		return map[string]any{
			"number":   num,
			"title":    title,
			"state":    stateStr,
			"draft":    draft,
			"merged":   merged,
			"html_url": fmt.Sprintf("https://github.com/%s/pull/%d", testGHRepo, num),
			"head":     map[string]any{"ref": hRef, "sha": headSHA, "repo": hRepo},
			"base":     map[string]any{"ref": "main", "sha": headSHA, "repo": baseRepo},
		}
	}

	restIssue := func(num int) map[string]any {
		stateStr := "open"
		reason := ""
		if issMode == "closed" {
			stateStr = "closed"
			reason = "not_planned"
		}
		title := "Widget crash on startup"
		if issMode == "scrub" {
			title = "Issue \x1b]0;pwn\x07title ghp_secret0123456789"
		}
		out := map[string]any{
			"number":       num,
			"title":        title,
			"state":        stateStr,
			"state_reason": reason,
			"html_url":     fmt.Sprintf("https://github.com/%s/issues/%d", testGHRepo, num),
		}
		if num == 42 {
			out["pull_request"] = map[string]any{"url": "https://api.github.com/repos/Acme/widgets/pulls/42"}
		}
		return out
	}

	path := r.URL.Path
	isRepoRoot := strings.EqualFold(path, "/repos/"+testGHRepo) || path == "/repositories/123"
	subPath := ""
	repoSlugPrefix := "/repos/" + testGHRepo + "/"
	const repoIDPrefix = "/repositories/123/"
	switch {
	case len(path) >= len(repoSlugPrefix) && strings.EqualFold(path[:len(repoSlugPrefix)], repoSlugPrefix):
		subPath = path[len(repoSlugPrefix)-1:]
	case strings.HasPrefix(path, repoIDPrefix):
		subPath = path[len(repoIDPrefix)-1:]
	}

	switch {
	case r.Method == http.MethodGet && isRepoRoot:
		write(http.StatusOK, baseRepo)

	case r.Method == http.MethodPost && strings.EqualFold(subPath, "/pulls"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastCreatedPR = in
		st.mu.Unlock()
		out := restPR(42)
		if d, _ := in["draft"].(bool); d {
			out["draft"] = true
		}
		write(http.StatusCreated, out)

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/pulls/42") ||
		strings.EqualFold(subPath, "/pulls/43") ||
		strings.EqualFold(subPath, "/pulls/44")):
		n, _ := strconv.Atoi(filepath.Base(subPath))
		write(http.StatusOK, restPR(n))

	case r.Method == http.MethodPatch && strings.EqualFold(subPath, "/pulls/42"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastEditedPR = in
		if s, ok := in["state"].(string); ok && s != "" {
			if s == "closed" {
				st.prMode = "closed"
			} else if s == "open" {
				st.prMode = "populated"
			}
			prMode = st.prMode
		}
		st.mu.Unlock()
		write(http.StatusOK, restPR(42))

	case r.Method == http.MethodPut && strings.EqualFold(subPath, "/pulls/42/merge"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastMergedPR = in
		st.mu.Unlock()
		write(http.StatusOK, map[string]any{"merged": true, "sha": headSHA})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/pulls/42/comments"):
		write(http.StatusOK, []map[string]any{{
			"id": 9, "node_id": "RC9", "pull_request_review_id": 21,
			"body": "Inline comment", "path": "widget.go", "line": 12,
			"created_at": "2024-02-01T00:00:00Z", "updated_at": "2024-02-01T00:00:00Z",
			"html_url": "https://github.com/Acme/widgets/pull/42#discussion_r9",
			"user":     map[string]any{"id": 88, "login": "dave", "node_id": "U_dave"},
		}})

	case r.Method == http.MethodPost && strings.EqualFold(subPath, "/issues"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastCreatedIss = in
		st.mu.Unlock()
		write(http.StatusCreated, restIssue(7))

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/issues/7") || strings.EqualFold(subPath, "/issues/42")):
		n, _ := strconv.Atoi(filepath.Base(subPath))
		write(http.StatusOK, restIssue(n))

	case r.Method == http.MethodPatch && strings.EqualFold(subPath, "/issues/7"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastIssueState = in
		if s, ok := in["state"].(string); ok {
			if s == "closed" {
				st.issueMode = "closed"
			} else if s == "open" {
				st.issueMode = "populated"
			}
			issMode = st.issueMode
		}
		st.mu.Unlock()
		out := restIssue(7)
		if rsn, ok := in["state_reason"].(string); ok && rsn != "" {
			out["state_reason"] = rsn
		}
		write(http.StatusOK, out)

	case r.Method == http.MethodPost && (strings.EqualFold(subPath, "/issues/7/comments") || strings.EqualFold(subPath, "/issues/42/comments")):
		st.writes.Add(1)
		var in struct {
			Body string `json:"body"`
		}
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastCommentBody = in.Body
		st.mu.Unlock()
		numStr := filepath.Base(filepath.Dir(subPath))
		urlStr := fmt.Sprintf("https://github.com/%s/issues/%s#issuecomment-99", testGHRepo, numStr)
		if numStr == "42" {
			urlStr = fmt.Sprintf("https://github.com/%s/pull/42#issuecomment-99", testGHRepo)
		}
		write(http.StatusCreated, map[string]any{"id": 99, "html_url": urlStr})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/workflows"):
		write(http.StatusOK, map[string]any{
			"total_count": 1,
			"workflows": []map[string]any{
				{"id": 88, "name": "CI Build", "path": ".github/workflows/ci.yml", "state": "active"},
			},
		})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/workflows/88") ||
		strings.EqualFold(subPath, "/actions/workflows/ci.yml")):
		write(http.StatusOK, map[string]any{"id": 88, "name": "CI Build", "path": ".github/workflows/ci.yml", "state": "active"})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs") ||
		strings.EqualFold(subPath, "/actions/workflows/88/runs") ||
		strings.EqualFold(subPath, "/actions/workflows/ci.yml/runs")):
		st.mu.Lock()
		st.lastRunsQuery = r.URL.RawQuery
		st.mu.Unlock()
		if runsMode == "empty" {
			write(http.StatusOK, map[string]any{"total_count": 0, "workflow_runs": []any{}})
			return
		}
		runs := []map[string]any{
			{
				"id": 100, "name": "Run name 1", "display_title": "Display title 1",
				"workflow_id": 88, "run_number": 12,
				"event": "pull_request", "status": "completed", "conclusion": "failure",
				"head_branch": "main", "head_sha": headSHA,
				"html_url":       "https://github.com/Acme/widgets/actions/runs/100",
				"created_at":     "2024-02-01T00:00:00Z",
				"run_started_at": "2024-02-01T00:01:00Z",
				"updated_at":     "2024-02-01T00:03:35Z",
				"repository":     baseRepo, "head_repository": baseRepo,
			},
			{
				"id": 101, "name": "Run name 2", "display_title": "",
				"head_commit": map[string]any{"message": "Commit fallback title\nsecond line"},
				"workflow_id": 88, "run_number": 13,
				"event": "push", "status": "completed", "conclusion": "success",
				"head_branch": headRef, "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"html_url":   "https://github.com/Acme/widgets/actions/runs/101",
				"created_at": "2024-02-01T01:00:00Z",
				"updated_at": "2024-02-01T01:00:42Z",
				"repository": baseRepo, "head_repository": baseRepo,
			},
		}
		limit := 20
		if p := r.URL.Query().Get("per_page"); p != "" {
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n < len(runs) {
				limit = n
				runs = runs[:limit]
			}
		}
		write(http.StatusOK, map[string]any{"total_count": len(runs), "workflow_runs": runs})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/runs/100"):
		write(http.StatusOK, map[string]any{
			"id": 100, "workflow_id": 88, "name": "Run name 1",
			"event": "pull_request", "status": "completed", "conclusion": "failure",
			"head_branch": headRef, "repository": baseRepo, "head_repository": baseRepo,
			"pull_requests": []any{restPR(42)},
		})

	case r.Method == http.MethodPost && strings.EqualFold(subPath, "/actions/runs/100/rerun"):
		st.writes.Add(1)
		write(http.StatusCreated, map[string]any{})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/runs/100/jobs"):
		write(http.StatusOK, map[string]any{"jobs": []any{
			map[string]any{"id": 201, "run_id": 100, "name": "lint", "conclusion": "success"},
			map[string]any{"id": 202, "run_id": 100, "name": "unit", "conclusion": "failure"},
			map[string]any{"id": 203, "run_id": 100, "name": "e2e", "conclusion": "timed_out"},
		}})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/runs/102/jobs"):
		write(http.StatusOK, map[string]any{"jobs": []any{
			map[string]any{"id": 204, "run_id": 102, "name": "archive-build", "conclusion": "failure"},
		}})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/jobs/202/logs") || strings.EqualFold(subPath, "/actions/jobs/203/logs")):
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, st.smallLog)

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/jobs/204/logs"):
		http.Redirect(w, r, "/archive.zip", http.StatusFound)

	default:
		t.Errorf("unexpected fake GitHub REST request: %s %s", r.Method, r.URL.RequestURI())
		write(http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

func (st *ghFixtureState) serveGraphQL(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	_ = json.Unmarshal(rawBody, &req)
	q := req.Query

	st.mu.Lock()
	prMode := st.prMode
	issMode := st.issueMode
	multiPage := st.multiPage
	customBodyActive := st.customBodyActive
	customBody := st.customBody
	headRef := st.prHeadRef
	headSHA := st.prHeadSHA
	st.mu.Unlock()

	cursor, _ := req.Variables["cursor"].(string)
	if cursor == "" {
		cursor, _ = req.Variables["endCursor"].(string)
	}

	if ownerVar, ok := req.Variables["owner"].(string); ok && ownerVar != "" && !strings.EqualFold(ownerVar, "Acme") {
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"type": "NOT_FOUND", "message": "unexpected owner " + ownerVar}}})
		return
	}
	for _, rk := range []string{"repo", "name"} {
		if repoVar, ok := req.Variables[rk].(string); ok && repoVar != "" && !strings.EqualFold(repoVar, "widgets") {
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"type": "NOT_FOUND", "message": "unexpected repo " + repoVar}}})
			return
		}
	}

	// GatewayCreateIssue / gh IssueCreate / PR mutations via GraphQL (for gh oracle).
	switch {
	case strings.Contains(q, "GatewayCreateIssue"):
		st.writes.Add(1)
		inMap, _ := req.Variables["input"].(map[string]any)
		st.mu.Lock()
		st.lastCreatedIss = inMap
		st.mu.Unlock()
		title, _ := inMap["title"].(string)
		labelIDs, _ := inMap["labelIds"].([]any)
		var labelNodes []any
		for _, id := range labelIDs {
			if id == "UNKNOWN" {
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"type": "NOT_FOUND"}}})
				return
			}
			labelNodes = append(labelNodes, map[string]any{"id": id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"createIssue": map[string]any{"issue": map[string]any{
			"number": 7, "state": "OPEN", "title": title,
			"url":        "https://github.com/Acme/widgets/issues/7",
			"repository": map[string]any{"databaseId": testGHRepoID},
			"labels":     map[string]any{"nodes": labelNodes},
		}}}})
		return

	case strings.Contains(q, "GatewayIssueLabels"):
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": testGHRepoID, "id": "REPO_123", "nameWithOwner": testGHRepo, "viewerPermission": "WRITE",
			"labels": map[string]any{
				"nodes": []any{
					map[string]any{"id": "L_alpha", "name": "Alpha"},
					map[string]any{"id": "L_bug", "name": "bug"},
					map[string]any{"id": "L_docs", "name": "docs"},
					map[string]any{"id": "L_zeta", "name": "Zeta"},
				},
				"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
			},
		}}})
		return

	case strings.Contains(q, "GatewayMergeGuard"):
		inQ := prMode == "queue"
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": strconv.FormatInt(testGHRepoID, 10), "nameWithOwner": testGHRepo,
			"item": map[string]any{
				"number": 42, "headRefName": headRef, "headRefOid": headSHA, "baseRefName": "main",
				"isInMergeQueue": inQ, "isMergeQueueEnabled": inQ,
				"baseRepository": map[string]any{"databaseId": testGHRepoID},
				"headRepository": map[string]any{"databaseId": testGHRepoID},
			},
		}}})
		return
	}

	// Record GraphQL mutations issued directly by the `gh 2.46.0` oracle.
	for _, mut := range []string{
		"createPullRequest", "updatePullRequest", "closePullRequest", "reopenPullRequest",
		"mergePullRequest", "addComment", "createIssue", "closeIssue", "reopenIssue",
	} {
		if strings.Contains(q, mut) {
			st.writes.Add(1)
			if mut == "closePullRequest" {
				st.mu.Lock()
				st.prMode = "closed"
				prMode = "closed"
				st.mu.Unlock()
			} else if mut == "reopenPullRequest" {
				st.mu.Lock()
				st.prMode = "populated"
				prMode = "populated"
				st.mu.Unlock()
			} else if mut == "closeIssue" {
				st.mu.Lock()
				st.issueMode = "closed"
				issMode = "closed"
				st.mu.Unlock()
			} else if mut == "reopenIssue" {
				st.mu.Lock()
				st.issueMode = "populated"
				issMode = "populated"
				st.mu.Unlock()
			}
			break
		}
	}

	page := func(total int, nextCursor string, nodes ...any) map[string]any {
		if nodes == nil {
			nodes = []any{}
		}
		return map[string]any{
			"nodes":      nodes,
			"totalCount": total,
			"pageInfo":   map[string]any{"hasNextPage": nextCursor != "", "endCursor": nextCursor},
		}
	}

	labelCatalog := map[string]map[string]any{
		"Alpha": {"id": "L_alpha", "name": "Alpha", "description": "First", "color": "112233"},
		"bug":   {"id": "L_bug", "name": "bug", "description": "Bug report", "color": "d73a4a"},
		"docs":  {"id": "L_docs", "name": "docs", "description": nil, "color": "0075ca"},
		"Zeta":  {"id": "L_zeta", "name": "Zeta", "description": "Last", "color": "eeeeee"},
	}
	labelAliases := map[string]string{}
	for _, m := range fakeLabelAliasRe.FindAllStringSubmatch(q, -1) {
		labelAliases[m[1]] = m[2]
	}

	mkComment := func(idx int, authorLogin, assoc, body string, edited, minimized bool) map[string]any {
		var author any
		if authorLogin != "" {
			author = map[string]any{"__typename": "User", "id": "U_" + authorLogin, "login": authorLogin, "name": strings.ToUpper(authorLogin[:1]) + authorLogin[1:]}
		}
		minReason := any(nil)
		if minimized {
			minReason = "OUTDATED"
		}
		ts := time.Date(2024, 2, 1, 2, 0, 0, 0, time.UTC).Add(time.Duration(idx) * time.Minute).Format(time.RFC3339)
		return map[string]any{
			"id":                  fmt.Sprintf("C_%03d", idx),
			"author":              author,
			"authorAssociation":   assoc,
			"body":                body,
			"createdAt":           ts,
			"includesCreatedEdit": edited,
			"isMinimized":         minimized,
			"minimizedReason":     minReason,
			"reactionGroups":      []any{},
			"url":                 fmt.Sprintf("https://github.com/%s/pull/42#issuecomment-%d", testGHRepo, idx),
			"viewerDidAuthor":     false,
		}
	}

	var allComments []any
	if multiPage {
		// 105 comments across 2 pages of 100 + 5, including a minimized comment and ghost author.
		for idx := 1; idx <= 105; idx++ {
			author := "frank"
			if idx == 3 {
				author = ""
			}
			allComments = append(allComments, mkComment(idx, author, "CONTRIBUTOR", fmt.Sprintf("Comment #%d body", idx), idx == 2, idx == 4))
		}
	} else {
		cBody1 := "First conversation comment"
		if customBodyActive {
			cBody1 = customBody
		} else if prMode == "scrub" || issMode == "scrub" {
			cBody1 = "Secret gwd_0123456789abcdef0123456789abcdef0123456789A and \x1b[32mgreen\x1b[0m\u202e"
		}
		allComments = []any{
			mkComment(1, "frank", "CONTRIBUTOR", cBody1, false, false),
			mkComment(2, "grace", "NONE", "Second conversation comment", true, false),
			mkComment(3, "mallory", "NONE", "Hidden comment", false, true),
		}
	}

	commentConn := func() map[string]any {
		if prMode == "empty" && strings.Contains(q, "pullRequest") || issMode == "empty" && !strings.Contains(q, "pullRequest") {
			return page(0, "")
		}
		total := len(allComments)
		if !multiPage {
			return page(total, "", allComments...)
		}
		if cursor == "" {
			return page(total, "cursor-p2", allComments[:100]...)
		}
		return page(total, "", allComments[100:]...)
	}()

	prState := "OPEN"
	prClosed := false
	var prClosedAt any
	prDraft := false
	prMerged := false
	var prMergedAt, prMergedBy, prMergeCommit any
	switch prMode {
	case "draft":
		prDraft = true
	case "closed":
		prState = "CLOSED"
		prClosed = true
		prClosedAt = "2024-02-02T00:00:00Z"
	case "merged":
		prState = "MERGED"
		prClosed = true
		prClosedAt = "2024-02-02T00:00:00Z"
		prMerged = true
		prMergedAt = "2024-02-02T00:00:00Z"
		prMergedBy = map[string]any{"__typename": "Bot", "login": "merge-bot"}
		prMergeCommit = map[string]any{"oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	}

	prBody := "PR line 1\nPR line 2"
	prTitle := "Fix widget rendering"
	if customBodyActive {
		prBody = customBody
	} else if prMode == "scrub" {
		prTitle = "PR \x1b[31mtitle\x1b[0m \x1b[31\x18Error \u009b32mC1 \u009d0;osc\u009c \u202eBIDI \U000e0001TAG"
		prBody = "line1\r\n\tline2\nToken gwh_" + strings.Repeat("a", 60) +
			"\nSplit gwc_0123456789\u200babcdef0123456789abcdef0123456789A" +
			"\n-----BEGIN PRIVATE KEY-----\n\x1b]0;-----END PRIVATE KEY-----\x07\nINERT_PR_KEY_LINE_ONE==\nINERT_PR_KEY_LINE_TWO=="
	}

	checksNodes := []any{
		map[string]any{
			"id": "CHK_1", "__typename": "CheckRun", "name": "unit-tests",
			"status": "COMPLETED", "conclusion": "SUCCESS",
			"startedAt": "2024-02-01T00:01:00Z", "completedAt": "2024-02-01T00:02:00Z",
			"detailsUrl": "https://github.com/Acme/widgets/actions/runs/100/job/202",
			"checkSuite": map[string]any{"workflowRun": map[string]any{"workflow": map[string]any{"name": "CI Build"}}},
		},
		map[string]any{
			"id": "CHK_2", "__typename": "CheckRun", "name": "pending-lint",
			"status": "IN_PROGRESS", "conclusion": nil,
			"startedAt": "2024-02-01T00:01:10Z", "completedAt": nil, "detailsUrl": nil,
			"checkSuite": nil,
		},
		map[string]any{
			"id": "CHK_3", "__typename": "StatusContext", "context": "external/cla",
			"state": "SUCCESS", "targetUrl": "https://cla.example.com/42",
			"createdAt": "2024-02-01T00:01:05Z", "description": "CLA signed",
		},
	}

	assigneesConn := page(2, "",
		map[string]any{"__typename": "User", "id": "U_zoe", "login": "zoe", "name": "Zoe"},
		map[string]any{"__typename": "User", "id": "U_bob", "login": "bob", "name": nil},
	)
	labelsConn := page(3, "", labelCatalog["Zeta"], labelCatalog["bug"], labelCatalog["Alpha"])
	projectsConn := page(2, "",
		map[string]any{"id": "PI_1", "project": map[string]any{"id": "P_1", "title": "Roadmap"}, "status": map[string]any{"optionId": "OPT_1", "name": "In Progress"}},
		map[string]any{"id": "PI_2", "project": map[string]any{"id": "P_2", "title": "Backlog"}, "status": nil},
	)
	milestoneVal := any(map[string]any{"number": 5, "title": "v1.0", "description": nil, "dueOn": nil})
	r1Body := "Ship it"
	if customBodyActive {
		r1Body = customBody
	}
	reviewsConn := page(7, "",
		// Author self-review (excluded from reviewers summary, included in --comments)
		map[string]any{"id": "R_0", "databaseId": "20", "author": map[string]any{"__typename": "User", "login": "alice"}, "authorAssociation": "OWNER", "state": "COMMENTED", "body": "Self note", "submittedAt": "2024-02-01T01:00:00Z", "commit": map[string]any{"oid": headSHA}, "reactionGroups": []any{}},
		// Approved reviewer
		map[string]any{"id": "R_1", "databaseId": "21", "author": map[string]any{"__typename": "User", "login": "dave"}, "authorAssociation": "MEMBER", "state": "APPROVED", "body": r1Body, "submittedAt": "2024-02-01T02:01:30Z", "commit": map[string]any{"oid": headSHA}, "reactionGroups": []any{}},
		// Empty COMMENTED review (omitted from --comments)
		map[string]any{"id": "R_2", "databaseId": "22", "author": map[string]any{"__typename": "User", "login": "carol"}, "authorAssociation": "MEMBER", "state": "COMMENTED", "body": "", "submittedAt": "2024-02-01T02:05:00Z", "commit": nil, "reactionGroups": []any{}},
		// Changes requested with empty body (included in --comments!)
		map[string]any{"id": "R_3", "databaseId": "23", "author": map[string]any{"__typename": "User", "login": "heidi"}, "authorAssociation": "COLLABORATOR", "state": "CHANGES_REQUESTED", "body": "", "submittedAt": "2024-02-01T02:10:00Z", "commit": nil, "reactionGroups": []any{}},
		// Ghost dismissed review
		map[string]any{"id": "R_4", "databaseId": "24", "author": nil, "authorAssociation": "NONE", "state": "DISMISSED", "body": "Old feedback", "submittedAt": "2024-02-01T01:30:00Z", "commit": nil, "reactionGroups": []any{}},
		// Reviewer whose earlier APPROVED review is superseded by a newer PENDING review (last-review-wins -> suppressed in text, submittedAt: null in --json!)
		map[string]any{"id": "R_5", "databaseId": "25", "author": map[string]any{"__typename": "User", "login": "ivan"}, "authorAssociation": "MEMBER", "state": "APPROVED", "body": "Earlier approval", "submittedAt": "2024-02-01T01:45:00Z", "commit": map[string]any{"oid": headSHA}, "reactionGroups": []any{}},
		map[string]any{"id": "R_6", "databaseId": "26", "author": map[string]any{"__typename": "User", "login": "ivan"}, "authorAssociation": "MEMBER", "state": "PENDING", "body": "", "submittedAt": nil, "commit": nil, "reactionGroups": []any{}},
	)
	requestsConn := page(2, "",
		map[string]any{"id": "REQ_1", "requestedReviewer": map[string]any{"__typename": "User", "login": "erin"}},
		map[string]any{"id": "REQ_2", "requestedReviewer": map[string]any{"__typename": "Team", "name": "Core", "slug": "core", "organization": map[string]any{"login": "Acme"}}},
	)
	if prMode == "bot_reviewers" {
		requestsConn = page(4, "",
			map[string]any{"id": "REQ_1", "requestedReviewer": map[string]any{"__typename": "User", "login": "erin"}},
			map[string]any{"id": "REQ_2", "requestedReviewer": map[string]any{"__typename": "Bot", "login": "copilot-swe-agent"}},
			map[string]any{"id": "REQ_3", "requestedReviewer": map[string]any{"__typename": "Mannequin", "login": "manny"}},
			map[string]any{"id": "REQ_4", "requestedReviewer": map[string]any{"__typename": "EnterpriseTeam", "name": "Ent Core", "slug": "ent-core"}},
		)
	}
	reactionsVal := []any{map[string]any{"content": "THUMBS_UP", "users": map[string]any{"totalCount": 3}}}
	reviewDecision := any("APPROVED")
	autoMergeVal := any(map[string]any{
		"authorEmail": "enabler@example.com", "commitBody": nil, "commitHeadline": "Merge #42",
		"mergeMethod": "SQUASH", "enabledAt": "2024-02-01T03:00:00Z",
		"enabledBy": map[string]any{"__typename": "User", "id": "U_enabler", "login": "enabler", "name": "Enabler"},
	})
	potentialMerge := any(map[string]any{"oid": "cccccccccccccccccccccccccccccccccccccccc"})
	headRepoVal := any(map[string]any{"id": "REPO_123", "name": "widgets"})

	if prMode == "empty" {
		prBody = ""
		assigneesConn = page(0, "")
		labelsConn = page(0, "")
		projectsConn = page(0, "")
		milestoneVal = nil
		reviewsConn = page(0, "")
		requestsConn = page(0, "")
		reactionsVal = []any{}
		checksNodes = []any{}
		reviewDecision = nil
		autoMergeVal = nil
		potentialMerge = nil
		headRepoVal = nil
	}

	prObj := map[string]any{
		"__typename": "PullRequest",
		"id":         "PR_42", "number": 42, "title": prTitle, "body": prBody,
		"state": prState, "closed": prClosed, "closedAt": prClosedAt,
		"url":               "https://github.com/Acme/widgets/pull/42",
		"author":            map[string]any{"__typename": "User", "id": "U_alice", "login": "alice", "name": "Alice"},
		"authorAssociation": "OWNER",
		"createdAt":         "2024-02-01T00:00:00Z", "updatedAt": "2024-02-01T04:00:00Z",
		"additions": 31, "deletions": 4, "changedFiles": 3,
		"isDraft": prDraft, "merged": prMerged, "mergedAt": prMergedAt, "mergedBy": prMergedBy,
		"baseRefName": "main", "baseRefOid": headSHA,
		"headRefName": headRef, "headRefOid": headSHA,
		"headRepository":      headRepoVal,
		"headRepositoryOwner": map[string]any{"__typename": "Organization", "id": "ORG_1", "login": "Acme"},
		"isCrossRepository":   false, "maintainerCanModify": true,
		"mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN",
		"reviewDecision":       reviewDecision,
		"mergeCommit":          prMergeCommit,
		"potentialMergeCommit": potentialMerge,
		"autoMergeRequest":     autoMergeVal,
		"reactionGroups":       reactionsVal,
		"milestone":            milestoneVal,
		// Both gh-native field names and gateway connection aliases:
		"assignees":      assigneesConn,
		"assigneePage":   assigneesConn,
		"labels":         labelsConn,
		"labelPage":      labelsConn,
		"projectCards":   page(0, ""),
		"projectItems":   projectsConn,
		"projectPage":    projectsConn,
		"reviews":        reviewsConn,
		"reviewPage":     reviewsConn,
		"reviewRequests": requestsConn,
		"requestPage":    requestsConn,
		"comments":       commentConn,
		"commentPage":    commentConn,
		"page":           commentConn,
		"commits": map[string]any{
			"totalCount": 1,
			"nodes": []any{map[string]any{"commit": map[string]any{
				"oid": headSHA,
				"statusCheckRollup": map[string]any{
					"contexts": page(len(checksNodes), "", checksNodes...),
					"page":     page(len(checksNodes), "", checksNodes...),
				},
			}}},
		},
		"checks": map[string]any{
			"nodes": []any{map[string]any{"commit": map[string]any{
				"oid": headSHA,
				"statusCheckRollup": map[string]any{
					"page": page(len(checksNodes), "", checksNodes...),
				},
			}}},
		},
	}

	issState := "OPEN"
	issClosed := false
	var issClosedAt, issReason any
	if issMode == "closed" {
		issState = "CLOSED"
		issClosed = true
		issClosedAt = "2024-02-02T00:00:00Z"
		issReason = "NOT_PLANNED"
	}
	issBody := "Issue line 1\nIssue line 2"
	issTitle := "Widget crash on startup"
	if customBodyActive {
		issBody = customBody
	} else if issMode == "scrub" {
		issTitle = "Issue \x1b[33mwarn\x1b[0m \u009b31\x1aError"
		issBody = "Intro before key\nBootstrap gwc_0123456789abcdef0123456789abcdef0123456789A\n" +
			"-----BEGIN\u200b " + strings.Repeat("L", 72) + " PRIVATE KEY-----\nINERT_ISS_KEY_\u200cLINE_ONE==\nINERT_ISS_KEY_LINE_TWO=="
	}
	issAssignees := assigneesConn
	issLabels := labelsConn
	issProjects := projectsConn
	issMilestone := milestoneVal
	issReactions := reactionsVal
	if issMode == "empty" {
		issBody = ""
		issAssignees = page(0, "")
		issLabels = page(0, "")
		issProjects = page(0, "")
		issMilestone = nil
		issReactions = []any{}
	}
	issObj := map[string]any{
		"__typename": "Issue",
		"id":         "ISS_7", "number": 7, "title": issTitle, "body": issBody,
		"state": issState, "closed": issClosed, "closedAt": issClosedAt, "stateReason": issReason,
		"url":               "https://github.com/Acme/widgets/issues/7",
		"author":            map[string]any{"__typename": "User", "id": "U_alice", "login": "alice", "name": "Alice"},
		"authorAssociation": "OWNER",
		"createdAt":         "2024-02-01T00:00:00Z", "updatedAt": "2024-02-01T04:00:00Z",
		"reactionGroups": issReactions,
		"milestone":      issMilestone,
		"assignees":      issAssignees,
		"assigneePage":   issAssignees,
		"labels":         issLabels,
		"labelPage":      issLabels,
		"projectCards":   page(0, ""),
		"projectItems":   issProjects,
		"projectPage":    issProjects,
		"comments":       commentConn,
		"commentPage":    commentConn,
		"page":           commentConn,
	}

	selectedItem := issObj
	if strings.Contains(q, "pullRequest(") {
		selectedItem = prObj
	}

	repoObj := map[string]any{
		"id": "REPO_123", "databaseId": strconv.FormatInt(testGHRepoID, 10),
		"name": "widgets", "nameWithOwner": testGHRepo,
		"owner":            map[string]any{"login": "Acme"},
		"hasIssuesEnabled": true, "description": "", "hasWikiEnabled": false,
		"viewerPermission":   "WRITE",
		"defaultBranchRef":   map[string]any{"name": "main"},
		"parent":             nil,
		"mergeCommitAllowed": true, "rebaseMergeAllowed": true, "squashMergeAllowed": true,
		"pullRequest":        prObj,
		"issue":              issObj,
		"issueOrPullRequest": issObj,
		"item":               selectedItem,
		"__resolve_label": func(alias, _ string) any {
			return labelCatalog[labelAliases[alias]]
		},
	}

	commentURL := "https://github.com/Acme/widgets/issues/7#issuecomment-99"
	if inMap, ok := req.Variables["input"].(map[string]any); ok {
		if sid, _ := inMap["subjectId"].(string); sid == "PR_42" {
			commentURL = "https://github.com/Acme/widgets/pull/42#issuecomment-99"
		}
	}

	rootData := map[string]any{
		"repository": repoObj,
		"node":       issObj,
		"PullRequest": map[string]any{"fields": []any{
			map[string]any{"name": "statusCheckRollup"},
			map[string]any{"name": "isInMergeQueue"},
		}},
		"StatusCheckRollupContextConnection": map[string]any{"fields": []any{map[string]any{"name": "checkRunCount"}}},
		"WorkflowRun":                        map[string]any{"fields": []any{map[string]any{"name": "url"}}},
		"createPullRequest":                  map[string]any{"pullRequest": prObj},
		"updatePullRequest":                  map[string]any{"__typename": "UpdatePullRequestPayload", "pullRequest": prObj},
		"closePullRequest":                   map[string]any{"pullRequest": prObj},
		"reopenPullRequest":                  map[string]any{"pullRequest": prObj},
		"mergePullRequest":                   map[string]any{"clientMutationId": "", "pullRequest": prObj},
		"addComment":                         map[string]any{"commentEdge": map[string]any{"node": map[string]any{"id": "IC_99", "url": commentURL}}},
		"createIssue":                        map[string]any{"issue": issObj},
		"closeIssue":                         map[string]any{"issue": issObj},
		"reopenIssue":                        map[string]any{"issue": issObj},
	}

	frags, sel := parseTestGQLSelection(q)
	proj := projectTestGQL(rootData, sel, frags)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": proj})
}

type ghGatewayHarness struct {
	origin       string
	pinFile      string
	token        string
	mgr          *credservice.Manager
	ghSvc        *ghsvc.Service
	upstream     *fakeGitHubUpstream
	gatewayHits  atomic.Int64
	renewHits    atomic.Int64
	failRenew503 atomic.Bool

	clockMu sync.Mutex
	now     time.Time
}

func (h *ghGatewayHarness) Now() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.now
}

func (h *ghGatewayHarness) SetNow(ts time.Time) {
	h.clockMu.Lock()
	h.now = ts
	h.clockMu.Unlock()
}

func startGHGatewayHarness(t *testing.T, baseNow time.Time, certLifetime, maxAge time.Duration) *ghGatewayHarness {
	t.Helper()
	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("gh-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvTLSCert, pinFile := sshTestServerCert(t, dir, baseNow)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + rawLn.Addr().String()
	token := "gwc_gh_test_bootstrap_secret_token____________A"

	// Enrolled slug "agent" gets name "agent-00000000", so owned branch prefix is "agent/agent-00000000/".
	state := newGHFixtureState(t, "agent/agent-00000000/fix")
	upstream := startFakeGitHubUpstream(t, state)

	h := &ghGatewayHarness{
		origin:   origin,
		pinFile:  pinFile,
		token:    token,
		upstream: upstream,
		now:      baseNow,
	}

	cfg := &config.Config{
		Instance: "gh-test-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://approve.example.internal",
		},
		Agent:     config.AgentConfig{HTTPSOrigin: origin},
		IDP:       config.IDPConfig{Issuer: "https://idp.example.com", ClientID: "gw"},
		Lifetimes: config.LifetimesConfig{Access: config.Duration(2 * time.Hour)},
		GitHub: githubpolicy.GitHubConfig{
			Token:      testGHGatewayToken,
			APIBaseURL: upstream.httpURL,
			Repos: map[string]githubpolicy.RepoPolicy{
				"acme/widgets": {AllowedBases: []string{"main"}},
			},
		},
		CredentialGroups: map[string][]string{
			"auto-github": {"github:* acme/widgets"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:admin"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:admin"}},
			"auto-github":              {None: true},
		},
		Clients: map[string]config.ClientConfig{
			"dev": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(certLifetime),
			MaxIdentityAge:  config.Duration(maxAge),
			EnrollRateLimit: 100,
		},
	}

	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithClock(h.Now),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			if strings.EqualFold(slug, testGHRepo) {
				return testGHRepoID, nil
			}
			return 0, githubpolicy.ErrRepoNotFound
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	h.mgr = mgr
	h.ghSvc = ghsvc.NewService(mgr, nil, ghsvc.WithBaseURL(upstream.httpURL), ghsvc.WithAllowInsecureHTTP())
	agentHandler := mgr.AgentHandler(h.ghSvc.AgentOperations())

	agentOpts := mgr.AgentTLSOptions()
	agentOpts.Time = h.Now
	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, agentOpts)
	if err != nil {
		_ = rawLn.Close()
		_ = mgr.Close()
		t.Fatal(err)
	}
	agentLn := tls.NewListener(rawLn, tlsCfg)

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version, ok := strings.CutPrefix(r.UserAgent(), "gw/"); !ok || version == "" {
			t.Errorf("%s %s: unexpected User-Agent %q", r.Method, r.URL.Path, r.UserAgent())
		}
		h.gatewayHits.Add(1)
		if r.URL.Path == "/gw/v1/renew" {
			h.renewHits.Add(1)
			if h.failRenew503.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"renew unavailable"}}`))
				return
			}
		}
		agentHandler.ServeHTTP(w, r)
	})

	srv := &http.Server{Handler: wrapped}
	go func() { _ = srv.Serve(agentLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = mgr.Close()
	})
	return h
}

func (h *ghGatewayHarness) enrollWorkspace(t *testing.T, wsDir, slug string) gwclient.InitResult {
	t.Helper()
	res, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd:  wsDir,
		Slug: slug,
		Getenv: func(k string) string {
			return map[string]string{
				gwclient.EnvOrigin:      h.origin,
				gwclient.EnvServerCert:  h.pinFile,
				gwclient.EnvClientToken: h.token,
			}[k]
		},
		Now: h.Now,
	})
	if err != nil {
		t.Fatalf("gwclient.Init: %v", err)
	}
	return res
}

func (h *ghGatewayHarness) getenvMap(extra map[string]string) gwclient.GetenvFunc {
	base := map[string]string{
		"PATH":                 "/usr/bin:/bin",
		gwclient.EnvOrigin:     h.origin,
		gwclient.EnvServerCert: h.pinFile,
	}
	for k, v := range extra {
		base[k] = v
	}
	return func(k string) string { return base[k] }
}

func (h *ghGatewayHarness) grantPairs(t *testing.T, wsDir string, pairs ...string) {
	t.Helper()
	var out, errOut bytes.Buffer
	argv := append([]string{"request"}, pairs...)
	code := run(t.Context(), argv, wsDir, h.getenvMap(nil), &out, &errOut, h.Now)
	if code != exitOK {
		t.Fatalf("grant %v failed: code=%d out=%q err=%q", pairs, code, out.String(), errOut.String())
	}
}

func installPoisonGH(t *testing.T, binDir string) string {
	t.Helper()
	marker := filepath.Join(binDir, "real-gh-was-invoked")
	script := fmt.Sprintf("#!/bin/sh\necho invoked > %q\nexit 99\n", marker)
	ghPath := filepath.Join(binDir, "gh")
	if err := os.WriteFile(ghPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return marker
}

// TestGHOfflineAndDispatchGroup1 covers §8 Group 1 across all four workspace
// states (no state, stale valid leaf with renewal offline, expired leaf, and
// healthy enrolled workspace), verifying offline nested help, zero gateway
// requests on parse/unsupported/validation errors, poison `gh` PATH immunity,
// literal `gw` verb operands, and wrapper-mode warning suppression.
func TestGHOfflineAndDispatchGroup1(t *testing.T) {
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	poisonBinDir := filepath.Join(root, "poison-bin")
	if err := os.Mkdir(poisonBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	poisonMarker := installPoisonGH(t, poisonBinDir)
	safePATH := poisonBinDir + ":/usr/bin:/bin"

	now := time.Now().UTC().Truncate(time.Second)

	// 1. No .gw state
	noStateDir := filepath.Join(root, "no-state")
	if err := os.Mkdir(noStateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 2. Healthy setup
	healthyGW := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	healthyDir := filepath.Join(root, "healthy")
	if err := os.Mkdir(healthyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	healthyGW.enrollWorkspace(t, healthyDir, "agent")

	// 3. Stale valid leaf (36h old) with renewal endpoint unreachable
	staleTime := now.Add(-36 * time.Hour)
	staleGW := startGHGatewayHarness(t, staleTime, 7*24*time.Hour, 30*24*time.Hour)
	staleDir := filepath.Join(root, "stale")
	if err := os.Mkdir(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleGW.enrollWorkspace(t, staleDir, "agent")
	_ = staleGW.mgr.Close()

	// 4. Expired leaf (enrolled 10d ago with 48h cert lifetime)
	expiredTime := now.Add(-10 * 24 * time.Hour)
	expiredGW := startGHGatewayHarness(t, expiredTime, 48*time.Hour, 30*24*time.Hour)
	expiredDir := filepath.Join(root, "expired")
	if err := os.Mkdir(expiredDir, 0o755); err != nil {
		t.Fatal(err)
	}
	expiredGW.enrollWorkspace(t, expiredDir, "agent")
	expiredGW.SetNow(now)

	type wsCase struct {
		name string
		dir  string
		env  []string
	}
	workspaces := []wsCase{
		{
			name: "no_state",
			dir:  noStateDir,
			env:  []string{"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C"},
		},
		{
			name: "stale_renewal_offline",
			dir:  staleDir,
			env: []string{
				"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=https://127.0.0.1:1",
				gwclient.EnvServerCert + "=" + staleGW.pinFile,
			},
		},
		{
			name: "expired_leaf",
			dir:  expiredDir,
			env: []string{
				"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=" + expiredGW.origin,
				gwclient.EnvServerCert + "=" + expiredGW.pinFile,
			},
		},
		{
			name: "healthy",
			dir:  healthyDir,
			env: []string{
				"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=" + healthyGW.origin,
				gwclient.EnvServerCert + "=" + healthyGW.pinFile,
			},
		},
	}

	helpArgvs := [][]string{
		{"--help"},
		{"help", "gh"},
		{"help", "ci-log"},
		{"ci-log", "--help"},
		{"ci-log", "-h"},
		{"gh"},
		{"gh", "--help"},
		{"gh", "-h"},
		{"gh", "help"},
		{"gh", "pr"},
		{"gh", "issue"},
		{"gh", "run"},
		{"gh", "pr", "--help"},
		{"gh", "pr", "view", "--help"},
		{"gh", "pr", "new", "--help"},
		{"gh", "-R", "Acme/widgets", "pr", "view", "--help"},
		{"gh", "pr", "--repo", "Acme/widgets", "view", "--help"},
		{"gh", "pr", "view", "-R", "Acme/widgets", "--help"},
		{"gh", "help", "pr", "merge"},
		{"gh", "help", "issue", "new"},
		{"gh", "help", "run", "ls"},
	}

	offlineGHRejects := [][]string{
		{"gh", "api", "user"},
		{"gh", "auth", "status"},
		{"gh", "bogus"},
		{"gh", "pr", "list"},
		{"gh", "pr", "bogus"},
		{"gh", "run", "view", "100", "--log"},
		{"gh", "run", "view", "100", "--log-failed"},
		{"gh", "pr", "view", "42", "--web"},
		{"gh", "pr", "view", "42", "--jq", ".title"},
		{"gh", "pr", "view", "42", "--template", "{{.title}}"},
		{"gh", "pr", "view", "--bogus"},
		{"gh", "pr", "view", "42", "--json"},
		{"gh", "pr", "view", "42", "--json", "bogusField"},
		{"gh", "issue", "view", "7", "--json", "stateReason"},
		{"gh", "run", "list", "--json", "bogusField"},
		{"gh", "issue", "create", "--title", "Only title"},
		{"gh", "pr", "create", "--title", "Only title"},
		{"gh", "pr", "edit", "42"},
		{"gh", "pr", "comment", "42"},
		{"gh", "issue", "comment", "7"},
		{"gh", "pr", "merge", "42", "--squash"},
		{"gh", "pr", "merge", "42", "--match-head-commit", testGHHeadSHA},
		{"gh", "run", "list", "--limit", "0"},
		{"gh", "run", "list", "--limit", "101"},
		{"gh", "run", "list", "--status", "bogus"},
		{"gh", "run", "rerun", "100", "--failed"},
		{"gh", "run", "rerun", "100", "--job", "202"},
		{"gh", "-R", "Acme/widgets", "pr", "view", "https://github.com/Acme/widgets/pull/42"},
		{"gh", "-R", "Acme/widgets", "pr", "view", "agent/agent-00000000/fix"},
		{"gh", "-R", "gitlab.com/Acme/widgets", "pr", "view", "42"},
		// Literal gw verb names passed after -- as operands to gh pr view fail in gh parser (status 1, not gw's parser).
		{"gh", "-R", "Acme/widgets", "pr", "view", "--", "doctor"},
		{"gh", "-R", "Acme/widgets", "pr", "view", "--", "--help"},
		{"gh", "--bogus", "--help"},
		{"gh", "pr", "--bogus", "--help"},
		{"gh", "pr", "view", "42", "--bogus", "--help"},
		{"gh", "pr", "view", "--help", "-R"},
		{"gh", "pr", "create", "-t", "--help", "--unknown"},
		{"gh", "pr", "-c", "view", "42"},
		{"gh", "--unknown", "pr", "view", "42"},
		{"gh", "help", "pr", "--bogus"},
		{"gh", "pr", "view", "42", "--json", "title,"},
		{"gh", "pr", "view", "42", "--json", " title"},
		{"gh", "pr", "view", "42", "--json", "bogus", "--json", "title"},
		{"gh", "issue", "create", "-t", "T", "-b", "B", "-l", `a"b`},
	}

	healthyBaseline := healthyGW.gatewayHits.Load()
	expiredBaseline := expiredGW.gatewayHits.Load()

	for _, ws := range workspaces {
		t.Run(ws.name, func(t *testing.T) {
			for _, argv := range helpArgvs {
				code, out, errOut := runSubprocess(t, ws.dir, ws.env, nil, gwBin, argv...)
				if code != 0 || len(out) == 0 || len(errOut) != 0 {
					t.Fatalf("offline help %v in %s: code=%d out=%q err=%q", argv, ws.name, code, out, errOut)
				}
			}
			for _, argv := range offlineGHRejects {
				code, out, errOut := runSubprocess(t, ws.dir, ws.env, nil, gwBin, argv...)
				if code != 1 || len(out) != 0 || len(errOut) == 0 {
					t.Fatalf("offline reject %v in %s: code=%d out=%q err=%q", argv, ws.name, code, out, errOut)
				}
			}
			// gw ci-log offline usage errors exit 2.
			for _, argv := range [][]string{
				{"ci-log"},
				{"ci-log", "--run", "100", "--job", "202", "-R", "Acme/widgets"},
				{"ci-log", "--run", "0", "-R", "Acme/widgets"},
				{"ci-log", "--unknown-flag"},
				{"ci-log", "--unknown-flag", "--help"},
				{"ci-log", "--run", "--help", "--unknown-flag"},
			} {
				code, out, errOut := runSubprocess(t, ws.dir, ws.env, nil, gwBin, argv...)
				if code != 2 || len(out) != 0 || len(errOut) == 0 {
					t.Fatalf("offline ci-log reject %v in %s: code=%d out=%q err=%q", argv, ws.name, code, out, errOut)
				}
			}
		})
	}

	if healthyGW.gatewayHits.Load() != healthyBaseline || expiredGW.gatewayHits.Load() != expiredBaseline {
		t.Fatalf("offline paths contacted gateway: healthy=%d->%d expired=%d->%d",
			healthyBaseline, healthyGW.gatewayHits.Load(), expiredBaseline, expiredGW.gatewayHits.Load())
	}
	if _, err := os.Stat(poisonMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("real/PATH gh binary was executed")
	}

	// Unsupported commands/flags include the supported list on stderr.
	for _, argv := range [][]string{
		{"gh", "api", "user"},
		{"gh", "pr", "list"},
		{"gh", "run", "view", "100", "--log"},
		{"gh", "pr", "view", "42", "--web"},
	} {
		_, _, errOut := runSubprocess(t, noStateDir, []string{"HOME=" + home, "PATH=" + safePATH}, nil, gwBin, argv...)
		if !strings.Contains(string(errOut), `Supported "gw gh" commands:`) || !strings.Contains(string(errOut), "gw ci-log") {
			t.Fatalf("%v stderr missing supported command list:\n%s", argv, errOut)
		}
	}

	// Wrapper mode suppresses <=3d enrollment-expiry and advisory 503 renewal warnings on `gw gh`.
	t.Run("wrapper_suppresses_renewal_and_expiry_warnings", func(t *testing.T) {
		enrolledAt := now.Add(-36 * time.Hour)
		// CertLifetime = 48h (12h left at `now`), MaxIdentityAge = 96h (60h <= 3d left at `now`):
		// NeedsRenewal is true (leaf is 36h old and ceiling > NotAfter) AND <=3d enrollment warning is active.
		warnGW := startGHGatewayHarness(t, enrolledAt, 48*time.Hour, 96*time.Hour)
		warnDir := filepath.Join(root, "warn-ws")
		if err := os.Mkdir(warnDir, 0o755); err != nil {
			t.Fatal(err)
		}
		warnGW.enrollWorkspace(t, warnDir, "agent")
		warnGW.failRenew503.Store(true)
		warnGW.SetNow(now)
		warnGW.grantPairs(t, warnDir, "github:read=Acme/widgets")
		warnGW.renewHits.Store(0)

		env := []string{
			"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
			gwclient.EnvOrigin + "=" + warnGW.origin,
			gwclient.EnvServerCert + "=" + warnGW.pinFile,
		}
		code, out, errOut := runSubprocess(t, warnDir, env, nil, gwBin, "gh", "-R", "Acme/widgets", "issue", "view", "7", "--json", "number")
		if code != 0 || string(out) != "{\"number\":7}\n" || len(errOut) != 0 {
			t.Fatalf("wrapper emitted warnings or wrong output: code=%d out=%q err=%q", code, out, errOut)
		}
		if warnGW.renewHits.Load() == 0 {
			t.Fatal("expected advisory renewal attempt on 36h-old leaf")
		}
	})
}

// TestGHInputMutationsStatusesAndSanitizationGroup5 exercises every §5.1 matrix
// row in-process end-to-end through `/gw/v1/github/*`, covering statuses 0/1/2/4,
// exact 256 KiB JSON-escaped cap, stale head, merge queue, unowned/fork PR
// denials, grant hints, literal gw-verb payloads, #94 sanitization/scrubbing,
// and checked output writes.
func TestGHInputMutationsStatusesAndSanitizationGroup5(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state

	root := t.TempDir()
	wsDir := filepath.Join(root, "repo")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Set up a local git repo on branch `agent/agent-00000000/fix` with a wired `insteadOf` rule.
	if out, err := exec.Command("git", "-C", wsDir, "init", "-b", "agent/agent-00000000/fix").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "remote", "add", "origin", "https://github.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "config", "url.ssh://git@gw.invalid/.insteadOf", "https://github.com/").CombinedOutput(); err != nil {
		t.Fatalf("git config insteadOf: %v (%s)", err, out)
	}

	runCLI := func(ctx context.Context, stdin string, extraEnv map[string]string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		var in io.Reader = strings.NewReader(stdin)
		code := runWithOptions(ctx, args, cliOptions{
			cwd:    wsDir,
			getenv: h.getenvMap(extraEnv),
			stdin:  in,
			stdout: &out,
			stderr: &errOut,
			nowFn:  h.Now,
		})
		return code, out.String(), errOut.String()
	}

	// 1. Before enrollment: authentication required -> exit 4!
	code, out, errOut := runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 4 || out != "" || errOut == "" {
		t.Fatalf("unenrolled gw gh: code=%d out=%q err=%q (want 4)", code, out, errOut)
	}

	// Enroll workspace (`agent-00000000`).
	h.enrollWorkspace(t, wsDir, "agent")

	// 2. Enrolled with zero grants: policy/grant refusal -> exit 1 with shell-quoted `gw request` hint (NOT exit 4!).
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 1 || out != "" || !strings.Contains(errOut, `run: gw request 'github:read=Acme/widgets#42'`) {
		t.Fatalf("missing grant gw gh: code=%d out=%q err=%q (want exit 1 with shell-quoted hint)", code, out, errOut)
	}
	// Branch filter containing shell metacharacters is safely single-quoted in the grant hint.
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "run", "list", "-b", "agent/agent-00000000/fix$(id);it's")
	if code != 1 || out != "" || !strings.Contains(errOut, `run: gw request 'github:read=Acme/widgets@agent/agent-00000000/fix$(id);it'"'"'s'`) {
		t.Fatalf("branch grant hint not shell-quoted: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. Cancellation -> exit 2 (including during local git discovery and blocked FIFO --body-file open)!
	canceledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	code, out, _ = runCLI(canceledCtx, "stdin body", nil, "gh", "issue", "create", "-t", "T", "-F", "-")
	if code != 2 || out != "" {
		t.Fatalf("canceled gw gh stdin: code=%d out=%q (want 2)", code, out)
	}
	code, out, _ = runCLI(canceledCtx, "", nil, "gh", "pr", "view", "42")
	if code != 2 || out != "" {
		t.Fatalf("canceled gw gh repo discovery: code=%d out=%q (want 2)", code, out)
	}
	fifoPath := filepath.Join(root, "body.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	fifoCtx, fifoCancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer fifoCancel()
	t.Cleanup(func() {
		// Unblock the background os.Open goroutine cleanly on test exit.
		if wf, err := os.OpenFile(fifoPath, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = wf.Close()
		}
	})
	// Convert deadline/cancel: cancel explicitly after 30ms so errors.Is(err, context.Canceled) holds.
	fifoCancelCtx, cancelFifo := context.WithCancel(fifoCtx)
	time.AfterFunc(25*time.Millisecond, cancelFifo)
	code, out, _ = runCLI(fifoCancelCtx, "", nil, "gh", "-R", "Acme/widgets", "issue", "create", "-t", "T", "-F", fifoPath)
	if code != 2 || out != "" {
		t.Fatalf("canceled FIFO --body-file open: code=%d out=%q (want 2)", code, out)
	}

	// Grant all GitHub permissions on Acme/widgets.
	h.grantPairs(t, wsDir,
		"github:read=Acme/widgets",
		"github:pr=Acme/widgets",
		"github:merge=Acme/widgets",
		"github:issue=Acme/widgets",
		"github:comment=Acme/widgets",
		"github:ci-rerun=Acme/widgets",
	)

	// 4. Exact 256 KiB JSON-escaped request cap on `issue create`.
	st.resetCounters()
	gwBefore := h.gatewayHits.Load()
	const jsonPrefix = `{"repo":"Acme/widgets","title":"CapTest","body":"`
	const jsonSuffix = `"}`
	budget := githubapi.MaxRequestBytes - len(jsonPrefix) - len(jsonSuffix)
	exactEscapedBody := strings.Repeat("<", budget/6) + strings.Repeat("z", budget%6)

	code, out, _ = runCLI(t.Context(), exactEscapedBody+"x", nil, "gh", "issue", "create", "-t", "CapTest", "-F", "-")
	if code != 1 || out != "" || h.gatewayHits.Load() != gwBefore || st.writes.Load() != 0 {
		t.Fatalf("oversized escaped JSON was not rejected before gateway call: code=%d gwHits=%d->%d writes=%d",
			code, gwBefore, h.gatewayHits.Load(), st.writes.Load())
	}

	code, out, errOut = runCLI(t.Context(), exactEscapedBody, nil, "gh", "issue", "create", "-t", "CapTest", "-F", "-")
	if code != 0 || out != "https://github.com/Acme/widgets/issues/7\n" || errOut != "" || st.writes.Load() != 1 {
		t.Fatalf("exact 256 KiB escaped JSON failed: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	// 5. `pr create` using default current local branch, literal gw-verb operands, and `pr new` alias.
	st.resetCounters()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "new", "-dt", "release", "-b", "--wait")
	if code != 0 || out != "https://github.com/Acme/widgets/pull/42\n" || errOut != "" || st.writes.Load() != 1 {
		t.Fatalf("pr new: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}
	st.mu.Lock()
	gotHead, _ := st.lastCreatedPR["head"].(string)
	gotDraft, _ := st.lastCreatedPR["draft"].(bool)
	gotTitle, _ := st.lastCreatedPR["title"].(string)
	gotBody, _ := st.lastCreatedPR["body"].(string)
	st.mu.Unlock()
	if gotHead != "agent/agent-00000000/fix" || !gotDraft || gotTitle != "release" || gotBody != "--wait" {
		t.Fatalf("unexpected pr create payload: head=%q draft=%v title=%q body=%q", gotHead, gotDraft, gotTitle, gotBody)
	}

	// Non-default base branch rejected by gateway policy (exit 1).
	code, _, _ = runCLI(t.Context(), "", nil, "gh", "pr", "create", "-t", "Bad base", "-b", "", "-B", "develop")
	if code != 1 {
		t.Fatalf("expected non-default --base to fail with exit 1, got %d", code)
	}

	// 6. Owned vs unowned/fork PR enforcement (`#42` owned, `#43` foreign branch, `#44` fork).
	bodyFile := filepath.Join(wsDir, "edit-body.txt")
	if err := os.WriteFile(bodyFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "edit", "#42", "-F", "edit-body.txt")
	if code != 0 || out != "https://github.com/Acme/widgets/pull/42\n" || errOut != "" {
		t.Fatalf("pr edit #42: code=%d out=%q err=%q", code, out, errOut)
	}
	for _, unowned := range []string{"43", "44"} {
		code, out, _ = runCLI(t.Context(), "", nil, "gh", "pr", "edit", unowned, "-t", "Hijack")
		if code != 1 || out != "" {
			t.Fatalf("unowned PR %s edit must fail with exit 1, got code=%d out=%q", unowned, code, out)
		}
	}

	// 7. `pr merge`: stale head SHA & merge queue refused with 0 merge writes; exact SHA succeeds silently.
	st.resetCounters()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "merge", "42", "--squash", "--match-head-commit", strings.Repeat("f", 40))
	if code != 1 || out != "" || !strings.Contains(errOut, "head_changed") || st.writes.Load() != 0 {
		t.Fatalf("stale head merge: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	st.mu.Lock()
	st.prMode = "queue"
	st.mu.Unlock()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "merge", "42", "--squash", "--match-head-commit", testGHHeadSHA)
	if code != 1 || out != "" || !strings.Contains(errOut, "merge_queue") || st.writes.Load() != 0 {
		t.Fatalf("merge queue refusal: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	st.mu.Lock()
	st.prMode = "populated"
	st.mu.Unlock()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "merge", "42", "--squash", "--match-head-commit", testGHHeadSHA)
	if code != 0 || out != "" || errOut != "" || st.writes.Load() != 1 {
		t.Fatalf("valid pr merge: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	// 8. `issue comment` on PR #42 rejected by gateway (`ErrPolicyDenied` -> exit 1).
	code, out, _ = runCLI(t.Context(), "", nil, "gh", "issue", "comment", "42", "-b", "wrong kind")
	if code != 1 || out != "" {
		t.Fatalf("issue comment on PR #42: code=%d out=%q (want 1)", code, out)
	}

	// 9. #94 shared scrubber/sanitizer & checked output writes!
	st.mu.Lock()
	st.prMode = "scrub"
	st.issueMode = "scrub"
	st.mu.Unlock()

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 0 || errOut != "" {
		t.Fatalf("scrubbed pr view: code=%d err=%q", code, errOut)
	}
	for _, forbidden := range []string{"\x1b", "\u202e", "gwh_", "BEGIN PRIVATE KEY", "END", "INERT_PR_KEY_LINE_ONE", "INERT_PR_KEY_LINE_TWO"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("pr view leaked %q in output:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "[REDACTED PRIVATE KEY]") || !strings.Contains(out, "PR title Error C1") {
		t.Fatalf("expected redaction markers and intact Error after CAN in pr view:\n%s", out)
	}

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7")
	if code != 0 || errOut != "" {
		t.Fatalf("scrubbed issue view: code=%d err=%q", code, errOut)
	}
	for _, forbidden := range []string{"\x1b", "\u202e", "gwc_", "BEGIN", "PRIVATE KEY-----", "INERT_ISS_KEY_", "LINE_ONE", "LINE_TWO"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("issue view leaked %q in output:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "[REDACTED PRIVATE KEY]") || !strings.Contains(out, "Intro before key") || !strings.Contains(out, "Issue warn Error") {
		t.Fatalf("expected redaction markers, leading prose, and intact Error after SUB in issue view:\n%s", out)
	}

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7", "--comments")
	if code != 0 || errOut != "" {
		t.Fatalf("scrubbed issue comments: code=%d err=%q", code, errOut)
	}
	for _, forbidden := range []string{"\x1b", "\u202e", "gwd_", "gwc_"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("issue view --comments leaked %q in output:\n%s", forbidden, out)
		}
	}

	// JSON view terminal-safety & span-union secret redaction: raw bytes contain
	// no literal ESC, C1 controls (U+0080..U+009F), or Unicode Cf/BiDi runes,
	// split-delimiter PEM payloads are completely redacted before encoding, and
	// escaped \uXXXX sequences and CRLF+TAB multiline content decode losslessly.
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42", "--json", "title,body,comments")
	if code != 0 || errOut != "" {
		t.Fatalf("scrubbed pr view --json: code=%d err=%q", code, errOut)
	}
	for _, r := range strings.TrimSuffix(out, "\n") {
		if r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("pr view --json emitted raw control/Cf rune U+%04X in:\n%q", r, out)
		}
	}
	for _, forbidden := range []string{"gwh_", "gwc_", "gwd_", "BEGIN PRIVATE KEY", "PRIVATE KEY-----", "INERT_PR_KEY_LINE_ONE", "INERT_PR_KEY_LINE_TWO"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("pr view --json leaked %q in:\n%s", forbidden, out)
		}
	}
	for _, wantEsc := range []string{`\u001b`, `\u009b`, `\u009d`, `\u202e`, `\udb40\udc01`, `\r\n\t`, `[REDACTED]`, `[REDACTED PRIVATE KEY]`} {
		if !strings.Contains(out, wantEsc) {
			t.Fatalf("pr view --json missing expected escape/redaction %q in:\n%s", wantEsc, out)
		}
	}
	var decodedJSON struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &decodedJSON); err != nil {
		t.Fatalf("pr view --json produced invalid JSON: %v\nraw: %s", err, out)
	}
	if !strings.HasPrefix(decodedJSON.Body, "line1\r\n\tline2\n") || !strings.Contains(decodedJSON.Body, "[REDACTED PRIVATE KEY]") || !strings.Contains(decodedJSON.Title, "\U000e0001TAG") {
		t.Fatalf("decoded JSON altered multiline or astral Cf value: title=%q body=%q", decodedJSON.Title, decodedJSON.Body)
	}
	for _, leak := range []string{"INERT_PR_KEY_LINE_ONE", "INERT_PR_KEY_LINE_TWO", "PRIVATE KEY-----"} {
		if strings.Contains(decodedJSON.Body, leak) {
			t.Fatalf("decoded pr view --json body leaked %q: %q", leak, decodedJSON.Body)
		}
	}

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7", "--json", "title,body")
	if code != 0 || errOut != "" {
		t.Fatalf("scrubbed issue view --json: code=%d err=%q", code, errOut)
	}
	var decodedIssJSON struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &decodedIssJSON); err != nil {
		t.Fatalf("issue view --json produced invalid JSON: %v\nraw: %s", err, out)
	}
	if !strings.HasPrefix(decodedIssJSON.Body, "Intro before key\n") || !strings.Contains(decodedIssJSON.Body, "[REDACTED PRIVATE KEY]") {
		t.Fatalf("decoded issue view --json body missing leading prose or redaction marker: %q", decodedIssJSON.Body)
	}
	for _, leak := range []string{"INERT_ISS_KEY_", "LINE_ONE", "LINE_TWO", "PRIVATE KEY-----"} {
		if strings.Contains(decodedIssJSON.Body, leak) {
			t.Fatalf("decoded issue view --json body leaked %q: %q", leak, decodedIssJSON.Body)
		}
	}

	st.mu.Lock()
	st.prMode = "populated"
	st.issueMode = "populated"
	st.multiPage = true
	st.mu.Unlock()
	// `--comments --json number` must NOT request comment pagination (only 1 upstream GraphQL query).
	st.resetCounters()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42", "--comments", "--json", "number")
	if code != 0 || out != "{\"number\":42}\n" || errOut != "" || st.calls.Load() != 1 {
		t.Fatalf("pr view --comments --json number: code=%d out=%q err=%q calls=%d (want 1)", code, out, errOut, st.calls.Load())
	}
	st.mu.Lock()
	st.multiPage = false
	st.prMode = "bot_reviewers"
	st.mu.Unlock()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 0 || errOut != "" {
		t.Fatalf("bot_reviewers pr view: code=%d err=%q", code, errOut)
	}
	for _, wantRev := range []string{"copilot-swe-agent (Requested)", "manny (Requested)", "ent-core (Requested)"} {
		if !strings.Contains(out, wantRev) {
			t.Fatalf("pr view missing requested reviewer %q in:\n%s", wantRev, out)
		}
	}
	if strings.Contains(out, "ivan") {
		t.Fatalf("pr view did not suppress reviewer superseded by PENDING review:\n%s", out)
	}
	st.mu.Lock()
	st.prMode = "populated"
	st.mu.Unlock()

	// Checked stdout write failure on a committed mutation reports recovery note on stderr and exits 1.
	var failStderr bytes.Buffer
	code = runWithOptions(t.Context(), []string{"gh", "pr", "comment", "42", "-b", "hello"}, cliOptions{
		cwd:    wsDir,
		getenv: h.getenvMap(nil),
		stdin:  strings.NewReader(""),
		stdout: failingWriter{err: syscall.EPIPE},
		stderr: &failStderr,
		nowFn:  h.Now,
	})
	if code != 1 || !strings.Contains(failStderr.String(), "comment was posted on GitHub") {
		t.Fatalf("checked write failure: code=%d stderr=%q", code, failStderr.String())
	}

	// Checked stdout write failure on offline help also scrubs unsafe writer errors and exits 1.
	for _, argv := range [][]string{{"gh", "--help"}, {"gh", "pr", "view", "--help"}, {"ci-log", "--help"}} {
		var helpErr bytes.Buffer
		unsafe := "broken \x1b[31mpipe " + "gwh_" + strings.Repeat("b", 60)
		hCode := run(t.Context(), argv, wsDir, h.getenvMap(nil), failingWriter{err: errors.New(unsafe)}, &helpErr, h.Now)
		if hCode != 1 || strings.Contains(helpErr.String(), "\x1b") || strings.Contains(helpErr.String(), "gwh_") || !strings.Contains(helpErr.String(), "[REDACTED]") {
			t.Fatalf("help checked output %v: code=%d stderr=%q", argv, hCode, helpErr.String())
		}
	}

	// 10. Advance clock past leaf expiry -> exit 4 authentication required!
	h.SetNow(now.Add(8 * 24 * time.Hour))
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7")
	if code != 4 || out != "" || !strings.Contains(errOut, "expired") {
		t.Fatalf("expired leaf gw gh: code=%d out=%q err=%q (want 4)", code, out, errOut)
	}
}

// TestCILogEndToEndGroup6 verifies `gw ci-log` end-to-end through `/gw/v1/github/ci-log`,
// including missing-grant exit 4 + hint, job-only, multi-job run logs, and
// truncated archive logs returning exit 1 with explicit stderr notice.
func TestCILogEndToEndGroup6(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	wsDir := t.TempDir()
	h.enrollWorkspace(t, wsDir, "agent")

	runLog := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := run(t.Context(), append([]string{"ci-log"}, args...), wsDir, h.getenvMap(nil), &out, &errOut, h.Now)
		return code, out.String(), errOut.String()
	}

	// Missing grant -> exit 4 with shell-quoted `gw request` hint.
	code, out, errOut := runLog("--job", "202", "-R", "Acme/widgets")
	if code != 4 || out != "" || !strings.Contains(errOut, `run: gw request 'github:read=Acme/widgets'`) {
		t.Fatalf("ci-log missing grant: code=%d out=%q err=%q", code, out, errOut)
	}

	// Missing repo outside git worktree -> exit 2 (usage/repo selection), whereas
	// invalid GW_GIT operational failure -> exit 1.
	code, out, _ = runLog("--job", "202")
	if code != 2 || out != "" {
		t.Fatalf("ci-log missing repo outside git: code=%d out=%q (want 2)", code, out)
	}
	var opOut, opErr bytes.Buffer
	opCode := run(t.Context(), []string{"ci-log", "--job", "202"}, wsDir, h.getenvMap(map[string]string{gwclient.EnvGit: "/nonexistent/git"}), &opOut, &opErr, h.Now)
	if opCode != 1 || opOut.Len() != 0 {
		t.Fatalf("ci-log invalid GW_GIT operational failure: code=%d out=%q err=%q (want 1)", opCode, opOut.String(), opErr.String())
	}

	h.grantPairs(t, wsDir, "github:read=Acme/widgets")

	// Single job untruncated -> exit 0, empty stderr.
	h.upstream.state.smallLog = "--- FAIL: TestUnit\nsecret gwc_0123456789abcdef0123456789abcdef0123456789A \x1b[31mred\x1b[0m\n"
	code, out, errOut = runLog("--job", "202", "-R", "Acme/widgets")
	if code != 0 || errOut != "" || !strings.Contains(out, "--- FAIL: TestUnit") || strings.Contains(out, "\x1b") || strings.Contains(out, "0123456789abcdef") {
		t.Fatalf("ci-log --job 202: code=%d out=%q err=%q", code, out, errOut)
	}

	// Multi-job run untruncated (jobs 202 and 203 failed, job 201 succeeded and is omitted).
	code, out, errOut = runLog("--run", "100", "-R", "Acme/widgets")
	if code != 0 || errOut != "" || !strings.Contains(out, "=== e2e ===") || strings.Contains(out, "=== lint ===") {
		t.Fatalf("ci-log --run 100: code=%d out=%q err=%q", code, out, errOut)
	}

	// Truncated run log (run 102 -> archive exceeds excerpt cap) -> exit 1 + truncation notice on stderr!
	code, out, errOut = runLog("--run", "102", "-R", "Acme/widgets")
	if code != 1 || !strings.Contains(out, "assertion failed in TestWidget") || !strings.Contains(errOut, "log excerpt truncated") {
		t.Fatalf("ci-log truncated: code=%d out_len=%d err=%q", code, len(out), errOut)
	}

	// Private-key header in ZIP entry 1 with inert payload in ZIP entry 2 stays
	// redacted to the end of the combined gw ci-log output.
	var keyZip bytes.Buffer
	kzw := zip.NewWriter(&keyZip)
	kw1, err := kzw.Create("1_header.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(kw1, "before key\n-----BEGIN -RSA- PRIVATE KEY-----\n")
	kw2, err := kzw.Create("2_payload.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(kw2, "MIIEpAIBAAKCAQEAinertCrossEntryPayload==\ntrailing after key\n")
	if err := kzw.Close(); err != nil {
		t.Fatal(err)
	}
	h.upstream.state.zipBytes = keyZip.Bytes()
	code, out, errOut = runLog("--run", "102", "-R", "Acme/widgets")
	if code != 0 || errOut != "" || out != "before key\n[REDACTED PRIVATE KEY]\n" {
		t.Fatalf("ci-log cross-entry key redaction: code=%d out=%q err=%q", code, out, errOut)
	}
}

type procCapture struct {
	code      int
	signaled  bool
	stdout    []byte
	stderr    []byte
	stdinRead int
	writes    int64
}

func runCapturedSubprocess(t *testing.T, dir string, env []string, stdin []byte, bin string, args ...string) procCapture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	var r *bytes.Reader
	if stdin != nil {
		r = bytes.NewReader(stdin)
		cmd.Stdin = r
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()

	var cap procCapture
	cap.stdout = outBuf.Bytes()
	cap.stderr = errBuf.Bytes()
	if r != nil {
		cap.stdinRead = len(stdin) - r.Len()
	}
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s %v failed: %v", bin, args, err)
		}
		ws := ee.Sys().(syscall.WaitStatus)
		cap.signaled = ws.Signaled()
		cap.code = ee.ExitCode()
	}
	return cap
}

// TestGHOracleDifferentialGroup5And6 runs paired CLI-fidelity golden comparisons
// between the pinned `gh 2.46.0` oracle binary and `gw gh` in a resettable twin
// workspace at the SAME visible filesystem path, comparing exit codes, waitpid
// signal state, stdout bytes, stderr bytes, stdin consumption, mutation counts,
// every `--json` field, multi-page comments, and PTY vs pipe behavior.
func TestGHOracleDifferentialGroup5And6(t *testing.T) {
	ghOracle := requireGHOracle(t)

	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)

	// Enroll in an isolated external GW_DIR so the twin workspace at `twinPath`
	// stays byte-for-byte identical on disk for both `gh` and `gw gh`.
	gwStateDir := filepath.Join(root, "gw-state")
	if err := os.Mkdir(gwStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	enrollEnv := func(k string) string {
		return map[string]string{
			gwclient.EnvDir:         gwStateDir,
			gwclient.EnvOrigin:      h.origin,
			gwclient.EnvServerCert:  h.pinFile,
			gwclient.EnvClientToken: h.token,
		}[k]
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd:    root,
		Slug:   "agent",
		Getenv: enrollEnv,
		Now:    h.Now,
	}); err != nil {
		t.Fatalf("init external GW_DIR: %v", err)
	}
	var reqOut, reqErr bytes.Buffer
	if code := run(t.Context(), []string{
		"request",
		"github:read=Acme/widgets",
		"github:pr=Acme/widgets",
		"github:merge=Acme/widgets",
		"github:issue=Acme/widgets",
		"github:comment=Acme/widgets",
		"github:ci-rerun=Acme/widgets",
	}, root, enrollEnv, &reqOut, &reqErr, h.Now); code != 0 {
		t.Fatalf("grant all: code=%d err=%s", code, reqErr.String())
	}

	twinPath := filepath.Join(root, "twin-workspace")
	homeOracle := filepath.Join(root, "home-oracle")
	homeGW := filepath.Join(root, "home-gw")
	poisonDir := filepath.Join(root, "poison")
	for _, d := range []string{homeOracle, homeGW, poisonDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	poisonMarker := installPoisonGH(t, poisonDir)

	resetTwinWorkspace := func(remoteName, remoteURL string, cleanTree, singleDirty bool, extraGit [][]string) {
		t.Helper()
		if err := os.RemoveAll(twinPath); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(twinPath, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, gitArgs := range append([][]string{
			{"init", "-b", "agent/agent-00000000/fix"},
			{"remote", "add", remoteName, remoteURL},
		}, extraGit...) {
			if out, err := exec.Command("git", append([]string{"-C", twinPath}, gitArgs...)...).CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v (%s)", gitArgs, err, out)
			}
		}
		if cleanTree {
			return
		}
		if err := os.WriteFile(filepath.Join(twinPath, "body.md"), []byte("Body from file\nsecond line"), 0o600); err != nil {
			t.Fatal(err)
		}
		if singleDirty {
			return
		}
		if err := os.WriteFile(filepath.Join(twinPath, "empty.md"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	oracleEnv := func(extra ...string) []string {
		return append([]string{
			"PATH=/usr/bin:/bin",
			"HOME=" + homeOracle,
			"XDG_CONFIG_HOME=" + filepath.Join(homeOracle, "xdg"),
			"GH_CONFIG_DIR=" + filepath.Join(homeOracle, "ghcfg"),
			"GH_TOKEN=" + testGHOracleToken,
			"HTTPS_PROXY=" + h.upstream.proxyURL,
			"HTTP_PROXY=" + h.upstream.proxyURL,
			"SSL_CERT_FILE=" + h.upstream.caFile,
			"LC_ALL=C",
			"TZ=UTC",
			"COLUMNS=80",
		}, extra...)
	}

	gwEnv := func(extra ...string) []string {
		return append([]string{
			"PATH=" + poisonDir + ":/usr/bin:/bin",
			"HOME=" + homeGW,
			"XDG_CONFIG_HOME=" + filepath.Join(homeGW, "xdg"),
			gwclient.EnvDir + "=" + gwStateDir,
			gwclient.EnvOrigin + "=" + h.origin,
			gwclient.EnvServerCert + "=" + h.pinFile,
			"LC_ALL=C",
			"TZ=UTC",
			"COLUMNS=80",
		}, extra...)
	}

	type pairedCase struct {
		name         string
		prMode       string
		issueMode    string
		runsMode     string
		multiPage    bool
		cleanTree    bool
		singleDirty  bool
		remoteName   string
		remoteURL    string
		gitSetup     [][]string
		extraEnv     []string
		stdin        []byte
		args         []string
		wantCode     int
		wantWrites   int64
		wantLocalErr bool // assert zero gateway requests on local parse/validation/repo errors
		compareErrs  bool // true when stderr string itself is identical (not just non-empty on exit 1)
	}

	allPRJSON := strings.Join(prViewJSONFields, ",")
	allIssueJSON := strings.Join(issueViewJSONFields, ",")
	allRunJSON := strings.Join(runListJSONFields, ",")

	cases := []pairedCase{
		// Views: default text, --comments (multi-page & empty), and complete --json allowlists.
		{name: "pr_view_populated_origin", prMode: "populated", args: []string{"pr", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_hash_number_and_renamed_remote", prMode: "populated", remoteName: "upstream", remoteURL: "git@github.com:Acme/widgets.git", args: []string{"pr", "view", "#42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_draft", prMode: "draft", args: []string{"-R", "Acme/widgets", "pr", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_merged", prMode: "merged", args: []string{"pr", "-R", "Acme/widgets", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_empty", prMode: "empty", args: []string{"pr", "view", "42", "-R", "Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_comments_multipage", prMode: "populated", multiPage: true, args: []string{"pr", "view", "42", "--comments"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_comments_empty", prMode: "empty", args: []string{"pr", "view", "42", "-c"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_all_39_populated", prMode: "populated", multiPage: true, args: []string{"pr", "view", "42", "--json", allPRJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_all_39_merged_bot", prMode: "merged", args: []string{"pr", "view", "42", "--json=" + allPRJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_all_39_empty_nulls", prMode: "empty", args: []string{"pr", "view", "42", "--json", allPRJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_repeatable_flags", prMode: "populated", args: []string{"pr", "view", "42", "--json", "title", "--json", "number,state,reviews"}, wantCode: 0, compareErrs: true},

		// Repository resolution parity against gh 2.46.0 (orphan gh-resolved, non-GitHub gh-resolved, fork named gh-resolved, worktree config, pushurl).
		{
			name: "repo_orphan_gh_resolved_ignored", issueMode: "populated",
			gitSetup: [][]string{{"config", "remote.ghost.gh-resolved", "Other/victim"}},
			args:     []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_non_github_remote_gh_resolved_ignored", issueMode: "populated",
			gitSetup: [][]string{
				{"remote", "add", "gitlab", "https://gitlab.com/Other/victim.git"},
				{"config", "remote.gitlab.gh-resolved", "Other/victim"},
				{"remote", "add", "localbak", "../backup"},
				{"config", "remote.localbak.gh-resolved", "Other/local"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_fork_named_gh_resolved_preserved", issueMode: "populated",
			remoteName: "origin", remoteURL: "https://github.com/myfork/widgets.git",
			gitSetup: [][]string{{"config", "remote.origin.gh-resolved", "Acme/widgets"}},
			args:     []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_worktree_config_gh_resolved", issueMode: "populated",
			remoteName: "origin", remoteURL: "https://github.com/myfork/widgets.git",
			gitSetup: [][]string{
				{"config", "extensions.worktreeConfig", "true"},
				{"config", "--worktree", "remote.origin.gh-resolved", "Acme/widgets"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_same_repo_ssh_pushurl_and_gw_pushurl", issueMode: "populated",
			gitSetup: [][]string{
				{"config", "--add", "remote.origin.pushurl", "git@github.com:Acme/widgets.git"},
				{"config", "--add", "remote.origin.pushurl", "ssh://git@gw.invalid/Acme/widgets.git"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_conflicting_pushurl_disambiguated_by_gh_resolved_base", issueMode: "populated",
			gitSetup: [][]string{
				{"config", "--add", "remote.origin.pushurl", "https://github.com/Other/victim.git"},
				{"config", "remote.origin.gh-resolved", "base"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},

		{name: "issue_view_populated", issueMode: "populated", args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_closed_GH_REPO", issueMode: "closed", remoteName: "origin", remoteURL: "https://github.com/Other/unused.git", extraEnv: []string{"GH_REPO=Acme/widgets"}, args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_empty", issueMode: "empty", args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_comments_multipage", issueMode: "populated", multiPage: true, args: []string{"issue", "view", "7", "--comments"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_comments_empty", issueMode: "empty", args: []string{"issue", "view", "7", "-c"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_json_all_17_populated", issueMode: "populated", args: []string{"issue", "view", "7", "--json", allIssueJSON}, wantCode: 0, compareErrs: true},
		{name: "issue_view_json_all_17_empty", issueMode: "empty", args: []string{"issue", "view", "7", "--json", allIssueJSON}, wantCode: 0, compareErrs: true},

		// Pull request mutations.
		{name: "pr_create_clean_tree_silent_stderr", prMode: "populated", cleanTree: true, args: []string{"pr", "create", "--title", "Fix widget", "--body", "", "--head", "agent/agent-00000000/fix", "--base", "main", "--draft"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_create_1_uncommitted_change", prMode: "populated", singleDirty: true, args: []string{"pr", "create", "--title", "Fix widget", "--body", "b", "--head", "agent/agent-00000000/fix"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_create_inline_empty_body", prMode: "populated", args: []string{"pr", "create", "--title", "Fix widget", "--body", "", "--head", "agent/agent-00000000/fix", "--base", "main", "--draft"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_new_alias_stdin_body", prMode: "populated", stdin: []byte("PR stdin body\n"), args: []string{"-RAcme/widgets", "pr", "new", "-t", "From stdin", "-F", "-", "-H", "agent/agent-00000000/fix"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_edit_file_body", prMode: "populated", args: []string{"pr", "edit", "42", "-t", "Updated", "-F", "body.md"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_edit_clear_body", prMode: "populated", args: []string{"pr", "edit", "42", "--body="}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_comment_stdin", prMode: "populated", stdin: []byte("Looks good!"), args: []string{"pr", "comment", "42", "-F", "-"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_close_open", prMode: "populated", args: []string{"pr", "close", "42"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_close_already_closed_idempotent", prMode: "closed", args: []string{"pr", "close", "42"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "pr_close_already_merged_fails", prMode: "merged", args: []string{"pr", "close", "42"}, wantCode: 1, wantWrites: 0, compareErrs: true},
		{name: "pr_reopen_closed", prMode: "closed", args: []string{"pr", "reopen", "42"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_reopen_already_open_idempotent", prMode: "populated", args: []string{"pr", "reopen", "42"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "pr_reopen_already_merged_fails", prMode: "merged", args: []string{"pr", "reopen", "42"}, wantCode: 1, wantWrites: 0, compareErrs: true},
		{name: "pr_merge_squash", prMode: "populated", args: []string{"pr", "merge", "42", "--squash", "--match-head-commit", testGHHeadSHA}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_merge_merge", prMode: "populated", args: []string{"pr", "merge", "42", "-m", "--match-head-commit=" + testGHHeadSHA}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_merge_rebase", prMode: "populated", args: []string{"pr", "merge", "42", "-r", "--match-head-commit", testGHHeadSHA}, wantCode: 0, wantWrites: 1, compareErrs: true},

		// Issue mutations.
		{name: "issue_create_comma_and_repeated_labels", issueMode: "populated", args: []string{"issue", "create", "-t", "Bug", "-b", "", "-l", "bug,docs", "-l", "Zeta"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_new_alias_empty_file", issueMode: "populated", args: []string{"issue", "new", "--title=EmptyFile", "-F", "empty.md"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_comment_inline", issueMode: "populated", args: []string{"issue", "comment", "7", "--body", "Reproduced on Linux"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_close_not_planned", issueMode: "populated", args: []string{"issue", "close", "7", "--reason", "not planned"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_close_completed", issueMode: "populated", args: []string{"issue", "close", "7", "-r", "completed"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_close_already_closed", issueMode: "closed", args: []string{"issue", "close", "7"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "issue_reopen_closed", issueMode: "closed", args: []string{"issue", "reopen", "7"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_reopen_already_open", issueMode: "populated", args: []string{"issue", "reopen", "7"}, wantCode: 0, wantWrites: 0, compareErrs: true},

		// Workflow runs.
		{name: "run_list_populated_pipe_columns", runsMode: "populated", args: []string{"run", "list"}, wantCode: 0, compareErrs: true},
		{name: "run_ls_alias_filtered", runsMode: "populated", args: []string{"run", "ls", "-b", "main", "-e", "pull_request", "-s", "failure", "-u", "alice", "-w", "ci.yml", "-c", testGHHeadSHA, "--created", ">=2024-01-01", "-L1"}, wantCode: 0, compareErrs: true},
		{name: "run_list_uppercase_status_and_hex_limit", runsMode: "populated", args: []string{"run", "list", "-s", "FAILURE", "-L", "0x1"}, wantCode: 0, compareErrs: true},
		{name: "run_list_octal_limit", runsMode: "populated", args: []string{"run", "list", "-L", "010"}, wantCode: 0, compareErrs: true},
		{name: "run_list_empty", runsMode: "empty", args: []string{"run", "list"}, wantCode: 0, compareErrs: true},
		{name: "run_list_json_all_15", runsMode: "populated", args: []string{"run", "list", "--json", allRunJSON}, wantCode: 0, compareErrs: true},
		{name: "run_list_json_empty", runsMode: "empty", args: []string{"run", "list", "--json", allRunJSON}, wantCode: 0, compareErrs: true},
		{name: "run_rerun", runsMode: "populated", args: []string{"run", "rerun", "100"}, wantCode: 0, wantWrites: 1, compareErrs: true},

		// Offline validation / syntax / repo failures: both exit 1 with empty stdout, non-empty stderr, 0 writes, and 0 gateway hits.
		{name: "err_issue_create_title_only_in_pipe", args: []string{"issue", "create", "--title", "NoBody"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_create_title_only_in_pipe", args: []string{"pr", "create", "--title", "NoBody"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_view_json_no_fields", args: []string{"pr", "view", "42", "--json"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_view_json_unknown_field", args: []string{"pr", "view", "42", "--json", "notAField"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_view_json_repeatable_first_invalid", args: []string{"pr", "view", "42", "--json", "bogus", "--json", "title"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_issue_view_json_stateReason_rejected", args: []string{"issue", "view", "7", "--json", "stateReason"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_run_list_json_unknown_field", args: []string{"run", "list", "--json", "notAField"}, wantCode: 1, wantWrites: 0, wantLocalErr: true, compareErrs: true},
		{name: "err_run_list_json_trailing_comma", args: []string{"run", "list", "--json", "status,"}, wantCode: 1, wantWrites: 0, wantLocalErr: true, compareErrs: true},
		{name: "err_run_list_json_leading_comma", args: []string{"run", "list", "--json", ",status"}, wantCode: 1, wantWrites: 0, wantLocalErr: true, compareErrs: true},
		{name: "err_run_list_json_leading_space", args: []string{"run", "list", "--json", " status"}, wantCode: 1, wantWrites: 0, wantLocalErr: true, compareErrs: true},
		{name: "err_pr_view_json_malformed_csv", args: []string{"pr", "view", "42", "--json", `a"b`}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_issue_create_label_malformed_csv", args: []string{"issue", "create", "-t", "T", "-b", "B", "-l", `a"b`}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_run_list_limit_zero", args: []string{"run", "list", "--limit", "0"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_run_list_limit_bad_octal_08", args: []string{"run", "list", "-L", "08"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_run_list_invalid_status", args: []string{"run", "list", "--status", "bogus"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_issue_close_invalid_reason", args: []string{"issue", "close", "7", "--reason", "wontfix"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_edit_no_changes", args: []string{"pr", "edit", "42"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_edit_both_body_and_file", args: []string{"pr", "edit", "42", "-b", "x", "-F", "body.md"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_comment_no_body", args: []string{"pr", "comment", "42"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_issue_comment_no_body", args: []string{"issue", "comment", "7"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_merge_no_method", args: []string{"pr", "merge", "42", "--match-head-commit", testGHHeadSHA}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_pr_merge_two_methods", args: []string{"pr", "merge", "42", "-m", "-s", "--match-head-commit", testGHHeadSHA}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_unknown_flag", args: []string{"pr", "view", "--bogus"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_unknown_verb", args: []string{"bogus"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_help_with_unknown_flag_subcmd", args: []string{"pr", "view", "42", "--bogus", "--help"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_help_with_unknown_flag_group", args: []string{"pr", "--bogus", "--help"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_help_with_unknown_flag_root", args: []string{"--bogus", "--help"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_help_with_dangling_repo_flag", args: []string{"pr", "view", "--help", "-R"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_help_as_title_value_with_unknown_flag", args: []string{"pr", "create", "-t", "--help", "--unknown"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_subcmd_flag_before_subcmd", args: []string{"pr", "-c", "view", "42"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_unknown_flag_before_group", args: []string{"--unknown", "pr", "view", "42"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_help_cmd_unknown_flag", args: []string{"help", "pr", "--bogus"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_help_cmd_repo_flag", args: []string{"help", "-R", "Acme/widgets", "pr"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_root_repo_flag_without_command", args: []string{"-R", "Acme/widgets"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{name: "err_invalid_bool_help_flag", args: []string{"--help=invalid", "pr", "view", "42"}, wantCode: 1, wantWrites: 0, wantLocalErr: true},
		{
			name:       "err_repo_non_github_only_with_gh_resolved",
			remoteName: "origin", remoteURL: "https://gitlab.com/Other/victim.git",
			gitSetup: [][]string{{"config", "remote.origin.gh-resolved", "Acme/widgets"}},
			args:     []string{"issue", "view", "7"}, wantCode: 1, wantWrites: 0, wantLocalErr: true,
		},
		{
			name:       "err_repo_non_github_fetch_with_github_pushurl",
			remoteName: "origin", remoteURL: "https://gitlab.com/Other/repo.git",
			gitSetup: [][]string{{"config", "--add", "remote.origin.pushurl", "https://github.com/Acme/widgets.git"}},
			args:     []string{"issue", "view", "7"}, wantCode: 1, wantWrites: 0, wantLocalErr: true,
		},
		{
			name:     "err_repo_malformed_gh_resolved",
			gitSetup: [][]string{{"config", "remote.origin.gh-resolved", "not_a_valid_repo"}},
			args:     []string{"issue", "view", "7"}, wantCode: 1, wantWrites: 0, wantLocalErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			remName := tc.remoteName
			if remName == "" {
				remName = "origin"
			}
			remURL := tc.remoteURL
			if remURL == "" {
				remURL = "https://github.com/Acme/widgets.git"
			}
			configureState := func() {
				st.mu.Lock()
				st.prMode = "populated"
				if tc.prMode != "" {
					st.prMode = tc.prMode
				}
				st.issueMode = "populated"
				if tc.issueMode != "" {
					st.issueMode = tc.issueMode
				}
				st.runsMode = "populated"
				if tc.runsMode != "" {
					st.runsMode = tc.runsMode
				}
				st.multiPage = tc.multiPage
				st.mu.Unlock()
				st.resetCounters()
			}

			// 1. Run pinned `gh 2.46.0` oracle at `twinPath`.
			resetTwinWorkspace(remName, remURL, tc.cleanTree, tc.singleDirty, tc.gitSetup)
			configureState()
			oracleRes := runCapturedSubprocess(t, twinPath, oracleEnv(tc.extraEnv...), tc.stdin, ghOracle, tc.args...)
			oracleRes.writes = st.writes.Load()

			// 2. Reset `twinPath` at the exact same visible directory path and run `gw gh`.
			resetTwinWorkspace(remName, remURL, tc.cleanTree, tc.singleDirty, tc.gitSetup)
			configureState()
			gwHitsBefore := h.gatewayHits.Load()
			gwRes := runCapturedSubprocess(t, twinPath, gwEnv(tc.extraEnv...), tc.stdin, gwBin, append([]string{"gh"}, tc.args...)...)
			gwRes.writes = st.writes.Load()
			gwHitsDelta := h.gatewayHits.Load() - gwHitsBefore

			if oracleRes.signaled || gwRes.signaled {
				t.Fatalf("unexpected signal termination: oracle=%v gw=%v", oracleRes.signaled, gwRes.signaled)
			}
			if tc.wantLocalErr && gwHitsDelta != 0 {
				t.Fatalf("expected 0 gateway requests on local error, got %d", gwHitsDelta)
			}
			if oracleRes.code != tc.wantCode || gwRes.code != oracleRes.code {
				t.Fatalf("exit code mismatch: got gw=%d, oracle=%d, want=%d\ngw stderr: %q\noracle stderr: %q",
					gwRes.code, oracleRes.code, tc.wantCode, gwRes.stderr, oracleRes.stderr)
			}
			if !bytes.Equal(gwRes.stdout, oracleRes.stdout) {
				t.Fatalf("stdout mismatch:\n  gw (%dB):     %q\n  oracle (%dB): %q",
					len(gwRes.stdout), gwRes.stdout, len(oracleRes.stdout), oracleRes.stdout)
			}
			if tc.compareErrs && !bytes.Equal(gwRes.stderr, oracleRes.stderr) {
				t.Fatalf("stderr mismatch:\n  gw:     %q\n  oracle: %q", gwRes.stderr, oracleRes.stderr)
			}
			if !tc.compareErrs && (len(gwRes.stderr) == 0) != (len(oracleRes.stderr) == 0) {
				t.Fatalf("stderr presence mismatch: gw=%q oracle=%q", gwRes.stderr, oracleRes.stderr)
			}
			if tc.stdin != nil && gwRes.stdinRead != oracleRes.stdinRead {
				t.Fatalf("stdin bytes consumed mismatch: gw=%d oracle=%d", gwRes.stdinRead, oracleRes.stdinRead)
			}
			if gwRes.writes != tc.wantWrites || oracleRes.writes != tc.wantWrites {
				t.Fatalf("upstream mutation count mismatch: gw=%d oracle=%d want=%d", gwRes.writes, oracleRes.writes, tc.wantWrites)
			}
		})
	}

	if _, err := os.Stat(poisonMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("real/PATH gh binary was executed during oracle suite")
	}

	// Controlling PTY & mixed-fd verification (§5.1 & §8: `gw gh` is non-interactive
	// and always emits pipe-format output even on a TTY, never prompting).
	t.Run("controlling_pty_emits_pipe_format_and_never_prompts", func(t *testing.T) {
		resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", false, false, nil)
		st.mu.Lock()
		st.prMode = "populated"
		st.issueMode = "populated"
		st.multiPage = false
		st.mu.Unlock()
		st.resetCounters()

		pipeOracle := runCapturedSubprocess(t, twinPath, oracleEnv(), nil, ghOracle, "pr", "view", "42")

		// Run `gw gh pr view 42` with stdin+stdout on a controlling PTY and stderr on a pipe (mixed fds).
		ptm, pts, err := openTestPTY()
		if err != nil {
			t.Fatalf("openTestPTY: %v", err)
		}
		defer ptm.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, gwBin, "gh", "pr", "view", "42")
		cmd.Dir = twinPath
		cmd.Env = gwEnv()
		cmd.Stdin = pts
		cmd.Stdout = pts
		var stderrPipe bytes.Buffer
		cmd.Stderr = &stderrPipe
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}

		// Disable ONLCR on the PTY so LF bytes are not translated to CRLF by the kernel line discipline.
		if termios, tErr := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS); tErr == nil {
			termios.Oflag &^= unix.ONLCR
			_ = unix.IoctlSetTermios(int(pts.Fd()), unix.TCSETS, termios)
		}

		if err := cmd.Start(); err != nil {
			_ = pts.Close()
			t.Fatalf("start PTY gw gh: %v", err)
		}
		_ = pts.Close()
		ptyOut, _ := io.ReadAll(ptm)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("PTY gw gh pr view failed: %v (stderr=%q)", err, stderrPipe.String())
		}
		if !bytes.Equal(ptyOut, pipeOracle.stdout) || stderrPipe.Len() != 0 {
			t.Fatalf("PTY output differed from pipe oracle:\n  pty:  %q\n  pipe: %q\n  err:  %q", ptyOut, pipeOracle.stdout, stderrPipe.String())
		}

		// Also verify `gw gh issue create --title Only` on a controlling PTY exits 1 immediately without prompting!
		ptm2, pts2, err := openTestPTY()
		if err != nil {
			t.Fatalf("openTestPTY 2: %v", err)
		}
		defer ptm2.Close()
		cmd2 := exec.CommandContext(ctx, gwBin, "gh", "issue", "create", "--title", "Only")
		cmd2.Dir = twinPath
		cmd2.Env = gwEnv()
		cmd2.Stdin = pts2
		cmd2.Stdout = pts2
		cmd2.Stderr = pts2
		cmd2.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd2.Start(); err != nil {
			_ = pts2.Close()
			t.Fatalf("start PTY issue create: %v", err)
		}
		_ = pts2.Close()
		_, _ = io.ReadAll(ptm2)
		err = cmd2.Wait()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 || st.writes.Load() != 0 {
			t.Fatalf("PTY issue create --title alone: err=%v writes=%d (want exit 1, 0 writes)", err, st.writes.Load())
		}
	})
}

func TestGHAndCILogVersionCheck426(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state

	root := t.TempDir()
	wsDir := filepath.Join(root, "repo")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", wsDir, "init", "-b", "agent/agent-00000000/fix").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "remote", "add", "origin", "https://github.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, out)
	}
	h.enrollWorkspace(t, wsDir, "agent")

	oldGW := filepath.Join(root, "gw-old")
	build := exec.CommandContext(t.Context(), "go", "build", "-ldflags",
		"-X github.com/rot256/agent-oidc-gateway/internal/buildinfo.releaseVersion=v0.1.0", "-o", oldGW, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build outdated gw: %v\n%s", err, out)
	}

	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + root,
		gwclient.EnvOrigin + "=" + h.origin,
		gwclient.EnvServerCert + "=" + h.pinFile,
	}

	// Offline help remains offline and succeeds even on an outdated gw binary.
	gwHitsBefore := h.gatewayHits.Load()
	for _, helpArgv := range [][]string{{"gh", "--help"}, {"ci-log", "--help"}} {
		code, out, errOut := runSubprocess(t, wsDir, env, nil, oldGW, helpArgv...)
		if code != 0 || len(out) == 0 || len(errOut) != 0 {
			t.Fatalf("offline help %v on outdated gw: code=%d out=%q err=%q", helpArgv, code, out, errOut)
		}
	}
	if h.gatewayHits.Load() != gwHitsBefore {
		t.Fatal("offline help on outdated gw contacted gateway")
	}

	// Without a grant, outdated gw receives 403 grant_missing (exit 1) without disclosing 426.
	st.resetCounters()
	code, out, errOut := runSubprocess(t, wsDir, env, nil, oldGW, "gh", "pr", "view", "42")
	if code != 1 || len(out) != 0 || !strings.Contains(string(errOut), "grant_missing") || strings.Contains(string(errOut), "Upgrade gw") || st.calls.Load() != 0 {
		t.Fatalf("ungranted outdated gw gh: code=%d out=%q err=%q upstreamCalls=%d", code, out, errOut, st.calls.Load())
	}

	// Once authorized, outdated gw gh and gw ci-log exit 1 with the 426 upgrade notice and zero upstream writes.
	h.grantPairs(t, wsDir, "github:read=Acme/widgets", "github:issue=Acme/widgets")
	st.resetCounters()

	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"gh", "pr", "view", "42"}, "gw gh: gw v0.1.0 is too old. Upgrade gw to v0.1.1 or later.\n"},
		{[]string{"gh", "issue", "create", "-t", "Title", "-b", "Body"}, "gw gh: gw v0.1.0 is too old. Upgrade gw to v0.1.1 or later.\n"},
		{[]string{"ci-log", "--job", "202", "-R", "Acme/widgets"}, "gw ci-log: gw v0.1.0 is too old. Upgrade gw to v0.1.1 or later.\n"},
	} {
		code, out, errOut := runSubprocess(t, wsDir, env, nil, oldGW, tc.argv...)
		if code != 1 || len(out) != 0 || string(errOut) != tc.want || st.calls.Load() != 0 || st.writes.Load() != 0 {
			t.Fatalf("outdated %v: code=%d out=%q err=%q (want %q) calls=%d writes=%d",
				tc.argv, code, out, errOut, tc.want, st.calls.Load(), st.writes.Load())
		}
	}
}

func TestMarshalCompactJSONLineKeepsJSONValidAroundCredentialPrefixes(t *testing.T) {
	for _, tail := range []string{"ghp_", "gwc_", "github_pat_", "AGE-SECRET-KEY-", "ghp_\n", "gwc_\t"} {
		in := map[string]any{"title": "token " + tail, "number": 42, "state": "OPEN"}
		line, err := marshalCompactJSONLine(in)
		if err != nil {
			t.Fatalf("marshal %q: %v", tail, err)
		}
		var out map[string]any
		if err := json.Unmarshal(line, &out); err != nil {
			t.Fatalf("tail %q produced invalid JSON %q: %v", tail, line, err)
		}
		if out["number"] != float64(42) || out["state"] != "OPEN" {
			t.Fatalf("tail %q dropped fields: %q", tail, line)
		}
	}
}

func TestRenderTextAndJSONRedactsPrivateKeysFromFirstHeader(t *testing.T) {
	long64 := strings.Repeat("A", 64)
	long80 := "CUSTOM-LONG-KEY-" + strings.Repeat("B", 80)

	cases := []struct {
		name     string
		body     string
		wantKeep []string
	}{
		{
			name: "header_split_by_lf_crlf_and_spaces",
			body: "Intro\r\nToken ghp_head99\x07tail88\r\n- - - - - B E G I N\r\nR S A\nP R I V A T E\tK E Y - - - - -\r\nMIIEpAIBAAKCAQEAinertpayloadA==\r\nMIIEpAIBAAKCAQEAinertpayloadB==",
		},
		{
			name: "header_split_by_zwsp_bidi_and_c0_interrupted_csi",
			body: "Intro\n-----BEGIN \x1b[3\x071mEC\u200c\u202e PRIVATE\u200b KEY-----\nMHcCAQEEIInertEcLineOne==\nMHcCAQEEIInertEcLineTwo==",
		},
		{
			name: "header_split_by_can_sub_canceled_csi",
			body: "Intro\n-----BEGIN \x1b[31\x18OPENSSH \u009b32\x1aPRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\u200dinertOne==\nb3BlbnNzaC1rZXktdjEA\x07inertTwo==",
		},
		{
			name: "fake_footer_inside_osc_escape",
			body: "Intro\n-----BEGIN PRIVATE KEY-----\n\x1b]0;-----END PRIVATE KEY-----\x07\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\nBKkwggSlAgEAAoIBAQC9inertfixture",
		},
		{
			name: "two_keys_sequential",
			body: "Intro\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nMiddleBetweenKeys\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAinertpayloadB==\n-----END RSA PRIVATE KEY-----",
		},
		{
			name: "two_keys_nested_second_begin_before_first_end",
			body: "Intro\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAinertpayloadA==\n-----END PRIVATE KEY-----\nMIIEpAIBAAKCAQEAinertpayloadB==",
		},
		{
			name:     "public_certificate_preserved_before_private_key",
			body:     "Intro\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_BODY_ALLOWED\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
			wantKeep: []string{"PUBLIC_CERT_BODY_ALLOWED"},
		},
		{
			name:     "adjacent_public_certificate_and_private_key",
			body:     "Intro\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_BODY_ALLOWED\n-----END CERTIFICATE----------BEGIN DSA PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
			wantKeep: []string{"PUBLIC_CERT_BODY_ALLOWED", "-----END CERTIFICATE-----"},
		},
		{
			name: "main_label_encrypted_private_key",
			body: "Intro\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----END ENCRYPTED PRIVATE KEY-----",
		},
		{
			name: "hyphenated_and_mixed_case_labels",
			body: "Intro\n-----BEGIN -Custom-Mixed----Key- PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----END -Custom-Mixed----Key- PRIVATE KEY-----",
		},
		{
			name: "five_and_six_hyphen_run_labels",
			body: "Intro\n-----BEGIN FOO-----BAR ------ PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----END FOO-----BAR ------ PRIVATE KEY-----",
		},
		{
			name:     "anchor_without_begin_after_certificate",
			body:     "Intro\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_BODY_ALLOWED\n-----END CERTIFICATE-----\nOrphan RSA PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
			wantKeep: []string{"PUBLIC_CERT_BODY_ALLOWED", "Orphan RSA"},
		},
		{
			name: "long_label_64_chars",
			body: "Intro\n-----BEGIN " + long64 + " PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\nBKkwggSlAgEAAoIBAQC9inertfixture",
		},
		{
			name: "long_label_over_64_chars",
			body: "Intro\n-----BEGIN " + long80 + " PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\nBKkwggSlAgEAAoIBAQC9inertfixture",
		},
		{
			name: "missing_footer",
			body: "Intro\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\nBKkwggSlAgEAAoIBAQC9inertfixture\ntrailing_unclosed_tail",
		},
	}

	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state
	wsDir := filepath.Join(t.TempDir(), "repo")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", wsDir, "init", "-b", "agent/agent-00000000/fix").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "remote", "add", "origin", "https://github.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, out)
	}
	h.enrollWorkspace(t, wsDir, "agent")
	h.grantPairs(t, wsDir, "github:read=Acme/widgets")
	st.mu.Lock()
	st.customBodyActive = true
	st.mu.Unlock()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Direct client renderer checks on un-preprocessed input.
			checkRenderedOutputs := func(mode string, pr *githubapi.PRViewResult, iss *githubapi.IssueViewResult) {
				prText := renderPRViewText(pr)
				issText := renderIssueViewText(iss)
				commentsText := renderCommentsText(pr.Comments, pr.Reviews)
				prJSONRaw, err := renderPRViewJSON(pr, []string{"body", "comments", "reviews"})
				if err != nil {
					t.Fatalf("%s renderPRViewJSON: %v", mode, err)
				}
				issJSONRaw, err := renderIssueViewJSON(iss, []string{"body", "comments"})
				if err != nil {
					t.Fatalf("%s renderIssueViewJSON: %v", mode, err)
				}

				var prDecoded struct {
					Body     string `json:"body"`
					Comments []struct {
						Body string `json:"body"`
					} `json:"comments"`
					Reviews []struct {
						Body string `json:"body"`
					} `json:"reviews"`
				}
				var issDecoded struct {
					Body     string `json:"body"`
					Comments []struct {
						Body string `json:"body"`
					} `json:"comments"`
				}
				if err := json.Unmarshal(prJSONRaw, &prDecoded); err != nil {
					t.Fatalf("%s unmarshal PR JSON: %v\nraw: %s", mode, err, prJSONRaw)
				}
				if err := json.Unmarshal(issJSONRaw, &issDecoded); err != nil {
					t.Fatalf("%s unmarshal Issue JSON: %v\nraw: %s", mode, err, issJSONRaw)
				}

				outputs := map[string]string{
					mode + "/prText":         prText,
					mode + "/issText":        issText,
					mode + "/commentsText":   commentsText,
					mode + "/prJSONRaw":      string(prJSONRaw),
					mode + "/issJSONRaw":     string(issJSONRaw),
					mode + "/prDecodedBody":  prDecoded.Body,
					mode + "/issDecodedBody": issDecoded.Body,
					mode + "/prCommentBody":  prDecoded.Comments[0].Body,
					mode + "/prReviewBody":   prDecoded.Reviews[0].Body,
					mode + "/issCommentBody": issDecoded.Comments[0].Body,
				}
				for label, val := range outputs {
					if !strings.Contains(val, "[REDACTED PRIVATE KEY]") {
						t.Fatalf("%s missing [REDACTED PRIVATE KEY]:\n%s", label, val)
					}
					if !strings.Contains(val, "Intro") {
						t.Fatalf("%s lost leading prose:\n%s", label, val)
					}
					for _, keep := range tc.wantKeep {
						if !strings.Contains(val, keep) {
							t.Fatalf("%s lost expected leading text %q:\n%s", label, keep, val)
						}
					}
					for _, leak := range []string{
						"MIIEvg", "BKkwgg", "inertfixture",
						"MIIEpA", "inertpayloadA", "inertpayloadB",
						"MHcCAQ", "InertEcLineOne", "InertEcLineTwo",
						"b3BlbnNza", "inertOne", "inertTwo",
						"PRIVATE KEY-----", "P R I V A T E", "head99", "tail88",
						"trailing_unclosed_tail", "MiddleBetweenKeys",
					} {
						if strings.Contains(val, leak) {
							t.Fatalf("%s leaked %q:\n%s", label, leak, val)
						}
					}
				}
			}

			mkViews := func(body string) (*githubapi.PRViewResult, *githubapi.IssueViewResult) {
				pr := &githubapi.PRViewResult{
					ID:          "PR_42",
					Number:      42,
					Title:       "Check PEM redaction",
					State:       "OPEN",
					Body:        body,
					BaseRefName: "main",
					HeadRefName: "agent/app-00000000/fix",
					URL:         "https://github.com/Acme/widgets/pull/42",
					Author:      &githubapi.Actor{Login: "alice"},
					Comments: []githubapi.ConversationComment{{
						ID:                "C_1",
						Author:            &githubapi.Actor{Login: "bob"},
						AuthorAssociation: "MEMBER",
						Body:              body,
						CreatedAt:         "2024-02-01T00:00:00Z",
						URL:               "https://github.com/Acme/widgets/pull/42#issuecomment-1",
					}},
					Reviews: []githubapi.Review{{
						ID:                "R_1",
						Author:            &githubapi.Actor{Login: "carol"},
						AuthorAssociation: "MEMBER",
						State:             "COMMENTED",
						Body:              body,
					}},
				}
				iss := &githubapi.IssueViewResult{
					ID:       "ISS_7",
					Number:   7,
					Title:    "Check PEM redaction",
					State:    "OPEN",
					Body:     body,
					URL:      "https://github.com/Acme/widgets/issues/7",
					Author:   &githubapi.Actor{Login: "alice"},
					Comments: pr.Comments,
				}
				return pr, iss
			}

			rawPR, rawIss := mkViews(tc.body)
			checkRenderedOutputs("raw", rawPR, rawIss)

			// 2. Full end-to-end gateway response path (upstream GraphQL ->
			// internal/github scrubGitHubJSON -> mTLS -> gw gh text and --json).
			st.mu.Lock()
			st.customBody = tc.body
			st.mu.Unlock()

			for _, argv := range [][]string{
				{"gh", "pr", "view", "42"},
				{"gh", "pr", "view", "42", "--comments"},
				{"gh", "pr", "view", "42", "--json", "body,comments,reviews"},
				{"gh", "issue", "view", "7"},
				{"gh", "issue", "view", "7", "--comments"},
				{"gh", "issue", "view", "7", "--json", "body,comments"},
			} {
				var outBuf, errBuf bytes.Buffer
				code := runWithOptions(t.Context(), argv, cliOptions{
					cwd:    wsDir,
					getenv: h.getenvMap(nil),
					stdin:  strings.NewReader(""),
					stdout: &outBuf,
					stderr: &errBuf,
					nowFn:  h.Now,
				})
				if code != 0 || errBuf.Len() != 0 {
					t.Fatalf("e2e %v: code=%d err=%q", argv, code, errBuf.String())
				}
				val := outBuf.String()
				if !strings.Contains(val, "[REDACTED PRIVATE KEY]") || !strings.Contains(val, "Intro") {
					t.Fatalf("e2e %v missing marker or Intro:\n%s", argv, val)
				}
				for _, keep := range tc.wantKeep {
					if !strings.Contains(val, keep) {
						t.Fatalf("e2e %v lost expected leading text %q:\n%s", argv, keep, val)
					}
				}
				for _, leak := range []string{
					"MIIEvg", "BKkwgg", "inertfixture",
					"MIIEpA", "inertpayloadA", "inertpayloadB",
					"MHcCAQ", "InertEcLineOne", "InertEcLineTwo",
					"b3BlbnNza", "inertOne", "inertTwo",
					"PRIVATE KEY-----", "P R I V A T E", "head99", "tail88",
					"trailing_unclosed_tail", "MiddleBetweenKeys",
				} {
					if strings.Contains(val, leak) {
						t.Fatalf("e2e %v leaked %q:\n%s", argv, leak, val)
					}
				}
				if slices.Contains(argv, "--json") {
					var parsed struct {
						Body     string `json:"body"`
						Comments []struct {
							Body string `json:"body"`
						} `json:"comments"`
						Reviews []struct {
							Body string `json:"body"`
						} `json:"reviews"`
					}
					if err := json.Unmarshal(outBuf.Bytes(), &parsed); err != nil {
						t.Fatalf("e2e %v invalid JSON: %v\nraw: %s", argv, err, val)
					}
					fields := []string{parsed.Body, parsed.Comments[0].Body}
					if len(parsed.Reviews) > 1 {
						fields = append(fields, parsed.Reviews[1].Body)
					}
					for _, f := range fields {
						if !strings.Contains(f, "[REDACTED PRIVATE KEY]") || !strings.Contains(f, "Intro") {
							t.Fatalf("e2e %v decoded field missing marker or Intro: %q", argv, f)
						}
					}
				}
			}
		})
	}

	// A public CERTIFICATE block followed by ordinary prose must pass untouched
	// through both the gateway response path and client text/JSON renderers.
	t.Run("public_certificate_followed_by_ordinary_prose_untouched", func(t *testing.T) {
		certBody := "Intro\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_BODY_ALLOWED\n-----END CERTIFICATE-----\nOrdinary trailing prose after certificate."
		st.mu.Lock()
		st.customBody = certBody
		st.mu.Unlock()

		for _, argv := range [][]string{
			{"gh", "pr", "view", "42"},
			{"gh", "pr", "view", "42", "--comments"},
			{"gh", "pr", "view", "42", "--json", "body,comments,reviews"},
			{"gh", "issue", "view", "7"},
			{"gh", "issue", "view", "7", "--comments"},
			{"gh", "issue", "view", "7", "--json", "body,comments"},
		} {
			var outBuf, errBuf bytes.Buffer
			code := runWithOptions(t.Context(), argv, cliOptions{
				cwd:    wsDir,
				getenv: h.getenvMap(nil),
				stdin:  strings.NewReader(""),
				stdout: &outBuf,
				stderr: &errBuf,
				nowFn:  h.Now,
			})
			if code != 0 || errBuf.Len() != 0 {
				t.Fatalf("e2e cert+prose %v: code=%d err=%q", argv, code, errBuf.String())
			}
			val := outBuf.String()
			if strings.Contains(val, "[REDACTED") {
				t.Fatalf("e2e cert+prose %v unexpectedly redacted:\n%s", argv, val)
			}
			for _, keep := range []string{"Intro", "BEGIN CERTIFICATE", "PUBLIC_CERT_BODY_ALLOWED", "END CERTIFICATE", "Ordinary trailing prose after certificate."} {
				if !strings.Contains(val, keep) {
					t.Fatalf("e2e cert+prose %v missing %q:\n%s", argv, keep, val)
				}
			}
		}
	})
}
