package sshgw_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/statuspage"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusform"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// targetBox describes a real OpenSSH server used as the upstream bastion target.
type targetBox struct {
	addr       string
	user       string
	hostKey    string
	privateKey string
	remoteDir  string
}

func startTargetSSHD(t *testing.T) targetBox {
	t.Helper()

	if host := strings.TrimSpace(os.Getenv("SSHGW_E2E_HOST")); host != "" {
		acct := strings.TrimSpace(os.Getenv("SSHGW_E2E_USER"))
		if acct == "" {
			acct = "agent"
		}
		hostKey := strings.TrimSpace(os.Getenv("SSHGW_E2E_HOST_KEY"))
		keyFile := strings.TrimSpace(os.Getenv("SSHGW_E2E_PRIVATE_KEY_FILE"))
		if hostKey == "" || keyFile == "" {
			t.Fatalf("SSHGW_E2E_HOST is set, but SSHGW_E2E_HOST_KEY or SSHGW_E2E_PRIVATE_KEY_FILE is empty")
		}
		keyBytes, err := os.ReadFile(keyFile)
		if err != nil {
			t.Fatalf("read SSHGW_E2E_PRIVATE_KEY_FILE: %v", err)
		}
		remoteDir := strings.TrimSpace(os.Getenv("SSHGW_E2E_REMOTE_DIR"))
		if remoteDir == "" {
			remoteDir = "/tmp"
		}
		return targetBox{
			addr:       host,
			user:       acct,
			hostKey:    hostKey,
			privateKey: string(keyBytes),
			remoteDir:  remoteDir,
		}
	}

	sshdBin := findSSHDBinary()
	if sshdBin == "" {
		if os.Getenv("CI") != "" || os.Getenv("SSHGW_E2E_REQUIRED") == "1" {
			t.Fatalf("real sshd binary or SSHGW_E2E_HOST is required in CI")
		}
		t.Skip("no sshd binary found and SSHGW_E2E_HOST is unset")
	}

	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}

	dir := t.TempDir()
	hostPrivPEM, hostPubAuth := generateEd25519KeyPair(t)
	acctPrivPEM, acctPubAuth := generateEd25519KeyPair(t)

	hostKeyPath := filepath.Join(dir, "ssh_host_ed25519_key")
	authKeysPath := filepath.Join(dir, "authorized_keys")
	pidPath := filepath.Join(dir, "sshd.pid")
	cfgPath := filepath.Join(dir, "sshd_config")
	remoteDir := filepath.Join(dir, "sftp")
	if err := os.MkdirAll(remoteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostKeyPath, []byte(hostPrivPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authKeysPath, []byte(acctPubAuth+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	port := pickFreePort(t)
	sshdConf := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
PidFile %s
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
KexAlgorithms mlkem768x25519-sha256
Subsystem sftp internal-sftp
`, port, hostKeyPath, authKeysPath, pidPath)
	if err := os.WriteFile(cfgPath, []byte(sshdConf), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify sshd accepts mlkem768x25519-sha256 before launching.
	checkCmd := exec.Command(sshdBin, "-T", "-f", cfgPath)
	if out, err := checkCmd.CombinedOutput(); err != nil {
		if os.Getenv("CI") != "" || os.Getenv("SSHGW_E2E_REQUIRED") == "1" {
			t.Fatalf("local sshd does not support test config (mlkem768x25519-sha256): %v\n%s", err, string(out))
		}
		t.Skipf("local sshd lacks mlkem768x25519-sha256: %v", err)
	}

	var stderrBuf syncBuffer
	cmd := exec.Command(sshdBin, "-D", "-e", "-f", cfgPath)
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitForTCP(t, addr, 5*time.Second, &stderrBuf)

	return targetBox{
		addr:       addr,
		user:       curUser.Username,
		hostKey:    hostPubAuth,
		privateKey: acctPrivPEM,
		remoteDir:  remoteDir,
	}
}

func findSSHDBinary() string {
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	p, err := exec.LookPath("sshd")
	if err != nil {
		return ""
	}
	return p
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitForTCP(t *testing.T, addr string, timeout time.Duration, logBuf *syncBuffer) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("sshd did not start listening on %s within %s:\n%s", addr, timeout, logBuf.String())
}

func generateEd25519KeyPair(t *testing.T) (privPEM string, pubAuthorized string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

type stubUIAuth struct {
	mu            sync.Mutex
	lastState     string
	lastNonce     string
	lastChallenge string
	lastRedirect  string
	username      string
	groups        []string
}

func (u *stubUIAuth) Issuer() string {
	return "https://idp.example.com"
}

func (u *stubUIAuth) LoginAuthorizeURL(_ context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	u.mu.Lock()
	u.lastState = state
	u.lastNonce = nonce
	u.lastChallenge = codeChallenge
	u.lastRedirect = redirectURI
	u.mu.Unlock()
	return "https://idp.example.com/authorize?client_id=gateway-gw1&scope=openid&state=" + url.QueryEscape(state), nil
}

func (u *stubUIAuth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if code == "" || redirectURI != u.lastRedirect || expectedNonce != u.lastNonce {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.lastChallenge {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	username := u.username
	if username == "" {
		username = "approver-1"
	}
	return idp.User{Sub: username, Username: username, Groups: append([]string(nil), u.groups...)}, nil
}

func extractCSRF(t *testing.T, htmlBody string) string {
	t.Helper()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in HTML:\n%s", htmlBody)
	}
	return m[1]
}

func signInStatusUI(t *testing.T, client *http.Client, baseURL string, auth *stubUIAuth) *http.Cookie {
	t.Helper()
	resp, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d", resp.StatusCode)
	}
	csrf := extractCSRF(t, string(bodyBytes))
	var csrfCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "login_csrf") {
			csrfCookie = c
			break
		}
	}
	if csrfCookie == nil {
		t.Fatalf("missing login csrf cookie")
	}

	reqStart, _ := http.NewRequest(http.MethodPost, baseURL+"/login", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqStart.AddCookie(csrfCookie)
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Origin", baseURL)
	resp, err = client.Do(reqStart)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", resp.StatusCode)
	}
	var txCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "login_tx") {
			txCookie = c
			break
		}
	}
	if txCookie == nil {
		t.Fatalf("missing login tx cookie")
	}

	auth.mu.Lock()
	state := auth.lastState
	auth.mu.Unlock()
	reqCB, _ := http.NewRequest(http.MethodGet, baseURL+"/login/callback?state="+url.QueryEscape(state)+"&code=login-code-ok", nil)
	reqCB.AddCookie(txCookie)
	resp, err = client.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "gw_session") {
			return c
		}
	}
	t.Fatalf("missing session cookie after login callback")
	return nil
}

func postApproveViaStatusUI(t *testing.T, client *http.Client, baseURL string, sessCookie *http.Cookie, requestID string) int {
	t.Helper()
	reqGet, _ := http.NewRequest(http.MethodGet, baseURL+"/approve/"+requestID, nil)
	reqGet.AddCookie(sessCookie)
	resp, err := client.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve/%s = %d", requestID, resp.StatusCode)
	}
	form := statusform.Approval(t, string(bodyBytes))
	reqPost, _ := http.NewRequest(http.MethodPost, baseURL+"/approve/"+requestID+"/continue", strings.NewReader(form.Encode()))
	reqPost.AddCookie(sessCookie)
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.Header.Set("Origin", baseURL)
	resp, err = client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func postUnauthorizedApproveViaStatusUI(t *testing.T, client *http.Client, baseURL string, sessCookie *http.Cookie, requestID string) int {
	t.Helper()
	reqGet, _ := http.NewRequest(http.MethodGet, baseURL+"/approve/"+requestID, nil)
	reqGet.AddCookie(sessCookie)
	resp, err := client.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve/%s = %d", requestID, resp.StatusCode)
	}
	body := string(bodyBytes)
	if strings.Contains(body, `name="approval_terms"`) {
		t.Fatalf("unauthorized approval page leaked approval_terms")
	}
	csrf := extractCSRF(t, body)
	form := url.Values{"csrf_token": {csrf}}
	reqPost, _ := http.NewRequest(http.MethodPost, baseURL+"/approve/"+requestID+"/continue", strings.NewReader(form.Encode()))
	reqPost.AddCookie(sessCookie)
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.Header.Set("Origin", baseURL)
	resp, err = client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func approveViaStatusUI(t *testing.T, client *http.Client, baseURL string, sessCookie *http.Cookie, requestID string) {
	t.Helper()
	if status := postApproveViaStatusUI(t, client, baseURL, sessCookie, requestID); status != http.StatusOK {
		t.Fatalf("POST /approve/%s/continue = %d, want 200", requestID, status)
	}
}

// Minimal SFTP v3 client helper using only stdlib + golang.org/x/crypto/ssh.
const (
	sshFXPInit    = 1
	sshFXPVersion = 2
	sshFXPOpen    = 3
	sshFXPClose   = 4
	sshFXPRead    = 5
	sshFXPWrite   = 6
	sshFXPRemove  = 13
	sshFXPStatus  = 101
	sshFXPHandle  = 102
	sshFXPData    = 103

	sshFXFRead  = 0x00000001
	sshFXFWrite = 0x00000002
	sshFXFCreat = 0x00000008
	sshFXFTrunc = 0x00000010

	sshFXOk  = 0
	sshFXEOF = 1
)

type miniSFTP struct {
	sess   *ssh.Session
	w      io.WriteCloser
	r      io.Reader
	nextID uint32
}

func openMiniSFTP(client *ssh.Client) (*miniSFTP, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	w, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	r, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		_ = sess.Close()
		return nil, err
	}
	c := &miniSFTP{sess: sess, w: w, r: r, nextID: 1}
	var initBody [4]byte
	binary.BigEndian.PutUint32(initBody[:], 3)
	if err := c.writePacket(sshFXPInit, initBody[:]); err != nil {
		_ = c.Close()
		return nil, err
	}
	typ, payload, err := c.readPacket()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if typ != sshFXPVersion || len(payload) < 4 {
		_ = c.Close()
		return nil, fmt.Errorf("unexpected sftp init response type=%d", typ)
	}
	return c, nil
}

func (c *miniSFTP) Close() error {
	_ = c.w.Close()
	_ = c.sess.Wait()
	return c.sess.Close()
}

func (c *miniSFTP) writePacket(typ byte, payload []byte) error {
	hdr := make([]byte, 5)
	binary.BigEndian.PutUint32(hdr[:4], uint32(1+len(payload)))
	hdr[4] = typ
	if _, err := c.w.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := c.w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (c *miniSFTP) readPacket() (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(c.r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > 4<<20 {
		return 0, nil, fmt.Errorf("invalid sftp packet length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func appendSFTPString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func parseSFTPBytes(p []byte) ([]byte, []byte, error) {
	if len(p) < 4 {
		return nil, nil, errors.New("short sftp string")
	}
	n := binary.BigEndian.Uint32(p[:4])
	if uint64(len(p)-4) < uint64(n) {
		return nil, nil, errors.New("truncated sftp string")
	}
	return p[4 : 4+n], p[4+n:], nil
}

func (c *miniSFTP) openHandle(path string, pflags uint32) ([]byte, error) {
	id := c.nextID
	c.nextID++
	var p []byte
	p = binary.BigEndian.AppendUint32(p, id)
	p = appendSFTPString(p, path)
	p = binary.BigEndian.AppendUint32(p, pflags)
	p = binary.BigEndian.AppendUint32(p, 0) // attrs flags = 0
	if err := c.writePacket(sshFXPOpen, p); err != nil {
		return nil, err
	}
	typ, resp, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	if typ != sshFXPHandle || len(resp) < 4 {
		return nil, fmt.Errorf("sftp open failed: packet type %d", typ)
	}
	handle, _, err := parseSFTPBytes(resp[4:])
	return handle, err
}

func (c *miniSFTP) closeHandle(handle []byte) error {
	id := c.nextID
	c.nextID++
	var p []byte
	p = binary.BigEndian.AppendUint32(p, id)
	p = appendSFTPString(p, string(handle))
	if err := c.writePacket(sshFXPClose, p); err != nil {
		return err
	}
	typ, resp, err := c.readPacket()
	if err != nil {
		return err
	}
	if typ != sshFXPStatus || len(resp) < 8 {
		return fmt.Errorf("sftp close unexpected type %d", typ)
	}
	if code := binary.BigEndian.Uint32(resp[4:8]); code != sshFXOk {
		return fmt.Errorf("sftp close status %d", code)
	}
	return nil
}

func (c *miniSFTP) Upload(path string, data []byte) error {
	handle, err := c.openHandle(path, sshFXFWrite|sshFXFCreat|sshFXFTrunc)
	if err != nil {
		return err
	}
	defer c.closeHandle(handle)

	id := c.nextID
	c.nextID++
	var p []byte
	p = binary.BigEndian.AppendUint32(p, id)
	p = appendSFTPString(p, string(handle))
	p = binary.BigEndian.AppendUint64(p, 0) // offset
	p = appendSFTPString(p, string(data))
	if err := c.writePacket(sshFXPWrite, p); err != nil {
		return err
	}
	typ, resp, err := c.readPacket()
	if err != nil {
		return err
	}
	if typ != sshFXPStatus || len(resp) < 8 {
		return fmt.Errorf("sftp write unexpected type %d", typ)
	}
	if code := binary.BigEndian.Uint32(resp[4:8]); code != sshFXOk {
		return fmt.Errorf("sftp write status %d", code)
	}
	return nil
}

func (c *miniSFTP) Download(path string) ([]byte, error) {
	handle, err := c.openHandle(path, sshFXFRead)
	if err != nil {
		return nil, err
	}
	defer c.closeHandle(handle)

	var out []byte
	var offset uint64
	for {
		id := c.nextID
		c.nextID++
		var p []byte
		p = binary.BigEndian.AppendUint32(p, id)
		p = appendSFTPString(p, string(handle))
		p = binary.BigEndian.AppendUint64(p, offset)
		p = binary.BigEndian.AppendUint32(p, 32768)
		if err := c.writePacket(sshFXPRead, p); err != nil {
			return nil, err
		}
		typ, resp, err := c.readPacket()
		if err != nil {
			return nil, err
		}
		if typ == sshFXPStatus && len(resp) >= 8 {
			code := binary.BigEndian.Uint32(resp[4:8])
			if code == sshFXEOF {
				return out, nil
			}
			return nil, fmt.Errorf("sftp read status %d", code)
		}
		if typ != sshFXPData || len(resp) < 4 {
			return nil, fmt.Errorf("sftp read unexpected type %d", typ)
		}
		chunk, _, err := parseSFTPBytes(resp[4:])
		if err != nil {
			return nil, err
		}
		if len(chunk) == 0 {
			return out, nil
		}
		out = append(out, chunk...)
		offset += uint64(len(chunk))
	}
}

func (c *miniSFTP) Remove(path string) error {
	id := c.nextID
	c.nextID++
	var p []byte
	p = binary.BigEndian.AppendUint32(p, id)
	p = appendSFTPString(p, path)
	if err := c.writePacket(sshFXPRemove, p); err != nil {
		return err
	}
	typ, resp, err := c.readPacket()
	if err != nil {
		return err
	}
	if typ != sshFXPStatus || len(resp) < 8 {
		return fmt.Errorf("sftp remove unexpected type %d", typ)
	}
	if code := binary.BigEndian.Uint32(resp[4:8]); code != sshFXOk {
		return fmt.Errorf("sftp remove status %d", code)
	}
	return nil
}

func decodeStructured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured content: %v", err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal structured content: %v", err)
	}
	return out
}

func TestSSHBastionEndToEnd(t *testing.T) {
	target := startTargetSSHD(t)

	gwHostPrivPEM, _ := generateEd25519KeyPair(t)
	gwCAPrivPEM, _ := generateEd25519KeyPair(t)
	_, wrongBoxHostPub := generateEd25519KeyPair(t)
	otherCAPrivPEM, _ := generateEd25519KeyPair(t)
	otherCASigner, err := ssh.ParsePrivateKey([]byte(otherCAPrivPEM))
	if err != nil {
		t.Fatal(err)
	}

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 500)
	uiAuth := &stubUIAuth{}

	cfg := &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: gwHostPrivPEM,
			CAKey:   gwCAPrivPEM,
		},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Clients: map[string]config.ClientConfig{
			"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_e2e_test_token_0123456789abcdef")},
		},
		CredentialGroups: map[string][]string{
			"boxes":       {"ssh:box1:" + target.user, "ssh:box-wrongkey:" + target.user},
			"github-read": {"github:read acme/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"boxes":                    {Principals: []string{"idp:gateway-ops"}},
			"github-read":              {Principals: []string{"user:other-reviewer"}},
		},
		Lifetimes: config.LifetimesConfig{
			Access:      config.Duration(12 * time.Hour),
			SessionIdle: config.Duration(30 * time.Minute),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:    target.addr,
				HostKey: target.hostKey,
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					target.user: {Key: target.privateKey},
					"other":     {Key: target.privateKey},
				},
			},
			"box2": {
				Host:    target.addr,
				HostKey: target.hostKey,
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					target.user: {Key: target.privateKey},
				},
			},
			"box-wrongkey": {
				Host:    target.addr,
				HostKey: wrongBoxHostPub,
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					target.user: {Key: target.privateKey},
				},
			},
		},
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	// Start MCP server, status/approval HTTP server, and direct SSH server.
	mcpMux := http.NewServeMux()
	mcpMux.Handle("/mcp", mcpserver.NewHTTPHandler(svc, log))
	mcpTS := httptest.NewServer(mcpMux)
	defer mcpTS.Close()

	statusTS := httptest.NewServer(statuspage.NewHandler(svc, uiAuth, log, "gw1"))
	defer statusTS.Close()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
	}, svc, log)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	sshAddr := sshLn.Addr().String()
	go func() { _ = sshSrv.Serve(sshLn) }()
	defer sshSrv.Close()

	// Connect MCP client.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mcpHTTP := &http.Client{
		Transport: bearerRT{base: mcpTS.Client().Transport, token: "gwc_sshgw_e2e_test_token_0123456789abcdef"},
	}
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	mcpSession, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             mcpTS.URL + "/mcp",
		HTTPClient:           mcpHTTP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer mcpSession.Close()

	// Sign in two UI users to test ACL enforcement on ssh: approvals:
	// other-reviewer is not in idp:gateway-ops, whereas approver-1 is.
	httpClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	uiAuth.mu.Lock()
	uiAuth.username = "other-reviewer"
	uiAuth.groups = nil
	uiAuth.mu.Unlock()
	unauthorizedCookie := signInStatusUI(t, httpClient, statusTS.URL, uiAuth)

	uiAuth.mu.Lock()
	uiAuth.username = "approver-1"
	uiAuth.groups = []string{"gateway-ops"}
	uiAuth.mu.Unlock()
	uiCookie := signInStatusUI(t, httpClient, statusTS.URL, uiAuth)

	// 1. request_access for ssh:box1:<user> and ssh:box-wrongkey:<user>.
	reqRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{
				{"permission": "ssh:box1:" + target.user, "target": "box1"},
				{"permission": "ssh:box-wrongkey:" + target.user, "target": "box-wrongkey"},
			},
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access failed: err=%v res=%+v", err, reqRes)
	}
	reqOut := decodeStructured[mcpserver.RequestAccessOutput](t, reqRes)
	if reqOut.SessionKey == "" || reqOut.RequestID == "" || reqOut.Status != "pending" {
		t.Fatalf("unexpected request_access output: %+v", reqOut)
	}

	// 2. Verify ACL blocks an unauthorized reviewer, then approve as an idp:gateway-ops member.
	if status := postUnauthorizedApproveViaStatusUI(t, httpClient, statusTS.URL, unauthorizedCookie, reqOut.RequestID); status != http.StatusForbidden {
		t.Fatalf("unauthorized approver POST /approve/%s/continue = %d, want 403", reqOut.RequestID, status)
	}
	approveViaStatusUI(t, httpClient, statusTS.URL, uiCookie, reqOut.RequestID)

	stRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "access_status",
		Arguments: map[string]any{
			"session_key": reqOut.SessionKey,
			"request":     reqOut.RequestID,
		},
	})
	if err != nil || stRes.IsError {
		t.Fatalf("access_status failed: err=%v res=%+v", err, stRes)
	}
	stOut := decodeStructured[mcpserver.AccessStatusOutput](t, stRes)
	if stOut.Status != "approved" {
		t.Fatalf("access_status = %q, want approved", stOut.Status)
	}

	// 3. Generate ephemeral agent Ed25519 key pair and request ssh_certificate via MCP.
	agentPrivPEM, agentPubAuth := generateEd25519KeyPair(t)
	agentSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	if err != nil {
		t.Fatal(err)
	}

	certRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "ssh_certificate",
		Arguments: map[string]any{
			"session_key": reqOut.SessionKey,
			"public_key":  agentPubAuth,
		},
	})
	if err != nil || certRes.IsError {
		t.Fatalf("ssh_certificate failed: err=%v res=%+v", err, certRes)
	}
	certOut := decodeStructured[sshpolicy.SSHCertificateOutput](t, certRes)
	parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certOut.Certificate))
	if err != nil {
		t.Fatalf("parse returned certificate: %v", err)
	}
	cert, ok := parsedPub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("returned key is %T, want *ssh.Certificate", parsedPub)
	}
	if cert.CertType != ssh.UserCert || cert.KeyId == "" || len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != cert.KeyId {
		t.Fatalf("unexpected cert identity: type=%d keyId=%q principals=%v", cert.CertType, cert.KeyId, cert.ValidPrincipals)
	}
	if gotDur := time.Duration(cert.ValidBefore-cert.ValidAfter) * time.Second; gotDur > 30*time.Minute {
		t.Fatalf("cert validity %s exceeds session_idle 30m", gotDur)
	}
	if len(cert.Extensions) != 0 {
		t.Fatalf("cert must have no extensions, got %v", cert.Extensions)
	}

	certSigner, err := ssh.NewCertSigner(cert, agentSigner)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}

	dialGateway := func(username string, auth []ssh.AuthMethod, kex []string) (*ssh.Client, error) {
		if len(kex) == 0 {
			kex = []string{ssh.KeyExchangeMLKEM768X25519}
		}
		if len(auth) == 0 {
			auth = []ssh.AuthMethod{ssh.PublicKeys(certSigner)}
		}
		return ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: kex},
			User:            username,
			Auth:            auth,
			HostKeyCallback: ssh.FixedHostKey(sshSrv.HostPublicKey()),
			Timeout:         5 * time.Second,
		})
	}

	// 4. Connect to box1+<user> and test exec (stdout, stderr, stdin, exit codes).
	client, err := dialGateway("box1+"+target.user, nil, nil)
	if err != nil {
		t.Fatalf("ssh.Dial box1+%s failed: %v", target.user, err)
	}
	defer client.Close()

	t.Run("exec_output_and_exit_codes", func(t *testing.T) {
		// stdout + stderr + exit 0
		s1, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		var stdout, stderr bytes.Buffer
		s1.Stdout = &stdout
		s1.Stderr = &stderr
		if err := s1.Run("printf 'hello-out\\n'; printf 'hello-err\\n' >&2"); err != nil {
			t.Fatalf("exec exit-0 failed: %v", err)
		}
		_ = s1.Close()
		if stdout.String() != "hello-out\n" {
			t.Errorf("stdout = %q, want %q", stdout.String(), "hello-out\n")
		}
		if stderr.String() != "hello-err\n" {
			t.Errorf("stderr = %q, want %q", stderr.String(), "hello-err\n")
		}

		// stdin piping through cat
		s2, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession stdin: %v", err)
		}
		s2.Stdin = strings.NewReader("piped-stdin-payload\n")
		out, err := s2.Output("cat")
		_ = s2.Close()
		if err != nil {
			t.Fatalf("exec cat failed: %v", err)
		}
		if string(out) != "piped-stdin-payload\n" {
			t.Errorf("cat stdout = %q, want %q", string(out), "piped-stdin-payload\n")
		}

		// non-zero exit status
		s3, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession exit-42: %v", err)
		}
		var out3 bytes.Buffer
		s3.Stdout = &out3
		err = s3.Run("printf 'failing\\n'; exit 42")
		_ = s3.Close()
		var exitErr *ssh.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("expected *ssh.ExitError, got %T (%v)", err, err)
		}
		if exitErr.ExitStatus() != 42 {
			t.Errorf("exit status = %d, want 42", exitErr.ExitStatus())
		}
		if out3.String() != "failing\n" {
			t.Errorf("exit-42 stdout = %q, want %q", out3.String(), "failing\n")
		}
	})

	t.Run("sftp_upload_and_download", func(t *testing.T) {
		sftpClient, err := openMiniSFTP(client)
		if err != nil {
			t.Fatalf("openMiniSFTP: %v", err)
		}
		defer sftpClient.Close()

		remoteFile := filepath.ToSlash(filepath.Join(target.remoteDir, fmt.Sprintf("gw-e2e-%d.bin", time.Now().UnixNano())))
		payload := bytes.Repeat([]byte("gateway-sftp-roundtrip-0123456789\n"), 200)

		if err := sftpClient.Upload(remoteFile, payload); err != nil {
			t.Fatalf("sftp Upload: %v", err)
		}
		defer func() { _ = sftpClient.Remove(remoteFile) }()

		got, err := sftpClient.Download(remoteFile)
		if err != nil {
			t.Fatalf("sftp Download: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("downloaded %d bytes != uploaded %d bytes", len(got), len(payload))
		}
	})

	t.Run("shell_pty_env_agent_x11_and_port_forwarding_refused", func(t *testing.T) {
		sShell, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession shell: %v", err)
		}
		if err := sShell.Shell(); err == nil {
			t.Errorf("expected shell request to be refused")
		}
		_ = sShell.Close()

		sPty, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession pty: %v", err)
		}
		if err := sPty.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
			t.Errorf("expected pty-req to be refused")
		}
		if err := sPty.Setenv("FOO", "bar"); err == nil {
			t.Errorf("expected env request to be refused")
		}
		if ok, err := sPty.SendRequest("auth-agent-req@openssh.com", true, nil); err == nil && ok {
			t.Errorf("expected agent forwarding request to be refused")
		}
		if ok, err := sPty.SendRequest("x11-req", true, nil); err == nil && ok {
			t.Errorf("expected x11-req to be refused")
		}
		_ = sPty.Close()

		// Local port forwarding (direct-tcpip).
		if fwdConn, err := client.Dial("tcp", "127.0.0.1:80"); err == nil {
			_ = fwdConn.Close()
			t.Errorf("expected local port forwarding (direct-tcpip) to be refused")
		}

		// Remote port forwarding (tcpip-forward).
		if fwdLn, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
			_ = fwdLn.Close()
			t.Errorf("expected remote port forwarding (tcpip-forward) to be refused")
		}
	})

	t.Run("reserved_usernames_auth_methods_and_kex_refused", func(t *testing.T) {
		// git@ and sign@ refused in this PR.
		for _, u := range []string{"git", "sign", "box1"} {
			if c, err := dialGateway(u, nil, nil); err == nil {
				_ = c.Close()
				t.Errorf("expected username %q to be refused", u)
			}
		}

		// Password auth refused.
		if c, err := dialGateway("box1+"+target.user, []ssh.AuthMethod{ssh.Password("secret")}, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected password authentication to be refused")
		}

		// Raw (uncertified) public key refused.
		if c, err := dialGateway("box1+"+target.user, []ssh.AuthMethod{ssh.PublicKeys(agentSigner)}, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected raw public key without certificate to be refused")
		}

		// Certificate signed by another CA refused.
		otherCert := &ssh.Certificate{
			Key:             agentSigner.PublicKey(),
			Serial:          99,
			CertType:        ssh.UserCert,
			KeyId:           cert.KeyId,
			ValidPrincipals: []string{cert.KeyId},
			ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
			ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
		}
		if err := otherCert.SignCert(rand.Reader, otherCASigner); err != nil {
			t.Fatal(err)
		}
		otherSigner, err := ssh.NewCertSigner(otherCert, agentSigner)
		if err != nil {
			t.Fatal(err)
		}
		if c, err := dialGateway("box1+"+target.user, []ssh.AuthMethod{ssh.PublicKeys(otherSigner)}, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected certificate from another CA to be refused")
		}

		// Client offering only classical key exchange refused.
		if c, err := dialGateway("box1+"+target.user, nil, []string{ssh.KeyExchangeCurve25519}); err == nil {
			_ = c.Close()
			t.Errorf("expected classical-only key exchange to be refused")
		}
	})

	t.Run("ungranted_box_or_account_refused", func(t *testing.T) {
		// Box without a grant.
		if c, err := dialGateway("box2+"+target.user, nil, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected ungranted box2 to be refused")
		}
		// Account without a grant.
		if c, err := dialGateway("box1+other", nil, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected ungranted account box1+other to be refused")
		}
		// Unknown box.
		if c, err := dialGateway("box99+"+target.user, nil, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected unknown box99 to be refused")
		}
	})

	t.Run("changed_upstream_host_key_refused", func(t *testing.T) {
		badClient, err := dialGateway("box-wrongkey+"+target.user, nil, nil)
		if err != nil {
			// Also acceptable if refused at connection time.
			return
		}
		defer badClient.Close()
		s, err := badClient.NewSession()
		if err != nil {
			return
		}
		defer s.Close()
		if err := s.Run("echo should-not-run"); err == nil {
			t.Fatalf("expected exec to box with changed upstream host key to fail")
		}
	})

	t.Run("live_connection_closed_on_grant_revoke_and_ended_session_refused", func(t *testing.T) {
		liveClient, err := dialGateway("box1+"+target.user, nil, nil)
		if err != nil {
			t.Fatalf("dial liveClient: %v", err)
		}
		defer liveClient.Close()

		sess, err := liveClient.NewSession()
		if err != nil {
			t.Fatalf("NewSession sleep: %v", err)
		}
		if err := sess.Start("sleep 30"); err != nil {
			t.Fatalf("Start sleep 30: %v", err)
		}

		sessionID := certOut.KeyID
		pair, err := grants.ParsePair("ssh:box1:"+target.user+":exec", "box1", nil)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := svc.AuthorizeSession(ctx, sessionID, pair)
		if err != nil {
			t.Fatal(err)
		}
		grantID := auth.GrantID

		waitDone := make(chan error, 1)
		go func() {
			waitDone <- sess.Wait()
		}()

		if err := svc.RevokeGrant(ctx, sessionID, grantID, "approver-1", []string{"gateway-ops"}); err != nil {
			t.Fatalf("RevokeGrant: %v", err)
		}

		select {
		case err := <-waitDone:
			if err == nil {
				t.Errorf("expected sleep 30 to terminate with error on grant revoke")
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("live SSH connection was not closed after grant revocation")
		}

		// New channel on existing client or new connection must also be refused.
		if c, err := dialGateway("box1+"+target.user, nil, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected new connection after grant revoke to be refused")
		}

		// End the session completely and assert certificate is refused.
		if err := svc.RevokeSession(ctx, sessionID, "approver-1", []string{"gateway-ops"}); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		if c, err := dialGateway("box1+"+target.user, nil, nil); err == nil {
			_ = c.Close()
			t.Errorf("expected certificate for revoked session to be refused")
		}
	})

	t.Run("narrowed_exec_grant_refuses_sftp", func(t *testing.T) {
		reqRes2, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"pairs": []map[string]any{
					{"permission": "ssh:box1:" + target.user + ":exec", "target": "box1"},
				},
			},
		})
		if err != nil || reqRes2.IsError {
			t.Fatalf("request_access exec-only: err=%v res=%+v", err, reqRes2)
		}
		out2 := decodeStructured[mcpserver.RequestAccessOutput](t, reqRes2)
		approveViaStatusUI(t, httpClient, statusTS.URL, uiCookie, out2.RequestID)

		certRes2, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
			Name: "ssh_certificate",
			Arguments: map[string]any{
				"session_key": out2.SessionKey,
				"public_key":  agentPubAuth,
			},
		})
		if err != nil || certRes2.IsError {
			t.Fatalf("ssh_certificate exec-only: err=%v res=%+v", err, certRes2)
		}
		certOut2 := decodeStructured[sshpolicy.SSHCertificateOutput](t, certRes2)
		p2, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certOut2.Certificate))
		if err != nil {
			t.Fatal(err)
		}
		cs2, err := ssh.NewCertSigner(p2.(*ssh.Certificate), agentSigner)
		if err != nil {
			t.Fatal(err)
		}

		c2, err := dialGateway("box1+"+target.user, []ssh.AuthMethod{ssh.PublicKeys(cs2)}, nil)
		if err != nil {
			t.Fatalf("dial exec-only: %v", err)
		}
		defer c2.Close()

		// exec works
		sExec, err := c2.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := sExec.Output("echo exec-only-ok")
		_ = sExec.Close()
		if err != nil || strings.TrimSpace(string(out)) != "exec-only-ok" {
			t.Fatalf("exec-only command failed: out=%q err=%v", string(out), err)
		}

		// sftp refused
		if sf, err := openMiniSFTP(c2); err == nil {
			_ = sf.Close()
			t.Fatalf("expected sftp to be refused under :exec-only grant")
		}
	})

	// Wait for all server goroutines to finish flushing audit logs before inspecting them.
	_ = sshSrv.Close()

	// Verify audit logs recorded session, grant, box, account, exec command length and sftp operation, exit_status,
	// and NEVER leaked any private key material.
	logs := logBuf.String()
	for _, want := range []string{
		`"msg":"ssh_certificate_issued"`,
		`"msg":"ssh_bastion_channel"`,
		`"box":"box1"`,
		`"account":"` + target.user + `"`,
		`"command_bytes":3`,
		`"operation":"sftp"`,
		`"exit_status":42`,
		`"exit_status":0`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s", want)
		}
	}
	for _, secret := range []string{"BEGIN OPENSSH PRIVATE KEY", gwHostPrivPEM, gwCAPrivPEM, target.privateKey, "hello-out", "hello-err"} {
		if strings.Contains(logs, secret) {
			t.Errorf("audit log leaked private key material")
		}
	}
}

func TestSSHBastionClosesOnGrantExpiry(t *testing.T) {
	target := startTargetSSHD(t)
	gwHostPrivPEM, _ := generateEd25519KeyPair(t)
	gwCAPrivPEM, _ := generateEd25519KeyPair(t)

	log := auditlog.New(&bytes.Buffer{}, 100)

	cfg := &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: gwHostPrivPEM,
			CAKey:   gwCAPrivPEM,
		},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Clients: map[string]config.ClientConfig{
			"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_e2e_test_token_0123456789abcdef")},
		},
		CredentialGroups: map[string][]string{
			"box1-auto": {"ssh:box1:" + target.user},
		},
		Access: map[string]*config.AccessEntry{
			"box1-auto": {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			Access:      config.Duration(700 * time.Millisecond),
			SessionIdle: config.Duration(5 * time.Minute),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:    target.addr,
				HostKey: target.hostKey,
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					target.user: {
						Key: target.privateKey,
					},
				},
			},
		},
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM:      gwHostPrivPEM,
		CAKeyPEM:        gwCAPrivPEM,
		RecheckInterval: 200 * time.Millisecond,
	}, svc, log)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = sshSrv.Serve(ln) }()
	defer sshSrv.Close()

	ctx := context.Background()
	reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: "ssh:box1:" + target.user, Target: "box1"}},
	})
	if err != nil || !reqRes.GrantedImmediately {
		t.Fatalf("auto-grant request failed: res=%+v err=%v", reqRes, err)
	}

	agentPrivPEM, agentPubAuth := generateEd25519KeyPair(t)
	agentSigner, _ := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	certRes, err := svc.IssueSSHCertificate(ctx, "", reqRes.SessionKey, agentPubAuth)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(pub.(*ssh.Certificate), agentSigner)
	if err != nil {
		t.Fatal(err)
	}

	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "box1+" + target.user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.FixedHostKey(sshSrv.HostPublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := sess.Start("sleep 30"); err != nil {
		t.Fatalf("Start sleep 30: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected sleep 30 to be killed on grant expiry")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("live connection was not closed after grant expired")
	}
}

type bearerRT struct {
	base  http.RoundTripper
	token string
}

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	base := b.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}
