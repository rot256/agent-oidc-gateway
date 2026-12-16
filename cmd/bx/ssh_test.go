package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func requireSSHOracle(t *testing.T) (oracleBin, oraclePATH string) {
	t.Helper()
	oracle := os.Getenv("GW_SSH_ORACLE")
	if oracle == "" {
		if os.Getenv("GW_REQUIRE_SSH_ORACLE") != "" {
			t.Fatal("GW_SSH_ORACLE is required")
		}
		t.Skip("set GW_SSH_ORACLE to the provisioned OpenSSH ssh binary")
	}
	if !filepath.IsAbs(oracle) {
		t.Fatalf("GW_SSH_ORACLE must be an absolute path (got %q)", oracle)
	}
	path := filepath.Dir(oracle) + ":/usr/bin:/bin"
	tool, versionRe := oracletools.MustTool(t, "ssh")
	code, out, errOut := runSubprocess(t, t.TempDir(), []string{"PATH=" + path, "LC_ALL=C"}, nil, oracle, "-V")
	ver := strings.TrimSpace(string(out) + string(errOut))
	if code != 0 || !versionRe.MatchString(ver) {
		t.Fatalf("unexpected GW_SSH_ORACLE version: code=%d output=%q (want OpenSSH_%s)", code, ver, tool.Version)
	}
	return oracle, path
}

func sshTestKeyPair(t *testing.T) (ssh.Signer, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(block))
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return signer, privPEM, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func sshTestServerCert(t *testing.T, dir string, now time.Time) (tls.Certificate, string) {
	t.Helper()
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(17),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "server-pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: srvKey}, pinFile
}

type recordedSSHExec struct {
	User    string
	Command string
	Env     map[string]string
	HadPTY  bool
}

type recordingSSHServer struct {
	host    string
	port    int
	hostKey ssh.Signer
	hostPub string
	dials   atomic.Int64

	mu       sync.Mutex
	recorded []recordedSSHExec
	readyCh  chan struct{}
}

func (s *recordingSSHServer) last() recordedSSHExec {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recorded) == 0 {
		return recordedSSHExec{}
	}
	return s.recorded[len(s.recorded)-1]
}

func startRecordingSSHServer(t *testing.T, network, bindAddr string, caKey, oracleUserKey ssh.Signer) *recordingSSHServer {
	t.Helper()
	hostKey, _, hostPub := sshTestKeyPair(t)
	ln, err := net.Listen(network, bindAddr)
	if err != nil {
		t.Fatal(err)
	}
	hStr, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	pNum, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatal(err)
	}

	srv := &recordingSSHServer{
		host:    hStr,
		port:    pNum,
		hostKey: hostKey,
		hostPub: hostPub,
		readyCh: make(chan struct{}, 16),
	}

	newCfg := func(conn net.Conn) *ssh.ServerConfig {
		cfg := &ssh.ServerConfig{
			Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			PublicKeyCallback: func(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
				return recordingSSHAuth(conn, meta, pub, caKey, oracleUserKey)
			},
		}
		cfg.AddHostKey(hostKey)
		return cfg
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.dials.Add(1)
			wg.Add(1)
			go func(conn *halfClosingConn) {
				defer wg.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				sc, chans, reqs, err := ssh.NewServerConn(conn, newCfg(conn))
				if err != nil {
					return
				}
				defer sc.Close()
				// After a *-silent command the server stops answering global
				// requests, leaving a client's connection check unanswered.
				var silent atomic.Bool
				go func() {
					for r := range reqs {
						if r.WantReply && !silent.Load() {
							_ = r.Reply(false, nil)
						}
					}
				}()
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.Prohibited, "only session")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					wg.Add(1)
					go func(c ssh.Channel, rs <-chan *ssh.Request) {
						defer wg.Done()
						defer c.Close()
						env := map[string]string{}
						hadPTY := false
						for r := range rs {
							switch r.Type {
							case "pty-req":
								hadPTY = true
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							case "env":
								var ep struct{ Name, Value string }
								if ssh.Unmarshal(r.Payload, &ep) == nil {
									env[ep.Name] = ep.Value
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
								} else if r.WantReply {
									_ = r.Reply(false, nil)
								}
							case "exec":
								var ep struct{ Command string }
								if err := ssh.Unmarshal(r.Payload, &ep); err != nil {
									if r.WantReply {
										_ = r.Reply(false, nil)
									}
									return
								}
								envCopy := make(map[string]string, len(env))
								for k, v := range env {
									envCopy[k] = v
								}
								srv.mu.Lock()
								srv.recorded = append(srv.recorded, recordedSSHExec{
									User:    sc.User(),
									Command: ep.Command,
									Env:     envCopy,
									HadPTY:  hadPTY,
								})
								srv.mu.Unlock()
								if ep.Command == "drop-pending" || ep.Command == "git-upload-pack 'octo/drop-pending.git'" {
									// Like Baxter when the grant ends
									// while the command is being started:
									// the exec request is never answered.
									conn.closeSending()
									return
								}
								if ep.Command == "drop-midpacket" || ep.Command == "drop-midpacket-large" || ep.Command == "git-upload-pack 'octo/drop-midpacket.git'" {
									// The connection ends in the middle of
									// a packet after the command started
									// (after 256 KiB more output and the
									// exit status for the large variant).
									// The server keeps
									// reading until the client closes, so
									// nothing is reset.
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
									_, _ = io.WriteString(c, "before-drop\n")
									if ep.Command == "drop-midpacket-large" {
										_, _ = c.Write(bytes.Repeat([]byte("x"), 256<<10))
										writeExitStatus(c, 0)
									}
									time.Sleep(50 * time.Millisecond)
									conn.truncate.Store(true)
									_, _ = io.WriteString(c, strings.Repeat("cut ", 256))
									return
								}
								if ep.Command == "drop-conn" || ep.Command == "git-upload-pack 'octo/drop-conn.git'" {
									// Like Baxter when the grant ends mid-command.
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
									_, _ = io.WriteString(c, "before-drop\n")
									conn.closeSending()
									return
								}
								if end, ok := recordingSSHEndings[ep.Command]; ok {
									// The command ends, then the connection
									// does, without a channel close unless
									// the ending sends one.
									silent.Store(true)
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
									_, _ = io.WriteString(c, "out\n")
									_ = c.CloseWrite()
									end(c)
									conn.closeSending()
									return
								}
								if base, ok := strings.CutSuffix(ep.Command, "-silent"); ok {
									silent.Store(true)
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
									handleRecordingExec(ctx, c, base, envCopy, srv.readyCh)
									return
								}
								if ep.Command == "refuse-exec" {
									if r.WantReply {
										_ = r.Reply(false, nil)
									}
									return
								}
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								handleRecordingExec(ctx, c, ep.Command, envCopy, srv.readyCh)
								return
							default:
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}
					}(ch, chReqs)
				}
			}(&halfClosingConn{TCPConn: c.(*net.TCPConn)})
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	return srv
}

// sshRelayScript is a ProxyCommand: it relays stdin and stdout to argv's
// host and port, and passes on each side's end.
const sshRelayScript = `import os, socket, sys, threading
s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
def up():
    while True:
        b = os.read(0, 65536)
        if not b:
            break
        s.sendall(b)
    s.shutdown(socket.SHUT_WR)
threading.Thread(target=up, daemon=True).start()
while True:
    b = s.recv(65536)
    if not b:
        break
    os.write(1, b)
`

// halfClosingConn is a server connection that can stop sending, like a
// server that closed the connection, while it still reads what the client
// sends: the client sees end of file and never a reset, so OpenSSH's report
// does not depend on whether its last writes raced the close.
type halfClosingConn struct {
	*net.TCPConn
	closed atomic.Bool
	// truncate, when set, makes the next write send only part of its bytes
	// and then close the sending side: the connection ends in the middle of
	// an SSH packet.
	truncate atomic.Bool
}

func (c *halfClosingConn) closeSending() {
	c.closed.Store(true)
	_ = c.CloseWrite()
}

func (c *halfClosingConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return len(p), nil
	}
	if len(p) > 1 && c.truncate.CompareAndSwap(true, false) {
		_, _ = c.TCPConn.Write(p[:len(p)/2])
		c.closeSending()
		return len(p), nil
	}
	return c.TCPConn.Write(p)
}

// recordingSSHEndings are commands whose end is followed by the server
// closing the connection; each runs after the command's output, and the
// server stops sending when it returns.
var recordingSSHEndings = map[string]func(ch ssh.Channel){
	// exit-signal, then the connection closes without a channel close.
	"signal-then-drop": func(ch ssh.Channel) { sendRecordingSignal(ch, "TERM") },
	// exit-status, then the connection closes without a channel close.
	"status-then-drop": func(ch ssh.Channel) { writeExitStatus(ch, 3) },
	// channel close without exit status; the connection closes 200ms later
	// (global requests are not answered meanwhile).
	"close-then-late-drop": func(ch ssh.Channel) {
		_ = ch.Close()
		time.Sleep(200 * time.Millisecond)
	},
	// exit-status and channel close; the connection closes 200ms later.
	"status-close-late-drop": func(ch ssh.Channel) {
		writeExitStatus(ch, 5)
		_ = ch.Close()
		time.Sleep(200 * time.Millisecond)
	},
}

func sendRecordingSignal(ch ssh.Channel, sig string) {
	_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
		Sig  string
		Core bool
		Msg  string
		Lang string
	}{Sig: sig}))
}

// recordingSSHAuth accepts Baxter certificates and the oracle's key.
// nobox+ops is refused, like Baxter for a box it does not have;
// dropauth+ops has its connection closed mid-authentication.
func recordingSSHAuth(conn net.Conn, meta ssh.ConnMetadata, pub ssh.PublicKey, caKey, oracleUserKey ssh.Signer) (*ssh.Permissions, error) {
	switch meta.User() {
	case "nobox+ops":
		return nil, errors.New("unknown box")
	case "dropauth+ops":
		_ = conn.Close()
		return nil, errors.New("connection dropped")
	}
	if cert, ok := pub.(*ssh.Certificate); ok && cert.CertType == ssh.UserCert &&
		cert.SignatureKey != nil && bytes.Equal(cert.SignatureKey.Marshal(), caKey.PublicKey().Marshal()) {
		return &ssh.Permissions{}, nil
	}
	if oracleUserKey != nil && bytes.Equal(pub.Marshal(), oracleUserKey.PublicKey().Marshal()) {
		return &ssh.Permissions{}, nil
	}
	return nil, errors.New("unauthorized ssh key")
}

func writeExitStatus(ch ssh.Channel, code uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], code)
	_, _ = ch.SendRequest("exit-status", false, b[:])
}

func handleRecordingExec(ctx context.Context, ch ssh.Channel, cmd string, env map[string]string, ready chan<- struct{}) {
	switch {
	case strings.HasPrefix(cmd, "status "):
		n, _ := strconv.Atoi(strings.TrimPrefix(cmd, "status "))
		_, _ = fmt.Fprintf(ch, "stdout-%d\n", n)
		_, _ = fmt.Fprintf(ch.Stderr(), "stderr-%d\n", n)
		_ = ch.CloseWrite()
		writeExitStatus(ch, uint32(n))
	case strings.HasPrefix(cmd, "burst-stdout "):
		n, _ := strconv.Atoi(strings.TrimPrefix(cmd, "burst-stdout "))
		_, _ = ch.Write(bytes.Repeat([]byte("0123456789abcdef\n"), 2048))
		_ = ch.CloseWrite()
		writeExitStatus(ch, uint32(n))
	case strings.HasPrefix(cmd, "burst-stderr "):
		n, _ := strconv.Atoi(strings.TrimPrefix(cmd, "burst-stderr "))
		_, _ = ch.Stderr().Write(bytes.Repeat([]byte("0123456789abcdef\n"), 2048))
		_ = ch.CloseWrite()
		writeExitStatus(ch, uint32(n))
	case cmd == "flood-stdout":
		select {
		case ready <- struct{}{}:
		default:
		}
		_, _ = ch.Write(bytes.Repeat([]byte("O"), 512<<10))
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	case cmd == "flood-stderr":
		select {
		case ready <- struct{}{}:
		default:
		}
		_, _ = ch.Stderr().Write(bytes.Repeat([]byte("E"), 512<<10))
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	case cmd == "sig-term":
		_ = ch.CloseWrite()
		_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Sig  string
			Core bool
			Msg  string
			Lang string
		}{Sig: "TERM"}))
	case cmd == "sig-kill":
		_ = ch.CloseWrite()
		_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Sig  string
			Core bool
			Msg  string
			Lang string
		}{Sig: "KILL"}))
	case cmd == "missing-status":
		_, _ = io.WriteString(ch, "drained-before-close\n")
		_ = ch.CloseWrite()
	case cmd == "large-both":
		bigOut := bytes.Repeat([]byte("A"), 128<<10)
		bigErr := bytes.Repeat([]byte("B"), 128<<10)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = ch.Write(bigOut)
		}()
		go func() {
			defer wg.Done()
			_, _ = ch.Stderr().Write(bigErr)
		}()
		wg.Wait()
		_ = ch.CloseWrite()
		writeExitStatus(ch, 0)
	case cmd == "after-eof":
		in, _ := io.ReadAll(ch)
		_, _ = ch.Write(in)
		_, _ = fmt.Fprintf(ch.Stderr(), "bytes=%d\n", len(in))
		_ = ch.CloseWrite()
		writeExitStatus(ch, 0)
	case cmd == "print-git-proto":
		_, _ = fmt.Fprintf(ch, "GIT_PROTOCOL=%s\n", env["GIT_PROTOCOL"])
		_ = ch.CloseWrite()
		writeExitStatus(ch, 0)
	case cmd == "block":
		select {
		case ready <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	default:
		_, _ = fmt.Fprintf(ch, "exec=%s\n", cmd)
		_ = ch.CloseWrite()
		writeExitStatus(ch, 0)
	}
}

func runSubprocess(t *testing.T, dir string, env []string, stdin []byte, bin string, args ...string) (code int, stdout, stderr []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), outBuf.Bytes(), errBuf.Bytes()
		}
		t.Fatalf("%s %v failed: %v", bin, args, err)
	}
	return 0, outBuf.Bytes(), errBuf.Bytes()
}

type miniGateway struct {
	origin      string
	pinFile     string
	khFile      string
	token       string
	capsHits    atomic.Int64
	mintHits    atomic.Int64
	renewHits   atomic.Int64
	anyHits     atomic.Int64
	failRenew   atomic.Bool
	enrollAgeMu sync.Mutex
	enrollExp   time.Time
	closeFn     func()
}

func startMiniSSHGateway(t *testing.T, now time.Time, sshHost string, sshPort int, hostKey, caKey ssh.Signer, leafLifetime time.Duration) *miniGateway {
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
	clientCA, err := agentpki.GenerateCA("cli-ssh-test CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvTLSCert, pinFile := sshTestServerCert(t, dir, now)

	khFile := filepath.Join(dir, "known_hosts")
	khLine := knownhosts.Line([]string{net.JoinHostPort(sshHost, strconv.Itoa(sshPort))}, hostKey.PublicKey()) + "\n"
	if err := os.WriteFile(khFile, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	token := "gwc_cmd_ssh_test_token_0123456789abcdef_______A"
	svc := enroll.NewService(enroll.WithClock(func() time.Time { return now }))
	ln, err := tlsutil.WrapAgent(tcptest.Listen(t), srvTLSCert, tlsutil.AgentTLSOptions{
		ClientCAs: svc.ClientCAPool,
		Time:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + ln.Addr().String()
	if err := svc.Unlock(enroll.RuntimeConfig{
		AdvertisedOrigin: origin,
		Clients:          map[string]config.ClientConfig{"dev": {TokenHash: config.HashClientToken(token)}},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir,
			NamespaceID:  rep.NamespaceID,
			CACert:       string(clientCA.CertPEM),
			CAKey:        string(clientCA.KeyPEM),
			CertLifetime: config.Duration(leafLifetime),
		},
	}); err != nil {
		t.Fatal(err)
	}

	mg := &miniGateway{
		origin:  origin,
		pinFile: pinFile,
		khFile:  khFile,
		token:   token,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mg.anyHits.Add(1)
		switch r.URL.Path {
		case enroll.RouteEnroll:
			svc.ServeEnroll(w, r)
		case enroll.RouteEnrollCheck:
			svc.ServeEnrollCheck(w, r)
		case enroll.RouteRenew:
			mg.renewHits.Add(1)
			if mg.failRenew.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"renew unavailable"}}`))
				return
			}
			svc.ServeRenew(w, r)
		case gwclient.RouteCapabilities:
			mg.capsHits.Add(1)
			p, apiErr := svc.AuthenticateRequest(r)
			if apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			mg.enrollAgeMu.Lock()
			exp := mg.enrollExp
			mg.enrollAgeMu.Unlock()
			if exp.IsZero() {
				exp = p.EnrolledAt().Add(30 * 24 * time.Hour)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(gwclient.CapabilitiesResponse{
				PrincipalID:         p.ID(),
				Name:                p.Name(),
				Client:              p.Client(),
				EnrolledAt:          p.EnrolledAt(),
				NotBefore:           p.NotBefore(),
				NotAfter:            p.NotAfter(),
				EnrollmentExpiresAt: exp,
				Agent: &gwclient.AgentCapability{
					HTTPSOrigin:    origin,
					SSHHost:        sshHost,
					SSHPort:        sshPort,
					KnownHostsPath: khFile,
				},
				LiveGrants: []gwclient.RequestPairResult{},
			})
		case gwclient.RouteSSHCert:
			mg.mintHits.Add(1)
			p, apiErr := svc.AuthenticateRequest(r)
			if apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			var req struct {
				PublicKey string `json:"public_key"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pub, err := sshpolicy.CheckIssueCertificate(caKey, req.PublicKey)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			res, _, err := sshpolicy.IssueCertificate(caKey, pub, p.ID(), time.Now().UTC().Truncate(time.Second), 15*time.Minute)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(gwclient.SSHCertificate{
				Certificate: res.Certificate,
				ValidAfter:  res.ValidAfter,
				ValidBefore: res.ValidBefore,
			})
		default:
			http.NotFound(w, r)
		}
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	mg.closeFn = func() {
		_ = srv.Close()
		_ = svc.Close()
	}
	t.Cleanup(mg.closeFn)
	return mg
}

// TestSSHNativeExecFidelity runs unconditionally (no OpenSSH oracle required)
// and verifies offline bx help ssh, syscall.Exec fidelity for native ssh
// passthrough, bootstrap env stripping, 126/127 PATH behavior, and wrapper-mode
// suppression of <=3d enrollment-expiry and advisory renewal-failure warnings.
func TestSSHNativeExecFidelity(t *testing.T) {
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	noStateDir := filepath.Join(root, "no-state")
	if err := os.Mkdir(noStateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("bx help ssh is offline and documents box and git options", func(t *testing.T) {
		code, out, errOut := runSubprocess(t, noStateDir, []string{"HOME=" + home, "PATH=/usr/bin:/bin"}, nil, gwBin, "help", "ssh")
		text := string(out)
		if code != 0 || len(errOut) != 0 ||
			!strings.Contains(text, "<box>+<account>@") ||
			!strings.Contains(text, "SendEnv=GIT_PROTOCOL") ||
			!strings.Contains(text, "%2B") {
			t.Fatalf("bx help ssh: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("native ssh exec fidelity, bootstrap env strip, and 126/127", func(t *testing.T) {
		recBinDir := filepath.Join(root, "rec-bin")
		if err := os.Mkdir(recBinDir, 0o700); err != nil {
			t.Fatal(err)
		}
		selfExe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(selfExe, filepath.Join(recBinDir, "ssh")); err != nil {
			t.Fatal(err)
		}
		args := []string{"foreign@other.invalid", "doctor", "sign", "release", "", "two words", "a'b", "--help", "--reason", "--wait"}
		input := []byte("bin\x00in\xff")
		env := appendTestExecEnv([]string{
			"HOME=" + home,
			"PATH=rec-bin:/usr/bin:/bin",
			"GW_TEST_SSH_EXEC=1",
			// No Baxter origin. Both bootstrap variables must still be stripped.
			gwclient.EnvClientToken + "=gwc_secret_should_not_leak",
			gwclient.EnvClientTokenFile + "=/secret/file",
			"GATEWAY_MCP_TOKEN=gwc_secret_should_not_leak",
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, gwBin, append([]string{"ssh"}, args...)...)
		var stdout, stderr bytes.Buffer
		cmd.Dir = root
		cmd.Env = env
		cmd.Stdin = bytes.NewReader(input)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err = cmd.Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 37 || ee.Sys().(syscall.WaitStatus).Signaled() {
			t.Fatalf("native ssh exec status: err=%v", err)
		}
		want := strconv.Itoa(cmd.Process.Pid) + "\x00ssh\x00" + strings.Join(args, "\x00") + "\x00" + string(input)
		if stdout.String() != want || stderr.String() != "native ssh stderr" {
			t.Fatalf("native ssh exec mismatch:\n  got:  out=%q err=%q\n  want: out=%q", stdout.String(), stderr.String(), want)
		}

		// 127 when ssh is not in PATH.
		emptyPathDir := filepath.Join(root, "empty-path")
		if err := os.Mkdir(emptyPathDir, 0o700); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runSubprocess(t, noStateDir, []string{"HOME=" + home, "PATH=" + emptyPathDir}, nil, gwBin, "ssh", "foreign@other.invalid", "true")
		if code != 127 || len(out) != 0 || !strings.Contains(string(errOut), "not found") {
			t.Fatalf("missing ssh: code=%d out=%q err=%q", code, out, errOut)
		}

		// 126 when ssh in PATH is not executable.
		nonExecDir := filepath.Join(root, "nonexec-path")
		if err := os.Mkdir(nonExecDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nonExecDir, "ssh"), []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut = runSubprocess(t, noStateDir, []string{"HOME=" + home, "PATH=" + nonExecDir}, nil, gwBin, "ssh", "foreign@other.invalid", "true")
		if code != 126 || len(out) != 0 || !strings.Contains(string(errOut), "not executable") {
			t.Fatalf("non-executable ssh: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("wrapper mode suppresses <=3d enrollment expiry and advisory renewal warnings", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		// Enroll 36h ago so NeedsRenewal is true, with enrollment_expires_at in 2d (<=3d),
		// and return 503 on /gw/v1/renew while leaf remains valid for 7d.
		enrolledAt := now.Add(-36 * time.Hour)
		caKey, _, _ := sshTestKeyPair(t)
		recSrv := startRecordingSSHServer(t, "tcp4", "127.0.0.1:0", caKey, nil)
		mg := startMiniSSHGateway(t, enrolledAt, recSrv.host, recSrv.port, recSrv.hostKey, caKey, 7*24*time.Hour)
		mg.failRenew.Store(true)
		mg.enrollAgeMu.Lock()
		mg.enrollExp = now.Add(48 * time.Hour)
		mg.enrollAgeMu.Unlock()

		wsDir := filepath.Join(root, "warn-ws")
		if err := os.Mkdir(wsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
			Cwd: wsDir,
			Getenv: func(k string) string {
				return map[string]string{
					gwclient.EnvOrigin:      mg.origin,
					gwclient.EnvServerCert:  mg.pinFile,
					gwclient.EnvClientToken: mg.token,
					gwclient.EnvDir:         filepath.Join(wsDir, ".bx"),
				}[k]
			},
			Now: func() time.Time { return enrolledAt },
		}); err != nil {
			t.Fatalf("init: %v", err)
		}
		env := []string{
			"HOME=" + home, "PATH=/usr/bin:/bin", "LC_ALL=C",
			gwclient.EnvOrigin + "=" + mg.origin,
			gwclient.EnvServerCert + "=" + mg.pinFile,
		}
		code, out, errOut := runSubprocess(t, wsDir, env, nil, gwBin, "ssh", "box+ops@127.0.0.1", "status", "0")
		if code != 0 || string(out) != "stdout-0\n" || string(errOut) != "stderr-0\n" {
			t.Fatalf("wrapper exec emitted unexpected output/warnings: code=%d out=%q err=%q", code, out, errOut)
		}
		if mg.renewHits.Load() == 0 {
			t.Fatal("expected advisory renewal attempt on 36h-old leaf")
		}
	})
}

// TestSSHOfflineOracle compares offline SSH queries across all four §8 Group 1
// workspace states against the pinned OpenSSH 10.6p2 oracle.
func TestSSHOfflineOracle(t *testing.T) {
	realSSH, oraclePATH := requireSSHOracle(t)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. no state
	noStateDir := filepath.Join(root, "no-state")
	if err := os.Mkdir(noStateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 2. healthy setup
	now := time.Now().UTC().Truncate(time.Second)
	caKey, _, _ := sshTestKeyPair(t)
	hostKey, _, _ := sshTestKeyPair(t)
	healthyGW := startMiniSSHGateway(t, now, "127.0.0.1", 2222, hostKey, caKey, 7*24*time.Hour)
	healthyDir := filepath.Join(root, "healthy")
	if err := os.Mkdir(healthyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd: healthyDir,
		Getenv: stateDirGetenv(healthyDir, func(k string) string {
			return map[string]string{
				gwclient.EnvOrigin:      healthyGW.origin,
				gwclient.EnvServerCert:  healthyGW.pinFile,
				gwclient.EnvClientToken: healthyGW.token,
			}[k]
		}),
		Now: func() time.Time { return now },
	}); err != nil {
		t.Fatalf("init healthy: %v", err)
	}
	healthyHitsBaseline := healthyGW.anyHits.Load()

	// 3. stale valid leaf with renewal offline
	staleTime := now.Add(-36 * time.Hour)
	staleGW := startMiniSSHGateway(t, staleTime, "127.0.0.1", 2222, hostKey, caKey, 7*24*time.Hour)
	staleDir := filepath.Join(root, "stale")
	if err := os.Mkdir(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd: staleDir,
		Getenv: stateDirGetenv(staleDir, func(k string) string {
			return map[string]string{
				gwclient.EnvOrigin:      staleGW.origin,
				gwclient.EnvServerCert:  staleGW.pinFile,
				gwclient.EnvClientToken: staleGW.token,
			}[k]
		}),
		Now: func() time.Time { return staleTime },
	}); err != nil {
		t.Fatalf("init stale: %v", err)
	}
	staleGW.closeFn()

	// 4. expired leaf
	expiredTime := now.Add(-10 * 24 * time.Hour)
	expiredGW := startMiniSSHGateway(t, expiredTime, "127.0.0.1", 2222, hostKey, caKey, 48*time.Hour)
	expiredDir := filepath.Join(root, "expired")
	if err := os.Mkdir(expiredDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd: expiredDir,
		Getenv: stateDirGetenv(expiredDir, func(k string) string {
			return map[string]string{
				gwclient.EnvOrigin:      expiredGW.origin,
				gwclient.EnvServerCert:  expiredGW.pinFile,
				gwclient.EnvClientToken: expiredGW.token,
			}[k]
		}),
		Now: func() time.Time { return expiredTime },
	}); err != nil {
		t.Fatalf("init expired: %v", err)
	}

	states := []struct {
		name string
		dir  string
		env  []string
	}{
		{
			name: "no-state",
			dir:  noStateDir,
			env:  []string{"HOME=" + home, "PATH=" + oraclePATH, "LC_ALL=C"},
		},
		{
			name: "stale-offline",
			dir:  staleDir,
			env: []string{
				"HOME=" + home, "PATH=" + oraclePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=" + staleGW.origin,
				gwclient.EnvServerCert + "=" + staleGW.pinFile,
			},
		},
		{
			name: "expired-leaf",
			dir:  expiredDir,
			env: []string{
				"HOME=" + home, "PATH=" + oraclePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=" + expiredGW.origin,
				gwclient.EnvServerCert + "=" + expiredGW.pinFile,
			},
		},
		{
			name: "healthy",
			dir:  healthyDir,
			env: []string{
				"HOME=" + home, "PATH=" + oraclePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=" + healthyGW.origin,
				gwclient.EnvServerCert + "=" + healthyGW.pinFile,
			},
		},
	}

	queries := [][]string{
		{"-V"},
		{"-Q", "kex"},
		{"-G", "-F", "none", "foo.invalid"},
		{"-G", "-F", "none", "box+ops@127.0.0.1"},
		{"-F", "none", "box+ops@127.0.0.1", "-G"},
		{"-Z", "-F", "none", "box+ops@127.0.0.1"},
		{"-F", "none", "box+ops@127.0.0.1", "-Z"},
		{"--help"},
		{"-h"},
	}

	for _, st := range states {
		t.Run("offline-queries/"+st.name, func(t *testing.T) {
			for _, q := range queries {
				wantCode, wantOut, wantErr := runSubprocess(t, st.dir, st.env, nil, realSSH, q...)
				gotCode, gotOut, gotErr := runSubprocess(t, st.dir, st.env, nil, gwBin, append([]string{"ssh"}, q...)...)
				if gotCode != wantCode || !bytes.Equal(gotOut, wantOut) || !bytes.Equal(gotErr, wantErr) {
					t.Fatalf("bx ssh %v mismatch vs native ssh:\n  got:  code=%d out=%q err=%q\n  want: code=%d out=%q err=%q",
						q, gotCode, gotOut, gotErr, wantCode, wantOut, wantErr)
				}
			}
		})
	}
	if healthyGW.anyHits.Load() != healthyHitsBaseline {
		t.Fatalf("offline SSH queries made %d Baxter HTTP requests", healthyGW.anyHits.Load()-healthyHitsBaseline)
	}
}

const wantSSHBoxPermissionDeniedHint = "bx ssh: check the destination and account (<box>+<account>@<host>; run \"bx caps --full\" to list boxes)\n"

func TestSSHConformanceAgainstOpenSSH(t *testing.T) {
	realSSH, oraclePATH := requireSSHOracle(t)
	strictCI := os.Getenv("GW_REQUIRE_SSH_ORACLE") != ""

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	caKey, _, _ := sshTestKeyPair(t)
	oracleUserKey, oracleUserPEM, _ := sshTestKeyPair(t)
	oracleKeyFile := filepath.Join(root, "oracle_id_ed25519")
	if err := os.WriteFile(oracleKeyFile, []byte(oracleUserPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	recSrv := startRecordingSSHServer(t, "tcp4", "127.0.0.1:0", caKey, oracleUserKey)
	mg := startMiniSSHGateway(t, now, recSrv.host, recSrv.port, recSrv.hostKey, caKey, 7*24*time.Hour)

	workDir := filepath.Join(root, "work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd: workDir,
		Getenv: stateDirGetenv(workDir, func(k string) string {
			return map[string]string{
				gwclient.EnvOrigin:      mg.origin,
				gwclient.EnvServerCert:  mg.pinFile,
				gwclient.EnvClientToken: mg.token,
			}[k]
		}),
		Now: func() time.Time { return now },
	}); err != nil {
		t.Fatalf("gwclient.Init: %v", err)
	}

	baseEnv := []string{
		"HOME=" + home,
		"PATH=" + oraclePATH,
		"LC_ALL=C",
		gwclient.EnvOrigin + "=" + mg.origin,
		gwclient.EnvServerCert + "=" + mg.pinFile,
	}

	oraclePrefix := []string{
		"-F", "none",
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + mg.khFile,
		"-i", oracleKeyFile,
		"-T",
	}

	portStr := strconv.Itoa(recSrv.port)

	t.Run("paired exit codes, exit-signal, missing status, streams, binary stdin, args", func(t *testing.T) {
		binaryPayload := make([]byte, 256)
		for i := range binaryPayload {
			binaryPayload[i] = byte(i)
		}

		cases := []struct {
			name           string
			gwArgs         []string
			oracleArgs     []string
			extraEnv       []string
			stdin          []byte
			strictStderr   bool
			gwStderrSuffix string
			wantNonEmptyE  bool
			checkRecorded  bool
			// gwStdout, when set, is the whole output gw must deliver; the
			// oracle's output need only be a prefix of it (OpenSSH drops
			// output it received but had not yet written when it reads end
			// of file).
			gwStdout []byte
		}{
			{
				name:          "status 0",
				gwArgs:        []string{"box+ops@127.0.0.1", "status", "0"},
				oracleArgs:    []string{"-p", portStr, "box+ops@127.0.0.1", "status", "0"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "status 1",
				gwArgs:        []string{"-p", portStr, "box+ops@127.0.0.1", "status", "1"},
				oracleArgs:    []string{"-p", portStr, "box+ops@127.0.0.1", "status", "1"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "status 42",
				gwArgs:        []string{"-p" + portStr, "box+ops@127.0.0.1", "status", "42"},
				oracleArgs:    []string{"-p", portStr, "box+ops@127.0.0.1", "status", "42"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "leading-zero port and overridden later -p",
				gwArgs:        []string{"-p", "00" + portStr, "-p", "0", "box+ops@127.0.0.1", "status", "0"},
				oracleArgs:    []string{"-p", "00" + portStr, "-p", "0", "box+ops@127.0.0.1", "status", "0"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "status 143",
				gwArgs:        []string{"-4Tp" + portStr, "box+ops@127.0.0.1", "status", "143"},
				oracleArgs:    []string{"-4Tp" + portStr, "box+ops@127.0.0.1", "status", "143"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "status 255",
				gwArgs:        []string{"box+ops@127.0.0.1", "-T", "-p", portStr, "status", "255"},
				oracleArgs:    []string{"box+ops@127.0.0.1", "-T", "-p", portStr, "status", "255"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:         "exit-signal TERM only",
				gwArgs:       []string{"box+ops@127.0.0.1", "sig-term"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "sig-term"},
				strictStderr: true,
			},
			{
				name:         "exit-signal KILL only",
				gwArgs:       []string{"box+ops@127.0.0.1", "sig-kill"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "sig-kill"},
				strictStderr: true,
			},
			{
				name:         "missing exit-status",
				gwArgs:       []string{"box+ops@127.0.0.1", "missing-status"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "missing-status"},
				strictStderr: true,
			},
			{
				name:          "-l before a destination without user",
				gwArgs:        []string{"-l", "box+ops", "127.0.0.1", "echo", "l-user"},
				oracleArgs:    []string{"-p", portStr, "-l", "box+ops", "127.0.0.1", "echo", "l-user"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "rsync remote shell call",
				gwArgs:        []string{"-p", portStr, "-l", "box+ops", "127.0.0.1", "rsync", "--server", "-logDtpre.iLsfxCIvu", ".", `dst\ dir/`},
				oracleArgs:    []string{"-p", portStr, "-l", "box+ops", "127.0.0.1", "rsync", "--server", "-logDtpre.iLsfxCIvu", ".", `dst\ dir/`},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "destination user beats a later -l",
				gwArgs:        []string{"box+ops@127.0.0.1", "-l", "box+other", "echo", "dest-user"},
				oracleArgs:    []string{"-p", portStr, "box+ops@127.0.0.1", "-l", "box+other", "echo", "dest-user"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "first -l beats the destination user",
				gwArgs:        []string{"-l", "box+other", "-l", "box+ops", "box+ops@127.0.0.1", "echo", "first-l"},
				oracleArgs:    []string{"-p", portStr, "-l", "box+other", "-l", "box+ops", "box+ops@127.0.0.1", "echo", "first-l"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:         "connection closed by the server",
				gwArgs:       []string{"box+ops@127.0.0.1", "drop-conn"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "drop-conn"},
				strictStderr: true,
			},
			{
				name:         "connection closed in the middle of a packet",
				gwArgs:       []string{"box+ops@127.0.0.1", "drop-midpacket"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "drop-midpacket"},
				strictStderr: true,
			},
			{
				name:         "connection closed in the middle of a packet after much output",
				gwArgs:       []string{"box+ops@127.0.0.1", "drop-midpacket-large"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "drop-midpacket-large"},
				strictStderr: true,
				gwStdout:     append([]byte("before-drop\n"), bytes.Repeat([]byte("x"), 256<<10)...),
			},
			{
				name:         "connection closed while the command starts",
				gwArgs:       []string{"box+ops@127.0.0.1", "drop-pending"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "drop-pending"},
				strictStderr: true,
			},
			{
				name:         "connection closed during authentication",
				gwArgs:       []string{"dropauth+ops@127.0.0.1", "true"},
				oracleArgs:   []string{"-p", portStr, "dropauth+ops@127.0.0.1", "true"},
				strictStderr: true,
			},
			{
				name:         "exit-signal, global request unanswered",
				gwArgs:       []string{"box+ops@127.0.0.1", "sig-term-silent"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "sig-term-silent"},
				strictStderr: true,
			},
			{
				name:         "missing status, global request unanswered",
				gwArgs:       []string{"box+ops@127.0.0.1", "missing-status-silent"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "missing-status-silent"},
				strictStderr: true,
			},
			{
				name:         "signal-then-drop",
				gwArgs:       []string{"box+ops@127.0.0.1", "signal-then-drop"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "signal-then-drop"},
				strictStderr: true,
			},
			{
				name:         "status-then-drop",
				gwArgs:       []string{"box+ops@127.0.0.1", "status-then-drop"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "status-then-drop"},
				strictStderr: true,
			},
			{
				name:         "close-then-late-drop",
				gwArgs:       []string{"box+ops@127.0.0.1", "close-then-late-drop"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "close-then-late-drop"},
				strictStderr: true,
			},
			{
				name:         "status-close-late-drop",
				gwArgs:       []string{"box+ops@127.0.0.1", "status-close-late-drop"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "status-close-late-drop"},
				strictStderr: true,
			},
			{
				name:           "user refused by the server",
				gwArgs:         []string{"nobox+ops@127.0.0.1", "true"},
				oracleArgs:     []string{"-p", portStr, "nobox+ops@127.0.0.1", "true"},
				strictStderr:   true,
				gwStderrSuffix: wantSSHBoxPermissionDeniedHint,
			},
			{
				name:          "refused exec",
				gwArgs:        []string{"box+ops@127.0.0.1", "refuse-exec"},
				oracleArgs:    []string{"-p", portStr, "box+ops@127.0.0.1", "refuse-exec"},
				wantNonEmptyE: true,
			},
			{
				name:         "simultaneous large stdout and stderr",
				gwArgs:       []string{"box+ops@127.0.0.1", "large-both"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "large-both"},
				strictStderr: true,
			},
			{
				name:         "binary stdin and output after EOF",
				gwArgs:       []string{"box+ops@127.0.0.1", "after-eof"},
				oracleArgs:   []string{"-p", portStr, "box+ops@127.0.0.1", "after-eof"},
				stdin:        binaryPayload,
				strictStderr: true,
			},
			{
				name:          "spaces, quotes, and literal operands",
				gwArgs:        []string{"box+ops@127.0.0.1", "echo", "a  b", "c'd", `e"f`, "doctor", "sign", "release"},
				oracleArgs:    []string{"-p", portStr, "box+ops@127.0.0.1", "echo", "a  b", "c'd", `e"f`, "doctor", "sign", "release"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "double-dash after host",
				gwArgs:        []string{"-p", portStr, "box+ops@127.0.0.1", "--", "-p", "9999", "--help"},
				oracleArgs:    []string{"-p", portStr, "box+ops@127.0.0.1", "--", "-p", "9999", "--help"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "double-dash before host",
				gwArgs:        []string{"--", "box+ops@127.0.0.1", "-p", "9999"},
				oracleArgs:    []string{"-p", portStr, "--", "box+ops@127.0.0.1", "-p", "9999"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "ssh URI with port (percent-encoded plus)",
				gwArgs:        []string{"ssh://box%2Bops@127.0.0.1:" + portStr, "echo", "uri-ok"},
				oracleArgs:    []string{"ssh://box%2Bops@127.0.0.1:" + portStr, "echo", "uri-ok"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "ssh URI with port (git user)",
				gwArgs:        []string{"ssh://git@127.0.0.1:" + portStr, "echo", "git-uri"},
				oracleArgs:    []string{"ssh://git@127.0.0.1:" + portStr, "echo", "git-uri"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "git SendEnv GIT_PROTOCOL requested",
				gwArgs:        []string{"-o", "SendEnv=GIT_PROTOCOL", "git@127.0.0.1", "print-git-proto"},
				oracleArgs:    []string{"-p", portStr, "-o", "SendEnv=GIT_PROTOCOL", "git@127.0.0.1", "print-git-proto"},
				extraEnv:      []string{"GIT_PROTOCOL=version=2"},
				strictStderr:  true,
				checkRecorded: true,
			},
			{
				name:          "git SendEnv GIT_PROTOCOL omitted",
				gwArgs:        []string{"git@127.0.0.1", "print-git-proto"},
				oracleArgs:    []string{"-p", portStr, "git@127.0.0.1", "print-git-proto"},
				extraEnv:      []string{"GIT_PROTOCOL=version=2"},
				strictStderr:  true,
				checkRecorded: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := append(append([]string(nil), baseEnv...), tc.extraEnv...)
				oCode, oOut, oErr := runSubprocess(t, workDir, env, tc.stdin, realSSH, append(append([]string(nil), oraclePrefix...), tc.oracleArgs...)...)
				oRec := recSrv.last()

				gCode, gOut, gErr := runSubprocess(t, workDir, env, tc.stdin, gwBin, append([]string{"ssh"}, tc.gwArgs...)...)
				gRec := recSrv.last()

				if gCode != oCode {
					t.Fatalf("exit code mismatch: gw=%d (stderr=%q) oracle=%d (stderr=%q)", gCode, gErr, oCode, oErr)
				}
				if tc.gwStdout != nil {
					if !bytes.Equal(gOut, tc.gwStdout) || !bytes.HasPrefix(tc.gwStdout, oOut) {
						t.Fatalf("stdout: len(gw)=%d (want all %d bytes sent) len(oracle)=%d (want a prefix)", len(gOut), len(tc.gwStdout), len(oOut))
					}
				} else if !bytes.Equal(gOut, oOut) {
					t.Fatalf("stdout mismatch: len(gw)=%d len(oracle)=%d\n  gw:     %q\n  oracle: %q", len(gOut), len(oOut), gOut, oOut)
				}
				if tc.strictStderr {
					wantErr := append(slices.Clone(oErr), tc.gwStderrSuffix...)
					if !bytes.Equal(gErr, wantErr) {
						t.Fatalf("stderr mismatch:\n  gw:     %q\n  want:   %q\n  oracle: %q", gErr, wantErr, oErr)
					}
				}
				if tc.wantNonEmptyE && (len(gErr) == 0 || len(oErr) == 0) {
					t.Fatalf("expected non-empty stderr on both: gw=%q oracle=%q", gErr, oErr)
				}
				if tc.checkRecorded {
					if gRec.Command != oRec.Command || gRec.User != oRec.User || gRec.Env["GIT_PROTOCOL"] != oRec.Env["GIT_PROTOCOL"] || gRec.HadPTY {
						t.Fatalf("recorded exec mismatch:\n  gw:     %+v\n  oracle: %+v", gRec, oRec)
					}
				}
			})
		}
	})

	t.Run("paired ssh URI literal plus decodes to space without Baxter mint", func(t *testing.T) {
		mintsBefore := mg.mintHits.Load()
		capsBefore := mg.capsHits.Load()
		// OpenSSH decodes literal '+' in ssh:// userinfo to ' ', so bx ssh
		// passes it to native ssh (zero Baxter mints) matching OpenSSH exactly.
		oArgs := append(append([]string(nil), oraclePrefix...), "ssh://box+ops@127.0.0.1:"+portStr, "echo", "plus-uri")
		oCode, oOut, oErr := runSubprocess(t, workDir, baseEnv, nil, realSSH, oArgs...)
		oRec := recSrv.last()

		gCode, gOut, gErr := runSubprocess(t, workDir, baseEnv, nil, gwBin, append([]string{"ssh"}, oArgs...)...)
		gRec := recSrv.last()

		if gCode != oCode || gCode != 0 || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
			t.Fatalf("literal + URI mismatch: gw=(%d,%q,%q) oracle=(%d,%q,%q)", gCode, gOut, gErr, oCode, oOut, oErr)
		}
		if gRec.User != "box ops" || oRec.User != "box ops" {
			t.Fatalf("expected decoded user 'box ops' on both: gw=%q oracle=%q", gRec.User, oRec.User)
		}
		// The decoded user is an ordinary destination. It needs one box lookup.
		if mg.mintHits.Load() != mintsBefore || mg.capsHits.Load() != capsBefore+1 {
			t.Fatalf("literal + URI expected one lookup and no certificate: +%d caps +%d mints",
				mg.capsHits.Load()-capsBefore, mg.mintHits.Load()-mintsBefore)
		}
	})

	t.Run("paired early-closed stdout and stderr pipes preserve remote exit status", func(t *testing.T) {
		runEarlyClose := func(closeStderr bool, bin string, args ...string) (int, []byte, []byte) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, args...)
			cmd.Dir = workDir
			cmd.Env = baseEnv

			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			var otherBuf bytes.Buffer
			if closeStderr {
				cmd.Stdout = &otherBuf
				cmd.Stderr = pw
			} else {
				cmd.Stdout = pw
				cmd.Stderr = &otherBuf
			}
			if err := cmd.Start(); err != nil {
				_ = pr.Close()
				_ = pw.Close()
				t.Fatal(err)
			}
			_ = pw.Close()
			got5 := make([]byte, 5)
			_, _ = io.ReadFull(pr, got5)
			_ = pr.Close()
			err = cmd.Wait()
			code := 0
			if err != nil {
				var ee *exec.ExitError
				if !errors.As(err, &ee) {
					t.Fatalf("%s %v wait: %v", bin, args, err)
				}
				code = ee.ExitCode()
			}
			return code, got5, otherBuf.Bytes()
		}

		for _, tc := range []struct {
			name        string
			cmd         string
			wantCode    int
			closeStderr bool
		}{
			{name: "stdout closed early exit 0", cmd: "burst-stdout 0", wantCode: 0},
			{name: "stdout closed early exit 42", cmd: "burst-stdout 42", wantCode: 42},
			{name: "stderr closed early exit 0", cmd: "burst-stderr 0", wantCode: 0, closeStderr: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				oCode, oGot, oOther := runEarlyClose(tc.closeStderr, realSSH,
					append(append([]string(nil), oraclePrefix...), "-p", portStr, "box+ops@127.0.0.1", tc.cmd)...)
				gCode, gGot, gOther := runEarlyClose(tc.closeStderr, gwBin,
					"ssh", "box+ops@127.0.0.1", tc.cmd)
				if gCode != oCode || gCode != tc.wantCode || !bytes.Equal(gGot, oGot) || !bytes.Equal(gOther, oOther) {
					t.Fatalf("%s mismatch: gw=(%d,%q,%q) oracle=(%d,%q,%q)", tc.name, gCode, gGot, gOther, oCode, oGot, oOther)
				}
			})
		}
	})

	t.Run("paired SIGTERM exits promptly under paused stdout and stderr pipes", func(t *testing.T) {
		runPausedSigterm := func(pauseStderr bool, remoteCmd, bin string, args ...string) int {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, args...)
			cmd.Dir = workDir
			cmd.Env = baseEnv

			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pr.Close()
			if pauseStderr {
				cmd.Stdout = io.Discard
				cmd.Stderr = pw
			} else {
				cmd.Stdout = pw
				cmd.Stderr = io.Discard
			}
			if err := cmd.Start(); err != nil {
				_ = pw.Close()
				t.Fatal(err)
			}
			_ = pw.Close()

			select {
			case <-recSrv.readyCh:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("%s %v never started %s", bin, args, remoteCmd)
			}
			// Give the process a moment to fill the OS pipe buffer and block in write().
			time.Sleep(100 * time.Millisecond)

			start := time.Now()
			_ = cmd.Process.Signal(syscall.SIGTERM)
			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()

			select {
			case err := <-waitCh:
				if elapsed := time.Since(start); elapsed > 2*time.Second {
					t.Fatalf("%s %v took %v to exit after SIGTERM", bin, args, elapsed)
				}
				var ee *exec.ExitError
				if !errors.As(err, &ee) {
					t.Fatalf("%s %v wait after SIGTERM: %v", bin, args, err)
				}
				return ee.ExitCode()
			case <-time.After(2 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("%s %v hung >2s after SIGTERM with paused pipe", bin, args)
				return -1
			}
		}

		for _, tc := range []struct {
			name        string
			cmd         string
			pauseStderr bool
		}{
			{name: "paused stdout", cmd: "flood-stdout", pauseStderr: false},
			{name: "paused stderr", cmd: "flood-stderr", pauseStderr: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				oCode := runPausedSigterm(tc.pauseStderr, tc.cmd, realSSH,
					append(append([]string(nil), oraclePrefix...), "-p", portStr, "box+ops@127.0.0.1", tc.cmd)...)
				gCode := runPausedSigterm(tc.pauseStderr, tc.cmd, gwBin,
					"ssh", "box+ops@127.0.0.1", tc.cmd)
				if gCode != oCode || gCode != 255 {
					t.Fatalf("%s SIGTERM mismatch: gw=%d oracle=%d", tc.name, gCode, oCode)
				}
			})
		}
	})

	t.Run("paired pin mismatch", func(t *testing.T) {
		wrongKey, _, _ := sshTestKeyPair(t)
		wrongKH := filepath.Join(root, "wrong_known_hosts")
		line := knownhosts.Line([]string{net.JoinHostPort(recSrv.host, portStr)}, wrongKey.PublicKey()) + "\n"
		if err := os.WriteFile(wrongKH, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		oCode, oOut, oErr := runSubprocess(t, workDir, baseEnv, nil, realSSH,
			"-F", "none", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+wrongKH,
			"-i", oracleKeyFile, "-T", "-p", portStr, "box+ops@127.0.0.1", "status", "0")
		gwEnv := append(append([]string(nil), baseEnv...), gwclient.EnvKnownHostsFile+"="+wrongKH)
		gCode, gOut, gErr := runSubprocess(t, workDir, gwEnv, nil, gwBin, "ssh", "box+ops@127.0.0.1", "status", "0")
		if gCode != 255 || oCode != 255 || len(gOut) != 0 || len(oOut) != 0 || len(gErr) == 0 || len(oErr) == 0 {
			t.Fatalf("pin mismatch: gw=(%d,%q,%q) oracle=(%d,%q,%q)", gCode, gOut, gErr, oCode, oOut, oErr)
		}
	})

	t.Run("paired known_hosts wildcard negation, exact negation, and hashed + negation", func(t *testing.T) {
		_, _, otherPub := sshTestKeyPair(t)
		hashedLoopback := knownhosts.HashHostname(knownhosts.Normalize(net.JoinHostPort(recSrv.host, portStr)))

		cases := []struct {
			name             string
			khContent        string
			wantCode         int
			wantZeroMintDial bool
		}{
			{
				name:             "unbracketed wildcard negation excludes non-default port",
				khContent:        fmt.Sprintf("[*]:%s,!*127.0.0.1* %s\n", portStr, recSrv.hostPub),
				wantCode:         255,
				wantZeroMintDial: true,
			},
			{
				name:      "unbracketed wildcard negation allows non-excluded non-default port",
				khContent: fmt.Sprintf("[127.0.0.*]:%s,!*staging* %s\n", portStr, recSrv.hostPub),
				wantCode:  0,
			},
			{
				name:             "negated exact [host]:port excludes target",
				khContent:        fmt.Sprintf("[*]:%s,![127.0.0.1]:%s %s\n", portStr, portStr, recSrv.hostPub),
				wantCode:         255,
				wantZeroMintDial: true,
			},
			{
				name:             "star wildcard with negated wildcard excludes non-default port",
				khContent:        fmt.Sprintf("*,!*127.0.0.1* %s\n", recSrv.hostPub),
				wantCode:         255,
				wantZeroMintDial: true,
			},
			{
				name:             "hashed host with comma negation does not match",
				khContent:        fmt.Sprintf("%s,!*other* %s\n", hashedLoopback, recSrv.hostPub),
				wantCode:         255,
				wantZeroMintDial: true,
			},
			{
				name:      "hashed exact line accepted alongside negated fleet line",
				khContent: fmt.Sprintf("%s %s\n[*]:%s,!*127.0.0.1* %s\n", hashedLoopback, recSrv.hostPub, portStr, otherPub),
				wantCode:  0,
			},
			{
				name:      "hashed wrong key plus negated fleet right key rejects",
				khContent: fmt.Sprintf("%s %s\n[*]:%s,!*127.0.0.1* %s\n", hashedLoopback, otherPub, portStr, recSrv.hostPub),
				wantCode:  255,
			},
		}

		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				khPath := filepath.Join(root, fmt.Sprintf("kh-neg-%d", i))
				if err := os.WriteFile(khPath, []byte(tc.khContent), 0o600); err != nil {
					t.Fatal(err)
				}
				oCode, oOut, oErr := runSubprocess(t, workDir, baseEnv, nil, realSSH,
					"-F", "none", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
					"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+khPath,
					"-i", oracleKeyFile, "-T", "-p", portStr, "box+ops@127.0.0.1", "status", "0")

				mintsBefore := mg.mintHits.Load()
				dialsBefore := recSrv.dials.Load()
				gwEnv := append(append([]string(nil), baseEnv...), gwclient.EnvKnownHostsFile+"="+khPath)
				gCode, gOut, gErr := runSubprocess(t, workDir, gwEnv, nil, gwBin, "ssh", "box+ops@127.0.0.1", "status", "0")

				if gCode != tc.wantCode || oCode != tc.wantCode {
					t.Fatalf("exit mismatch: gw=%d (err=%q) oracle=%d (err=%q) want=%d", gCode, gErr, oCode, oErr, tc.wantCode)
				}
				if tc.wantCode == 0 {
					if !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
						t.Fatalf("output mismatch: gw=(%q,%q) oracle=(%q,%q)", gOut, gErr, oOut, oErr)
					}
				} else if len(gOut) != 0 || len(oOut) != 0 || len(gErr) == 0 || len(oErr) == 0 {
					t.Fatalf("expected stderr-only rejection on both: gw=(%q,%q) oracle=(%q,%q)", gOut, gErr, oOut, oErr)
				}
				if tc.wantZeroMintDial && (mg.mintHits.Load() != mintsBefore || recSrv.dials.Load() != dialsBefore) {
					t.Fatalf("excluded host minted/dialed: +%d mints +%d dials",
						mg.mintHits.Load()-mintsBefore, recSrv.dials.Load()-dialsBefore)
				}
			})
		}
	})

	t.Run("paired IPv6 -6 exec", func(t *testing.T) {
		probe, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			if strictCI {
				t.Fatalf("IPv6 loopback required in CI oracle job: %v", err)
			}
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		_ = probe.Close()

		v6Srv := startRecordingSSHServer(t, "tcp6", "[::1]:0", caKey, oracleUserKey)
		v6MG := startMiniSSHGateway(t, now, "::1", v6Srv.port, v6Srv.hostKey, caKey, 7*24*time.Hour)
		v6Work := filepath.Join(root, "work-v6")
		if err := os.Mkdir(v6Work, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
			Cwd: v6Work,
			Getenv: stateDirGetenv(v6Work, func(k string) string {
				return map[string]string{
					gwclient.EnvOrigin:      v6MG.origin,
					gwclient.EnvServerCert:  v6MG.pinFile,
					gwclient.EnvClientToken: v6MG.token,
				}[k]
			}),
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatalf("init v6: %v", err)
		}
		v6Port := strconv.Itoa(v6Srv.port)
		v6Env := []string{
			"HOME=" + home, "PATH=" + oraclePATH, "LC_ALL=C",
			gwclient.EnvOrigin + "=" + v6MG.origin,
			gwclient.EnvServerCert + "=" + v6MG.pinFile,
			gwclient.EnvSSHHost + "=::1",
		}
		oCode, oOut, oErr := runSubprocess(t, v6Work, v6Env, nil, realSSH,
			"-F", "none", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+v6MG.khFile,
			"-i", oracleKeyFile, "-T", "-6", "-p", v6Port, "box+ops@::1", "echo", "v6-ok")
		gCode, gOut, gErr := runSubprocess(t, v6Work, v6Env, nil, gwBin,
			"ssh", "-6", "-p", v6Port, "box+ops@::1", "echo", "v6-ok")
		if gCode != oCode || gCode != 0 || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
			t.Fatalf("IPv6 mismatch: gw=(%d,%q,%q) oracle=(%d,%q,%q)", gCode, gOut, gErr, oCode, oOut, oErr)
		}

		// Documented intentional difference: OpenSSH 10.6p2 rejects bracketed
		// IPv6 ssh:// URIs, while bx ssh accepts RFC 3986 bracketed IPv6 URIs.
		oURICode, _, _ := runSubprocess(t, v6Work, v6Env, nil, realSSH,
			"-F", "none", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+v6MG.khFile,
			"-i", oracleKeyFile, "-T", "ssh://box%2Bops@[::1]:"+v6Port, "echo", "v6-uri")
		gURICode, gURIOut, gURIErr := runSubprocess(t, v6Work, v6Env, nil, gwBin,
			"ssh", "ssh://box%2Bops@[::1]:"+v6Port, "echo", "v6-uri")
		if oURICode != 255 || gURICode != 0 || string(gURIOut) != "exec=echo v6-uri\n" || len(gURIErr) != 0 {
			t.Fatalf("bracketed IPv6 URI expectation: oracle=%d gw=(%d,%q,%q)", oURICode, gURICode, gURIOut, gURIErr)
		}
	})

	// OpenSSH names the destination as given (lowercased) when a session
	// ends, but the connected address when the connection closes during
	// authentication.
	t.Run("paired DNS destination names", func(t *testing.T) {
		lhMG := startMiniSSHGateway(t, now, "localhost", recSrv.port, recSrv.hostKey, caKey, 7*24*time.Hour)
		lhWork := filepath.Join(root, "work-localhost")
		if err := os.Mkdir(lhWork, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
			Cwd: lhWork,
			Getenv: stateDirGetenv(lhWork, func(k string) string {
				return map[string]string{
					gwclient.EnvOrigin:      lhMG.origin,
					gwclient.EnvServerCert:  lhMG.pinFile,
					gwclient.EnvClientToken: lhMG.token,
				}[k]
			}),
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatalf("init localhost: %v", err)
		}
		lhEnv := []string{
			"HOME=" + home, "PATH=" + oraclePATH, "LC_ALL=C",
			gwclient.EnvOrigin + "=" + lhMG.origin,
			gwclient.EnvServerCert + "=" + lhMG.pinFile,
			gwclient.EnvSSHHost + "=localhost",
		}
		for _, tc := range []struct{ name, dest, cmd, gwStderrSuffix string }{
			{"connection closed", "box+ops@LOCALHOST", "drop-conn", ""},
			{"exit-signal then connection closed", "box+ops@LocalHost", "signal-then-drop", ""},
			{"user refused", "nobox+ops@LOCALHOST", "true", wantSSHBoxPermissionDeniedHint},
			{"connection closed during authentication", "dropauth+ops@localhost", "true", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				oCode, oOut, oErr := runSubprocess(t, lhWork, lhEnv, nil, realSSH,
					"-F", "none", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
					"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+lhMG.khFile,
					"-i", oracleKeyFile, "-T", "-4", "-p", portStr, tc.dest, tc.cmd)
				gCode, gOut, gErr := runSubprocess(t, lhWork, lhEnv, nil, gwBin, "ssh", "-4", "-p", portStr, tc.dest, tc.cmd)
				wantErr := append(slices.Clone(oErr), tc.gwStderrSuffix...)
				if gCode != oCode || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, wantErr) {
					t.Fatalf("mismatch: gw=(%d,%q,%q) want=(%d,%q,%q) oracle=(%d,%q,%q)", gCode, gOut, gErr, oCode, oOut, wantErr, oCode, oOut, oErr)
				}
			})
		}
	})

	// gw names a proxied peer as OpenSSH names a ProxyCommand one (the
	// gwclient tests check gw's side through an HTTP CONNECT proxy).
	t.Run("OpenSSH names a proxied peer UNKNOWN port 65535", func(t *testing.T) {
		const python = "/usr/bin/python3"
		if _, err := os.Stat(python); err != nil {
			if strictCI {
				t.Fatalf("%s is required in CI: %v", python, err)
			}
			t.Skipf("%s unavailable: %v", python, err)
		}
		relay := filepath.Join(root, "relay.py")
		if err := os.WriteFile(relay, []byte(sshRelayScript), 0o600); err != nil {
			t.Fatal(err)
		}
		oCode, _, oErr := runSubprocess(t, workDir, baseEnv, nil, realSSH, append(slices.Clone(oraclePrefix),
			"-o", "ProxyCommand="+python+" "+relay+" 127.0.0.1 "+portStr, "-p", portStr, "dropauth+ops@127.0.0.1", "true")...)
		if want := "Connection closed by UNKNOWN port 65535\r\n"; oCode != 255 || string(oErr) != want {
			t.Fatalf("OpenSSH through a ProxyCommand: code=%d stderr=%q, want 255 %q", oCode, oErr, want)
		}
	})

	t.Run("foreign alias and ssh_config go to native ssh with zero Baxter calls", func(t *testing.T) {
		foreignCfg := filepath.Join(root, "foreign_ssh_config")
		cfgText := fmt.Sprintf("Host foreign-box\n  HostName 127.0.0.1\n  Port %d\n  User foreignuser\n  IdentityFile %s\n  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n  UserKnownHostsFile %s\n  BatchMode yes\n  RequestTTY no\n",
			recSrv.port, oracleKeyFile, mg.khFile)
		if err := os.WriteFile(foreignCfg, []byte(cfgText), 0o600); err != nil {
			t.Fatal(err)
		}
		capsBefore := mg.capsHits.Load()
		mintsBefore := mg.mintHits.Load()
		oCode, oOut, oErr := runSubprocess(t, workDir, baseEnv, nil, realSSH, "-F", foreignCfg, "foreign-box", "echo", "alias-ok")
		gCode, gOut, gErr := runSubprocess(t, workDir, baseEnv, nil, gwBin, "ssh", "-F", foreignCfg, "foreign-box", "echo", "alias-ok")
		if gCode != oCode || gCode != 0 || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
			t.Fatalf("foreign alias mismatch: gw=(%d,%q,%q) oracle=(%d,%q,%q)", gCode, gOut, gErr, oCode, oOut, oErr)
		}
		if mg.capsHits.Load() != capsBefore || mg.mintHits.Load() != mintsBefore {
			t.Fatalf("foreign alias hit Baxter: +%d caps +%d mints", mg.capsHits.Load()-capsBefore, mg.mintHits.Load()-mintsBefore)
		}
	})

	t.Run("a leading -l overrides the explicit box user", func(t *testing.T) {
		caps, mints := mg.capsHits.Load(), mg.mintHits.Load()
		args := append(slices.Clone(oraclePrefix), "-p", portStr, "-l", "root", "box+ops@127.0.0.1", "echo", "ok")
		code, out, stderr := runSubprocess(t, workDir, baseEnv, nil, gwBin, append([]string{"ssh"}, args...)...)
		if code != 0 || recSrv.last().User != "root" || mg.capsHits.Load() != caps+1 || mg.mintHits.Load() != mints {
			t.Fatalf("expected native root and one lookup: exit=%d, out=%q, stderr=%q, +%d caps +%d mints",
				code, out, stderr, mg.capsHits.Load()-caps, mg.mintHits.Load()-mints)
		}
	})

	t.Run("invalid Baxter input makes zero caps, zero cert mints, zero dials", func(t *testing.T) {
		invalidCases := [][]string{
			{"box+ops@127.0.0.1"},
			{"box+ops@127.0.0.1", "", ""},
			{"box+ops@127.0.0.1", "   "},
			{"-t", "box+ops@127.0.0.1", "status", "0"},
			{"-N", "box+ops@127.0.0.1"},
			{"-A", "box+ops@127.0.0.1", "status", "0"},
			{"-L", "8080:127.0.0.1:80", "box+ops@127.0.0.1", "status", "0"},
			{"-F", "/dev/null", "box+ops@127.0.0.1", "status", "0"},
			{"-i", oracleKeyFile, "box+ops@127.0.0.1", "status", "0"},
			{"-J", "jump", "box+ops@127.0.0.1", "status", "0"},
			{"-s", "box+ops@127.0.0.1", "sftp"},
			{"-o", "User=root", "box+ops@127.0.0.1", "status", "0"},
			{"-o", "Hostname=other.invalid", "box+ops@127.0.0.1", "status", "0"},
			{"-o", "ProxyJump=jump", "box+ops@127.0.0.1", "status", "0"},
			{"-o", "ProxyCommand=nc %h %p", "box+ops@127.0.0.1", "status", "0"},
			{"-o", "ForwardAgent=yes", "box+ops@127.0.0.1", "status", "0"},
			{"-o", "SendEnv=GIT_PROTOCOL", "box+ops@127.0.0.1", "status", "0"},
			{"ssh://box%2Bops;foo=bar@127.0.0.1:" + portStr, "status", "0"},
			{"-p", "0", "box+ops@127.0.0.1", "status", "0"},
			{"-p", "abc", "box+ops@127.0.0.1", "status", "0"},
			{"box+ops@127.0.0.1", "-z", "status", "0"},
		}
		capsBefore := mg.capsHits.Load()
		mintsBefore := mg.mintHits.Load()
		dialsBefore := recSrv.dials.Load()
		for _, tc := range invalidCases {
			code, out, errOut := runSubprocess(t, workDir, baseEnv, nil, gwBin, append([]string{"ssh"}, tc...)...)
			if code != 255 || len(out) != 0 || len(errOut) == 0 {
				t.Fatalf("invalid bx ssh %v: code=%d out=%q err=%q, want 255 with stderr only", tc, code, out, errOut)
			}
		}
		if mg.capsHits.Load() != capsBefore || mg.mintHits.Load() != mintsBefore || recSrv.dials.Load() != dialsBefore {
			t.Fatalf("invalid Baxter inputs made network calls: +%d caps +%d mints +%d dials",
				mg.capsHits.Load()-capsBefore, mg.mintHits.Load()-mintsBefore, recSrv.dials.Load()-dialsBefore)
		}
	})

	t.Run("local SIGINT and SIGTERM match OpenSSH exit 255", func(t *testing.T) {
		for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
			runAndSignal := func(bin string, args ...string) int {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, bin, args...)
				cmd.Dir = workDir
				cmd.Env = baseEnv
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				select {
				case <-recSrv.readyCh:
				case <-time.After(5 * time.Second):
					_ = cmd.Process.Kill()
					t.Fatalf("%s %v never reached remote exec", bin, args)
				}
				_ = cmd.Process.Signal(sig)
				err := cmd.Wait()
				var ee *exec.ExitError
				if !errors.As(err, &ee) {
					t.Fatalf("%s %v signal %v: err=%v", bin, args, sig, err)
				}
				return ee.ExitCode()
			}
			oCode := runAndSignal(realSSH, append(append([]string(nil), oraclePrefix...), "-p", portStr, "box+ops@127.0.0.1", "block")...)
			gCode := runAndSignal(gwBin, "ssh", "box+ops@127.0.0.1", "block")
			if gCode != oCode || gCode != 255 {
				t.Fatalf("signal %v exit mismatch: gw=%d oracle=%d", sig, gCode, oCode)
			}
		}
	})

	t.Run("paired controlling PTY and mixed-fd match OpenSSH -T", func(t *testing.T) {
		runOnPTY := func(mixedFds bool, bin string, args ...string) (int, string, string, bool) {
			master, slave, err := openTestPTY()
			if err != nil {
				if strictCI {
					t.Fatalf("PTY required in CI oracle job: %v", err)
				}
				t.Skipf("PTY unavailable in sandbox: %v", err)
			}
			defer master.Close()
			defer slave.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, args...)
			cmd.Dir = workDir
			cmd.Env = baseEnv
			cmd.Stdin = slave
			var outBuf, errBuf bytes.Buffer
			if mixedFds {
				cmd.Stdout = &outBuf
				cmd.Stderr = &errBuf
			} else {
				cmd.Stdout = slave
				cmd.Stderr = slave
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if err := cmd.Start(); err != nil {
				t.Fatalf("start %s on PTY: %v", bin, err)
			}
			_ = slave.Close()

			var ptyOut []byte
			if !mixedFds {
				ptyOut, _ = io.ReadAll(master)
			}
			waitErr := cmd.Wait()
			code := 0
			if waitErr != nil {
				var ee *exec.ExitError
				if !errors.As(waitErr, &ee) {
					t.Fatalf("wait %s on PTY: %v", bin, waitErr)
				}
				code = ee.ExitCode()
			}
			rec := recSrv.last()
			if mixedFds {
				return code, outBuf.String(), errBuf.String(), rec.HadPTY
			}
			return code, string(ptyOut), "", rec.HadPTY
		}

		// 1. All fds on controlling PTY.
		oCode, oOut, _, oPTY := runOnPTY(false, realSSH, append(append([]string(nil), oraclePrefix...), "-p", portStr, "box+ops@127.0.0.1", "status", "0")...)
		gCode, gOut, _, gPTY := runOnPTY(false, gwBin, "ssh", "box+ops@127.0.0.1", "status", "0")
		if gCode != oCode || gCode != 0 || gPTY || oPTY ||
			!strings.Contains(gOut, "stdout-0") || !strings.Contains(gOut, "stderr-0") ||
			!strings.Contains(oOut, "stdout-0") || !strings.Contains(oOut, "stderr-0") {
			t.Fatalf("controlling PTY mismatch: gw=(%d,%q,pty=%v) oracle=(%d,%q,pty=%v)", gCode, gOut, gPTY, oCode, oOut, oPTY)
		}

		// 2. Mixed fds: controlling PTY on stdin, separate pipes on stdout and stderr.
		oCode, oOut, oErr, oPTY := runOnPTY(true, realSSH, append(append([]string(nil), oraclePrefix...), "-p", portStr, "box+ops@127.0.0.1", "status", "42")...)
		gCode, gOut, gErr, gPTY := runOnPTY(true, gwBin, "ssh", "box+ops@127.0.0.1", "status", "42")
		if gCode != oCode || gCode != 42 || gPTY || oPTY || gOut != oOut || gErr != oErr {
			t.Fatalf("mixed-fd PTY mismatch: gw=(%d,%q,%q,pty=%v) oracle=(%d,%q,%q,pty=%v)", gCode, gOut, gErr, gPTY, oCode, oOut, oErr, oPTY)
		}
	})
}

// TestGWSSHBinaryEndToEndWithGateway runs the compiled gw CLI against the real
// merged credservice.Manager and sshgw.Server in-process (runs unconditionally
// without requiring an external SSH oracle).
func TestGWSSHBinaryEndToEndWithGateway(t *testing.T) {
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	nsDir := filepath.Join(root, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	clientCA, err := agentpki.GenerateCA("bin-ssh-e2e CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	gwHostSigner, gwHostPEM, _ := sshTestKeyPair(t)
	_, gwCAPEM, _ := sshTestKeyPair(t)
	boxHostSigner, _, boxHostPub := sshTestKeyPair(t)
	boxAcctSigner, boxAcctPEM, _ := sshTestKeyPair(t)

	// Fake box SSH server.
	boxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	boxCfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "ops" || !bytes.Equal(key.Marshal(), boxAcctSigner.PublicKey().Marshal()) {
				return nil, errors.New("unauthorized")
			}
			return &ssh.Permissions{}, nil
		},
	}
	boxCfg.AddHostKey(boxHostSigner)
	var boxWG sync.WaitGroup
	go func() {
		for {
			c, err := boxLn.Accept()
			if err != nil {
				return
			}
			boxWG.Add(1)
			go func(conn net.Conn) {
				defer boxWG.Done()
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, boxCfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					boxWG.Add(1)
					go func(c ssh.Channel, rs <-chan *ssh.Request) {
						defer boxWG.Done()
						defer c.Close()
						for r := range rs {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var ep struct{ Command string }
							if err := ssh.Unmarshal(r.Payload, &ep); err != nil {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								return
							}
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							switch ep.Command {
							case "echo ok":
								_, _ = io.WriteString(c, "box-ok\n")
								_, _ = io.WriteString(c.Stderr(), "box-err\n")
								_ = c.CloseWrite()
								writeExitStatus(c, 0)
							case "exit 42":
								_, _ = io.WriteString(c, "failing\n")
								_ = c.CloseWrite()
								writeExitStatus(c, 42)
							default:
								_, _ = io.WriteString(c, "got:"+ep.Command+"\n")
								_ = c.CloseWrite()
								writeExitStatus(c, 0)
							}
							return
						}
					}(ch, chReqs)
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = boxLn.Close()
		boxWG.Wait()
	})

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	khFile := filepath.Join(root, "known_hosts")
	khLine := knownhosts.Line([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))}, gwHostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(khFile, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	srvTLSCert, pinFile := sshTestServerCert(t, root, now)
	var mgrMu sync.RWMutex
	var mgr *credservice.Manager
	httpsLn, err := tlsutil.WrapAgent(tcptest.Listen(t), srvTLSCert, tlsutil.AgentTLSOptions{
		ClientCAs: func() *x509.CertPool {
			mgrMu.RLock()
			m := mgr
			mgrMu.RUnlock()
			if m == nil {
				return x509.NewCertPool()
			}
			return m.AgentTLSOptions().ClientCAs()
		},
		Time: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + httpsLn.Addr().String()
	token := "gwc_bin_e2e_ssh_token_0123456789abcdef________A"

	cfg := &config.Config{
		Instance: "bin-ssh-e2e",
		Agent: config.AgentConfig{
			HTTPSOrigin:    origin,
			SSHHost:        "127.0.0.1",
			SSHPort:        config.AgentPort(sshPort),
			KnownHostsPath: khFile,
		},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		SSH: sshpolicy.SSHConfig{
			Addr:    sshLn.Addr().String(),
			HostKey: secret.New(gwHostPEM),
			CAKey:   secret.New(gwCAPEM),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box": {
				Host:    boxLn.Addr().String(),
				HostKey: boxHostPub,
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					"ops": {Key: secret.New(boxAcctPEM)},
				},
			},
		},
		CredentialGroups: map[string][]string{
			"box": {"ssh:box:ops:exec"},
		},
		Access: map[string]*config.AccessEntry{
			// An approved grant, not standing access: the test covers the
			// refusal before the grant exists.
			"box": {Principals: []string{"user:approver"}},
		},
		Clients: map[string]config.ClientConfig{
			"dev": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir,
			NamespaceID:  rep.NamespaceID,
			CACert:       string(clientCA.CertPEM),
			CAKey:        string(clientCA.KeyPEM),
		},
	}

	unlocked, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 50), credservice.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	mgrMu.Lock()
	mgr = unlocked
	mgrMu.Unlock()

	httpSrv := &http.Server{Handler: unlocked.AgentHandler()}
	go func() { _ = httpSrv.Serve(httpsLn) }()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPEM,
		CAKeyPEM:   gwCAPEM,
		Now:        func() time.Time { return now },
	}, unlocked, auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	go func() { _ = sshSrv.Serve(sshLn) }()
	t.Cleanup(func() {
		_ = sshSrv.Close()
		_ = httpSrv.Close()
		_ = unlocked.Close()
	})

	workDir := filepath.Join(root, "ws")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	initEnv := []string{
		"HOME=" + home, "PATH=/usr/bin:/bin",
		gwclient.EnvOrigin + "=" + origin,
		gwclient.EnvServerCert + "=" + pinFile,
		gwclient.EnvClientToken + "=" + token,
	}
	code, out, errOut := runSubprocess(t, workDir, withGWDir(initEnv, workDir), nil, gwBin, "init")
	if code != 0 {
		t.Fatalf("bx init failed: code=%d out=%q err=%q", code, out, errOut)
	}

	runEnv := []string{
		"HOME=" + home, "PATH=/usr/bin:/bin",
		gwclient.EnvOrigin + "=" + origin,
		gwclient.EnvServerCert + "=" + pinFile,
	}

	// A native ssh stand-in makes any accidental fallback observable.
	bin := t.TempDir()
	writeFakeRealTool(t, bin, "ssh")
	boxEnv := append(slices.Clone(runEnv), "PATH="+bin)
	code, out, errOut = runSubprocess(t, workDir, boxEnv, nil, gwBin, "ssh", "ops@box", "echo", "ok")
	if code != 1 || len(out) != 0 || !strings.Contains(string(errOut), "bx add 'ssh:box:ops:exec=box'") {
		t.Errorf("box name without grant: code=%d out=%q err=%q", code, out, errOut)
	}

	// Without grant: exit 1 + bx add hint on stderr.
	code, out, errOut = runSubprocess(t, workDir, runEnv, nil, gwBin, "ssh", "box+ops@127.0.0.1", "echo", "ok")
	if code != 1 || len(out) != 0 || !strings.Contains(string(errOut), "bx add 'ssh:box:ops:exec=box'") {
		t.Fatalf("without grant: code=%d out=%q err=%q", code, out, errOut)
	}

	// Request grant using the hinted command, and approve it.
	code, out, errOut = runSubprocess(t, workDir, runEnv, nil, gwBin, "add", "ssh:box:ops:exec")
	_, rest, _ := strings.Cut(string(out), "request_id: ")
	requestID, _, _ := strings.Cut(rest, "\n")
	if exitCode(code) != exitPending || requestID == "" {
		t.Fatalf("bx add failed: code=%d out=%q err=%q", code, out, errOut)
	}
	approvePending(t, unlocked, requestID, "approver")

	// With grant: exec succeeds with stdout/stderr and exit codes preserved.
	code, out, errOut = runSubprocess(t, workDir, runEnv, nil, gwBin, "ssh", "box+ops@127.0.0.1", "echo", "ok")
	if code != 0 || string(out) != "box-ok\n" || string(errOut) != "box-err\n" {
		t.Fatalf("with grant echo ok: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runSubprocess(t, workDir, runEnv, nil, gwBin, "ssh", "box+ops@127.0.0.1", "exit", "42")
	if code != 42 || string(out) != "failing\n" || len(errOut) != 0 {
		t.Fatalf("with grant exit 42: code=%d out=%q err=%q", code, out, errOut)
	}

	// ssh:// URI with OpenSSH percent-encoded '+' and explicit Baxter port.
	code, out, errOut = runSubprocess(t, workDir, runEnv, nil, gwBin, "ssh", fmt.Sprintf("ssh://box%%2Bops@127.0.0.1:%d", sshPort), "echo", "ok")
	if code != 0 || string(out) != "box-ok\n" || string(errOut) != "box-err\n" {
		t.Fatalf("with grant ssh:// URI: code=%d out=%q err=%q", code, out, errOut)
	}

	// A refused box+account under explicit `bx ssh` prints the OpenSSH
	// Permission denied line plus one neutral hint line; an `ssh` symlink
	// keeps OpenSSH's exact stderr alone.
	code, out, errOut = runSubprocess(t, workDir, runEnv, nil, gwBin, "ssh", "ops+box@127.0.0.1", "echo", "ok")
	wantHint := "ops+box@127.0.0.1: Permission denied (publickey).\r\n" + wantSSHBoxPermissionDeniedHint
	if code != 255 || len(out) != 0 || string(errOut) != wantHint {
		t.Fatalf("bx ssh unknown box: code=%d out=%q err=%q, want %q", code, out, errOut, wantHint)
	}
	sshLink := filepath.Join(root, "ssh")
	if err := os.Symlink(gwBin, sshLink); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"ops@box", "echo", "ok"},
		{"-l", "ops", "box", "echo", "ok"},
		{"ops@127.0.0.1", "echo", "ok"},
		{"ssh://ops@" + boxLn.Addr().String(), "echo", "ok"},
	} {
		code, out, errOut = runSubprocess(t, workDir, boxEnv, nil, sshLink, args...)
		if code != 0 || string(out) != "box-ok\n" || string(errOut) != "box-err\n" {
			t.Errorf("ssh %v: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	for _, args := range [][]string{
		{"unknown@box", "true"}, {"-p", "1", "ops@box", "true"}, {"-t", "ops@box", "true"},
	} {
		code, out, errOut = runSubprocess(t, workDir, boxEnv, nil, sshLink, args...)
		if code != 255 || len(out) != 0 || len(errOut) == 0 {
			t.Errorf("ssh %v: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	code, out, errOut = runSubprocess(t, workDir, boxEnv, nil, sshLink, "-J", "jump", "ops@other", "true")
	if code != 0 || string(out) != "REAL:ssh:4\nARG:-J\nARG:jump\nARG:ops@other\nARG:true\n" || len(errOut) != 0 {
		t.Errorf("native ssh: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runSubprocess(t, workDir, runEnv, nil, sshLink, "ops+box@127.0.0.1", "echo", "ok")
	wantPlain := "ops+box@127.0.0.1: Permission denied (publickey).\r\n"
	if code != 255 || len(out) != 0 || string(errOut) != wantPlain {
		t.Fatalf("ssh symlink unknown box: code=%d out=%q err=%q, want %q", code, out, errOut, wantPlain)
	}
}

// TestSSHUsageSCP checks that bx ssh's help says scp and sftp do not work
// (plain scp never runs gw, so gw cannot refuse it) and names what does.
func TestSSHUsageSCP(t *testing.T) {
	var buf bytes.Buffer
	printSSHUsage(&buf)
	if want := "Copy files with rsync -e 'bx ssh' or tar over bx ssh; scp and sftp do not work."; !strings.Contains(buf.String(), want) {
		t.Fatalf("bx ssh help:\n%s\nwant %q", buf.String(), want)
	}
}
