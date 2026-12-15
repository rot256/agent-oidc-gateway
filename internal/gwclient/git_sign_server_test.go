package gwclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func testUnsignedTagPayload(name, email string) []byte {
	return []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"type commit\n" +
		"tag v1.0.0\n" +
		fmt.Sprintf("tagger %s <%s> 1700000000 +0000\n\nrelease v1.0.0\n", name, email))
}

// TestRunSignHelperServerDecidedSigning verifies that RunSignHelper defers
// signing authorization to Bxtion's SSH sign endpoint even when no local grant
// or standing rule is present in capabilities, returns the verified signature
// when the server approves (e.g., via an intent), maps server refusals to the
// expected typed errors / rate-limit messages, and makes no extra round trips
// when a grant is already held.
func TestRunSignHelperServerDecidedSigning(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signSigner, err := ssh.NewSignerFromKey(signPriv)
	if err != nil {
		t.Fatal(err)
	}
	signPubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signSigner.PublicKey())))

	var (
		sshCalls    atomic.Int64
		handlerMu   sync.Mutex
		execHandler func(cmd string, payload []byte) (stdout string, stderr string, code uint32)
	)
	setHandler := func(fn func(cmd string, payload []byte) (string, string, uint32)) {
		handlerMu.Lock()
		execHandler = fn
		handlerMu.Unlock()
	}

	sshCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() != "sign" {
				return nil, fmt.Errorf("unexpected user %q", conn.User())
			}
			return &ssh.Permissions{}, nil
		},
	}
	sshCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sconn, chans, reqs, err := ssh.NewServerConn(c, sshCfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "only session")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var p struct{ Command string }
							if err := ssh.Unmarshal(req.Payload, &p); err != nil {
								_ = req.Reply(false, nil)
								return
							}
							_ = req.Reply(true, nil)
							sshCalls.Add(1)
							payload, _ := io.ReadAll(ch)
							handlerMu.Lock()
							h := execHandler
							handlerMu.Unlock()
							stdout, stderrStr, exitCode := h(p.Command, payload)
							if stdout != "" {
								_, _ = io.WriteString(ch, stdout)
							}
							if stderrStr != "" {
								_, _ = io.WriteString(ch.Stderr(), stderrStr)
							}
							_ = ch.CloseWrite()
							var status [4]byte
							binary.BigEndian.PutUint32(status[:], exitCode)
							_, _ = ch.SendRequest("exit-status", false, status[:])
							return
						}
					}()
				}
			}(raw)
		}
	}()

	sshPort := ln.Addr().(*net.TCPAddr).Port
	workDir := t.TempDir()
	knownHosts := filepath.Join(workDir, "known_hosts")
	khLine := fmt.Sprintf("[127.0.0.1]:%d %s", sshPort, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))))
	if err := os.WriteFile(knownHosts, []byte(khLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	gw.mu.Lock()
	gw.signingPublicKey = signPubAuth
	gw.commitIdentity = &CommitIdentityCapability{Name: "Signer One", Email: "one@example.com"}
	gw.sshHost = "127.0.0.1"
	gw.sshPort = sshPort
	gw.knownHostsPath = knownHosts
	gw.liveGrants = nil
	gw.sshCertHandler = func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PublicKey string `json:"public_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, _, err := sshpolicy.IssueCertificate(caSigner, pub, "sess-1", gw.Now().Add(-time.Second), 5*time.Minute)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificate":  res.Certificate,
			"valid_after":  res.ValidAfter,
			"valid_before": res.ValidBefore,
		})
	}
	gw.mu.Unlock()

	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	env := []string{
		"PATH=/usr/bin:/bin",
		EnvDir + "=" + gwDir,
		EnvOrigin + "=" + gw.origin,
		EnvServerCert + "=" + gw.pinFile,
	}
	getenv := func(k string) string { v, _ := lookupEnvSlice(env, k); return v }
	writeBuf := func(name string, payload []byte) string {
		p := filepath.Join(workDir, name+".buf")
		if err := os.WriteFile(p, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. No local grant -> server called -> approves (intent auto-decide) -> valid signature written.
	t.Run("no-grant-approved-by-server", func(t *testing.T) {
		sshCalls.Store(0)
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			if cmd != "sign" {
				return "", "unexpected cmd\n", 1
			}
			sig, err := sshpolicy.SignCommit(signSigner, "Signer One", "one@example.com", payload)
			if err != nil {
				return "", err.Error() + "\n", 1
			}
			return sig.Signature, "", 0
		})
		payload := testUnsignedCommitPayload("Signer One", "one@example.com")
		buf := writeBuf("intent-approved", payload)
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("RunSignHelper = (%+v, %v), want exit 0 nil", res, err)
		}
		if sshCalls.Load() != 1 {
			t.Fatalf("sshCalls = %d, want 1", sshCalls.Load())
		}
		sigBytes, err := os.ReadFile(buf + ".sig")
		if err != nil {
			t.Fatalf("read .sig: %v", err)
		}
		if err := sshpolicy.VerifySSHSIG(signSigner.PublicKey(), "git", payload, string(sigBytes)); err != nil {
			t.Fatalf("VerifySSHSIG: %v", err)
		}
	})

	// 2. No grant -> server refuses missing grant -> mapped to *MissingSignCommitGrantError.
	t.Run("no-grant-server-missing-grant", func(t *testing.T) {
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			return "", "Bxtion: access denied: missing sign:commit; run: bx add sign:commit, or commit without signing with \"git commit --no-gpg-sign\" (or set commit.gpgSign=false)\n", 1
		})
		buf := writeBuf("missing-commit", testUnsignedCommitPayload("Signer One", "one@example.com"))
		_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		var missingErr *MissingSignCommitGrantError
		if !errors.As(err, &missingErr) || !errors.Is(err, ErrMissingSignCommitGrant) {
			t.Fatalf("err = %v, want *MissingSignCommitGrantError", err)
		}
		if missingErr.Refused || missingErr.RequiresIntent {
			t.Fatalf("missingErr = %+v, want Refused=false RequiresIntent=false", missingErr)
		}
		for _, want := range []string{"commit signing", "bx add sign:commit", "git commit --no-gpg-sign", "commit.gpgSign=false"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err.Error(), want)
			}
		}
	})

	// 3. Auto-only with no live intent -> mapped to *MissingSignCommitGrantError{RequiresIntent: true}.
	t.Run("no-grant-server-requires-intent", func(t *testing.T) {
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			return "", "Bxtion: access denied: missing sign:commit; submit an intent with bx intent \"...\" first, then run: bx add sign:commit, or commit without signing with \"git commit --no-gpg-sign\" (or set commit.gpgSign=false)\n", 1
		})
		buf := writeBuf("requires-intent", testUnsignedCommitPayload("Signer One", "one@example.com"))
		_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		var missingErr *MissingSignCommitGrantError
		if !errors.As(err, &missingErr) || !missingErr.RequiresIntent || missingErr.Refused {
			t.Fatalf("err = %v (%+v), want MissingSignCommitGrantError{RequiresIntent:true}", err, missingErr)
		}
		if !strings.Contains(err.Error(), "bx intent") {
			t.Fatalf("error %q missing bx intent hint", err.Error())
		}
	})

	// 4. Policy-refused sign:tag -> mapped to *MissingSignTagGrantError{Refused: true} without bx add.
	t.Run("no-grant-server-policy-refused-tag", func(t *testing.T) {
		gw.mu.Lock()
		gw.signTagRefused = true
		gw.mu.Unlock()
		defer func() {
			gw.mu.Lock()
			gw.signTagRefused = false
			gw.mu.Unlock()
		}()
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			return "", "Bxtion: access denied: missing sign:tag; Bxtion policy does not allow it: ask the human, or tag without signing with \"git tag --no-sign\" (or set tag.gpgSign=false)\n", 1
		})
		buf := writeBuf("refused-tag", testUnsignedTagPayload("Signer One", "one@example.com"))
		_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		var missingErr *MissingSignTagGrantError
		if !errors.As(err, &missingErr) || !errors.Is(err, ErrMissingSignTagGrant) || !missingErr.Refused {
			t.Fatalf("err = %v (%+v), want MissingSignTagGrantError{Refused:true}", err, missingErr)
		}
		if strings.Contains(err.Error(), "bx add") || !strings.Contains(err.Error(), "Bxtion policy does not allow it: ask the human") {
			t.Fatalf("unexpected refused tag error: %q", err.Error())
		}
	})

	// 5. Rate-limit refusal from auto-decider -> preserved with unsigned-commit/tag hint, not masked as missing grant.
	t.Run("no-grant-server-rate-limited", func(t *testing.T) {
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			return "", "Bxtion: automatic decider is rate limited, retry after 12 s.\n", 1
		})
		buf := writeBuf("rate-limited", testUnsignedCommitPayload("Signer One", "one@example.com"))
		var stderr bytes.Buffer
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
			Stderr:  &stderr,
		})
		if err != nil || res.ExitCode != 1 {
			t.Fatalf("RunSignHelper = (%+v, %v), want exit 1 nil (stderr written)", res, err)
		}
		if !strings.Contains(stderr.String(), "rate limited, retry after 12 s") || !strings.Contains(stderr.String(), "--no-gpg-sign") {
			t.Fatalf("stderr = %q, want rate limit message with --no-gpg-sign hint", stderr.String())
		}

		// Tag signing rate limit mentions --no-sign.
		tagBuf := writeBuf("rate-limited-tag", testUnsignedTagPayload("Signer One", "one@example.com"))
		var tagStderr bytes.Buffer
		res, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, tagBuf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
			Stderr:  &tagStderr,
		})
		if err != nil || res.ExitCode != 1 {
			t.Fatalf("RunSignHelper tag = (%+v, %v), want exit 1 nil (stderr written)", res, err)
		}
		if !strings.Contains(tagStderr.String(), "rate limited, retry after 12 s") || !strings.Contains(tagStderr.String(), "--no-sign") {
			t.Fatalf("tag stderr = %q, want rate limit message with --no-sign hint", tagStderr.String())
		}
	})

	// 6. Held grant -> same single caps GET + single SSH exec (no extra round trips).
	t.Run("held-grant-no-extra-round-trips", func(t *testing.T) {
		gw.mu.Lock()
		gw.liveGrants = []RequestPairResult{{Permission: sshpolicy.PermSignCommit}}
		gw.mu.Unlock()
		defer func() {
			gw.mu.Lock()
			gw.liveGrants = nil
			gw.mu.Unlock()
		}()
		gw.capsHits.Store(0)
		sshCalls.Store(0)
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			sig, err := sshpolicy.SignCommit(signSigner, "Signer One", "one@example.com", payload)
			if err != nil {
				return "", err.Error() + "\n", 1
			}
			return sig.Signature, "", 0
		})
		buf := writeBuf("held-grant", testUnsignedCommitPayload("Signer One", "one@example.com"))
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("RunSignHelper = (%+v, %v), want exit 0 nil", res, err)
		}
		if gw.capsHits.Load() != 1 || sshCalls.Load() != 1 {
			t.Fatalf("capsHits=%d sshCalls=%d, want 1/1", gw.capsHits.Load(), sshCalls.Load())
		}
	})
}

// TestMapSignServerFailureMatchesCredserviceMissingGrantMessage ensures
// mapSignServerFailure stays in sync with credservice.MissingGrantMessage via
// the shared errcode wire constants across commit and tag signing.
func TestMapSignServerFailureMatchesCredserviceMissingGrantMessage(t *testing.T) {
	cases := []struct {
		name          string
		isTag         bool
		perm          string
		advice        credservice.PairAdvice
		wantRefused   bool
		wantReqIntent bool
	}{
		{"commit_missing", false, sshpolicy.PermSignCommit, credservice.PairAdvice{}, false, false},
		{"commit_requires_intent", false, sshpolicy.PermSignCommit, credservice.PairAdvice{RequiresIntent: true}, false, true},
		{"commit_refused", false, sshpolicy.PermSignCommit, credservice.PairAdvice{Refused: true}, true, false},
		{"tag_missing", true, sshpolicy.PermSignTag, credservice.PairAdvice{}, false, false},
		{"tag_requires_intent", true, sshpolicy.PermSignTag, credservice.PairAdvice{RequiresIntent: true}, false, true},
		{"tag_refused", true, sshpolicy.PermSignTag, credservice.PairAdvice{Refused: true}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pair := grants.Pair{Permission: tc.perm}
			wireMsg := credservice.MissingGrantMessage(pair, tc.advice) + "\n"
			res, err := mapSignServerFailure(1, tc.isTag, tc.perm, tc.advice.Refused, wireMsg, nil)
			if res.ExitCode != 1 {
				t.Fatalf("ExitCode = %d, want 1", res.ExitCode)
			}
			if tc.isTag {
				var tagErr *MissingSignTagGrantError
				if !errors.As(err, &tagErr) || !errors.Is(err, ErrMissingSignTagGrant) {
					t.Fatalf("err = %T (%v), want *MissingSignTagGrantError", err, err)
				}
				if tagErr.Refused != tc.wantRefused || tagErr.RequiresIntent != tc.wantReqIntent {
					t.Fatalf("tagErr = %+v, want Refused=%v RequiresIntent=%v", tagErr, tc.wantRefused, tc.wantReqIntent)
				}
				return
			}
			var commitErr *MissingSignCommitGrantError
			if !errors.As(err, &commitErr) || !errors.Is(err, ErrMissingSignCommitGrant) {
				t.Fatalf("err = %T (%v), want *MissingSignCommitGrantError", err, err)
			}
			if commitErr.Refused != tc.wantRefused || commitErr.RequiresIntent != tc.wantReqIntent {
				t.Fatalf("commitErr = %+v, want Refused=%v RequiresIntent=%v", commitErr, tc.wantRefused, tc.wantReqIntent)
			}
		})
	}
}
