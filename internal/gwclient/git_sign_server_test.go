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
				return "", "unexpected cmd\n", uint32(sshpolicy.SignExitRefused)
			}
			sig, err := sshpolicy.SignCommit(signSigner, "Signer One", "one@example.com", payload)
			if err != nil {
				return "", err.Error() + "\n", uint32(sshpolicy.SignExitRefused)
			}
			return sig.Signature, "", uint32(sshpolicy.SignExitOK)
		})
		payload := testUnsignedCommitPayload("Signer One", "one@example.com")
		buf := writeBuf("intent-approved", payload)
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		if err != nil || res.ExitCode != int(sshpolicy.SignExitOK) {
			t.Fatalf("RunSignHelper = (%+v, %v), want exit %s nil", res, err, sshpolicy.SignExitOK)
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

	// 2. No grant -> server sends SignExitGrantMissing -> mapped to *MissingSignCommitGrantError
	// without parsing stderr.
	t.Run("no-grant-server-missing-grant", func(t *testing.T) {
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			return "", "unrelated server message\n", uint32(sshpolicy.SignExitGrantMissing)
		})
		buf := writeBuf("missing-commit", testUnsignedCommitPayload("Signer One", "one@example.com"))
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		if res.ExitCode != int(sshpolicy.SignExitGrantMissing) {
			t.Fatalf("ExitCode = %d, want %d (%s)", res.ExitCode, sshpolicy.SignExitGrantMissing, sshpolicy.SignExitGrantMissing)
		}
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

	// 3. Auto-only with no live intent (sign_commit_requires_intent in caps) ->
	// mapped to *MissingSignCommitGrantError{RequiresIntent: true} from caps + SignExitGrantMissing.
	t.Run("no-grant-server-requires-intent", func(t *testing.T) {
		gw.mu.Lock()
		gw.signCommitRequiresIntent = true
		gw.mu.Unlock()
		defer func() {
			gw.mu.Lock()
			gw.signCommitRequiresIntent = false
			gw.mu.Unlock()
		}()
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			return "", "unrelated server message\n", uint32(sshpolicy.SignExitGrantMissing)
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

	// 4. Policy-refused sign:tag (sign_tag_refused in caps) ->
	// mapped to *MissingSignTagGrantError{Refused: true} from caps + SignExitGrantMissing.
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
			return "", "unrelated server message\n", uint32(sshpolicy.SignExitGrantMissing)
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

	// 5. Rate-limit refusal (SignExitRateLimited) -> mapped to *SignRateLimitedError with unsigned hints.
	t.Run("no-grant-server-rate-limited", func(t *testing.T) {
		setHandler(func(cmd string, payload []byte) (string, string, uint32) {
			return "", "Bxtion: automatic decider is rate limited, retry after 12 s.\n", uint32(sshpolicy.SignExitRateLimited)
		})
		buf := writeBuf("rate-limited", testUnsignedCommitPayload("Signer One", "one@example.com"))
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		var rlErr *SignRateLimitedError
		if !errors.As(err, &rlErr) || !errors.Is(err, ErrSignRateLimited) || rlErr.Tag || res.ExitCode != int(sshpolicy.SignExitRateLimited) {
			t.Fatalf("RunSignHelper = (%+v, %v), want *SignRateLimitedError(Tag=false) exit=%d", res, err, sshpolicy.SignExitRateLimited)
		}
		if !strings.Contains(err.Error(), "retry after 12 s") || !strings.Contains(err.Error(), "--no-gpg-sign") {
			t.Fatalf("err = %q, want rate limit detail with --no-gpg-sign hint", err.Error())
		}

		// Tag signing rate limit returns *SignRateLimitedError(Tag=true) mentioning --no-sign.
		tagBuf := writeBuf("rate-limited-tag", testUnsignedTagPayload("Signer One", "one@example.com"))
		res, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, tagBuf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		var tagRLErr *SignRateLimitedError
		if !errors.As(err, &tagRLErr) || !errors.Is(err, ErrSignRateLimited) || !tagRLErr.Tag || res.ExitCode != int(sshpolicy.SignExitRateLimited) {
			t.Fatalf("RunSignHelper tag = (%+v, %v), want *SignRateLimitedError(Tag=true) exit=%d", res, err, sshpolicy.SignExitRateLimited)
		}
		if !strings.Contains(err.Error(), "retry after 12 s") || !strings.Contains(err.Error(), "--no-sign") {
			t.Fatalf("tag err = %q, want rate limit detail with --no-sign hint", err.Error())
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
				return "", err.Error() + "\n", uint32(sshpolicy.SignExitRefused)
			}
			return sig.Signature, "", uint32(sshpolicy.SignExitOK)
		})
		buf := writeBuf("held-grant", testUnsignedCommitPayload("Signer One", "one@example.com"))
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
			Cwd:     workDir,
			Getenv:  getenv,
			Environ: env,
			Now:     gw.Now,
		})
		if err != nil || res.ExitCode != int(sshpolicy.SignExitOK) {
			t.Fatalf("RunSignHelper = (%+v, %v), want exit %s nil", res, err, sshpolicy.SignExitOK)
		}
		if gw.capsHits.Load() != 1 || sshCalls.Load() != 1 {
			t.Fatalf("capsHits=%d sshCalls=%d, want 1/1", gw.capsHits.Load(), sshCalls.Load())
		}
	})
}

// TestMapSignServerFailureExitContract verifies every sshpolicy.SignExit class
// (for both commit and tag signing) using deliberately unrelated or misleading
// stderr text to prove mapSignServerFailure never parses human stderr strings.
func TestMapSignServerFailureExitContract(t *testing.T) {
	const unrelatedStderr = "completely unrelated server noise 12345\n"
	const misleadingStderr = "Bxtion: access denied: missing sign:commit; Bxtion policy does not allow it; submit an intent with bx intent; rate limit exceeded\n"
	const unknownSignExit = sshpolicy.SignExit(99)

	for _, isTag := range []bool{false, true} {
		kind := "commit"
		if isTag {
			kind = "tag"
		}
		t.Run(kind, func(t *testing.T) {
			cases := []struct {
				name       string
				code       int
				fctx       signFailureContext
				rawStderr  string
				withWriter bool
				check      func(t *testing.T, res SignHelperResult, err error, written string)
			}{
				{
					name:      "grant_missing",
					code:      int(sshpolicy.SignExitGrantMissing),
					fctx:      signFailureContext{isTag: isTag},
					rawStderr: unrelatedStderr,
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if res.ExitCode != int(sshpolicy.SignExitGrantMissing) {
							t.Fatalf("ExitCode = %d, want %d", res.ExitCode, sshpolicy.SignExitGrantMissing)
						}
						if isTag {
							var e *MissingSignTagGrantError
							if !errors.As(err, &e) || !errors.Is(err, ErrMissingSignTagGrant) || e.Refused || e.RequiresIntent {
								t.Fatalf("err = %T (%+v), want MissingSignTagGrantError{false,false}", err, e)
							}
						} else {
							var e *MissingSignCommitGrantError
							if !errors.As(err, &e) || !errors.Is(err, ErrMissingSignCommitGrant) || e.Refused || e.RequiresIntent {
								t.Fatalf("err = %T (%+v), want MissingSignCommitGrantError{false,false}", err, e)
							}
						}
					},
				},
				{
					name:      "grant_missing_refused",
					code:      int(sshpolicy.SignExitGrantMissing),
					fctx:      signFailureContext{isTag: isTag, refused: true},
					rawStderr: unrelatedStderr,
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if isTag {
							var e *MissingSignTagGrantError
							if !errors.As(err, &e) || !e.Refused || e.RequiresIntent {
								t.Fatalf("err = %T (%+v), want MissingSignTagGrantError{Refused:true}", err, e)
							}
						} else {
							var e *MissingSignCommitGrantError
							if !errors.As(err, &e) || !e.Refused || e.RequiresIntent {
								t.Fatalf("err = %T (%+v), want MissingSignCommitGrantError{Refused:true}", err, e)
							}
						}
					},
				},
				{
					name:      "grant_missing_requires_intent",
					code:      int(sshpolicy.SignExitGrantMissing),
					fctx:      signFailureContext{isTag: isTag, requiresIntent: true},
					rawStderr: unrelatedStderr,
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if isTag {
							var e *MissingSignTagGrantError
							if !errors.As(err, &e) || e.Refused || !e.RequiresIntent {
								t.Fatalf("err = %T (%+v), want MissingSignTagGrantError{RequiresIntent:true}", err, e)
							}
						} else {
							var e *MissingSignCommitGrantError
							if !errors.As(err, &e) || e.Refused || !e.RequiresIntent {
								t.Fatalf("err = %T (%+v), want MissingSignCommitGrantError{RequiresIntent:true}", err, e)
							}
						}
					},
				},
				{
					name:      "rate_limited",
					code:      int(sshpolicy.SignExitRateLimited),
					fctx:      signFailureContext{isTag: isTag},
					rawStderr: unrelatedStderr,
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if res.ExitCode != int(sshpolicy.SignExitRateLimited) {
							t.Fatalf("ExitCode = %d, want %d", res.ExitCode, sshpolicy.SignExitRateLimited)
						}
						var e *SignRateLimitedError
						if !errors.As(err, &e) || !errors.Is(err, ErrSignRateLimited) || e.Tag != isTag {
							t.Fatalf("err = %T (%+v), want *SignRateLimitedError(Tag=%v)", err, e, isTag)
						}
						wantFlag := "--no-gpg-sign"
						if isTag {
							wantFlag = "--no-sign"
						}
						if !strings.Contains(err.Error(), wantFlag) {
							t.Fatalf("err = %q, want %q hint", err.Error(), wantFlag)
						}
					},
				},
				{
					name:      "identity_mismatch",
					code:      int(sshpolicy.SignExitIdentityMismatch),
					fctx:      signFailureContext{isTag: isTag, wantName: "Signer One", wantEmail: "one@example.com"},
					rawStderr: unrelatedStderr,
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if res.ExitCode != int(sshpolicy.SignExitIdentityMismatch) {
							t.Fatalf("ExitCode = %d, want %d", res.ExitCode, sshpolicy.SignExitIdentityMismatch)
						}
						if isTag {
							var e *TagIdentityMismatchError
							if !errors.As(err, &e) || !errors.Is(err, sshpolicy.ErrTagIdentityMismatch) || e.WantName != "Signer One" || e.WantEmail != "one@example.com" {
								t.Fatalf("err = %T (%+v), want *TagIdentityMismatchError", err, e)
							}
						} else {
							var e *CommitIdentityMismatchError
							if !errors.As(err, &e) || !errors.Is(err, sshpolicy.ErrCommitIdentityMismatch) || e.WantName != "Signer One" || e.WantEmail != "one@example.com" {
								t.Fatalf("err = %T (%+v), want *CommitIdentityMismatchError", err, e)
							}
						}
					},
				},
				{
					name:      "not_configured",
					code:      int(sshpolicy.SignExitNotConfigured),
					fctx:      signFailureContext{isTag: isTag},
					rawStderr: unrelatedStderr,
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if res.ExitCode != int(sshpolicy.SignExitNotConfigured) {
							t.Fatalf("ExitCode = %d, want %d", res.ExitCode, sshpolicy.SignExitNotConfigured)
						}
						var e *SigningNotConfiguredError
						if !errors.As(err, &e) || !errors.Is(err, sshpolicy.ErrSigningNotConfigured) || e.Tag != isTag {
							t.Fatalf("err = %T (%+v), want *SigningNotConfiguredError(Tag=%v)", err, e, isTag)
						}
					},
				},
				{
					name:      "invalid_payload",
					code:      int(sshpolicy.SignExitInvalidPayload),
					fctx:      signFailureContext{isTag: isTag},
					rawStderr: unrelatedStderr,
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if res.ExitCode != int(sshpolicy.SignExitInvalidPayload) {
							t.Fatalf("ExitCode = %d, want %d", res.ExitCode, sshpolicy.SignExitInvalidPayload)
						}
						var e *UnsupportedSignPayloadError
						wantKind := SignPayloadInvalid
						if isTag {
							wantKind = SignPayloadInvalidTag
						}
						if !errors.As(err, &e) || e.Kind != wantKind {
							t.Fatalf("err = %T (%+v), want *UnsupportedSignPayloadError(Kind=%v)", err, e, wantKind)
						}
					},
				},
				{
					name:       "refused_ignores_misleading_stderr_keywords",
					code:       int(sshpolicy.SignExitRefused),
					fctx:       signFailureContext{isTag: isTag, refused: true, requiresIntent: true},
					rawStderr:  misleadingStderr,
					withWriter: true,
					check: func(t *testing.T, res SignHelperResult, err error, written string) {
						if err != nil || res.ExitCode != int(sshpolicy.SignExitRefused) {
							t.Fatalf("got (%+v, %v), want fallback nil err with exit %d", res, err, sshpolicy.SignExitRefused)
						}
						if !strings.Contains(written, "access denied: missing sign:commit") {
							t.Fatalf("written stderr = %q, want sanitized passthrough", written)
						}
					},
				},
				{
					name:       "unknown_exit_code_falls_back_to_sanitized_stderr",
					code:       int(unknownSignExit),
					fctx:       signFailureContext{isTag: isTag},
					rawStderr:  misleadingStderr,
					withWriter: true,
					check: func(t *testing.T, res SignHelperResult, err error, written string) {
						if err != nil || res.ExitCode != int(unknownSignExit) {
							t.Fatalf("got (%+v, %v), want fallback nil err with exit %s", res, err, unknownSignExit)
						}
						if !strings.Contains(written, "access denied: missing sign:commit") {
							t.Fatalf("written stderr = %q, want sanitized passthrough", written)
						}
					},
				},
				{
					name:      "unknown_exit_code_empty_stderr_returns_generic_error",
					code:      int(unknownSignExit),
					fctx:      signFailureContext{isTag: isTag},
					rawStderr: "",
					check: func(t *testing.T, res SignHelperResult, err error, _ string) {
						if err == nil || res.ExitCode != int(unknownSignExit) {
							t.Fatalf("got (%+v, %v), want generic error exit %s", res, err, unknownSignExit)
						}
						if errors.Is(err, ErrMissingSignCommitGrant) || errors.Is(err, ErrMissingSignTagGrant) || errors.Is(err, ErrSignRateLimited) {
							t.Fatalf("unknown exit code unexpectedly matched typed error: %v", err)
						}
					},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					var buf bytes.Buffer
					var w io.Writer
					if tc.withWriter {
						w = &buf
					}
					res, err := mapSignServerFailure(tc.code, tc.fctx, tc.rawStderr, w)
					tc.check(t, res, err, buf.String())
				})
			}
		})
	}
}
