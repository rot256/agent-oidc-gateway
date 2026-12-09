package credservice

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestReloadRotatesCommitSigningKey(t *testing.T) {
	cfg := concConfig(t)
	mgr, core := reloadTestCore(t, cfg)
	ctx := t.Context()
	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "sign")
	approveSigning := func() *RequestAccessResult {
		t.Helper()
		identity, err := mgr.Admit(request)
		if err != nil {
			t.Fatal(err)
		}
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "sign:commit"}}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("RequestAccess: expected pending signing request, got %+v, %v", req, err)
		}
		approveRequest(t, mgr, req.RequestID)
		return req
	}
	first := approveSigning()
	payload := []byte(concCommit)
	if _, err := mgr.SignCommit(ctx, first.SessionID, payload); err != nil {
		t.Fatalf("SignCommit before rotation: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.Signing.Key = secret.New(string(pem.EncodeToMemory(block)))
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatalf("rotate signing key: %v", err)
	}
	if got, want := mgr.SigningPublicKey(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))); got != want {
		t.Fatalf("signing public key after reload = %q, want %q", got, want)
	}
	if _, err := mgr.SignCommit(ctx, first.SessionID, payload); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("SignCommit after rotation: got %v, want revoked grant", err)
	}
	after := approveSigning()
	result, err := mgr.SignCommit(ctx, after.SessionID, payload)
	if err != nil {
		t.Fatalf("SignCommit with new key after reapproval: %v", err)
	}
	verifyRotatedCommitSignature(t, pub, payload, result.Signature)
}

func verifyRotatedCommitSignature(t *testing.T, pub ssh.PublicKey, payload []byte, armored string) {
	t.Helper()
	block, _ := pem.Decode([]byte(armored))
	if block == nil || block.Type != "SSH SIGNATURE" {
		t.Fatal("missing SSHSIG armor")
	}
	wire, ok := bytes.CutPrefix(block.Bytes, []byte("SSHSIG"))
	if !ok {
		t.Fatal("missing SSHSIG preamble")
	}
	var envelope struct {
		Version                   uint32
		PublicKey                 []byte
		Namespace, Reserved, Hash string
		Signature                 []byte
	}
	if err := ssh.Unmarshal(wire, &envelope); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(envelope.PublicKey, pub.Marshal()) {
		t.Fatal("signature did not embed the rotated public key")
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(envelope.Signature, &sig); err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum512(payload)
	message := ssh.Marshal(struct {
		Namespace, Reserved, Hash string
		Digest                    []byte
	}{"git", "", "sha512", digest[:]})
	if err := pub.Verify(append([]byte("SSHSIG"), message...), &sig); err != nil {
		t.Fatalf("signature did not verify with the rotated public key: %v", err)
	}
}

func TestSignCommitRejectsInvalidPayload(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	s := concApprovedSession(t, mgr)
	for _, tt := range []struct {
		payload string
		want    error
	}{
		{"not a commit\n", sshpolicy.ErrInvalidCommit},
		{strings.Replace(concCommit, "author Example Owner", "author Another Person", 1), sshpolicy.ErrCommitIdentityMismatch},
	} {
		result, err := mgr.SignCommit(t.Context(), s.id, []byte(tt.payload))
		if result != nil || !errors.Is(err, tt.want) {
			t.Fatalf("SignCommit returned result=%t, err=%v, want %v", result != nil, err, tt.want)
		}
	}
}

// pausedCommitSigner pauses inside Sign after the credential service has
// authorized the operation and before it can return an armored signature.
type pausedCommitSigner struct {
	ssh.Signer
	started chan struct{}
	release <-chan struct{}
}

func (s pausedCommitSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	close(s.started)
	<-s.release
	return s.Signer.Sign(rand, data)
}

func TestConcurrencyRevokeWhileSigning(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	s := concApprovedSession(t, mgr)
	c, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		if release != nil {
			close(release)
		}
	}()
	c.signingSigner = pausedCommitSigner{Signer: c.signingSigner, started: started, release: release}
	type outcome struct {
		res *SignCommitResult
		err error
	}
	result := make(chan outcome, 1)
	go func() {
		res, err := mgr.SignCommit(t.Context(), s.id, []byte(concCommit))
		result <- outcome{res, err}
	}()
	select {
	case <-started:
	case r := <-result:
		t.Fatalf("signer was not reached: %v", r.err)
	case <-time.After(5 * time.Second):
		t.Fatal("signer did not start")
	}

	revoked := make(chan error, 1)
	go func() { revoked <- mgr.RevokeGrant(t.Context(), s.id, s.grantID, concApprover, nil) }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revocation blocked on signer")
	}
	close(release)
	release = nil
	select {
	case r := <-result:
		if r.res != nil || !errors.Is(r.err, ErrAccessDenied) {
			t.Fatalf("SignCommit returned result=%t, err=%v after revoke", r.res != nil, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("signing did not finish")
	}
}

func TestConcurrencySignDeliveryRevocation(t *testing.T) {
	for _, tt := range []struct {
		name   string
		revoke func(context.Context, *Manager, concSession) error
	}{
		{"grant", func(ctx context.Context, mgr *Manager, s concSession) error {
			return mgr.RevokeGrant(ctx, s.id, s.grantID, concApprover, nil)
		}},
		{"session", func(ctx context.Context, mgr *Manager, s concSession) error {
			return mgr.RevokeSession(ctx, s.id, concApprover, nil)
		}},
		{"all", func(ctx context.Context, mgr *Manager, _ concSession) error {
			_, err := mgr.RevokeAll(ctx, concApprover, nil)
			return err
		}},
		{"release", func(ctx context.Context, mgr *Manager, s concSession) error {
			return mgr.ReleaseAccess(ctx, s.identity)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newConcManager(t, concConfig(t))
			s := concApprovedSession(t, mgr)
			res, err := mgr.SignCommit(t.Context(), s.id, []byte(concCommit))
			if err != nil {
				t.Fatal(err)
			}
			server, peer := net.Pipe()
			defer peer.Close()
			defer server.Close()
			release, err := res.GuardDelivery(t.Context(), server)
			if err != nil {
				t.Fatal(err)
			}
			defer release()

			// A delivery still registered at revocation must have its transport
			// closed before Revoke returns. No watcher or timing assumption.
			if err := tt.revoke(t.Context(), mgr, s); err != nil {
				t.Fatal(err)
			}
			if err := server.SetWriteDeadline(time.Now()); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("transport still open after revoke: %v", err)
			}
			cleanup, err := res.GuardDelivery(t.Context(), server)
			if cleanup != nil || !(errors.Is(err, ErrAccessDenied) || errors.Is(err, ErrInvalidSession)) {
				t.Fatalf("delivery guard accepted after revoke: %v", err)
			}
		})
	}
}
