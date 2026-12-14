package credservice

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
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
		res *SignResult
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

	t.Run("refcounted_concurrent_deliveries_on_same_transport", func(t *testing.T) {
		mgr := newConcManager(t, concConfig(t))
		s := concApprovedSession(t, mgr)
		res1, err := mgr.SignCommit(t.Context(), s.id, []byte(concCommit))
		if err != nil {
			t.Fatal(err)
		}
		res2, err := mgr.SignCommit(t.Context(), s.id, []byte(concCommit))
		if err != nil {
			t.Fatal(err)
		}
		server, peer := net.Pipe()
		defer peer.Close()
		defer server.Close()

		release1, err := res1.GuardDelivery(t.Context(), server)
		if err != nil {
			t.Fatal(err)
		}
		release2, err := res2.GuardDelivery(t.Context(), server)
		if err != nil {
			t.Fatal(err)
		}
		defer release2()

		// Releasing the first delivery (even twice) must leave the second
		// delivery's guard active on the same transport.
		release1()
		release1()
		if err := mgr.RevokeGrant(t.Context(), s.id, s.grantID, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		if err := server.SetWriteDeadline(time.Now()); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("transport still open after revoke with second delivery active: %v", err)
		}
	})
}

func TestSignTagAndPermissionSeparation(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["tag-signing"] = []string{"sign:tag"}
	cfg.Access["tag-signing"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 200)
	mgr, err := NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	ctx := t.Context()
	const canaryTag = "v9.9.9-secret-tag-canary"
	const canaryMsg = "SENSITIVE_TAG_BODY_CANARY_DO_NOT_LOG"
	const targetOID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	tagPayload := []byte("object " + targetOID + "\n" +
		"type commit\n" +
		"tag " + canaryTag + "\n" +
		"tagger Example Owner <owner@example.com> 1700000000 +0000\n\n" +
		canaryMsg + "\n")
	commitPayload := []byte(concCommit)

	approve := func(perm string) *RequestAccessResult {
		t.Helper()
		reqHTTP, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "sign-"+strings.ReplaceAll(perm, ":", "-"))
		identity, err := mgr.Admit(reqHTTP)
		if err != nil {
			t.Fatal(err)
		}
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: perm}}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("RequestAccess(%s): got %+v, %v", perm, req, err)
		}
		approveRequest(t, mgr, req.RequestID)
		return req
	}

	// Identity with only sign:commit cannot call SignTag.
	commitOnly := approve("sign:commit")
	if res, err := mgr.SignTag(ctx, commitOnly.SessionID, tagPayload); res != nil || !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("SignTag with sign:commit only = (res=%v, err=%v), want ErrAccessDenied", res != nil, err)
	}
	// Identity with sign:commit cannot sign a tag via SignCommit.
	if res, err := mgr.SignCommit(ctx, commitOnly.SessionID, tagPayload); res != nil || !errors.Is(err, sshpolicy.ErrInvalidCommit) {
		t.Fatalf("SignCommit(tagPayload) = (res=%v, err=%v), want ErrInvalidCommit", res != nil, err)
	}

	// Identity with only sign:tag cannot call SignCommit.
	tagOnly := approve("sign:tag")
	if res, err := mgr.SignCommit(ctx, tagOnly.SessionID, commitPayload); res != nil || !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("SignCommit with sign:tag only = (res=%v, err=%v), want ErrAccessDenied", res != nil, err)
	}
	// SignTag rejects commit payload and wrong tagger.
	if res, err := mgr.SignTag(ctx, tagOnly.SessionID, commitPayload); res != nil || !errors.Is(err, sshpolicy.ErrInvalidTag) {
		t.Fatalf("SignTag(commitPayload) = (res=%v, err=%v), want ErrInvalidTag", res != nil, err)
	}
	wrongTagger := bytes.Replace(tagPayload, []byte("Example Owner"), []byte("Another Person"), 1)
	if res, err := mgr.SignTag(ctx, tagOnly.SessionID, wrongTagger); res != nil || !errors.Is(err, sshpolicy.ErrTagIdentityMismatch) {
		t.Fatalf("SignTag(wrongTagger) = (res=%v, err=%v), want ErrTagIdentityMismatch", res != nil, err)
	}

	// SignTag succeeds for a valid tag payload and verifies under SSHSIG "git".
	signed, err := mgr.SignTag(ctx, tagOnly.SessionID, tagPayload)
	if err != nil {
		t.Fatalf("SignTag(valid tag): %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(mgr.SigningPublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if err := sshpolicy.VerifySSHSIG(pub, "git", tagPayload, signed.Signature); err != nil {
		t.Fatalf("VerifySSHSIG(signed tag): %v", err)
	}

	// Close to flush queued audit events and verify rule 46 (no caller-supplied tag name/OID/message).
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(tagPayload)
	logs := logBuf.String()
	for _, want := range []string{
		`"msg":"tag_signed"`,
		`"object_type":"commit"`,
		`"payload_sha256":"` + hex.EncodeToString(sum[:]) + `"`,
		`"grant":"gr_`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s\n%s", want, logs)
		}
	}
	for _, forbidden := range []string{canaryTag, canaryMsg, targetOID, "BEGIN SSH SIGNATURE"} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("audit log leaked caller-supplied or sensitive value %q", forbidden)
		}
	}
}

func TestReloadRotatesTagSigningKey(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["tag-signing"] = []string{"sign:tag"}
	cfg.Access["tag-signing"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
	mgr, core := reloadTestCore(t, cfg)
	ctx := t.Context()
	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "sign-tag")
	approveTagSigning := func() *RequestAccessResult {
		t.Helper()
		identity, err := mgr.Admit(request)
		if err != nil {
			t.Fatal(err)
		}
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "sign:tag"}}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("RequestAccess(sign:tag): got %+v, %v", req, err)
		}
		approveRequest(t, mgr, req.RequestID)
		return req
	}
	first := approveTagSigning()
	payload := []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1.0.0\ntagger Example Owner <owner@example.com> 1700000000 +0000\n\nrelease\n")
	if _, err := mgr.SignTag(ctx, first.SessionID, payload); err != nil {
		t.Fatalf("SignTag before rotation: %v", err)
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
	if _, err := mgr.SignTag(ctx, first.SessionID, payload); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("SignTag after rotation: got %v, want revoked grant", err)
	}
	after := approveTagSigning()
	result, err := mgr.SignTag(ctx, after.SessionID, payload)
	if err != nil {
		t.Fatalf("SignTag with new key after reapproval: %v", err)
	}
	verifyRotatedCommitSignature(t, pub, payload, result.Signature)
}
