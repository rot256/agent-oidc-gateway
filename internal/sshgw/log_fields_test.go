package sshgw

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

func TestInvalidSSHUsernameAndRequestTypeLoggedEscapedAndBounded(t *testing.T) {
	var buf bytes.Buffer
	log := auditlog.New(&buf, 10)
	s := &Server{log: log}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	rawUser := "bad\r\nuser\x1b[31m"
	if _, err := s.authenticateUser(rawUser, sshPub); err == nil {
		t.Fatal("expected invalid username rejection")
	}

	var entry struct {
		Msg  string `json:"msg"`
		User string `json:"user"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log: %v (%s)", err, buf.String())
	}
	if entry.Msg != "ssh_auth_rejected" {
		t.Fatalf("msg = %q, want ssh_auth_rejected", entry.Msg)
	}
	if entry.User != `bad\x0d\x0auser\x1b[31m` {
		t.Fatalf("user = %q, want escaped username", entry.User)
	}
	if strings.Contains(buf.String(), `"username_bytes"`) {
		t.Fatalf("unexpected username_bytes field: %s", buf.String())
	}

	// Custom SSH request type is logged as given (escaped & bounded), not "other".
	if got := safeSSHRequestType("custom-req@example.com"); got != "custom-req@example.com" {
		t.Fatalf("safeSSHRequestType(custom) = %q, want verbatim", got)
	}
	if got := safeSSHRequestType("bad\ntype"); got != `bad\x0atype` {
		t.Fatalf("safeSSHRequestType(ctrl) = %q", got)
	}
	if got := safeSSHRequestType(strings.Repeat("x", 300)); len(got) > maxLoggedSSHFieldLen || !strings.HasSuffix(got, `\...`) {
		t.Fatalf("safeSSHRequestType(long) = %q (len=%d)", got, len(got))
	}
}
