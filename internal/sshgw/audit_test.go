package sshgw

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

func TestExecAuditCommandMetadata(t *testing.T) {
	bc := &bastionConn{sessionID: "test-session", box: "test-box", account: "test-account"}
	for _, command := range []string{
		"/usr/bin/example --password 'secret value'",
		"PASSWORD='secret value' example",
		"$(echo secret) arg",
		"secret-password-8GkZ1",
		" \tsecret-password-8GkZ1 \n",
	} {
		var out bytes.Buffer
		log := auditlog.New(&out, 10)
		log.Info("ssh_bastion_channel", append(bc.channelAuditFields("test-grant", "exec", command), "exit_status", 17)...)
		got := out.String()
		if !strings.Contains(got, `"command_bytes":`+strconv.Itoa(len(command))) || strings.Contains(got, `"program"`) || strings.Contains(got, "secret") || strings.Contains(got, "/usr/bin") {
			t.Errorf("unexpected command metadata: %s", got)
		}
		for _, want := range []string{`"session":"test-session"`, `"box":"test-box"`, `"account":"test-account"`,
			`"grant":"test-grant"`, `"operation":"exec"`, `"exit_status":17`} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %s in %s", want, got)
			}
		}
	}
}

func TestSSHAuthRejectedInvalidUsernameOmitsRawUser(t *testing.T) {
	var out bytes.Buffer
	s := &Server{log: auditlog.New(&out, 10)}
	const bearerUser = "Bearer ghp_SecretSSHUserToken1234567890"
	if _, err := s.authenticateUser(bearerUser, nil); err == nil {
		t.Fatal("expected invalid username rejection")
	}
	got := out.String()
	if strings.Contains(got, bearerUser) || strings.Contains(got, "ghp_") {
		t.Fatalf("ssh_auth_rejected leaked raw rejected username:\n%s", got)
	}
	if !strings.Contains(got, `"msg":"ssh_auth_rejected"`) || !strings.Contains(got, `"reason":"invalid_username"`) {
		t.Fatalf("expected ssh_auth_rejected invalid_username, got:\n%s", got)
	}
}

func TestSSHRefusedTypesLogEnumOnly(t *testing.T) {
	var out bytes.Buffer
	s := &Server{log: auditlog.New(&out, 10)}
	bc := &bastionConn{srv: s, sessionID: "test-session", box: "test-box", account: "test-account"}
	const bearerType = "Bearer ghp_SecretSSHTypeToken1234567890"
	bc.logRefused("ssh_global_request_refused", bearerType)
	bc.logRefused("ssh_channel_refused", safeSSHRequestType(bearerType))
	got := out.String()
	if strings.Contains(got, bearerType) || strings.Contains(got, "ghp_") {
		t.Fatalf("ssh refused audit log leaked raw type:\n%s", got)
	}
	if strings.Count(got, `"type":"other"`) != 2 {
		t.Fatalf("expected type=other for unknown SSH types, got:\n%s", got)
	}
}

func TestSSHAuthDenialOmitsUnconfirmedBoxAndAccount(t *testing.T) {
	var out bytes.Buffer
	s := &Server{log: auditlog.New(&out, 10)}
	const box, account = "unconfirmed-box", "unconfirmed-account"
	if _, err := s.authenticateUser(box+"+"+account, nil); err == nil {
		t.Fatal("expected invalid certificate rejection")
	}
	got := out.String()
	if strings.Contains(got, box) || strings.Contains(got, account) ||
		!strings.Contains(got, `"reason":"invalid_certificate"`) {
		t.Fatalf("SSH denial audit = %s", got)
	}
}
