package sshgw

import (
	"bytes"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

func TestExecAuditCommandMetadata(t *testing.T) {
	bc := &bastionConn{sessionID: "test-session", box: "test-box", account: "test-account"}
	for _, tc := range []struct {
		command string
		want    string
	}{
		{"/usr/bin/example --password 'secret value'", `"program":"example","argument_bytes":25`},
		{"PASSWORD='secret value' example", `"command_bytes":31`},
		{"$(echo secret) arg", `"command_bytes":18`},
	} {
		var out bytes.Buffer
		log := auditlog.New(&out, 10)
		log.Info("ssh_bastion_channel", append(bc.channelAuditFields("test-grant", "exec", tc.command), "exit_status", 17)...)
		got := out.String()
		if !strings.Contains(got, tc.want) || strings.Contains(got, "secret") || strings.Contains(got, "/usr/bin") {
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
