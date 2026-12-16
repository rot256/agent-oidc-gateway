package gwclient_test

import (
	"bufio"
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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestSSHBoxDestinations(t *testing.T) {
	boxes := []gwclient.BoxCapability{
		{Name: "ci", Host: "build.example:2222"},
		{Name: "staging", Host: "shared.example:22"},
		{Name: "prod", Host: "shared.example:2222"},
		{Name: "v6_node", Host: "[2001:db8::42]:22"},
		{Name: "collision", Host: "ci:22"},
	}
	env := func(key string) string { return map[string]string{gwclient.EnvSSHHost: "gateway.example"}[key] }
	for _, tc := range []struct {
		args string
		box  string
	}{
		{"ops@ci uptime", "ci"},
		{"ops@BUILD.EXAMPLE. uptime", "ci"},
		{"-l ops build.example uptime", "ci"},
		{"shared.example -p22 -l ops uptime", "staging"},
		{"ssh://ops@shared.example:2222 uptime", "prod"},
		{"ops@v6_node uptime", "v6_node"},
		{"ssh://ops@[2001:db8::42] uptime", "v6_node"},
		{"ops@shared.example uptime", "error"},
		{"-p 22 ops@ci uptime", "error"},
		{"-t ops@ci uptime", "error"},
		{"ops@ci", "error"},
		{"-J jump ops@elsewhere uptime", "native"},
	} {
		inv := gwclient.ClassifySSHArgs(strings.Fields(tc.args), env, func() ([]gwclient.BoxCapability, error) { return boxes, nil })
		switch tc.box {
		case "native":
			if inv.Action == gwclient.SSHActionNative {
				continue
			}
		case "error":
			if inv.Action == gwclient.SSHActionError && inv.Err != nil {
				continue
			}
		default:
			if inv.Action == gwclient.SSHActionGateway && inv.Box == tc.box && inv.User == "ops" &&
				inv.Host == "gateway.example" && inv.Port == 0 && inv.Command == "uptime" {
				continue
			}
		}
		t.Errorf("ssh %s: got %+v, want %s", tc.args, inv, tc.box)
	}
	offline := func() ([]gwclient.BoxCapability, error) { return nil, errors.New("unavailable") }
	if got := gwclient.ClassifySSHArgs([]string{"ops@ci", "uptime"}, env, offline); got.Action != gwclient.SSHActionError {
		t.Errorf("unavailable catalog: %+v", got)
	}
}

func TestClassifySSHArgs(t *testing.T) {
	baseEnv := map[string]string{
		gwclient.EnvOrigin: "https://gw.example.com:8443",
	}
	getenv := func(m map[string]string) gwclient.GetenvFunc {
		return func(k string) string { return m[k] }
	}

	t.Run("offline queries and foreign forms go to native", func(t *testing.T) {
		cases := []struct {
			name string
			env  map[string]string
			args []string
		}{
			{name: "no args", env: baseEnv, args: nil},
			{name: "-V", env: baseEnv, args: []string{"-V"}},
			{name: "-V with bad BX_SSH_HOST", env: map[string]string{gwclient.EnvSSHHost: "https://bad:22"}, args: []string{"-V"}},
			{name: "-Q detached", env: baseEnv, args: []string{"-Q", "kex"}},
			{name: "-Q attached", env: baseEnv, args: []string{"-Qkex"}},
			{name: "-G foreign", env: baseEnv, args: []string{"-G", "other.example.com"}},
			{name: "-G Baxter dest", env: baseEnv, args: []string{"-G", "prod+ops@gw.example.com"}},
			{name: "-p then -G Baxter dest", env: baseEnv, args: []string{"-p", "2222", "-G", "prod+ops@gw.example.com"}},
			{name: "post-host -V", env: baseEnv, args: []string{"prod+ops@gw.example.com", "-V"}},
			{name: "post-host -G", env: baseEnv, args: []string{"prod+ops@gw.example.com", "-G"}},
			{name: "-Z Baxter dest", env: baseEnv, args: []string{"-Z", "prod+ops@gw.example.com"}},
			{name: "post-host -Z", env: baseEnv, args: []string{"prod+ops@gw.example.com", "-Z"}},
			{name: "clustered post-host -TZ", env: baseEnv, args: []string{"prod+ops@gw.example.com", "-TZ", "uname"}},
			{name: "foreign host", env: baseEnv, args: []string{"prod+ops@other.example.com", "uname"}},
			{name: "foreign host with config", env: baseEnv, args: []string{"-F", "/tmp/ssh_cfg", "myalias", "uname"}},
			{name: "bare box alias", env: baseEnv, args: []string{"prod", "uname"}},
			{name: "non-gateway user on gw host", env: baseEnv, args: []string{"root@gw.example.com", "uname"}},
			{name: "foreign user with bad BX_SSH_HOST", env: map[string]string{gwclient.EnvSSHHost: "https://bad:22"}, args: []string{"root@other.example.com", "uname"}},
			{name: "bare alias with bad BX_SSH_HOST", env: map[string]string{gwclient.EnvSSHHost: "https://bad:22"}, args: []string{"myalias", "uname"}},
			{name: "bare gw host no user", env: baseEnv, args: []string{"gw.example.com", "uname"}},
			{name: "-l foreign user on Baxter host", env: baseEnv, args: []string{"-l", "root", "gw.example.com", "uname"}},
			{name: "-l foreign user beats destination user", env: baseEnv, args: []string{"-l", "root", "prod+ops@gw.example.com", "uname"}},
			{name: "-l Baxter user on another host", env: baseEnv, args: []string{"-l", "prod+ops", "other.example.com", "uname"}},
			{name: "first -l foreign user wins", env: baseEnv, args: []string{"-l", "root", "-l", "prod+ops", "gw.example.com", "uname"}},
			{name: "foreign user with post-host -l Baxter user", env: baseEnv, args: []string{"root@gw.example.com", "-l", "prod+ops", "uname"}},
			{name: "indirect -o User= on bare gw host", env: baseEnv, args: []string{"-o", "User=prod+ops", "gw.example.com", "uname"}},
			{name: "indirect -o Hostname= on alias", env: baseEnv, args: []string{"-o", "Hostname=gw.example.com", "prod+ops@myalias", "uname"}},
			{name: "literal plus in ssh URI decodes to space (OpenSSH semantics)", env: baseEnv, args: []string{"ssh://prod+ops@gw.example.com:2222", "uname"}},
			{name: "unknown pre-host flag", env: baseEnv, args: []string{"-z", "prod+ops@gw.example.com", "uname"}},
			{name: "--help", env: baseEnv, args: []string{"--help"}},
			{name: "missing pre-host opt arg", env: baseEnv, args: []string{"-p"}},
			{name: "no origin or ssh host env", env: map[string]string{}, args: []string{"prod+ops@gw.example.com", "uname"}},
			{name: "distinct BX_SSH_HOST ignores BX_ORIGIN host", env: map[string]string{
				gwclient.EnvOrigin:  "https://gw.example.com",
				gwclient.EnvSSHHost: "ssh.gw.example.com",
			}, args: []string{"prod+ops@gw.example.com", "uname"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := gwclient.ClassifySSHArgs(tc.args, getenv(tc.env), nil)
				if got.Action != gwclient.SSHActionNative {
					t.Fatalf("ClassifySSHArgs(%q) = %+v, want SSHActionNative", tc.args, got)
				}
			})
		}
	})

	t.Run("valid Baxter invocations", func(t *testing.T) {
		ipv6Env := map[string]string{
			gwclient.EnvOrigin:  "https://127.0.0.1:8443",
			gwclient.EnvSSHHost: "::1",
		}
		distinctEnv := map[string]string{
			gwclient.EnvOrigin:  "https://gw.example.com:8443",
			gwclient.EnvSSHHost: "SSH.GW.Example.COM.",
		}
		cases := []struct {
			name     string
			env      map[string]string
			args     []string
			wantUser string
			wantHost string
			wantPort int
			wantNet  string
			wantGit  bool
			wantCmd  string
		}{
			{
				name:     "basic box exec",
				env:      baseEnv,
				args:     []string{"prod+ops@gw.example.com", "echo", "hello", "world"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "echo hello world",
			},
			{
				name:     "-l Baxter user on Baxter host",
				env:      baseEnv,
				args:     []string{"-l", "prod+ops", "gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
			{
				name:     "rsync remote shell call",
				env:      baseEnv,
				args:     []string{"-p", "8443", "-l", "prod+ops", "gw.example.com", "rsync", "--server", "-logDtpre.iLsfxCIvu", ".", `dst\ dir/`},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 8443,
				wantNet:  "tcp",
				wantCmd:  `rsync --server -logDtpre.iLsfxCIvu . dst\ dir/`,
			},
			{
				name:     "rsync remote shell call to an IPv6 host",
				env:      ipv6Env,
				args:     []string{"-l", "prod+ops", "::1", "rsync", "--server", "--sender", "-logDtpre.iLsfxCIvu", ".", "x"},
				wantUser: "prod+ops",
				wantHost: "::1",
				wantNet:  "tcp",
				wantCmd:  "rsync --server --sender -logDtpre.iLsfxCIvu . x",
			},
			{
				name:     "attached -l",
				env:      baseEnv,
				args:     []string{"-lprod+ops", "gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
			{
				name:     "first -l Baxter user wins",
				env:      baseEnv,
				args:     []string{"-l", "prod+ops", "-l", "root", "root@gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
			{
				name:     "destination user beats a later -l",
				env:      baseEnv,
				args:     []string{"prod+ops@gw.example.com", "-l", "root", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
			{
				name:     "-l after a destination without user",
				env:      baseEnv,
				args:     []string{"gw.example.com", "-l", "prod+ops", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
			{
				name:     "-l is not URI-decoded and beats the URI user",
				env:      baseEnv,
				args:     []string{"-l", "prod+ops", "ssh://root@gw.example.com:2222", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
			{
				name:     "-l git with SendEnv",
				env:      baseEnv,
				args:     []string{"-o", "SendEnv=GIT_PROTOCOL", "-l", "git", "gw.example.com", "git-upload-pack", "/o/r.git"},
				wantUser: "git",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantGit:  true,
				wantCmd:  "git-upload-pack /o/r.git",
			},
			{
				name:     "case-insensitive DNS and trailing dot",
				env:      baseEnv,
				args:     []string{"prod+ops@GW.Example.COM.", "id"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "id",
			},
			{
				name:     "distinct BX_SSH_HOST",
				env:      distinctEnv,
				args:     []string{"prod+ops@ssh.gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "ssh.gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
			{
				name:     "spaces and quotes preserved without invented quoting",
				env:      baseEnv,
				args:     []string{"prod+ops@gw.example.com", "printf", "a  b", "c'd", `e"f`},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  `printf a  b c'd e"f`,
			},
			{
				name:     "clustered flags and attached port",
				env:      baseEnv,
				args:     []string{"-4Tp2222", "prod+ops@gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "tcp4",
				wantCmd:  "uname",
			},
			{
				name:     "post-host flags and last address family wins",
				env:      baseEnv,
				args:     []string{"-4", "prod+ops@gw.example.com", "-6", "-T", "-p", "2222", "uname", "-a"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "tcp6",
				wantCmd:  "uname -a",
			},
			{
				name:     "ssh URI with percent-encoded plus",
				env:      baseEnv,
				args:     []string{"ssh://prod%2Bops@gw.example.com:2222", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "tcp",
				wantCmd:  "echo ok",
			},
			{
				name:     "leading-zero port and ignored overridden later -p",
				env:      baseEnv,
				args:     []string{"-p", "0022", "-p", "0", "prod+ops@gw.example.com", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 22,
				wantNet:  "tcp",
				wantCmd:  "echo ok",
			},
			{
				name:     "ssh URI trailing slash without port",
				env:      baseEnv,
				args:     []string{"ssh://sign@gw.example.com/", "sign"},
				wantUser: "sign",
				wantHost: "gw.example.com",
				wantPort: 0,
				wantNet:  "tcp",
				wantCmd:  "sign",
			},
			{
				name:     "pre-host -p beats URI port",
				env:      baseEnv,
				args:     []string{"-p", "2222", "ssh://prod%2Bops@gw.example.com:3333", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "tcp",
				wantCmd:  "echo ok",
			},
			{
				name:     "URI port beats post-host -p including bad later -p",
				env:      baseEnv,
				args:     []string{"ssh://prod%2Bops@gw.example.com:3333", "-p", "0", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 3333,
				wantNet:  "tcp",
				wantCmd:  "echo ok",
			},
			{
				name:     "double-dash before host keeps post-host -p in command",
				env:      baseEnv,
				args:     []string{"--", "prod+ops@gw.example.com", "-p", "9999"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 0,
				wantNet:  "tcp",
				wantCmd:  "-p 9999",
			},
			{
				name:     "double-dash after host keeps command flags literal",
				env:      baseEnv,
				args:     []string{"-p", "2222", "prod+ops@gw.example.com", "--", "--help", "--wait"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "tcp",
				wantCmd:  "--help --wait",
			},
			{
				name:     "literal gw verb names as remote command",
				env:      baseEnv,
				args:     []string{"prod+ops@gw.example.com", "doctor", "sign", "release", "--reason"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantCmd:  "doctor sign release --reason",
			},
			{
				name:     "git user with -o SendEnv=GIT_PROTOCOL",
				env:      baseEnv,
				args:     []string{"-o", "SendEnv=GIT_PROTOCOL", "git@gw.example.com", "git-upload-pack", "/o/r.git"},
				wantUser: "git",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantGit:  true,
				wantCmd:  "git-upload-pack /o/r.git",
			},
			{
				name:     "git user with attached space-separated -o",
				env:      baseEnv,
				args:     []string{"-osendenv GIT_PROTOCOL", "git@gw.example.com", "git-upload-pack", "/o/r.git"},
				wantUser: "git",
				wantHost: "gw.example.com",
				wantNet:  "tcp",
				wantGit:  true,
				wantCmd:  "git-upload-pack /o/r.git",
			},
			{
				name:     "bare IPv6 destination",
				env:      ipv6Env,
				args:     []string{"-6", "-p", "2222", "prod+ops@::1", "uname"},
				wantUser: "prod+ops",
				wantHost: "::1",
				wantPort: 2222,
				wantNet:  "tcp6",
				wantCmd:  "uname",
			},
			{
				name:     "ssh URI bracketed IPv6",
				env:      ipv6Env,
				args:     []string{"ssh://prod%2Bops@[0:0::1]:2222", "uname"},
				wantUser: "prod+ops",
				wantHost: "::1",
				wantPort: 2222,
				wantNet:  "tcp",
				wantCmd:  "uname",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := gwclient.ClassifySSHArgs(tc.args, getenv(tc.env), nil)
				if got.Action != gwclient.SSHActionGateway {
					t.Fatalf("ClassifySSHArgs(%q) = %+v, want SSHActionGateway", tc.args, got)
				}
				if got.User != tc.wantUser || got.Host != tc.wantHost || got.Port != tc.wantPort ||
					got.Network != tc.wantNet || got.SendGitProtocol != tc.wantGit || got.Command != tc.wantCmd {
					t.Fatalf("ClassifySSHArgs(%q) = %+v, want user=%q host=%q port=%d net=%q git=%v cmd=%q",
						tc.args, got, tc.wantUser, tc.wantHost, tc.wantPort, tc.wantNet, tc.wantGit, tc.wantCmd)
				}
			})
		}
	})

	t.Run("invalid Baxter invocations return SSHActionError", func(t *testing.T) {
		cases := []struct {
			name string
			env  map[string]string
			args []string
		}{
			{name: "no command (login shell)", env: baseEnv, args: []string{"prod+ops@gw.example.com"}},
			{name: "empty command arg", env: baseEnv, args: []string{"prod+ops@gw.example.com", ""}},
			{name: "whitespace-only command args", env: baseEnv, args: []string{"prod+ops@gw.example.com", "", ""}},
			{name: "spaces-only command arg", env: baseEnv, args: []string{"prod+ops@gw.example.com", "   "}},
			{name: "-t PTY", env: baseEnv, args: []string{"-t", "prod+ops@gw.example.com", "uname"}},
			{name: "-N no command", env: baseEnv, args: []string{"-N", "prod+ops@gw.example.com"}},
			{name: "-f background", env: baseEnv, args: []string{"-f", "prod+ops@gw.example.com", "uname"}},
			{name: "-s subsystem", env: baseEnv, args: []string{"-s", "prod+ops@gw.example.com", "sftp"}},
			{name: "-A agent forward", env: baseEnv, args: []string{"-A", "prod+ops@gw.example.com", "uname"}},
			{name: "-F config", env: baseEnv, args: []string{"-F", "/dev/null", "prod+ops@gw.example.com", "uname"}},
			{name: "-i identity", env: baseEnv, args: []string{"-i", "/tmp/id", "prod+ops@gw.example.com", "uname"}},
			{name: "-J jump", env: baseEnv, args: []string{"-J", "baxter", "prod+ops@gw.example.com", "uname"}},
			{name: "-L local forward", env: baseEnv, args: []string{"-L", "8080:127.0.0.1:80", "prod+ops@gw.example.com", "uname"}},
			{name: "-R remote forward", env: baseEnv, args: []string{"-R", "8080:127.0.0.1:80", "prod+ops@gw.example.com", "uname"}},
			{name: "-D dynamic forward", env: baseEnv, args: []string{"-D", "1080", "prod+ops@gw.example.com", "uname"}},
			{name: "-W stdio forward", env: baseEnv, args: []string{"-W", "host:22", "prod+ops@gw.example.com"}},
			{name: "-o User= override on literal gw dest", env: baseEnv, args: []string{"-o", "User=root", "prod+ops@gw.example.com", "uname"}},
			{name: "-o Hostname= override on literal gw dest", env: baseEnv, args: []string{"-o", "Hostname=other.internal", "prod+ops@gw.example.com", "uname"}},
			{name: "-o ProxyJump on literal gw dest", env: baseEnv, args: []string{"-o", "ProxyJump=baxter", "prod+ops@gw.example.com", "uname"}},
			{name: "-o ProxyCommand on literal gw dest", env: baseEnv, args: []string{"-o", "ProxyCommand=nc %h %p", "prod+ops@gw.example.com", "uname"}},
			{name: "-o ForwardAgent", env: baseEnv, args: []string{"-o", "ForwardAgent=yes", "prod+ops@gw.example.com", "uname"}},
			{name: "-o SendEnv on box user", env: baseEnv, args: []string{"-o", "SendEnv=GIT_PROTOCOL", "prod+ops@gw.example.com", "uname"}},
			{name: "-o SendEnv other var on git", env: baseEnv, args: []string{"-o", "SendEnv=LANG", "git@gw.example.com", "git-upload-pack", "/o/r"}},
			{name: "URI connection params rejected", env: baseEnv, args: []string{"ssh://prod%2Bops;foo=bar@gw.example.com:2222", "uname"}},
			{name: "bad port zero", env: baseEnv, args: []string{"-p", "0", "prod+ops@gw.example.com", "uname"}},
			{name: "bad port overflow", env: baseEnv, args: []string{"-p", "70000", "prod+ops@gw.example.com", "uname"}},
			{name: "service name port rejected", env: baseEnv, args: []string{"-p", "ssh", "prod+ops@gw.example.com", "uname"}},
			{name: "bad port non-numeric", env: baseEnv, args: []string{"-p", "abc", "prod+ops@gw.example.com", "uname"}},
			{name: "bad URI port", env: baseEnv, args: []string{"ssh://prod%2Bops@gw.example.com:0", "uname"}},
			{name: "unknown post-host flag", env: baseEnv, args: []string{"prod+ops@gw.example.com", "-z", "uname"}},
			{name: "post-host --help", env: baseEnv, args: []string{"prod+ops@gw.example.com", "--help"}},
			{name: "invalid BX_SSH_HOST on gw user", env: map[string]string{gwclient.EnvSSHHost: "https://gw.example.com:22"}, args: []string{"prod+ops@gw.example.com", "uname"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := gwclient.ClassifySSHArgs(tc.args, getenv(tc.env), nil)
				if got.Action != gwclient.SSHActionError || got.Err == nil {
					t.Fatalf("ClassifySSHArgs(%q) = %+v, want SSHActionError", tc.args, got)
				}
			})
		}
	})
}

func makeEd25519KeyPair(t *testing.T) (ssh.Signer, string, string) {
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

func TestLoadKnownHostsCallback(t *testing.T) {
	dir := t.TempDir()
	k1, _, pub1 := makeEd25519KeyPair(t)
	k2, _, pub2 := makeEd25519KeyPair(t)
	kOther, _, _ := makeEd25519KeyPair(t)

	proxyRemote := &net.TCPAddr{IP: net.ParseIP("10.99.99.99"), Port: 3128}

	t.Run("non-22 port and rotated keys ignore proxy remote addr", func(t *testing.T) {
		kh := filepath.Join(dir, "kh-rot")
		content := fmt.Sprintf("[gw.example.com]:2222 %s\n[gw.example.com]:2222 %s\n", pub1, pub2)
		if err := os.WriteFile(kh, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cb, algos, err := gwclient.LoadKnownHostsCallback(kh, "GW.Example.COM.", 2222)
		if err != nil {
			t.Fatalf("LoadKnownHostsCallback: %v", err)
		}
		if len(algos) != 1 || algos[0] != ssh.KeyAlgoED25519 {
			t.Fatalf("algos = %v, want [ssh-ed25519]", algos)
		}
		if err := cb("10.99.99.99:3128", proxyRemote, k1.PublicKey()); err != nil {
			t.Fatalf("key 1 rejected: %v", err)
		}
		if err := cb("10.99.99.99:3128", proxyRemote, k2.PublicKey()); err != nil {
			t.Fatalf("key 2 rejected: %v", err)
		}
		if err := cb("10.99.99.99:3128", proxyRemote, kOther.PublicKey()); err == nil {
			t.Fatal("unpinned key was accepted")
		}
	})

	t.Run("port 22, IPv6, hashed, case-insensitive DNS, negation, @cert-authority, and revoked", func(t *testing.T) {
		kRev, _, pubRev := makeEd25519KeyPair(t)
		kCA, _, pubCA := makeEd25519KeyPair(t)
		kh := filepath.Join(dir, "kh-mix")
		hashed := knownhosts.HashHostname("[::1]:2222")
		content := fmt.Sprintf("GW.Example.COM. %s\n%s %s\n[0:0::1]:2223 %s\n*.neg.example,!skip.neg.example %s\n@revoked [gw.example.com]:2222 %s\n@cert-authority [other.example.com]:2222 %s\n",
			pub1, hashed, pub2, pub1, pub1, pubRev, pubCA)
		if err := os.WriteFile(kh, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cb22, _, err := gwclient.LoadKnownHostsCallback(kh, "gw.example.com", 22)
		if err != nil {
			t.Fatalf("port 22 case-insensitive: %v", err)
		}
		if err := cb22("gw.example.com:22", proxyRemote, k1.PublicKey()); err != nil {
			t.Fatalf("port 22 key rejected: %v", err)
		}

		cbV6, _, err := gwclient.LoadKnownHostsCallback(kh, "::1", 2222)
		if err != nil {
			t.Fatalf("IPv6 hashed: %v", err)
		}
		if err := cbV6("[::1]:2222", proxyRemote, k2.PublicKey()); err != nil {
			t.Fatalf("hashed IPv6 key rejected: %v", err)
		}

		cbV6Canon, _, err := gwclient.LoadKnownHostsCallback(kh, "::1", 2223)
		if err != nil {
			t.Fatalf("IPv6 canonical: %v", err)
		}
		if err := cbV6Canon("[::1]:2223", proxyRemote, k1.PublicKey()); err != nil {
			t.Fatalf("canonical IPv6 key rejected: %v", err)
		}

		// Negation excludes skip.neg.example while keeping ok.neg.example on port 22.
		if _, _, err := gwclient.LoadKnownHostsCallback(kh, "ok.neg.example", 22); err != nil {
			t.Fatalf("ok.neg.example rejected: %v", err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(kh, "skip.neg.example", 22); err == nil {
			t.Fatal("negated host was accepted")
		}

		// Non-default port wildcard negation follows OpenSSH match_hostname
		// against the full "[host]:port" lookup name.
		khNegPort := filepath.Join(dir, "kh-neg-port")
		hashedStaging := knownhosts.HashHostname("[staging.example.test]:2222")
		negPortContent := fmt.Sprintf(
			"[*.example.test]:2222,!*staging* %s\n"+
				"[*.exact.test]:2222,![staging.exact.test]:2222 %s\n"+
				"[*.unbrack.test]:2222,!staging.unbrack.test %s\n"+
				"*,!*blocked.star.test* %s\n"+
				"[port22.example.test]:22 %s\n"+
				"%s,!*other* %s\n",
			pub1, pub1, pub1, pub2, pub1, hashedStaging, pub1,
		)
		if err := os.WriteFile(khNegPort, []byte(negPortContent), 0o600); err != nil {
			t.Fatal(err)
		}
		// Fleet pin on 2222 with unbracketed wildcard negation excludes staging.
		if cb, _, err := gwclient.LoadKnownHostsCallback(khNegPort, "prod.example.test", 2222); err != nil {
			t.Fatalf("prod.example.test:2222 rejected: %v", err)
		} else if err := cb("", proxyRemote, k1.PublicKey()); err != nil {
			t.Fatalf("prod.example.test:2222 key rejected: %v", err)
		}
		// staging.example.test:2222 must NOT inherit k1 from the excluded fleet line
		// (only k2 from the separate "*,!*blocked.star.test*" line matches).
		if cb, _, err := gwclient.LoadKnownHostsCallback(khNegPort, "staging.example.test", 2222); err != nil {
			t.Fatalf("staging.example.test:2222 load: %v", err)
		} else if err := cb("", proxyRemote, k1.PublicKey()); err == nil {
			t.Fatal("excluded staging.example.test:2222 accepted fleet key k1")
		}
		// Standalone fleet-only file fails LoadKnownHostsCallback completely for excluded host.
		khFleetOnly := filepath.Join(dir, "kh-fleet-only")
		if err := os.WriteFile(khFleetOnly, []byte(fmt.Sprintf("[*.example.test]:2222,!*staging* %s\n", pub1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(khFleetOnly, "staging.example.test", 2222); err == nil {
			t.Fatal("excluded staging.example.test:2222 was accepted")
		}
		// Negated exact [host]:port excludes staging.exact.test:2222, keeps prod.exact.test:2222.
		khExactOnly := filepath.Join(dir, "kh-exact-only")
		if err := os.WriteFile(khExactOnly, []byte(fmt.Sprintf("[*.exact.test]:2222,![staging.exact.test]:2222 %s\n", pub1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(khExactOnly, "prod.exact.test", 2222); err != nil {
			t.Fatalf("prod.exact.test:2222 rejected: %v", err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(khExactOnly, "staging.exact.test", 2222); err == nil {
			t.Fatal("negated exact staging.exact.test:2222 was accepted")
		}
		// Unbracketed exact "!staging.unbrack.test" does not match "[staging.unbrack.test]:2222".
		if cb, _, err := gwclient.LoadKnownHostsCallback(khNegPort, "staging.unbrack.test", 2222); err != nil {
			t.Fatalf("staging.unbrack.test:2222 rejected: %v", err)
		} else if err := cb("", proxyRemote, k1.PublicKey()); err != nil {
			t.Fatalf("staging.unbrack.test:2222 key rejected: %v", err)
		}
		// Unbracketed "*,!*blocked.star.test*" excludes blocked.star.test on port 2222.
		khStarOnly := filepath.Join(dir, "kh-star-only")
		if err := os.WriteFile(khStarOnly, []byte(fmt.Sprintf("*,!*blocked.star.test* %s\n", pub2)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(khStarOnly, "blocked.star.test", 2222); err == nil {
			t.Fatal("blocked.star.test:2222 was accepted despite *,!*blocked.star.test*")
		}
		// Bracketed "[port22.example.test]:22" does not match port 22 lookup "port22.example.test".
		khPort22Brack := filepath.Join(dir, "kh-port22-brack")
		if err := os.WriteFile(khPort22Brack, []byte(fmt.Sprintf("[port22.example.test]:22 %s\n", pub1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(khPort22Brack, "port22.example.test", 22); err == nil {
			t.Fatal("[port22.example.test]:22 matched unbracketed port 22 lookup")
		}
		// Hashed host combined with comma negation does not match (OpenSSH single-token rule).
		khHashedComma := filepath.Join(dir, "kh-hashed-comma")
		if err := os.WriteFile(khHashedComma, []byte(fmt.Sprintf("%s,!*other* %s\n", hashedStaging, pub1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(khHashedComma, "staging.example.test", 2222); err == nil {
			t.Fatal("hashed entry with comma list matched")
		}
		// Separate hashed line + negated fleet line accepts only the hashed line's key.
		khHashedPlusNeg := filepath.Join(dir, "kh-hashed-plus-neg")
		if err := os.WriteFile(khHashedPlusNeg, []byte(fmt.Sprintf("%s %s\n[*.example.test]:2222,!*staging* %s\n", hashedStaging, pub2, pub1)), 0o600); err != nil {
			t.Fatal(err)
		}
		cbHN, _, err := gwclient.LoadKnownHostsCallback(khHashedPlusNeg, "staging.example.test", 2222)
		if err != nil {
			t.Fatalf("hashed + negated fleet load: %v", err)
		}
		if err := cbHN("", proxyRemote, k2.PublicKey()); err != nil {
			t.Fatalf("hashed key rejected: %v", err)
		}
		if err := cbHN("", proxyRemote, k1.PublicKey()); err == nil {
			t.Fatal("negated fleet key was accepted alongside hashed line")
		}

		// @revoked-only entry for target does not count as a trust pin.
		if _, _, err := gwclient.LoadKnownHostsCallback(kh, "gw.example.com", 2222); err == nil {
			t.Fatal("revoked-only target should fail LoadKnownHostsCallback")
		}

		// @cert-authority targeting Baxter host is explicitly rejected.
		if _, _, err := gwclient.LoadKnownHostsCallback(kh, "other.example.com", 2222); err == nil || !strings.Contains(err.Error(), "@cert-authority") {
			t.Fatalf("@cert-authority for Baxter target: err=%v, want rejection", err)
		}

		// A revoked key alongside a matching line is still rejected.
		khRevSame := filepath.Join(dir, "kh-rev-same")
		if err := os.WriteFile(khRevSame, []byte(fmt.Sprintf("[gw.example.com]:2222 %s\n@revoked [gw.example.com]:2222 %s\n", pubRev, pubRev)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(khRevSame, "gw.example.com", 2222); err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("revoked key for target: err=%v", err)
		}

		// Pathological multi-'*' wildcard lines evaluate in bounded time without backtracking blowup.
		khPathological := filepath.Join(dir, "kh-pathological")
		pathologicalHost := strings.Repeat("a", 60) + "." + strings.Repeat("a", 60) + ".example.test"
		pathologicalMiss := strings.Repeat("*a", 48) + "z"
		pathologicalLine := fmt.Sprintf("%s %s\n[%s]:2222,!,%s %s\n",
			pathologicalMiss, pub2, pathologicalHost, "!"+pathologicalMiss, pub1)
		if err := os.WriteFile(khPathological, []byte(pathologicalLine), 0o600); err != nil {
			t.Fatal(err)
		}
		cbPathological, _, err := gwclient.LoadKnownHostsCallback(khPathological, pathologicalHost, 2222)
		if err != nil {
			t.Fatalf("pathological known_hosts load: %v", err)
		}
		if err := cbPathological("", proxyRemote, k1.PublicKey()); err != nil {
			t.Fatalf("pathological pinned key rejected: %v", err)
		}
		if err := cbPathological("", proxyRemote, k2.PublicKey()); err == nil {
			t.Fatal("non-matching pathological wildcard key was accepted")
		}
		_ = kRev
		_ = kCA
	})

	t.Run("rejects empty, malformed, relative, and non-regular", func(t *testing.T) {
		empty := filepath.Join(dir, "empty")
		if err := os.WriteFile(empty, []byte("# comment only\n\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(empty, "127.0.0.1", 2222); err == nil {
			t.Fatal("empty known_hosts accepted")
		}

		bad := filepath.Join(dir, "bad")
		if err := os.WriteFile(bad, []byte("not-a-valid-line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(bad, "127.0.0.1", 2222); err == nil {
			t.Fatal("malformed known_hosts accepted")
		}

		if _, _, err := gwclient.LoadKnownHostsCallback("relative/known_hosts", "127.0.0.1", 2222); err == nil {
			t.Fatal("relative known_hosts accepted")
		}
		if _, _, err := gwclient.LoadKnownHostsCallback(dir, "127.0.0.1", 2222); err == nil {
			t.Fatal("directory known_hosts accepted")
		}
	})
}

func TestResolveSSHEndpoint(t *testing.T) {
	t.Setenv(gwclient.EnvKnownHostsFile, "/ambient/known_hosts")
	// An empty environment: the caller's BX_KNOWN_HOSTS_FILE must not
	// stand in for the known_hosts path the cases leave unset.
	noEnv := func(string) string { return "" }
	caps := gwclient.CapabilitiesResponse{
		Agent: &gwclient.AgentCapability{
			SSHHost:        "ssh.gw.example.com",
			SSHPort:        2222,
			KnownHostsPath: "/etc/gw/known_hosts",
		},
	}

	ep, err := gwclient.ResolveSSHEndpoint(caps, "SSH.GW.Example.COM", 0, func(string) string { return "" })
	if err != nil {
		t.Fatalf("ResolveSSHEndpoint default: %v", err)
	}
	if ep.Host != "ssh.gw.example.com" || ep.Port != 2222 || ep.KnownHostsPath != "/etc/gw/known_hosts" {
		t.Fatalf("ep = %+v", ep)
	}

	ep, err = gwclient.ResolveSSHEndpoint(caps, "ssh.gw.example.com", 2222, func(k string) string {
		if k == gwclient.EnvKnownHostsFile {
			return "/override/known_hosts"
		}
		return ""
	})
	if err != nil || ep.KnownHostsPath != "/override/known_hosts" {
		t.Fatalf("override ep = %+v, err=%v", ep, err)
	}

	if _, err := gwclient.ResolveSSHEndpoint(caps, "wrong.example.com", 0, noEnv); err == nil {
		t.Fatal("host mismatch accepted")
	}
	if _, err := gwclient.ResolveSSHEndpoint(caps, "ssh.gw.example.com", 9999, noEnv); err == nil {
		t.Fatal("port mismatch accepted")
	}
	noKH := gwclient.CapabilitiesResponse{Agent: &gwclient.AgentCapability{SSHHost: "ssh.gw.example.com", SSHPort: 2222}}
	if _, err := gwclient.ResolveSSHEndpoint(noKH, "ssh.gw.example.com", 0, noEnv); err == nil {
		t.Fatal("missing known_hosts accepted")
	}
	if _, err := gwclient.ResolveSSHEndpoint(gwclient.CapabilitiesResponse{}, "", 0, noEnv); err == nil {
		t.Fatal("missing agent SSH config accepted")
	}
}

// testHarness wraps an enrolled workspace talking to a customizable HTTPS
// Baxter (real enroll.Service + custom /capabilities and /gw/v1/ssh/cert) and
// a programmable SSH server.
type sshTestHarness struct {
	t        *testing.T
	dir      string
	workDir  string
	origin   string
	pinFile  string
	now      time.Time
	caSigner ssh.Signer
	hostKey  ssh.Signer
	hostPub  string

	sshHost string
	sshPort int
	khFile  string

	capsHits atomic.Int64
	mintHits atomic.Int64
}

func startMiniGatewayForSSH(t *testing.T, now time.Time, sshHost string, sshPort int, hostKey ssh.Signer, hostPub string, caSigner ssh.Signer) *sshTestHarness {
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
	clientCA, err := agentpki.GenerateCA("ssh-test CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	khFile := filepath.Join(dir, "known_hosts")
	khEntry := knownhosts.Line([]string{net.JoinHostPort(sshHost, strconv.Itoa(sshPort))}, hostKey.PublicKey()) + "\n"
	if err := os.WriteFile(khFile, []byte(khEntry), 0o600); err != nil {
		t.Fatal(err)
	}

	token := "gwc_ssh_test_bootstrap_token_0123456789abcdef_A"
	svc := enroll.NewService(enroll.WithClock(func() time.Time { return now }))
	ln, err := tlsutil.WrapAgent(tcptest.Listen(t), tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}, tlsutil.AgentTLSOptions{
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
		},
	}); err != nil {
		t.Fatal(err)
	}

	h := &sshTestHarness{
		t:        t,
		dir:      dir,
		origin:   origin,
		pinFile:  pinFile,
		now:      now,
		caSigner: caSigner,
		hostKey:  hostKey,
		hostPub:  hostPub,
		sshHost:  sshHost,
		sshPort:  sshPort,
		khFile:   khFile,
	}

	mux := http.NewServeMux()
	mux.HandleFunc(enroll.RouteEnroll, svc.ServeEnroll)
	mux.HandleFunc(enroll.RouteEnrollCheck, svc.ServeEnrollCheck)
	mux.HandleFunc(enroll.RouteRenew, svc.ServeRenew)
	mux.HandleFunc(gwclient.RouteCapabilities, func(w http.ResponseWriter, r *http.Request) {
		h.capsHits.Add(1)
		p, apiErr := svc.AuthenticateRequest(r)
		if apiErr != nil {
			w.WriteHeader(apiErr.Status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(gwclient.CapabilitiesResponse{
			PrincipalID:         p.ID(),
			Name:                p.Name(),
			Client:              p.Client(),
			EnrolledAt:          p.EnrolledAt(),
			NotBefore:           p.NotBefore(),
			NotAfter:            p.NotAfter(),
			EnrollmentExpiresAt: p.EnrolledAt().Add(30 * 24 * time.Hour),
			Agent: &gwclient.AgentCapability{
				HTTPSOrigin:    origin,
				SSHHost:        h.sshHost,
				SSHPort:        h.sshPort,
				KnownHostsPath: h.khFile,
			},
		})
	})
	mux.HandleFunc(gwclient.RouteSSHCert, func(w http.ResponseWriter, r *http.Request) {
		h.mintHits.Add(1)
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
		pub, err := sshpolicy.CheckIssueCertificate(caSigner, req.PublicKey)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		res, _, err := sshpolicy.IssueCertificate(caSigner, pub, p.ID(), now.Truncate(time.Second), 15*time.Minute)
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
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = svc.Close()
	})

	h.workDir = filepath.Join(dir, "work")
	if err := os.Mkdir(h.workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	initEnv := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: token,
		gwclient.EnvDir:         filepath.Join(h.workDir, ".bx"),
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd:    h.workDir,
		Getenv: func(k string) string { return initEnv[k] },
		Now:    func() time.Time { return now },
	}); err != nil {
		t.Fatalf("gwclient.Init: %v", err)
	}
	return h
}

func startCustomSSHServer(
	t *testing.T,
	network, bindAddr string,
	hostKey, caKey ssh.Signer,
	kexAlgos []string,
	onDial *atomic.Int64,
	execHandler func(user, cmd string, env map[string]string, ch ssh.Channel),
) (host string, port int) {
	t.Helper()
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

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: kexAlgos},
		PublicKeyCallback: func(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := pub.(*ssh.Certificate)
			if !ok || cert.CertType != ssh.UserCert {
				return nil, errors.New("cert required")
			}
			if cert.SignatureKey == nil || !bytes.Equal(cert.SignatureKey.Marshal(), caKey.PublicKey().Marshal()) {
				return nil, errors.New("wrong ca")
			}
			return &ssh.Permissions{Extensions: map[string]string{"user": meta.User()}}, nil
		},
	}
	cfg.AddHostKey(hostKey)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if onDial != nil {
				onDial.Add(1)
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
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
						for r := range rs {
							switch r.Type {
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
								if ep.Command == "refuse-exec" {
									if r.WantReply {
										_ = r.Reply(false, nil)
									}
									return
								}
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								execHandler(sconn.User(), ep.Command, env, c)
								return
							default:
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}
					}(ch, chReqs)
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	return hStr, pNum
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], code)
	_, _ = ch.SendRequest("exit-status", false, b[:])
}

type sshWriteNotifier struct {
	io.Writer
	started chan struct{}
	once    sync.Once
}

func (w *sshWriteNotifier) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	return w.Writer.Write(p)
}

func TestDialGatewaySSHAndRunExec(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	hostKey, _, hostPub := makeEd25519KeyPair(t)
	caKey, _, _ := makeEd25519KeyPair(t)
	var dials atomic.Int64

	sshHost, sshPort := startCustomSSHServer(t, "tcp4", "127.0.0.1:0", hostKey, caKey,
		[]string{ssh.KeyExchangeMLKEM768X25519}, &dials,
		func(user, cmd string, env map[string]string, ch ssh.Channel) {
			switch {
			case strings.HasPrefix(cmd, "status "):
				n, _ := strconv.Atoi(strings.TrimPrefix(cmd, "status "))
				_, _ = io.WriteString(ch, "out\n")
				_, _ = io.WriteString(ch.Stderr(), "err\n")
				_ = ch.CloseWrite()
				sendExitStatus(ch, uint32(n))
			case cmd == "exit-signal-term":
				_ = ch.CloseWrite()
				_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
					Signal string
					Core   bool
					Msg    string
					Lang   string
				}{Signal: "TERM"}))
			case cmd == "missing-status":
				_, _ = io.WriteString(ch, "partial\n")
				_ = ch.CloseWrite()
			case cmd == "large-both":
				bigOut := bytes.Repeat([]byte("O"), 256<<10)
				bigErr := bytes.Repeat([]byte("E"), 256<<10)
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
				sendExitStatus(ch, 0)
			case cmd == "after-eof":
				in, _ := io.ReadAll(ch)
				_, _ = ch.Write(in)
				_, _ = fmt.Fprintf(ch.Stderr(), "len=%d", len(in))
				_ = ch.CloseWrite()
				sendExitStatus(ch, 0)
			case cmd == "fast-exit":
				_, _ = io.WriteString(ch, "fast\n")
				_ = ch.CloseWrite()
				sendExitStatus(ch, 0)
			case cmd == "print-env":
				_, _ = fmt.Fprintf(ch, "user=%s proto=%q", user, env["GIT_PROTOCOL"])
				_ = ch.CloseWrite()
				sendExitStatus(ch, 0)
			}
		})

	h := startMiniGatewayForSSH(t, now, sshHost, sshPort, hostKey, hostPub, caKey)
	env := map[string]string{
		gwclient.EnvOrigin:     h.origin,
		gwclient.EnvServerCert: h.pinFile,
	}
	run := func(user, cmd string, sendEnv map[string]string, stdin io.Reader, overrideEnv map[string]string) (int, string, string, error) {
		e := map[string]string{}
		for k, v := range env {
			e[k] = v
		}
		for k, v := range overrideEnv {
			e[k] = v
		}
		var outBuf, errBuf bytes.Buffer
		code, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    h.workDir,
				Getenv: func(k string) string { return e[k] },
				Now:    func() time.Time { return now },
			},
			User:    user,
			Host:    sshHost,
			Port:    sshPort,
			Network: "tcp4",
			SendEnv: sendEnv,
			Command: cmd,
			Stdin:   stdin,
			Stdout:  &outBuf,
			Stderr:  &errBuf,
		})
		return code, outBuf.String(), errBuf.String(), err
	}

	t.Run("exit statuses 0 1 42 143 255", func(t *testing.T) {
		for _, want := range []int{0, 1, 42, 143, 255} {
			code, out, errOut, err := run("box+ops", fmt.Sprintf("status %d", want), nil, nil, nil)
			if err != nil || code != want || out != "out\n" || errOut != "err\n" {
				t.Fatalf("status %d: code=%d out=%q errOut=%q err=%v", want, code, out, errOut, err)
			}
		}
	})

	t.Run("exit-signal without exit-status returns 255", func(t *testing.T) {
		code, _, _, err := run("box+ops", "exit-signal-term", nil, nil, nil)
		if err != nil || code != 255 {
			t.Fatalf("exit-signal-term: code=%d err=%v, want 255 nil", code, err)
		}
	})

	t.Run("missing exit-status returns 255 and drains output", func(t *testing.T) {
		code, out, _, err := run("box+ops", "missing-status", nil, nil, nil)
		if err != nil || code != 255 || out != "partial\n" {
			t.Fatalf("missing-status: code=%d out=%q err=%v", code, out, err)
		}
	})

	t.Run("refused exec returns 255 with ErrSSHExecRejected", func(t *testing.T) {
		code, _, _, err := run("box+ops", "refuse-exec", nil, nil, nil)
		if code != 255 || !errors.Is(err, gwclient.ErrSSHExecRejected) {
			t.Fatalf("refuse-exec: code=%d err=%v", code, err)
		}
	})

	t.Run("simultaneous large stdout and stderr", func(t *testing.T) {
		code, out, errOut, err := run("box+ops", "large-both", nil, nil, nil)
		if err != nil || code != 0 || len(out) != 256<<10 || len(errOut) != 256<<10 {
			t.Fatalf("large-both: code=%d len(out)=%d len(err)=%d err=%v", code, len(out), len(errOut), err)
		}
		if !bytes.Equal([]byte(out), bytes.Repeat([]byte("O"), 256<<10)) ||
			!bytes.Equal([]byte(errOut), bytes.Repeat([]byte("E"), 256<<10)) {
			t.Fatal("large-both stream corruption")
		}
	})

	t.Run("binary stdin half-close and output after EOF", func(t *testing.T) {
		payload := make([]byte, 512)
		for i := range payload {
			payload[i] = byte(i)
		}
		code, out, errOut, err := run("box+ops", "after-eof", nil, bytes.NewReader(payload), nil)
		if err != nil || code != 0 || !bytes.Equal([]byte(out), payload) || errOut != "len=512" {
			t.Fatalf("after-eof: code=%d len(out)=%d errOut=%q err=%v", code, len(out), errOut, err)
		}
	})

	t.Run("fast exit does not hang on open local stdin", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var outBuf bytes.Buffer
		code, err := gwclient.ExecGatewaySSH(ctx, gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    h.workDir,
				Getenv: func(k string) string { return env[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    sshHost,
			Port:    sshPort,
			Command: "fast-exit",
			Stdin:   pr,
			Stdout:  &outBuf,
		})
		if err != nil || code != 0 || outBuf.String() != "fast\n" {
			t.Fatalf("fast-exit: code=%d out=%q err=%v", code, outBuf.String(), err)
		}
	})

	t.Run("SendEnv GIT_PROTOCOL only when requested", func(t *testing.T) {
		code, out, _, err := run("git", "print-env", map[string]string{"GIT_PROTOCOL": "version=2"}, nil, nil)
		if err != nil || code != 0 || out != `user=git proto="version=2"` {
			t.Fatalf("with SendEnv: code=%d out=%q err=%v", code, out, err)
		}
		code, out, _, err = run("git", "print-env", nil, nil, nil)
		if err != nil || code != 0 || out != `user=git proto=""` {
			t.Fatalf("without SendEnv: code=%d out=%q err=%v", code, out, err)
		}
	})

	t.Run("pin mismatch rejected", func(t *testing.T) {
		wrongKey, _, _ := makeEd25519KeyPair(t)
		wrongKH := filepath.Join(h.dir, "wrong-kh")
		line := knownhosts.Line([]string{net.JoinHostPort(sshHost, strconv.Itoa(sshPort))}, wrongKey.PublicKey()) + "\n"
		if err := os.WriteFile(wrongKH, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, _, err := run("box+ops", "fast-exit", nil, nil, map[string]string{
			gwclient.EnvKnownHostsFile: wrongKH,
		})
		if code != 255 || err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("pin mismatch: code=%d err=%v", code, err)
		}
	})

	t.Run("invalid or unpinned known_hosts fails before mint or dial", func(t *testing.T) {
		otherHostKH := filepath.Join(h.dir, "other-host-kh")
		if err := os.WriteFile(otherHostKH, []byte(fmt.Sprintf("[other.example.com]:2222 %s\n", hostPub)), 0o600); err != nil {
			t.Fatal(err)
		}
		revokedOnlyKH := filepath.Join(h.dir, "revoked-only-kh")
		if err := os.WriteFile(revokedOnlyKH, []byte(fmt.Sprintf("@revoked [%s]:%d %s\n", sshHost, sshPort, hostPub)), 0o600); err != nil {
			t.Fatal(err)
		}
		caOnlyKH := filepath.Join(h.dir, "ca-only-kh")
		if err := os.WriteFile(caOnlyKH, []byte(fmt.Sprintf("@cert-authority [%s]:%d %s\n", sshHost, sshPort, hostPub)), 0o600); err != nil {
			t.Fatal(err)
		}
		negatedWildcardKH := filepath.Join(h.dir, "negated-wildcard-kh")
		if err := os.WriteFile(negatedWildcardKH, []byte(fmt.Sprintf("[*]:%d,!*%s* %s\n", sshPort, sshHost, hostPub)), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, khPath := range []string{
			filepath.Join(h.dir, "does-not-exist"),
			otherHostKH,
			revokedOnlyKH,
			caOnlyKH,
			negatedWildcardKH,
		} {
			mintsBefore := h.mintHits.Load()
			dialsBefore := dials.Load()
			code, _, _, err := run("box+ops", "fast-exit", nil, nil, map[string]string{
				gwclient.EnvKnownHostsFile: khPath,
			})
			if code != 255 || err == nil {
				t.Fatalf("known_hosts %s: code=%d err=%v, want 255 error", khPath, code, err)
			}
			if h.mintHits.Load() != mintsBefore || dials.Load() != dialsBefore {
				t.Fatalf("known_hosts %s minted/dialed: +%d mints +%d dials",
					khPath, h.mintHits.Load()-mintsBefore, dials.Load()-dialsBefore)
			}
		}
	})

	t.Run("EPIPE on local stdout or stderr preserves remote exit status", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			cmd      string
			wantCode int
			closeErr bool
		}{
			{name: "stdout EPIPE exit 0", cmd: "status 0", wantCode: 0},
			{name: "stdout EPIPE exit 42", cmd: "status 42", wantCode: 42},
			{name: "stderr EPIPE exit 0", cmd: "status 0", wantCode: 0, closeErr: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pr, pw := io.Pipe()
				_ = pr.Close()
				defer pw.Close()
				var otherBuf bytes.Buffer
				opts := gwclient.SSHExecOptions{
					SessionOptions: gwclient.SessionOptions{
						Cwd:    h.workDir,
						Getenv: func(k string) string { return env[k] },
						Now:    func() time.Time { return now },
					},
					User:    "box+ops",
					Host:    sshHost,
					Port:    sshPort,
					Network: "tcp4",
					Command: tc.cmd,
				}
				if tc.closeErr {
					opts.Stdout = &otherBuf
					opts.Stderr = pw
				} else {
					opts.Stdout = pw
					opts.Stderr = &otherBuf
				}
				code, err := gwclient.ExecGatewaySSH(t.Context(), opts)
				if err != nil || code != tc.wantCode {
					t.Fatalf("%s: code=%d err=%v, want %d nil", tc.name, code, err, tc.wantCode)
				}
			})
		}
	})

	t.Run("cancellation unblocks promptly with paused stdout or stderr pipe", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			pauseStderr bool
			timeout     time.Duration
			wantErr     error
		}{
			{name: "paused-stdout", wantErr: context.Canceled},
			{name: "paused-stderr", pauseStderr: true, wantErr: context.Canceled},
			{name: "paused-stdout-deadline", timeout: 3 * time.Second, wantErr: context.DeadlineExceeded},
			{name: "paused-stderr-deadline", pauseStderr: true, timeout: 3 * time.Second, wantErr: context.DeadlineExceeded},
		} {
			t.Run(tc.name, func(t *testing.T) {
				getenv := func(k string) string { return env[k] }
				sess, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{
					Cwd: h.workDir, Getenv: getenv, Now: func() time.Time { return now },
				})
				if err != nil {
					t.Fatal(err)
				}
				defer sess.Close()
				caps, err := sess.GetCapabilities(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				endpoint, err := gwclient.ResolveSSHEndpoint(caps, sshHost, sshPort, getenv)
				if err != nil {
					t.Fatal(err)
				}
				client, err := gwclient.DialGatewaySSH(t.Context(), sess, "box+ops", endpoint, "tcp4", 0)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()

				pr, pw := io.Pipe()
				defer pr.Close()
				defer pw.Close()
				paused := &sshWriteNotifier{Writer: pw, started: make(chan struct{})}
				req := gwclient.SSHExecRequest{Command: "large-both", Stdout: paused, Stderr: io.Discard}
				if tc.pauseStderr {
					req.Stdout, req.Stderr = io.Discard, paused
				}

				// Start the deadline only after the SSH handshake has completed.
				var ctx context.Context
				var cancel context.CancelFunc
				if tc.timeout != 0 {
					ctx, cancel = context.WithTimeout(t.Context(), tc.timeout)
				} else {
					ctx, cancel = context.WithCancel(t.Context())
				}
				defer cancel()
				type result struct {
					code int
					err  error
				}
				done := make(chan result, 1)
				go func() {
					code, err := gwclient.RunSSHExec(ctx, client, req)
					done <- result{code, err}
				}()

				select {
				case <-paused.started:
					if err := ctx.Err(); err != nil {
						t.Fatalf("context ended before observing the paused write: %v", err)
					}
				case got := <-done:
					t.Fatalf("SSH exited before writing: code=%d err=%v", got.code, got.err)
				case <-ctx.Done():
					t.Fatalf("context ended before the paused write: %v", ctx.Err())
				case <-time.After(30 * time.Second):
					t.Fatal("SSH never wrote to the paused stream")
				}

				wait := 2 * time.Second
				if deadline, ok := ctx.Deadline(); ok && tc.timeout != 0 {
					wait += time.Until(deadline)
				} else {
					cancel()
				}
				select {
				case got := <-done:
					if got.code != 255 || !errors.Is(got.err, tc.wantErr) {
						t.Fatalf("code=%d err=%v, want 255 and %v", got.code, got.err, tc.wantErr)
					}
					if tc.timeout != 0 && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
						t.Fatalf("returned %v before deadline expired (ctx.Err()=%v)", got.err, ctx.Err())
					}
				case <-time.After(wait):
					t.Fatal("SSH hung after context ended")
				}
			})
		}
	})

	t.Run("CONNECT proxy enforces explicit -4/-6 target family and allows opposite outer family", func(t *testing.T) {
		// 1. DNS hostname with explicit -4 through proxy is rejected before dialing proxy.
		dnsH := startMiniGatewayForSSH(t, now, "ssh.gw.test", sshPort, hostKey, hostPub, caKey)
		proxyAddr, connectCount := startHTTPConnectProxy(t, nil, map[string]string{
			net.JoinHostPort("ssh.gw.test", strconv.Itoa(sshPort)): net.JoinHostPort(sshHost, strconv.Itoa(sshPort)),
		})
		dnsEnv := map[string]string{
			gwclient.EnvOrigin:     dnsH.origin,
			gwclient.EnvServerCert: dnsH.pinFile,
			gwclient.EnvSSHHost:    "ssh.gw.test",
			"HTTPS_PROXY":          "http://" + proxyAddr,
			"NO_PROXY":             "",
		}
		code, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    dnsH.workDir,
				Getenv: func(k string) string { return dnsEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "ssh.gw.test",
			Port:    sshPort,
			Network: "tcp4",
			Command: "fast-exit",
		})
		if code != 255 || err == nil || connectCount.Load() != 0 {
			t.Fatalf("DNS -4 via CONNECT: code=%d err=%v connects=%d", code, err, connectCount.Load())
		}

		// 2. IPv4 literal (203.0.113.10) with -6 through proxy is rejected before dialing proxy.
		v4LitH := startMiniGatewayForSSH(t, now, "203.0.113.10", sshPort, hostKey, hostPub, caKey)
		v4LitEnv := map[string]string{
			gwclient.EnvOrigin:     v4LitH.origin,
			gwclient.EnvServerCert: v4LitH.pinFile,
			gwclient.EnvSSHHost:    "203.0.113.10",
			"HTTPS_PROXY":          "http://" + proxyAddr,
			"NO_PROXY":             "",
		}
		code, err = gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    v4LitH.workDir,
				Getenv: func(k string) string { return v4LitEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "203.0.113.10",
			Port:    sshPort,
			Network: "tcp6",
			Command: "fast-exit",
		})
		if code != 255 || err == nil || connectCount.Load() != 0 {
			t.Fatalf("IPv4 literal with -6 via CONNECT: code=%d err=%v connects=%d", code, err, connectCount.Load())
		}

		// 3. IPv6 literal (2001:db8::10) with -6 through IPv4 proxy (opposite outer family) succeeds.
		v6LitH := startMiniGatewayForSSH(t, now, "2001:db8::10", sshPort, hostKey, hostPub, caKey)
		v6ProxyAddr, v6ConnectCount := startHTTPConnectProxy(t, nil, map[string]string{
			net.JoinHostPort("2001:db8::10", strconv.Itoa(sshPort)): net.JoinHostPort(sshHost, strconv.Itoa(sshPort)),
		})
		v6LitEnv := map[string]string{
			gwclient.EnvOrigin:     v6LitH.origin,
			gwclient.EnvServerCert: v6LitH.pinFile,
			gwclient.EnvSSHHost:    "2001:db8::10",
			"HTTPS_PROXY":          "http://" + v6ProxyAddr,
			"NO_PROXY":             "",
		}
		var outBuf bytes.Buffer
		code, err = gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    v6LitH.workDir,
				Getenv: func(k string) string { return v6LitEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "2001:db8::10",
			Port:    sshPort,
			Network: "tcp6",
			Command: "fast-exit",
			Stdout:  &outBuf,
		})
		if err != nil || code != 0 || outBuf.String() != "fast\n" || v6ConnectCount.Load() != 1 {
			t.Fatalf("IPv6 literal -6 via IPv4 proxy: code=%d out=%q err=%v connects=%d", code, outBuf.String(), err, v6ConnectCount.Load())
		}

		// 4. IPv4-mapped IPv6 literal (::ffff:203.0.113.10) matches -4 and rejects -6 (matching Go net.Dial Unmap).
		mappedH := startMiniGatewayForSSH(t, now, "::ffff:203.0.113.10", sshPort, hostKey, hostPub, caKey)
		mappedProxyAddr, mappedConnects := startHTTPConnectProxy(t, nil, map[string]string{
			net.JoinHostPort("::ffff:203.0.113.10", strconv.Itoa(sshPort)): net.JoinHostPort(sshHost, strconv.Itoa(sshPort)),
		})
		mappedEnv := map[string]string{
			gwclient.EnvOrigin:     mappedH.origin,
			gwclient.EnvServerCert: mappedH.pinFile,
			gwclient.EnvSSHHost:    "::ffff:203.0.113.10",
			"HTTPS_PROXY":          "http://" + mappedProxyAddr,
			"NO_PROXY":             "",
		}
		code, err = gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    mappedH.workDir,
				Getenv: func(k string) string { return mappedEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "::ffff:203.0.113.10",
			Port:    sshPort,
			Network: "tcp6",
			Command: "fast-exit",
		})
		if code != 255 || err == nil || mappedConnects.Load() != 0 {
			t.Fatalf("IPv4-mapped IPv6 with -6 via CONNECT: code=%d err=%v connects=%d", code, err, mappedConnects.Load())
		}
		outBuf.Reset()
		code, err = gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    mappedH.workDir,
				Getenv: func(k string) string { return mappedEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "::ffff:203.0.113.10",
			Port:    sshPort,
			Network: "tcp4",
			Command: "fast-exit",
			Stdout:  &outBuf,
		})
		if err != nil || code != 0 || outBuf.String() != "fast\n" || mappedConnects.Load() != 1 {
			t.Fatalf("IPv4-mapped IPv6 with -4 via CONNECT: code=%d out=%q err=%v connects=%d", code, outBuf.String(), err, mappedConnects.Load())
		}
	})

	t.Run("HTTP CONNECT proxy works and checks Baxter pin not proxy addr", func(t *testing.T) {
		proxyH := startMiniGatewayForSSH(t, now, "ssh.gw.test", sshPort, hostKey, hostPub, caKey)
		proxyAddr, connectCount := startHTTPConnectProxy(t, nil, map[string]string{
			net.JoinHostPort("ssh.gw.test", strconv.Itoa(sshPort)): net.JoinHostPort(sshHost, strconv.Itoa(sshPort)),
		})
		proxyEnv := map[string]string{
			gwclient.EnvOrigin:     proxyH.origin,
			gwclient.EnvServerCert: proxyH.pinFile,
			gwclient.EnvSSHHost:    "ssh.gw.test",
			"HTTPS_PROXY":          "http://" + proxyAddr,
			"NO_PROXY":             "",
		}
		var outBuf bytes.Buffer
		code, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    proxyH.workDir,
				Getenv: func(k string) string { return proxyEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "ssh.gw.test",
			Port:    sshPort,
			Command: "fast-exit",
			Stdout:  &outBuf,
		})
		if err != nil || code != 0 || outBuf.String() != "fast\n" {
			t.Fatalf("via HTTP CONNECT: code=%d out=%q err=%v", code, outBuf.String(), err)
		}
		if connectCount.Load() != 1 {
			t.Fatalf("expected 1 CONNECT tunnel for SSH, got %d", connectCount.Load())
		}
	})

	t.Run("HTTPS CONNECT proxy with distinct proxy CA", func(t *testing.T) {
		proxyH := startMiniGatewayForSSH(t, now, "ssh.gw.test", sshPort, hostKey, hostPub, caKey)
		proxyCert, proxyCAPath := makeProxyCertAndCA(t, now)
		proxyAddr, connectCount := startHTTPConnectProxy(t, &tls.Config{Certificates: []tls.Certificate{proxyCert}}, map[string]string{
			net.JoinHostPort("ssh.gw.test", strconv.Itoa(sshPort)): net.JoinHostPort(sshHost, strconv.Itoa(sshPort)),
		})
		proxyEnv := map[string]string{
			gwclient.EnvOrigin:      proxyH.origin,
			gwclient.EnvServerCert:  proxyH.pinFile,
			gwclient.EnvSSHHost:     "ssh.gw.test",
			"HTTPS_PROXY":           "https://" + proxyAddr,
			"NO_PROXY":              "",
			gwclient.EnvProxyCAFile: proxyCAPath,
		}
		var outBuf bytes.Buffer
		code, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    proxyH.workDir,
				Getenv: func(k string) string { return proxyEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "ssh.gw.test",
			Port:    sshPort,
			Command: "fast-exit",
			Stdout:  &outBuf,
		})
		if err != nil || code != 0 || outBuf.String() != "fast\n" {
			t.Fatalf("via HTTPS CONNECT: code=%d out=%q err=%v", code, outBuf.String(), err)
		}
		if connectCount.Load() != 1 {
			t.Fatalf("expected 1 CONNECT tunnel for SSH, got %d", connectCount.Load())
		}
	})

	t.Run("non-ML-KEM SSH server is rejected", func(t *testing.T) {
		legacyHostKey, _, legacyHostPub := makeEd25519KeyPair(t)
		legacyHost, legacyPort := startCustomSSHServer(t, "tcp4", "127.0.0.1:0", legacyHostKey, caKey,
			[]string{ssh.KeyExchangeCurve25519}, nil,
			func(_, _ string, _ map[string]string, ch ssh.Channel) {
				_ = ch.CloseWrite()
				sendExitStatus(ch, 0)
			})
		legacyH := startMiniGatewayForSSH(t, now, legacyHost, legacyPort, legacyHostKey, legacyHostPub, caKey)
		legacyEnv := map[string]string{
			gwclient.EnvOrigin:     legacyH.origin,
			gwclient.EnvServerCert: legacyH.pinFile,
		}
		code, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    legacyH.workDir,
				Getenv: func(k string) string { return legacyEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    legacyHost,
			Port:    legacyPort,
			Command: "uname",
		})
		if code != 255 || err == nil {
			t.Fatalf("non-ML-KEM server accepted: code=%d err=%v", code, err)
		}
	})

	t.Run("IPv6 -6 direct exec", func(t *testing.T) {
		probeLn, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		_ = probeLn.Close()

		v6HostKey, _, v6HostPub := makeEd25519KeyPair(t)
		v6Host, v6Port := startCustomSSHServer(t, "tcp6", "[::1]:0", v6HostKey, caKey,
			[]string{ssh.KeyExchangeMLKEM768X25519}, nil,
			func(_, cmd string, _ map[string]string, ch ssh.Channel) {
				_, _ = io.WriteString(ch, "v6:"+cmd)
				_ = ch.CloseWrite()
				sendExitStatus(ch, 0)
			})
		v6H := startMiniGatewayForSSH(t, now, v6Host, v6Port, v6HostKey, v6HostPub, caKey)
		v6Env := map[string]string{
			gwclient.EnvOrigin:     v6H.origin,
			gwclient.EnvServerCert: v6H.pinFile,
			gwclient.EnvSSHHost:    "::1",
		}
		var outBuf bytes.Buffer
		code, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    v6H.workDir,
				Getenv: func(k string) string { return v6Env[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "::1",
			Port:    v6Port,
			Network: "tcp6",
			Command: "hello-v6",
			Stdout:  &outBuf,
		})
		if err != nil || code != 0 || outBuf.String() != "v6:hello-v6" {
			t.Fatalf("IPv6 exec: code=%d out=%q err=%v", code, outBuf.String(), err)
		}
	})
}

func startHTTPConnectProxy(t *testing.T, tlsCfg *tls.Config, rewrite map[string]string) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	var count atomic.Int64
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(client net.Conn) {
				defer wg.Done()
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				count.Add(1)
				dialTarget := req.Host
				if mapped, ok := rewrite[dialTarget]; ok {
					dialTarget = mapped
				}
				up, err := net.DialTimeout("tcp", dialTarget, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Baxter\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var pipeWG sync.WaitGroup
				pipeWG.Add(2)
				go func() {
					defer pipeWG.Done()
					_, _ = io.Copy(up, br)
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer pipeWG.Done()
					_, _ = io.Copy(client, up)
					// Pass on the end of the upstream connection.
					if cw, ok := client.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				pipeWG.Wait()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), &count
}

func makeProxyCertAndCA(t *testing.T, now time.Time) (tls.Certificate, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-proxy-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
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

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "proxy-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, caPath
}

// TestGatewaySSHInProcessE2E exercises the real merged credservice.Manager and
// sshgw.Server in-process: enrolling a workspace, authenticating without grants
// (receiving the "bx add ssh:box:ops:exec" hint on stderr), requesting and
// approving a box grant, executing commands with stdout/stderr/exit-status/
// binary stdin, and releasing the grant.
func TestGatewaySSHInProcessE2E(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	clientCA, err := agentpki.GenerateCA("e2e-ssh CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	gwHostSigner, gwHostPEM, _ := makeEd25519KeyPair(t)
	_, gwCAPEM, _ := makeEd25519KeyPair(t)
	boxHostSigner, _, boxHostPub := makeEd25519KeyPair(t)
	boxAcctSigner, boxAcctPEM, _ := makeEd25519KeyPair(t)

	// Fake upstream box SSH server.
	boxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	boxCfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "ops" || !bytes.Equal(key.Marshal(), boxAcctSigner.PublicKey().Marshal()) {
				return nil, errors.New("unauthorized box key")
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
								sendExitStatus(c, 0)
							case "exit 42":
								_, _ = io.WriteString(c, "failing\n")
								_ = c.CloseWrite()
								sendExitStatus(c, 42)
							case "cat-eof":
								in, _ := io.ReadAll(c)
								_, _ = c.Write(in)
								_ = c.CloseWrite()
								sendExitStatus(c, 0)
							case "yes-eow":
								eowCh := make(chan struct{})
								go func() {
									for extra := range rs {
										if extra.Type == "eow@openssh.com" {
											close(eowCh)
											if extra.WantReply {
												_ = extra.Reply(true, nil)
											}
											return
										}
										if extra.WantReply {
											_ = extra.Reply(false, nil)
										}
									}
								}()
								chunk := bytes.Repeat([]byte("y\n"), 4096)
							loop:
								for {
									select {
									case <-eowCh:
										break loop
									default:
										if _, err := c.Write(chunk); err != nil {
											break loop
										}
									}
								}
								_ = c.CloseWrite()
								_, _ = c.SendRequest("exit-signal", false, ssh.Marshal(struct {
									Sig  string
									Core bool
									Msg  string
									Lang string
								}{Sig: "PIPE"}))
							default:
								_, _ = io.WriteString(c, "cmd:"+ep.Command+"\n")
								_ = c.CloseWrite()
								sendExitStatus(c, 0)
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

	// Reserve Baxter SSH listener.
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	khFile := filepath.Join(dir, "known_hosts")
	khLine := knownhosts.Line([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))}, gwHostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(khFile, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	// Self-signed server TLS leaf for HTTPS control listener.
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start credservice.Manager + HTTPS listener + sshgw.Server.
	token := "gwc_inproc_ssh_e2e_token_0123456789abcdef_____A"
	// Bind an ephemeral port for HTTPS first using a stub CA pool, then point to mgr.AgentTLSOptions().
	var mgrMu sync.RWMutex
	var mgr *credservice.Manager
	httpsLn, err := tlsutil.WrapAgent(tcptest.Listen(t), tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}, tlsutil.AgentTLSOptions{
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

	cfg := &config.Config{
		Instance: "ssh-inproc-e2e",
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
			// An approver, not standing access: the grant is released below.
			"box": {Principals: []string{"user:approver-1"}},
		},
		Clients: map[string]config.ClientConfig{
			"test-agent": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir,
			NamespaceID:  rep.NamespaceID,
			CACert:       string(clientCA.CertPEM),
			CAKey:        string(clientCA.KeyPEM),
		},
	}

	unlockedMgr, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 50), credservice.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	mgrMu.Lock()
	mgr = unlockedMgr
	mgrMu.Unlock()

	httpSrv := &http.Server{Handler: unlockedMgr.AgentHandler()}
	go func() { _ = httpSrv.Serve(httpsLn) }()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPEM,
		CAKeyPEM:   gwCAPEM,
		Now:        func() time.Time { return now },
	}, unlockedMgr, auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	go func() { _ = sshSrv.Serve(sshLn) }()
	t.Cleanup(func() {
		_ = sshSrv.Close()
		_ = httpSrv.Close()
		_ = unlockedMgr.Close()
	})

	workDir := filepath.Join(dir, "work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	initEnv := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: token,
		gwclient.EnvDir:         filepath.Join(workDir, ".bx"),
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd:    workDir,
		Getenv: func(k string) string { return initEnv[k] },
		Now:    func() time.Time { return now },
	}); err != nil {
		t.Fatalf("gwclient.Init: %v", err)
	}

	runEnv := map[string]string{
		gwclient.EnvOrigin:     origin,
		gwclient.EnvServerCert: pinFile,
	}
	execBox := func(cmd string, stdin io.Reader) (int, string, string, error) {
		var outBuf, errBuf bytes.Buffer
		code, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    workDir,
				Getenv: func(k string) string { return runEnv[k] },
				Now:    func() time.Time { return now },
			},
			User:    "box+ops",
			Host:    "127.0.0.1",
			Command: cmd,
			Stdin:   stdin,
			Stdout:  &outBuf,
			Stderr:  &errBuf,
		})
		return code, outBuf.String(), errBuf.String(), err
	}

	// 1. Without grant: authenticates cleanly, returns exit 1 + bx add hint on stderr.
	code, out, errOut, err := execBox("echo ok", nil)
	if err != nil {
		t.Fatalf("no-grant exec returned transport error: %v", err)
	}
	if code != 1 || out != "" || !strings.Contains(errOut, "bx add 'ssh:box:ops:exec=box'") {
		t.Fatalf("no-grant exec: code=%d out=%q stderr=%q, want code=1 and bx add hint", code, out, errOut)
	}

	// 2. Request and approve a box grant.
	sess, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{
		Cwd:    workDir,
		Mode:   gwclient.CallModeControl,
		Getenv: func(k string) string { return runEnv[k] },
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()
	sub, err := sess.SubmitRequest(t.Context(), gwclient.RequestSubmissionInput{
		Pairs: []gwclient.PairInput{{Permission: "ssh:box:ops:exec", Target: "box"}},
	})
	if err != nil || sub.Status != gwclient.RequestStatePending {
		t.Fatalf("SubmitRequest: status=%v err=%v", sub.Status, err)
	}
	mgrMu.Lock()
	approver := mgr
	mgrMu.Unlock()
	view, err := approver.ApprovePageView(t.Context(), sub.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approveCtx := credservice.WithApprovalTerms(credservice.WithRequestNonce(t.Context(), view.RequestNonce), view.Terms)
	if _, err := approver.ApproveRequest(approveCtx, sub.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}

	// 3. With grant: echo ok, exit 42, binary stdin + EOF.
	code, out, errOut, err = execBox("echo ok", nil)
	if err != nil || code != 0 || out != "box-ok\n" || errOut != "box-err\n" {
		t.Fatalf("granted echo ok: code=%d out=%q errOut=%q err=%v", code, out, errOut, err)
	}

	code, out, errOut, err = execBox("exit 42", nil)
	if err != nil || code != 42 || out != "failing\n" || errOut != "" {
		t.Fatalf("granted exit 42: code=%d out=%q errOut=%q err=%v", code, out, errOut, err)
	}

	binIn := []byte{0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, '\n', 'z'}
	code, out, errOut, err = execBox("cat-eof", bytes.NewReader(binIn))
	if err != nil || code != 0 || !bytes.Equal([]byte(out), binIn) || errOut != "" {
		t.Fatalf("granted cat-eof: code=%d out=%x errOut=%q err=%v", code, []byte(out), errOut, err)
	}

	// Early closed stdout forwards eow@openssh.com through sshgw so unbounded producers exit promptly.
	eowPR, eowPW := io.Pipe()
	var eowErr bytes.Buffer
	eowDone := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(eowPR, buf)
		_ = eowPR.Close()
		eowDone <- buf
	}()
	eowCtx, eowCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer eowCancel()
	code, err = gwclient.ExecGatewaySSH(eowCtx, gwclient.SSHExecOptions{
		SessionOptions: gwclient.SessionOptions{
			Cwd:    workDir,
			Getenv: func(k string) string { return runEnv[k] },
			Now:    func() time.Time { return now },
		},
		User:    "box+ops",
		Host:    "127.0.0.1",
		Command: "yes-eow",
		Stdout:  eowPW,
		Stderr:  &eowErr,
	})
	_ = eowPW.Close()
	got5 := <-eowDone
	if err != nil || code != 255 || string(got5) != "y\ny\ny" || eowErr.Len() != 0 {
		t.Fatalf("granted yes-eow: code=%d got5=%q errOut=%q err=%v", code, got5, eowErr.String(), err)
	}

	// 4. Release grant: next exec is denied again with the bx add hint.
	if _, err := sess.Release(t.Context(), gwclient.ReleaseInput{All: true}); err != nil {
		t.Fatalf("Release: %v", err)
	}
	code, out, errOut, err = execBox("echo ok", nil)
	if err != nil || code != 1 || out != "" || !strings.Contains(errOut, "bx add 'ssh:box:ops:exec=box'") {
		t.Fatalf("post-release exec: code=%d out=%q errOut=%q err=%v", code, out, errOut, err)
	}
}

// TestClassifySSHArgsSCP classifies the remote shell calls scp makes
// (OpenSSH 10: SFTP by default, the scp protocol with -O). Both stay refused;
// the SFTP form names the subsystem refusal even though -x comes first.
func TestClassifySSHArgsSCP(t *testing.T) {
	getenv := func(k string) string {
		return map[string]string{gwclient.EnvOrigin: "https://gw.example.com:8443"}[k]
	}
	scpOpts := []string{"-x", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes", "-oRemoteCommand=none",
		"-oRequestTTY=no", "-oControlMaster=no", "-oForwardAgent=no", "-l", "prod+ops"}
	sftp := gwclient.ClassifySSHArgs(append(slices.Clone(scpOpts), "-s", "--", "gw.example.com", "sftp"), getenv, nil)
	if sftp.Action != gwclient.SSHActionError || !errors.Is(sftp.Err, gwclient.ErrSSHSubsystemRefused) {
		t.Fatalf("scp (SFTP) call: %+v, want ErrSSHSubsystemRefused", sftp)
	}
	legacy := gwclient.ClassifySSHArgs(append(slices.Clone(scpOpts), "--", "gw.example.com", "scp -t dst"), getenv, nil)
	if legacy.Action != gwclient.SSHActionError || legacy.Err == nil || legacy.Err.Error() != "unsupported Baxter flag -x" {
		t.Fatalf("scp -O call: %+v, want unsupported Baxter flag -x", legacy)
	}
}

// startAuthTroubleSSHServer serves SSH logins that fail on the transport
// rather than by refusal: dropauth+ops has its connection closed during
// public-key authentication, stallauth+ops never gets an answer.
func startAuthTroubleSSHServer(t *testing.T, hostKey ssh.Signer) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stall := make(chan struct{})
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				cfg := &ssh.ServerConfig{
					Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
					PublicKeyCallback: func(meta ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
						switch meta.User() {
						case "dropauth+ops":
							_ = conn.Close()
						case "stallauth+ops":
							<-stall
						}
						return nil, errors.New("refused")
					},
				}
				cfg.AddHostKey(hostKey)
				if sc, _, _, err := ssh.NewServerConn(conn, cfg); err == nil {
					_ = sc.Close()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		close(stall)
		_ = ln.Close()
		wg.Wait()
	})
	h, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	pNum, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return h, pNum
}

// TestDialGatewaySSHAuthTransportFailure checks that a connection that fails
// during authentication is reported as the transport failure it is, not as
// the server refusing the certificate.
func TestDialGatewaySSHAuthTransportFailure(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	hostKey, _, hostPub := makeEd25519KeyPair(t)
	caKey, _, _ := makeEd25519KeyPair(t)
	sshHost, sshPort := startAuthTroubleSSHServer(t, hostKey)
	h := startMiniGatewayForSSH(t, now, sshHost, sshPort, hostKey, hostPub, caKey)
	env := map[string]string{
		gwclient.EnvOrigin:     h.origin,
		gwclient.EnvServerCert: h.pinFile,
	}
	run := func(user string, handshakeTimeout time.Duration) error {
		_, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    h.workDir,
				Getenv: func(k string) string { return env[k] },
				Now:    func() time.Time { return now },
			},
			User:             user,
			Host:             sshHost,
			Port:             sshPort,
			Network:          "tcp4",
			Command:          "true",
			HandshakeTimeout: handshakeTimeout,
		})
		return err
	}

	t.Run("connection closed", func(t *testing.T) {
		err := run("dropauth+ops", 0)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("err = %v, want io.EOF", err)
		}
		var denied *gwclient.SSHPermissionDeniedError
		if errors.As(err, &denied) {
			t.Fatalf("err = %v, reported as a refusal", err)
		}
		if got, want := gwclient.FormatClientError(err), fmt.Sprintf("Connection closed by %s port %d", sshHost, sshPort); got != want {
			t.Fatalf("FormatClientError = %q, want %q", got, want)
		}
	})

	// OpenSSH names the peer it is connected to, not the name it dialed,
	// and UNKNOWN port 65535 when a proxy carries the connection.
	closedVia := func(t *testing.T, sshHostName, network string, extraEnv map[string]string) string {
		t.Helper()
		hh := startMiniGatewayForSSH(t, now, sshHostName, sshPort, hostKey, hostPub, caKey)
		e := map[string]string{
			gwclient.EnvOrigin:     hh.origin,
			gwclient.EnvServerCert: hh.pinFile,
			gwclient.EnvSSHHost:    sshHostName,
		}
		for k, v := range extraEnv {
			e[k] = v
		}
		_, err := gwclient.ExecGatewaySSH(t.Context(), gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    hh.workDir,
				Getenv: func(k string) string { return e[k] },
				Now:    func() time.Time { return now },
			},
			User:    "dropauth+ops",
			Host:    sshHostName,
			Port:    sshPort,
			Network: network,
			Command: "true",
		})
		return gwclient.FormatClientError(err)
	}
	t.Run("connection closed, dialed by name", func(t *testing.T) {
		if got, want := closedVia(t, "localhost", "tcp4", nil), fmt.Sprintf("Connection closed by %s port %d", sshHost, sshPort); got != want {
			t.Fatalf("FormatClientError = %q, want %q", got, want)
		}
	})
	t.Run("connection closed through a proxy", func(t *testing.T) {
		proxyAddr, connects := startHTTPConnectProxy(t, nil, map[string]string{
			net.JoinHostPort("ssh.gw.test", strconv.Itoa(sshPort)): net.JoinHostPort(sshHost, strconv.Itoa(sshPort)),
		})
		got := closedVia(t, "ssh.gw.test", "tcp", map[string]string{"HTTPS_PROXY": "http://" + proxyAddr, "NO_PROXY": ""})
		if want := "Connection closed by UNKNOWN port 65535"; got != want || connects.Load() == 0 {
			t.Fatalf("FormatClientError = %q (%d proxy connects), want %q through the proxy", got, connects.Load(), want)
		}
	})

	t.Run("handshake deadline", func(t *testing.T) {
		err := run("stallauth+ops", 500*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		var denied *gwclient.SSHPermissionDeniedError
		if errors.As(err, &denied) {
			t.Fatalf("err = %v, reported as a refusal", err)
		}
	})
}

// halfClosingConn is a server connection that can stop sending, like a
// server that closed the connection, while it still reads what the client
// sends: the client sees end of file and no reset.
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

// sshSessionEndings are ways a command's session ends: what the server
// sends after the command's output, and whether it then closes the
// connection (at once, or 200ms later) instead of keeping it.
var sshSessionEndings = map[string]struct {
	signal, status, closeChannel bool
	code                         uint32
	drop                         time.Duration // < 0: keep the connection
}{
	"signal-then-close":      {signal: true, closeChannel: true, drop: -1},
	"close-without-status":   {closeChannel: true, drop: -1},
	"drop-without-close":     {drop: 0},
	"signal-then-drop":       {signal: true, drop: 0},
	"status-then-drop":       {status: true, code: 3, drop: 0},
	"close-then-late-drop":   {closeChannel: true, drop: 200 * time.Millisecond},
	"status-close-late-drop": {status: true, code: 5, closeChannel: true, drop: 200 * time.Millisecond},
}

// startSessionEndingSSHServer runs each command in sshSessionEndings. It
// never answers global requests once a command ran.
func startSessionEndingSSHServer(t *testing.T) *gwclient.SSHClient {
	t.Helper()
	hostKey, _, _ := makeEd25519KeyPair(t)
	userKey, _, _ := makeEd25519KeyPair(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(pub.Marshal(), userKey.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hostKey)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn *halfClosingConn) {
				defer wg.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				var silent atomic.Bool
				go func() {
					for r := range reqs {
						if r.WantReply && !silent.Load() {
							_ = r.Reply(false, nil)
						}
					}
				}()
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						for r := range chReqs {
							if r.WantReply {
								_ = r.Reply(r.Type == "exec", nil)
							}
						}
					}()
					// The test sends the command as the channel's first data.
					var cmd [64]byte
					n, _ := ch.Read(cmd[:])
					end, ok := sshSessionEndings[string(cmd[:n])]
					if !ok {
						_ = ch.Close()
						continue
					}
					silent.Store(true)
					_, _ = io.WriteString(ch, "out\n")
					_ = ch.CloseWrite()
					if end.signal {
						_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
							Signal string
							Core   bool
							Msg    string
							Lang   string
						}{Signal: "TERM"}))
					}
					if end.status {
						sendExitStatus(ch, end.code)
					}
					if end.closeChannel {
						_ = ch.Close()
					}
					if end.drop >= 0 {
						time.Sleep(end.drop)
						conn.closeSending()
					}
				}
			}(&halfClosingConn{TCPConn: c.(*net.TCPConn)})
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := gwclient.NewSSHClient(conn, ln.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "box+ops",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(userKey)},
		HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestRunSSHExecSessionEnd checks how RunSSHExec reports the end of a
// session, as OpenSSH does: a connection the server closed before closing
// the channel is reported, with the exit status received, and a channel the
// server closed is not, whatever happens to the connection afterwards. No
// outcome waits on the server answering a request.
func TestRunSSHExecSessionEnd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wantCode int
		wantErr  error
	}{
		{"signal-then-close", 255, nil},
		{"close-without-status", 255, nil},
		{"drop-without-close", 255, gwclient.ErrSSHConnectionClosed},
		{"signal-then-drop", 255, gwclient.ErrSSHConnectionClosed},
		{"status-then-drop", 3, gwclient.ErrSSHConnectionClosed},
		{"close-then-late-drop", 255, nil},
		{"status-close-late-drop", 5, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := startSessionEndingSSHServer(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			type result struct {
				code int
				err  error
			}
			done := make(chan result, 1)
			start := time.Now()
			var out bytes.Buffer
			go func() {
				code, err := gwclient.RunSSHExec(ctx, client, gwclient.SSHExecRequest{
					Command: "session",
					Stdin:   strings.NewReader(tc.name),
					Stdout:  &out,
				})
				done <- result{code, err}
			}()
			var r result
			select {
			case r = <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("RunSSHExec still blocked 5s after its context deadline")
			}
			if r.code != tc.wantCode || !errors.Is(r.err, tc.wantErr) || (tc.wantErr == nil && r.err != nil) {
				t.Fatalf("code=%d err=%v, want %d %v", r.code, r.err, tc.wantCode, tc.wantErr)
			}
			if out.String() != "out\n" {
				t.Fatalf("stdout %q, want the output before the end", out.String())
			}
			if took := time.Since(start); took > 2*time.Second {
				t.Fatalf("took %v", took)
			}
		})
	}
}

// TestClassifySSHArgsDisplayHost checks the host gw names in OpenSSH's
// messages: the destination as given, lowercased, or a canonical address.
func TestClassifySSHArgsDisplayHost(t *testing.T) {
	for _, tc := range []struct {
		origin, dest, want string
	}{
		{"https://gw.example.com", "box+ops@gw.example.com", "gw.example.com"},
		{"https://gw.example.com", "box+ops@GW.Example.COM", "gw.example.com"},
		{"https://gw.example.com", "box+ops@GW.Example.COM.", "gw.example.com."},
		{"https://gw.example.com", "ssh://box%2Bops@GW.Example.com:2222", "gw.example.com"},
		{"https://[::1]", "box+ops@0:0::1", "::1"},
		{"https://127.0.0.1", "box+ops@127.0.0.1", "127.0.0.1"},
	} {
		inv := gwclient.ClassifySSHArgs([]string{tc.dest, "true"}, func(k string) string {
			return map[string]string{gwclient.EnvOrigin: tc.origin}[k]
		}, nil)
		if inv.Action != gwclient.SSHActionGateway || inv.DisplayHost != tc.want {
			t.Errorf("%s: %+v, want DisplayHost %q", tc.dest, inv, tc.want)
		}
	}
}

// TestRunSSHExecConnectionClosedWhileStarting checks a connection the
// server closes while a request to start the command is unanswered, as the
// Baxter does when the grant ends while GitHub or the box is still
// accepting the command: RunSSHExec reports the closed connection (exit
// 255), as OpenSSH does, not a failed request. A refused exec stays a
// refusal.
func TestRunSSHExecConnectionClosedWhileStarting(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sendEnv bool
		refuse  bool
		wantErr error
	}{
		{"exec request pending", false, false, gwclient.ErrSSHConnectionClosed},
		{"env request pending", true, false, gwclient.ErrSSHConnectionClosed},
		{"exec refused", false, true, gwclient.ErrSSHExecRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostKey, _, _ := makeEd25519KeyPair(t)
			userKey, _, _ := makeEd25519KeyPair(t)
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			cfg := &ssh.ServerConfig{
				Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
					if bytes.Equal(pub.Marshal(), userKey.PublicKey().Marshal()) {
						return &ssh.Permissions{}, nil
					}
					return nil, errors.New("unknown key")
				},
			}
			cfg.AddHostKey(hostKey)
			served := make(chan struct{})
			go func() {
				defer close(served)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				conn := &halfClosingConn{TCPConn: c.(*net.TCPConn)}
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				nc, ok := <-chans
				if !ok {
					return
				}
				_, chReqs, err := nc.Accept()
				if err != nil {
					return
				}
				for r := range chReqs {
					if tc.refuse && r.Type == "exec" {
						_ = r.Reply(false, nil)
						continue
					}
					// Leave the request unanswered and close the
					// connection cleanly.
					conn.closeSending()
					return
				}
			}()
			conn, err := net.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			client, err := gwclient.NewSSHClient(conn, ln.Addr().String(), &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				User:            "git",
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(userKey)},
				HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			req := gwclient.SSHExecRequest{Command: "git-upload-pack 'o/r.git'"}
			if tc.sendEnv {
				req.SendEnv = map[string]string{"GIT_PROTOCOL": "version=2"}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			code, err := gwclient.RunSSHExec(ctx, client, req)
			if code != 255 || !errors.Is(err, tc.wantErr) {
				t.Fatalf("code=%d err=%v, want 255 %v", code, err, tc.wantErr)
			}
			_ = client.Close()
			<-served
		})
	}
}

// eofSignalConn closes eof once a read from the connection has failed.
type eofSignalConn struct {
	net.Conn
	once sync.Once
	eof  chan struct{}
}

func (c *eofSignalConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.once.Do(func() { close(c.eof) })
	}
	return n, err
}

// gatedWriter holds its first write until gate is closed.
type gatedWriter struct {
	gate <-chan struct{}
	once sync.Once
	buf  bytes.Buffer
	mu   sync.Mutex
}

func (w *gatedWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		<-w.gate
		// x/crypto/ssh records the transport's failure for writers just
		// after the read fails.
		time.Sleep(50 * time.Millisecond)
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// TestRunSSHExecConnectionEndsMidPacket has the server send output and
// then only part of a packet before closing the connection, after the
// session is up. The client still holds unread output when the transport
// fails, and reading it makes x/crypto/ssh adjust the window, which reports
// the transport's io.ErrUnexpectedEOF. That is the server closing the connection, as OpenSSH
// reports a read of end of file: ErrSSHConnectionClosed with exit 255.
func TestRunSSHExecConnectionEndsMidPacket(t *testing.T) {
	hostKey, _, _ := makeEd25519KeyPair(t)
	userKey, _, _ := makeEd25519KeyPair(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(pub.Marshal(), userKey.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hostKey)
	served := make(chan struct{})
	go func() {
		defer close(served)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		conn := &halfClosingConn{TCPConn: c.(*net.TCPConn)}
		defer conn.Close()
		sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer sc.Close()
		go ssh.DiscardRequests(reqs)
		nc, ok := <-chans
		if !ok {
			return
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		for r := range chReqs {
			if r.Type != "exec" {
				_ = r.Reply(false, nil)
				continue
			}
			_ = r.Reply(true, nil)
			// More output than the client takes before it must adjust
			// the window (3 maximum-size packets), so reading it after the
			// transport failed sends a window adjustment, which fails.
			// The client reads "first" (and then holds its write) before
			// the rest arrives.
			_, _ = io.WriteString(ch, "first\n")
			time.Sleep(200 * time.Millisecond)
			_, _ = ch.Write(bytes.Repeat([]byte("x"), 256<<10))
			conn.truncate.Store(true)
			_, _ = io.WriteString(ch, "last\n")
			// Keep reading until the client closes, so the close never
			// resets the connection.
			_ = sc.Wait()
			return
		}
	}()
	raw, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := &eofSignalConn{Conn: raw, eof: make(chan struct{})}
	client, err := gwclient.NewSSHClient(conn, ln.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "box+ops",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(userKey)},
		HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// Hold the first output write until the transport has failed, so the
	// second packet is read only afterwards.
	stdout := &gatedWriter{gate: conn.eof}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	code, err := gwclient.RunSSHExec(ctx, client, gwclient.SSHExecRequest{Command: "out", Stdout: stdout})
	if code != 255 || !errors.Is(err, gwclient.ErrSSHConnectionClosed) {
		t.Fatalf("code=%d err=%v, want 255 %v", code, err, gwclient.ErrSSHConnectionClosed)
	}
	_ = client.Close()
	<-served
}
