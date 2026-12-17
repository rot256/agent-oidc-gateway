package gwclient_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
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
		{"-t ops@ci uptime", "ci"},
		{"-A ops@ci uptime", "error"},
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
				wantNet:  "ip",
				wantCmd:  "echo hello world",
			},
			{
				name:     "-l Baxter user on Baxter host",
				env:      baseEnv,
				args:     []string{"-l", "prod+ops", "gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  "uname",
			},
			{
				name:     "rsync remote shell call",
				env:      baseEnv,
				args:     []string{"-p", "8443", "-l", "prod+ops", "gw.example.com", "rsync", "--server", "-logDtpre.iLsfxCIvu", ".", `dst\ dir/`},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 8443,
				wantNet:  "ip",
				wantCmd:  `rsync --server -logDtpre.iLsfxCIvu . dst\ dir/`,
			},
			{
				name:     "rsync remote shell call to an IPv6 host",
				env:      ipv6Env,
				args:     []string{"-l", "prod+ops", "::1", "rsync", "--server", "--sender", "-logDtpre.iLsfxCIvu", ".", "x"},
				wantUser: "prod+ops",
				wantHost: "::1",
				wantNet:  "ip",
				wantCmd:  "rsync --server --sender -logDtpre.iLsfxCIvu . x",
			},
			{
				name:     "attached -l",
				env:      baseEnv,
				args:     []string{"-lprod+ops", "gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  "uname",
			},
			{
				name:     "first -l Baxter user wins",
				env:      baseEnv,
				args:     []string{"-l", "prod+ops", "-l", "root", "root@gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  "uname",
			},
			{
				name:     "destination user beats a later -l",
				env:      baseEnv,
				args:     []string{"prod+ops@gw.example.com", "-l", "root", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  "uname",
			},
			{
				name:     "-l after a destination without user",
				env:      baseEnv,
				args:     []string{"gw.example.com", "-l", "prod+ops", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  "uname",
			},
			{
				name:     "-l is not URI-decoded and beats the URI user",
				env:      baseEnv,
				args:     []string{"-l", "prod+ops", "ssh://root@gw.example.com:2222", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "ip",
				wantCmd:  "uname",
			},
			{
				name:     "-l git with SendEnv",
				env:      baseEnv,
				args:     []string{"-o", "SendEnv=GIT_PROTOCOL", "-l", "git", "gw.example.com", "git-upload-pack", "/o/r.git"},
				wantUser: "git",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantGit:  true,
				wantCmd:  "git-upload-pack /o/r.git",
			},
			{
				name:     "case-insensitive DNS and trailing dot",
				env:      baseEnv,
				args:     []string{"prod+ops@GW.Example.COM.", "id"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  "id",
			},
			{
				name:     "distinct BX_SSH_HOST",
				env:      distinctEnv,
				args:     []string{"prod+ops@ssh.gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "ssh.gw.example.com",
				wantNet:  "ip",
				wantCmd:  "uname",
			},
			{
				name:     "spaces and quotes preserved without invented quoting",
				env:      baseEnv,
				args:     []string{"prod+ops@gw.example.com", "printf", "a  b", "c'd", `e"f`},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  `printf a  b c'd e"f`,
			},
			{
				name:     "clustered flags and attached port",
				env:      baseEnv,
				args:     []string{"-4Tp2222", "prod+ops@gw.example.com", "uname"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "ip4",
				wantCmd:  "uname",
			},
			{
				name:     "post-host flags and last address family wins",
				env:      baseEnv,
				args:     []string{"-4", "prod+ops@gw.example.com", "-6", "-T", "-p", "2222", "uname", "-a"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "ip6",
				wantCmd:  "uname -a",
			},
			{
				name:     "ssh URI with percent-encoded plus",
				env:      baseEnv,
				args:     []string{"ssh://prod%2Bops@gw.example.com:2222", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "ip",
				wantCmd:  "echo ok",
			},
			{
				name:     "leading-zero port and ignored overridden later -p",
				env:      baseEnv,
				args:     []string{"-p", "0022", "-p", "0", "prod+ops@gw.example.com", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 22,
				wantNet:  "ip",
				wantCmd:  "echo ok",
			},
			{
				name:     "ssh URI trailing slash without port",
				env:      baseEnv,
				args:     []string{"ssh://sign@gw.example.com/", "sign"},
				wantUser: "sign",
				wantHost: "gw.example.com",
				wantPort: 0,
				wantNet:  "ip",
				wantCmd:  "sign",
			},
			{
				name:     "pre-host -p beats URI port",
				env:      baseEnv,
				args:     []string{"-p", "2222", "ssh://prod%2Bops@gw.example.com:3333", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "ip",
				wantCmd:  "echo ok",
			},
			{
				name:     "URI port beats post-host -p including bad later -p",
				env:      baseEnv,
				args:     []string{"ssh://prod%2Bops@gw.example.com:3333", "-p", "0", "echo", "ok"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 3333,
				wantNet:  "ip",
				wantCmd:  "echo ok",
			},
			{
				name:     "double-dash before host keeps post-host -p in command",
				env:      baseEnv,
				args:     []string{"--", "prod+ops@gw.example.com", "-p", "9999"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 0,
				wantNet:  "ip",
				wantCmd:  "-p 9999",
			},
			{
				name:     "double-dash after host keeps command flags literal",
				env:      baseEnv,
				args:     []string{"-p", "2222", "prod+ops@gw.example.com", "--", "--help", "--wait"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantPort: 2222,
				wantNet:  "ip",
				wantCmd:  "--help --wait",
			},
			{
				name:     "literal gw verb names as remote command",
				env:      baseEnv,
				args:     []string{"prod+ops@gw.example.com", "doctor", "sign", "release", "--reason"},
				wantUser: "prod+ops",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantCmd:  "doctor sign release --reason",
			},
			{
				name:     "git user with -o SendEnv=GIT_PROTOCOL",
				env:      baseEnv,
				args:     []string{"-o", "SendEnv=GIT_PROTOCOL", "git@gw.example.com", "git-upload-pack", "/o/r.git"},
				wantUser: "git",
				wantHost: "gw.example.com",
				wantNet:  "ip",
				wantGit:  true,
				wantCmd:  "git-upload-pack /o/r.git",
			},
			{
				name:     "git user with attached space-separated -o",
				env:      baseEnv,
				args:     []string{"-osendenv GIT_PROTOCOL", "git@gw.example.com", "git-upload-pack", "/o/r.git"},
				wantUser: "git",
				wantHost: "gw.example.com",
				wantNet:  "ip",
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
				wantNet:  "ip6",
				wantCmd:  "uname",
			},
			{
				name:     "ssh URI bracketed IPv6",
				env:      ipv6Env,
				args:     []string{"ssh://prod%2Bops@[0:0::1]:2222", "uname"},
				wantUser: "prod+ops",
				wantHost: "::1",
				wantPort: 2222,
				wantNet:  "ip",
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
			{name: "empty command arg", env: baseEnv, args: []string{"prod+ops@gw.example.com", ""}},
			{name: "whitespace-only command args", env: baseEnv, args: []string{"prod+ops@gw.example.com", "", ""}},
			{name: "spaces-only command arg", env: baseEnv, args: []string{"prod+ops@gw.example.com", "   "}},
			{name: "-N no command", env: baseEnv, args: []string{"-N", "prod+ops@gw.example.com"}},
			{name: "-f background", env: baseEnv, args: []string{"-f", "prod+ops@gw.example.com", "uname"}},
			{name: "-s other subsystem", env: baseEnv, args: []string{"-s", "prod+ops@gw.example.com", "other"}},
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

// TestClassifySSHArgsSCP classifies the remote shell calls scp makes
// (OpenSSH 10 uses SFTP by default and the scp protocol with -O).
func TestClassifySSHArgsSCP(t *testing.T) {
	getenv := func(k string) string {
		return map[string]string{gwclient.EnvOrigin: "https://gw.example.com:8443"}[k]
	}
	scpOpts := []string{"-x", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes", "-oRemoteCommand=none",
		"-oRequestTTY=no", "-oControlMaster=no", "-oForwardAgent=no", "-l", "prod+ops"}
	sftp := gwclient.ClassifySSHArgs(append(slices.Clone(scpOpts), "-s", "--", "gw.example.com", "sftp"), getenv, nil)
	if sftp.Action != gwclient.SSHActionGateway || !sftp.Subsystem || sftp.Command != "sftp" {
		t.Fatalf("scp (SFTP) call: %+v, want SFTP", sftp)
	}
	legacy := gwclient.ClassifySSHArgs(append(slices.Clone(scpOpts), "--", "gw.example.com", "scp -t dst"), getenv, nil)
	if legacy.Action != gwclient.SSHActionGateway || legacy.Subsystem || legacy.Command != "scp -t dst" {
		t.Fatalf("scp -O call: %+v, want scp exec", legacy)
	}
}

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
