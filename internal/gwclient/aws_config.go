package gwclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

var awsCredentialEnv = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
	"AWS_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_CREDENTIAL_FILE", "AWS_CREDENTIAL_EXPIRATION",
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCOUNT_ID",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AWS_SSO_CACHE_DIR", "AWS_SSO_CACHE_DIRECTORY", "AWS_LOGIN_CACHE_DIRECTORY",
	"AWS_BEARER_TOKEN", "AWS_BEARER_TOKEN_BEDROCK", "AWS_API_KEY", "AWS_ACCESS_TOKEN",
}

func awsCredentialEnvName(name string) bool {
	return slices.Contains(awsCredentialEnv, name) ||
		strings.HasPrefix(name, "AWS_BEARER_TOKEN_") || strings.HasPrefix(name, "AWS_API_KEY_")
}

// AWSWiring contains only nonsecret values for a child or a sourced export.
type AWSWiring struct {
	configPath string
	home       string
}

func (w AWSWiring) set() []string {
	return []string{
		"HOME=" + w.home, "AWS_CONFIG_FILE=" + w.configPath, "AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"BOTO_CONFIG=/dev/null", "AWS_EC2_METADATA_DISABLED=true",
	}
}

// Environ applies the exact same isolation to exec as WriteShell does to a
// sourced export. AWS service CA settings and explicit endpoints are untouched.
func (w AWSWiring) Environ(parent []string) []string {
	set := w.set()
	child := make([]string, 0, len(parent)+len(set))
	for _, pair := range StripBootstrapEnv(parent) {
		name, _, _ := strings.Cut(pair, "=")
		if awsCredentialEnvName(name) || slices.ContainsFunc(set, func(kv string) bool {
			k, _, _ := strings.Cut(kv, "=")
			return k == name
		}) {
			continue
		}
		child = append(child, pair)
	}
	return append(child, set...)
}

func (w AWSWiring) WriteShell(out io.Writer) error {
	var b strings.Builder
	b.WriteString("unset")
	for _, k := range append(slices.Clone(awsCredentialEnv), EnvClientToken, EnvClientTokenFile, EnvLegacyMCPToken) {
		fmt.Fprintf(&b, " %s", k)
	}
	// Inspect exported names at source time, not when generating the script.
	// NUL records keep multi-line credential values out of the name list.
	b.WriteString(` || return 1
_gw_aws_names=$(/usr/bin/env -0 | /usr/bin/awk 'BEGIN { RS = "\0"; FS = "=" } $1 ~ /^AWS_(BEARER_TOKEN|API_KEY)_[A-Za-z0-9_]*$/ { print $1 }') || return 1
while IFS= read -r _gw_aws_name; do
    if [ -n "$_gw_aws_name" ]; then unset "$_gw_aws_name" || return 1; fi
done <<GW_AWS_UNSET
$_gw_aws_names
GW_AWS_UNSET
unset _gw_aws_names _gw_aws_name
`)
	for _, pair := range w.set() {
		k, v, _ := strings.Cut(pair, "=")
		fmt.Fprintf(&b, "export %s=%s || return 1\n", k, shellQuote(v))
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// PrepareAWSExec never contacts the gateway. AWS can parse or run offline
// commands without an enrollment, and only its credential resolver may
// invoke the pinned helper. Its anonymous config cannot be changed by
// configure commands or overwrite a caller's exported config.
func PrepareAWSExec(ctx context.Context, opts SessionOptions) (AWSWiring, *os.File, error) {
	home, process := awsExecPaths(ctx, opts)
	content := awsConfigContent(process)
	fd, err := unix.MemfdCreate("gw-aws-config", unix.MFD_ALLOW_SEALING)
	if err != nil {
		return AWSWiring{}, nil, errors.New("could not create isolated AWS config")
	}
	f := os.NewFile(uintptr(fd), "gw-aws-config")
	if _, err := io.WriteString(f, content); err != nil {
		_ = f.Close()
		return AWSWiring{}, nil, errors.New("could not write isolated AWS config")
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS,
		unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL); err != nil {
		_ = f.Close()
		return AWSWiring{}, nil, errors.New("could not protect isolated AWS config")
	}
	return AWSWiring{configPath: fmt.Sprintf("/proc/self/fd/%d", fd), home: home}, f, nil
}

// Without a workspace, use an empty, non-writable view so offline commands
// never fall back to the caller's home and do not leave temporary trees behind.
const awsOfflineHome = "/proc/self/fd"

func awsExecPaths(ctx context.Context, opts SessionOptions) (home, process string) {
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if err != nil {
		return awsOfflineHome, ""
	}
	defer ws.Close()
	gen, err := ws.LoadCurrentGenerationContext(ctx)
	if err != nil {
		return awsOfflineHome, ""
	}
	home, err = ws.ensureAWSHome(gen)
	if err != nil {
		return awsOfflineHome, ""
	}
	requested, err := awsEnvSelection(defaultGetenv(opts.Getenv))
	if err != nil {
		return home, ""
	}
	if requested.Target == "" {
		requested, err = ws.awsSelection()
		if err != nil || requested.Target == "" {
			return home, ""
		}
	}
	process, err = awsProcessLine(filepath.Join(gen.Dir, helperBinDir, AWSHelperName), requested)
	if err != nil || ws.ensureAWSHelper(ctx, gen) != nil {
		return home, ""
	}
	return home, process
}

// PrepareAWSExport resolves one grant and publishes a reusable, nonsecret
// config for consumers that cannot inherit an anonymous file descriptor.
func PrepareAWSExport(ctx context.Context, opts SessionOptions) (AWSWiring, error) {
	getenv := defaultGetenv(opts.Getenv)
	requested, err := awsEnvSelection(getenv)
	if err != nil {
		return AWSWiring{}, err
	}
	opts.Mode = CallModeWrapper
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return AWSWiring{}, err
	}
	defer s.Close()
	sel, err := s.selectAWS(ctx, requested)
	if err != nil {
		return AWSWiring{}, err
	}
	gen := s.generation()
	process, err := awsProcessLine(filepath.Join(gen.Dir, helperBinDir, AWSHelperName), sel)
	if err != nil {
		return AWSWiring{}, err
	}
	home, err := s.Workspace.ensureAWSHome(gen)
	if err != nil {
		return AWSWiring{}, err
	}
	if err := s.Workspace.ensureAWSHelper(ctx, gen); err != nil {
		return AWSWiring{}, err
	}
	configPath, err := s.Workspace.PutGeneratedConfig(gen.ID, "aws", []byte(awsConfigContent(process)))
	if err != nil {
		return AWSWiring{}, err
	}
	return AWSWiring{configPath: configPath, home: home}, nil
}

// awsConfigContent never reads AWS config from the caller. Only the gateway
// process belongs in this profile. AWS handles region and endpoint flags/env.
func awsConfigContent(process string) string {
	if process == "" {
		return "[default]\n"
	}
	return "[default]\ncredential_process = " + process + "\n"
}
