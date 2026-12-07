package gwclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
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

// PrepareAWSExec installs the local, read-only configuration. Only the
// credential_process helper contacts the gateway to choose and vend a grant.
func PrepareAWSExec(ctx context.Context, opts SessionOptions) (AWSWiring, error) {
	if _, err := awsEnvSelection(defaultGetenv(opts.Getenv)); err != nil {
		return AWSWiring{}, err
	}
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if errors.Is(err, ErrWorkspaceNotFound) {
		return offlineAWSWiring(), nil
	}
	if err != nil {
		return AWSWiring{}, err
	}
	defer ws.Close()
	return ws.prepareAWSExec(ctx)
}

func offlineAWSWiring() AWSWiring {
	return AWSWiring{configPath: "/proc/self/gw-aws-config", home: "/proc/self/fd"}
}

func (w *Workspace) prepareAWSExec(ctx context.Context) (AWSWiring, error) {
	if w == nil {
		return offlineAWSWiring(), nil
	}
	gen, err := w.LoadCurrentGenerationContext(ctx)
	if errors.Is(err, ErrNotEnrolled) {
		return offlineAWSWiring(), nil
	}
	if err != nil {
		return AWSWiring{}, err
	}
	return w.prepareAWSWiring(ctx, gen, AWSSelection{})
}

// PrepareAWSExport publishes reusable, nonsecret AWS configuration. An
// explicit selector is pinned in the export. A targetless export leaves grant
// selection to the helper when the consumer needs credentials.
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
	if requested.Target != "" {
		requested, err = s.selectAWS(ctx, requested)
		if err != nil {
			return AWSWiring{}, err
		}
	}
	return s.Workspace.prepareAWSWiring(ctx, s.generation(), requested)
}

func (w *Workspace) prepareAWSWiring(ctx context.Context, gen *LoadedGeneration, sel AWSSelection) (AWSWiring, error) {
	process, err := awsProcessLine(filepath.Join(gen.Dir, helperBinDir, AWSHelperName), sel)
	if err != nil {
		return AWSWiring{}, err
	}
	home, err := w.ensureAWSHome(gen)
	if err != nil {
		return AWSWiring{}, err
	}
	if err := w.ensureAWSHelper(ctx, gen); err != nil {
		return AWSWiring{}, err
	}
	configPath, err := w.putGeneratedConfig(ctx, gen.ID, awsConfigType, []byte(awsConfigContent(process)), ConfigLimits{})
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
