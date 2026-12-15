package gwclient

import (
	"context"
	"errors"
	"slices"
	"strings"
)

var awsCredentialEnv = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
	"AMAZON_ACCESS_KEY_ID", "AMAZON_SECRET_ACCESS_KEY", "AMAZON_SESSION_TOKEN",
	"AWS_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_CREDENTIAL_FILE", "AWS_CREDENTIAL_EXPIRATION",
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCOUNT_ID", "AWS_SDK_CONFIG_OPT_OUT",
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

// AWSWiring contains only nonsecret values for a child process.
type AWSWiring struct {
	configPath string
	home       string
	generation string // the identity the credential_process uses; "" for none
}

func (w AWSWiring) set() []string {
	vars := make([]string, 0, 7)
	if w.home != "" {
		vars = append(vars, "HOME="+w.home)
	}
	return append(vars,
		"AWS_CONFIG_FILE="+w.configPath,
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_CREDENTIAL_PROFILES_FILE=/dev/null",
		"AWS_SDK_LOAD_CONFIG=1",
		"BOTO_CONFIG=/dev/null",
		"AWS_EC2_METADATA_DISABLED=true",
	)
}

// Environ isolates a child process from ambient AWS credentials and bootstrap
// variables. AWS service CA settings and explicit endpoints are untouched.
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

// PrepareAWSExec installs the local, read-only configuration. When GW_ORIGIN
// and a bootstrap token are set and the workspace has no usable enrollment, it
// enrolls once before starting the AWS CLI (costing no request once enrolled);
// only the credential_process helper contacts Bastion to choose and vend a
// grant.
func PrepareAWSExec(ctx context.Context, opts SessionOptions) (AWSWiring, error) {
	sel, err := awsEnvSelection(defaultGetenv(opts.Getenv))
	if err != nil {
		return AWSWiring{}, err
	}
	// The credential_process helper runs without the bootstrap token, so gw
	// enrolls here, before the AWS CLI starts, when the workspace has no
	// usable enrollment. A command that names its AWS target fails when that
	// fails; without one it only warns, so offline commands such as
	// aws --version still work.
	var enrollFailed bool
	if sel.Target != "" {
		_, err = enrollBeforeExec(ctx, opts, true)
	} else {
		_, enrollFailed, err = enrollBeforeExecOrWarn(ctx, opts, true)
	}
	if err != nil {
		return AWSWiring{}, err
	}
	if enrollFailed {
		// Enrollment or replacement was attempted and rejected/failed: use
		// offline wiring without writing aws-home/aws-config into an expired
		// generation.
		return offlineAWSWiring(true), nil
	}
	const maxRediscover = 3
	var lastErr error
	for attempt := 0; attempt < maxRediscover; attempt++ {
		ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
			return offlineAWSWiring(true), nil
		}
		if err != nil {
			return AWSWiring{}, err
		}
		wiring, err := ws.prepareAWSExec(ctx, true)
		if err == nil {
			warnLegacyWorkspaceOnce(ws, opts.LegacyWarner, firstNonNilWriter(opts.Warnings, opts.Notices))
			_ = ws.Close()
			return wiring, nil
		}
		_ = ws.Close()
		if errors.Is(err, ErrWorkspaceRelocated) {
			lastErr = err
			continue
		}
		return AWSWiring{}, err
	}
	return AWSWiring{}, lastErr
}

// IsolatedOfflineHome returns the platform's empty, unwritable directory used
// as HOME / XDG_CONFIG_HOME when isolating wrapped CLIs without an enrolled
// workspace (/proc/self/fd on Linux, /var/empty on macOS).
func IsolatedOfflineHome() string {
	return isolatedOfflineHome
}

func offlineAWSWiring(isolateHome bool) AWSWiring {
	w := AWSWiring{configPath: "/dev/null"}
	if isolateHome {
		w.home = isolatedOfflineHome
	}
	return w
}

// afterLoadCurrentForAWSPrepHook is overridden only in tests to pause between
// loading the current generation and preparing its AWS wiring files.
var afterLoadCurrentForAWSPrepHook func()

func (w *Workspace) prepareAWSExec(ctx context.Context, isolateHome bool) (AWSWiring, error) {
	if w == nil {
		return offlineAWSWiring(isolateHome), nil
	}
	// Commands that request the current workspace (without pinning a generation)
	// may race with a concurrent replacement between LoadCurrentGenerationContext
	// and writing AWS files under the exclusive lock. Retry against the new
	// current generation on ErrGenerationRetired before launching.
	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		gen, err := w.LoadCurrentGenerationContext(ctx)
		if errors.Is(err, ErrNotEnrolled) {
			return offlineAWSWiring(isolateHome), nil
		}
		if err != nil {
			return AWSWiring{}, err
		}
		if afterLoadCurrentForAWSPrepHook != nil {
			afterLoadCurrentForAWSPrepHook()
		}
		wiring, err := w.prepareAWSWiring(ctx, gen, isolateHome)
		if err == nil {
			return wiring, nil
		}
		if errors.Is(err, ErrGenerationRetired) {
			lastErr = err
			continue
		}
		return AWSWiring{}, err
	}
	return AWSWiring{}, lastErr
}

func (w *Workspace) prepareAWSWiring(ctx context.Context, gen *LoadedGeneration, isolateHome bool) (AWSWiring, error) {
	exe, err := installedExecutable()
	if err != nil {
		return AWSWiring{}, err
	}
	process, err := awsProcessLine(exe, w.Path, gen.ID)
	if err != nil {
		return AWSWiring{}, err
	}
	var home string
	if isolateHome {
		home, err = w.ensureAWSHome(ctx, gen)
		if err != nil {
			return AWSWiring{}, err
		}
	}
	configPath, err := w.writeGeneratedConfig(ctx, gen.ID, awsConfigFilename, []byte(awsConfigContent(process)))
	if err != nil {
		return AWSWiring{}, err
	}
	return AWSWiring{configPath: configPath, home: home, generation: gen.ID}, nil
}

// awsConfigContent never reads AWS config from the caller. Only Bastion
// process belongs in this profile. AWS handles region and endpoint flags/env.
func awsConfigContent(process string) string {
	if process == "" {
		return "[default]\n"
	}
	return "[default]\ncredential_process = " + process + "\n"
}
