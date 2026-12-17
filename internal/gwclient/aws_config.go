package gwclient

import (
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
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

// The CLI and SDKs see an invocation-local identity. Only the trusted proxy
// can use AWS credentials. Preserve normal program settings for bx run.
func awsEnvironment(parent []string, cli bool, origin string, local secret.String) []string {
	env := make([]string, 0, len(parent)+16)
	bypass := "127.0.0.1,localhost"
	for _, kv := range StripBootstrapEnv(parent) {
		name, value, _ := strings.Cut(kv, "=")
		if awsCredentialEnvName(name) || strings.HasPrefix(name, "AWS_ENDPOINT_URL") {
			continue
		}
		switch name {
		case "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CREDENTIAL_PROFILES_FILE", "AWS_SDK_LOAD_CONFIG", "BOTO_CONFIG", "AWS_EC2_METADATA_DISABLED",
			"AWS_CA_BUNDLE", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_USE_DUALSTACK_ENDPOINT", "AWS_USE_FIPS_ENDPOINT", "AWS_REQUEST_CHECKSUM_CALCULATION", "AWS_RESPONSE_CHECKSUM_VALIDATION", "AWS_DATA_PATH", "AWS_AUTH_SCHEME_PREFERENCE":
			continue
		case "HOME":
			if cli {
				continue
			}
		}
		switch strings.ToUpper(name) {
		case "NO_PROXY":
			if !cli && value != "" {
				bypass += "," + value
			}
			continue
		case "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY":
			if cli {
				continue
			}
		}
		env = append(env, kv)
	}
	if cli {
		env = append(env, "HOME="+isolatedOfflineHome)
	}
	env = append(env, aws.ServiceEndpoints(origin)...)
	return append(env,
		"AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_CREDENTIAL_PROFILES_FILE=/dev/null", "BOTO_CONFIG=/dev/null",
		"AWS_SDK_LOAD_CONFIG=1", "AWS_EC2_METADATA_DISABLED=true",
		"AWS_ENDPOINT_URL="+origin, "AWS_CA_BUNDLE="+localproxy.ChildCAPath,
		"AWS_ACCESS_KEY_ID="+awsLocalID, "AWS_SECRET_ACCESS_KEY=local-placeholder", "AWS_SESSION_TOKEN="+local.Reveal(),
		"AWS_REQUEST_CHECKSUM_CALCULATION=when_required", "AWS_RESPONSE_CHECKSUM_VALIDATION=when_required",
		"NO_PROXY="+bypass, "no_proxy="+bypass)
}

func IsolatedOfflineHome() string { return isolatedOfflineHome }
