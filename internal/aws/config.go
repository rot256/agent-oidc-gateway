package aws

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// Scoped grants and full access use separate IAM roles. Only Baxter
// can assume either role using the operator's configured identity.
type Config struct {
	RoleARN         string        `yaml:"role-arn,omitempty"`
	FullRoleARN     string        `yaml:"full-role-arn,omitempty"`
	Region          string        `yaml:"region,omitempty"`
	STSEndpointURL  string        `yaml:"sts-endpoint-url,omitempty"`
	AccessKeyID     string        `yaml:"access-key-id,omitempty"`
	SecretAccessKey secret.String `yaml:"secret-access-key,omitempty"`
}

var roleARN = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)

func (c Config) Validate() error {
	if c.RoleARN != "" && !roleARN.MatchString(c.RoleARN) {
		return cfgval.Check("aws.role-arn must be a commercial AWS IAM role ARN", fmt.Errorf("aws: invalid role ARN"))
	}
	if c.FullRoleARN != "" {
		if !roleARN.MatchString(c.FullRoleARN) || strings.EqualFold(c.FullRoleARN, c.RoleARN) {
			return cfgval.Check("aws.full-role-arn must name a dedicated IAM role", fmt.Errorf("aws: invalid or shared full role"))
		}
		if c.RoleARN != "" && strings.Split(c.FullRoleARN, ":")[4] != c.Account() {
			return cfgval.Check("aws roles must use the same account", fmt.Errorf("aws: changing roles must preserve the target account"))
		}
	}
	if c.Region != "" && !commercialRegion.MatchString(c.Region) {
		return cfgval.Check("aws.region must be a commercial AWS region", fmt.Errorf("aws: invalid STS region"))
	}
	if strings.TrimSpace(c.STSEndpointURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("aws.sts-endpoint-url", c.STSEndpointURL); err != nil {
			return err
		}
	}
	if (c.AccessKeyID == "") != c.SecretAccessKey.IsEmpty() {
		return cfgval.Check("aws.access-key-id and aws.secret-access-key must be configured together", fmt.Errorf("aws: set both access-key-id and secret-access-key or leave both unset"))
	}
	return nil
}

// RoleFor never substitutes a broader role for a missing one.
func (c Config) RoleFor(permission string) string {
	if permission == PermFull {
		return c.FullRoleARN
	}
	return c.RoleARN
}

func (c Config) Enabled() bool { return c.RoleARN != "" || c.FullRoleARN != "" }

// Account returns the owner of the configured role.
func (c Config) Account() string {
	if !roleARN.MatchString(c.RoleARN) {
		return ""
	}
	return strings.Split(c.RoleARN, ":")[4]
}

func CredentialSummaries(c Config, loadedAt time.Time) []cfgval.CredentialSummary {
	if strings.TrimSpace(c.AccessKeyID) != "" {
		return []cfgval.CredentialSummary{{Name: "aws_access_key", Type: "aws-access-key", LoadedAt: loadedAt}}
	}
	if c.Enabled() {
		return []cfgval.CredentialSummary{{Name: "aws_sts", Type: "aws-credential-chain", LoadedAt: loadedAt}}
	}
	return nil
}
