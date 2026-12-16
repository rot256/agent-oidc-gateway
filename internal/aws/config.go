package aws

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// The operator selects one role. Each permitted request is signed within
// that role for a single action, region and, where applicable, resource.
type Config struct {
	RoleARN         string        `yaml:"role-arn,omitempty"`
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
	if c.RoleARN != "" {
		return []cfgval.CredentialSummary{{Name: "aws_sts", Type: "aws-credential-chain", LoadedAt: loadedAt}}
	}
	return nil
}
