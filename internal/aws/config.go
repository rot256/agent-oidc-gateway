package aws

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

const (
	Permission         = "aws:assume"
	Endpoint           = "/aws/creds/"
	minDurationSeconds = 900
	// The default credential chain may use a role, which limits chaining to an hour.
	maxDurationSeconds = 3600
)

// IsPermission reports whether p is the AWS permission.
func IsPermission(p string) bool {
	return p == Permission
}

type Config struct {
	Region          string              `yaml:"region,omitempty"`
	AccessKeyID     string              `yaml:"access_key_id,omitempty"`
	SecretAccessKey string              `yaml:"secret_access_key,omitempty"`
	Templates       map[string]Template `yaml:"templates,omitempty"`
}

type Template struct {
	RoleARN            string   `yaml:"role_arn"`
	ExternalID         string   `yaml:"external_id,omitempty"`
	SessionPolicy      string   `yaml:"session_policy"`
	AllowedRegions     []string `yaml:"allowed_regions,omitempty"`
	MaxDurationSeconds int      `yaml:"max_duration_seconds,omitempty"`
	Description        string   `yaml:"description,omitempty"`
}

var roleARN = regexp.MustCompile(`^arn:[a-z0-9-]+:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)

func (c Config) Validate() error {
	if (c.AccessKeyID == "") != (c.SecretAccessKey == "") {
		return cfgval.Check("aws.access_key_id and aws.secret_access_key must be configured together", fmt.Errorf("aws: set both access_key_id and secret_access_key or leave both unset"))
	}
	for name, template := range c.Templates {
		if !templateName.MatchString(name) {
			return cfgval.Check("aws.templates contains an invalid template name", fmt.Errorf("aws: invalid template name %q", name))
		}
		if !roleARN.MatchString(template.RoleARN) {
			return cfgval.Check("aws.templates.*.role_arn must be an IAM role ARN", fmt.Errorf("aws: template %q requires an IAM role ARN", name))
		}
		if template.MaxDurationSeconds != 0 &&
			(template.MaxDurationSeconds < minDurationSeconds || template.MaxDurationSeconds > maxDurationSeconds) {
			return cfgval.Check("aws.templates.*.max_duration_seconds must be between 900 and 3600", fmt.Errorf("aws: template %q max_duration_seconds must be between %d and %d", name, minDurationSeconds, maxDurationSeconds))
		}
		if !strings.HasPrefix(strings.TrimSpace(template.SessionPolicy), "{") || !json.Valid([]byte(template.SessionPolicy)) {
			return cfgval.Check("aws.templates.*.session_policy must be a JSON object", fmt.Errorf("aws: template %q session_policy must be a JSON object", name))
		}
	}
	return nil
}

// CatalogTemplates returns the configured template names. The set is never
// nil, so a grant catalog built from a config without templates rejects
// every template.
func CatalogTemplates(c Config) map[string]struct{} {
	set := make(map[string]struct{}, len(c.Templates))
	for name := range c.Templates {
		set[name] = struct{}{}
	}
	return set
}

func (t Template) durationLimit() int {
	if t.MaxDurationSeconds == 0 {
		return minDurationSeconds
	}
	return t.MaxDurationSeconds
}

// TemplateDescription is the public inventory of a role template.
type TemplateDescription struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

func (c Config) DescribeTemplates() []TemplateDescription {
	names := make([]string, 0, len(c.Templates))
	for name := range c.Templates {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]TemplateDescription, 0, len(names))
	for _, name := range names {
		out = append(out, TemplateDescription{Name: name, Description: c.Templates[name].Description})
	}
	return out
}
