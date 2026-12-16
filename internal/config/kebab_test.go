package config

import (
	"errors"
	"strings"
	"testing"
)

func TestSnakeCaseConfigKeysAreRefused(t *testing.T) {
	for _, test := range []struct {
		name, input, field, replacement string
	}{
		{"top level", "status_page: {}\n", "status_page", "status-page"},
		{"nested", "agent-identity:\n  ca_cert: encrypted\n", "ca_cert", "ca-cert"},
		{"access mapping", "access:\n  raw-deploy:\n    - approvers: none\n      max_redemptions: 1\n", "max_redemptions", "max-redemptions"},
		{"field below a repo slug", "github:\n  repos:\n    org/repo_with_underscores:\n      allowed_bases: [main]\n", "allowed_bases", "allowed-bases"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(test.input)
			_, strictErr := ParseStrict(raw)
			_, bootstrapErr := ParseBootstrapStatusPage(raw)
			_, startupErr := StartupLoadOptions(raw, LoadOptions{})
			for _, err := range []error{strictErr, bootstrapErr, startupErr} {
				var styleErr *YAMLKeyStyleError
				if !errors.As(err, &styleErr) || styleErr.Field != test.field ||
					!strings.Contains(err.Error(), "use \""+test.replacement+"\"") {
					t.Fatalf("want a key error naming %q and its replacement %q, got %v", test.field, test.replacement, err)
				}
			}
		})
	}
}

func TestKebabCaseCredentialGroupNames(t *testing.T) {
	for _, name := range []string{"repo_read", "RepoRead", "repo--read"} {
		c := Config{CredentialGroups: map[string][]string{
			name: {"github:contents:read example/*"},
		}}
		var aclErr *ACLError
		if err := c.validateACL(); !errors.As(err, &aclErr) || aclErr.Reason != ACLInvalidGroupName {
			t.Errorf("group %q: want an invalid group name error, got %v", name, err)
		}
	}
}
