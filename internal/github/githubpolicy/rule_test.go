package githubpolicy

import (
	"errors"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestParseRuleRepoPatterns(t *testing.T) {
	valid := []struct {
		perm   string
		target string
		opts   []string
		want   string
	}{
		{PermContentsRead, "", nil, ""},
		{PermContentsRead, "*", nil, "*"},
		{PermContentsRead, "Acme/*", nil, "acme/*"},
		{PermContentsRead, "*/App", nil, "*/app"},
		{PermContentsRead, "Acme/App-*", nil, "acme/app-*"},
		{PermContentsWrite, "", nil, ""},
		{PermContentsWrite, "*", nil, "*"},
		{PermContentsWrite, "Acme/*", nil, "acme/*"},
		{PermContentsWrite, "Acme/App@fix#42", nil, "acme/app@fix#42"},
		{PermContentsWrite, "Acme/App@tag:v1#rc1", []string{"update"}, "acme/app@tag:v1#rc1 update"},
		{PermContentsWrite, "Acme/App@release/a@b", nil, "acme/app@release/a@b"},
		{PermContentsWrite, "*@agent/{agent}/*", []string{"delete"}, "*@agent/{agent}/* delete"},
		{PermContentsWrite, "*@tag:v*", []string{"delete", "update"}, "*@tag:v* delete update"},
	}
	for _, tc := range valid {
		got, _, err := ParseRule(tc.perm, tc.target, tc.opts)
		if err != nil {
			t.Errorf("ParseRule(%q, %q, %v) unexpected error: %v", tc.perm, tc.target, tc.opts, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseRule(%q, %q, %v) = %q, want %q", tc.perm, tc.target, tc.opts, got, tc.want)
		}
	}

	invalid := []struct {
		perm   string
		target string
		opts   []string
	}{
		{PermContentsRead, "acme/app#123", nil},
		{PermPullRequestsWrite, "acme/app#123", nil},
		{PermContentsWrite, "acme/app#123", nil},
		{PermContentsWrite, "acme/app#123@main", nil},
		{PermContentsWrite, "acme#1/app@main", nil},
		{PermContentsRead, "acme", nil},
		{PermContentsRead, "acme/a/b", nil},
		{PermContentsRead, "acme/app.git", nil},
		{PermContentsRead, "acme/app!bad", nil},
		{PermContentsRead, "acme/..", nil},
		{PermContentsWrite, "@main", nil},
		{PermContentsWrite, "acme/app@", nil},
	}
	for _, tc := range invalid {
		_, _, err := ParseRule(tc.perm, tc.target, tc.opts)
		if err == nil {
			t.Errorf("ParseRule(%q, %q, %v) = nil, want error", tc.perm, tc.target, tc.opts)
			continue
		}
		if strings.Contains(err.Error(), "#PR") || strings.Contains(err.Error(), "per-item") {
			t.Errorf("ParseRule(%q, %q, %v) used retired #PR diagnostic: %v", tc.perm, tc.target, tc.opts, err)
		}
	}

	if _, err := ParseRepoTarget("acme/app#123"); err == nil {
		t.Fatal("ParseRepoTarget(acme/app#123) = nil, want error")
	} else if strings.Contains(err.Error(), "PR") || strings.Contains(err.Error(), "#PR") {
		t.Fatalf("ParseRepoTarget(acme/app#123) used retired PR diagnostic: %v", err)
	}
}

func TestRepoRuleMatchesRefWithAtAndHash(t *testing.T) {
	_, rr, err := ParseRule(PermContentsWrite, "acme/app@release/*", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, branch := range []string{"release/a@b", "release/fix#42"} {
		pair := grantval.Pair{
			Permission: PermContentsWrite,
			Target: grantval.Target{
				Kind:   grantval.TargetRepoBranch,
				Owner:  "acme",
				Repo:   "app",
				Branch: branch,
			},
		}
		if !rr.MatchesRepo(PermContentsWrite, "bot", pair) {
			t.Errorf("release/* did not match branch %q", branch)
		}
	}
}

func TestWriteOptionAndPolicyTypedErrors(t *testing.T) {
	optionCases := []struct {
		name       string
		fn         func() error
		wantReason WriteOptionReason
		wantOption string
	}{
		{
			name:       "target_duplicate_delete",
			fn:         func() error { _, err := ParseContentsWriteTarget("acme/app@main delete delete"); return err },
			wantReason: WriteOptionDuplicate,
			wantOption: "delete",
		},
		{
			name: "rule_duplicate_delete",
			fn: func() error {
				_, _, err := ParseRule(PermContentsWrite, "acme/app@main", []string{"delete", "delete"})
				return err
			},
			wantReason: WriteOptionDuplicate,
			wantOption: "delete",
		},
		{
			name:       "target_duplicate_update",
			fn:         func() error { _, err := ParseContentsWriteTarget("acme/app@tag:v1 update update"); return err },
			wantReason: WriteOptionDuplicate,
			wantOption: "update",
		},
		{
			name:       "target_update_on_branch",
			fn:         func() error { _, err := ParseContentsWriteTarget("acme/app@main update"); return err },
			wantReason: WriteOptionUnsupported,
			wantOption: "update",
		},
		{
			name: "rule_unknown_option",
			fn: func() error {
				_, _, err := ParseRule(PermContentsWrite, "acme/app@main", []string{"force"})
				return err
			},
			wantReason: WriteOptionUnknown,
			wantOption: "force",
		},
	}
	for _, tc := range optionCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			var optErr *WriteOptionError
			if !errors.As(err, &optErr) || !errors.Is(err, ErrInvalidWriteOption) {
				t.Fatalf("err = %v (%T), want *WriteOptionError", err, err)
			}
			if optErr.Reason != tc.wantReason || optErr.Option != tc.wantOption {
				t.Fatalf("WriteOptionError = {Reason:%q Option:%q}, want {Reason:%q Option:%q}",
					optErr.Reason, optErr.Option, tc.wantReason, tc.wantOption)
			}
		})
	}

	// Verify TargetError and RuleError are also typed and matchable.
	if _, err := ParseRepoTarget("acme/app.git"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("ParseRepoTarget(.git) = %v, want ErrInvalidTarget", err)
	}
	if _, _, err := ParseRule(PermContentsRead, "acme/app@main", nil); !errors.Is(err, ErrInvalidRule) {
		t.Fatalf("ParseRule(read with @) = %v, want ErrInvalidRule", err)
	}
	if _, _, _, _, err := ValidateListFilters("acme/app", ListFilters{State: "bogus"}, true); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("ValidateListFilters(bogus) = %v, want ErrInvalidFilter", err)
	}
}
