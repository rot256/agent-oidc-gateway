package githubpolicy

import (
	"errors"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

func TestValidateListAndRunFilters(t *testing.T) {
	// Valid PR, issue, and run filter inputs (including legal git refs with #, @, %).
	if _, q, mNum, hasM, err := ValidateListFilters("Acme/widgets", ListFilters{
		State:    "open",
		Head:     "feature/ok",
		Base:     "main",
		Author:   "octocat",
		Assignee: "hubot",
		Labels:   []string{"bug", "p1"},
		Search:   "render crash",
		Limit:    30,
	}, true); err != nil || hasM || mNum != 0 || !strings.Contains(q, `repo:Acme/widgets is:pr is:open`) {
		t.Fatalf("valid PR list filters failed: q=%q hasM=%v mNum=%d err=%v", q, hasM, mNum, err)
	}

	nested601 := strings.Repeat(strings.Repeat("a", 100)+"/", 5) + strings.Repeat("b", 96)
	for _, branch := range []string{"fix#42", "release/a@b", "100%ok", "release\u00a0", "a\u200db", nested601} {
		if _, _, _, _, err := ValidateListFilters("Acme/widgets", ListFilters{
			State: "open",
			Head:  branch,
			Base:  branch,
		}, true); err != nil {
			t.Fatalf("valid PR list branch %q failed: %v", branch, err)
		}
		if _, q, _, _, err := ValidateListFilters("Acme/widgets", ListFilters{
			State:  "open",
			Head:   branch,
			Base:   branch,
			Author: "octocat",
		}, true); err != nil || !strings.Contains(q, `head:"`+branch+`"`) || !strings.Contains(q, `base:"`+branch+`"`) {
			t.Fatalf("valid PR list search branch %q failed: q=%q err=%v", branch, q, err)
		}
		if err := ValidateCIRunsFilters(githubapi.CIRunsInput{Branch: branch}); err != nil {
			t.Fatalf("valid CI runs branch %q failed: %v", branch, err)
		}
	}

	if _, _, mNum, hasM, err := ValidateListFilters("Acme/widgets", ListFilters{
		State:     "closed",
		Milestone: "12",
		Mention:   "octocat",
		Limit:     100,
	}, false); err != nil || !hasM || mNum != 12 {
		t.Fatalf("valid numeric milestone issue list filters failed: hasM=%v mNum=%d err=%v", hasM, mNum, err)
	}

	if err := ValidateCIRunsFilters(githubapi.CIRunsInput{
		Branch:   "agent/app-2/fix",
		Event:    "push",
		Status:   "completed",
		Workflow: "ci.yml",
		Actor:    "octocat",
		Created:  ">=2024-01-01",
		Commit:   "0123456789abcdef0123456789abcdef01234567",
		Limit:    20,
	}); err != nil {
		t.Fatalf("valid CI runs filters failed: %v", err)
	}

	// Rejected PR/issue list filter inputs (all must trigger client fallback / gateway 400).
	badPR := []ListFilters{
		{Head: "foo..bar"},
		{Base: "foo..bar"},
		{Head: "fork:feat"},
		{Limit: 101},
		{Search: "is:open"},
		{Author: "@me"},
		{Labels: []string{""}},
	}
	for i, f := range badPR {
		if _, _, _, _, err := ValidateListFilters("Acme/widgets", f, true); err == nil {
			t.Fatalf("badPR[%d] (%+v) unexpectedly succeeded", i, f)
		}
	}

	badIssue := []ListFilters{
		{Milestone: "0"},
		{Milestone: "-3"},
		{Milestone: "2147483648"},
		{Milestone: "99999999999999999999999"},
		{Assignee: "@ME"},
		{Mention: "@me"},
		{Milestone: strings.Repeat("m", 257)},
	}
	for i, f := range badIssue {
		if _, _, _, _, err := ValidateListFilters("Acme/widgets", f, false); err == nil {
			t.Fatalf("badIssue[%d] (%+v) unexpectedly succeeded", i, f)
		}
	}

	badRuns := []githubapi.CIRunsInput{
		{Branch: "foo..bar"},
		{Workflow: strings.Repeat("w", 257)},
		{Workflow: ".github/workflows/ci.yml"},
		{Workflow: "0"},
		{Workflow: "-1"},
		{Actor: "@me"},
		{Limit: 101},
	}
	for i, in := range badRuns {
		if err := ValidateCIRunsFilters(in); err == nil {
			t.Fatalf("badRuns[%d] (%+v) unexpectedly succeeded", i, in)
		}
	}

	// Non-UTF-8 branch filter values return a typed invalid_utf8 *RefNameError.
	rawName := "work-\xff"
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"pr_list_head", func() error {
			_, _, _, _, err := ValidateListFilters("Acme/widgets", ListFilters{Head: rawName}, true)
			return err
		}()},
		{"pr_list_base", func() error {
			_, _, _, _, err := ValidateListFilters("Acme/widgets", ListFilters{Base: rawName}, true)
			return err
		}()},
		{"ci_runs_branch", ValidateCIRunsFilters(githubapi.CIRunsInput{Branch: rawName})},
	} {
		if !errors.Is(tc.err, ErrInvalidRefName) {
			t.Fatalf("%s(%q) = %v, want ErrInvalidRefName", tc.name, rawName, tc.err)
		}
		var refErr *RefNameError
		if !errors.As(tc.err, &refErr) || refErr.Reason != RefNameInvalidUTF8 || refErr.Value != rawName {
			t.Fatalf("%s(%q) = %+v, want *RefNameError{Reason:%q Value:%q}", tc.name, rawName, refErr, RefNameInvalidUTF8, rawName)
		}
	}
}
