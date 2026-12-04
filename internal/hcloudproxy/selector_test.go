package hcloudproxy

import "testing"

func TestProveSelectorInScope(t *testing.T) {
	devOnly := []LabelRequirement{{Key: "env", Value: "dev"}}
	devAndTest := []LabelRequirement{
		{Key: "env", Value: "dev"},
		{Key: "env", Value: "test"},
	}
	prefixed := []LabelRequirement{{Key: "example.com/owner", Value: "agent-1"}}

	cases := []struct {
		name     string
		selector string
		granted  []LabelRequirement
		want     bool
	}{
		{"exact_eq", "env=dev", devOnly, true},
		{"exact_eqeq", "env==dev", devOnly, true},
		{"eq_with_spaces", " env = dev ", devOnly, true},
		{"conjunction_proves_scope", "env=dev,role=web", devOnly, true},
		{"conjunction_second_clause", "role=web,env==dev,!legacy", devOnly, true},
		{"conjunction_with_neq", "env=dev,tier!=db", devOnly, true},
		{"singleton_in", "env in (dev)", devOnly, true},
		{"multi_in_all_granted", "env in (dev, test)", devAndTest, true},
		{"prefixed_key", "example.com/owner=agent-1,role=web", prefixed, true},

		// Must be REFUSED:
		{"empty", "", devOnly, false},
		{"whitespace_only", "   ", devOnly, false},
		{"wrong_value", "env=prod", devOnly, false},
		{"different_key", "role=web", devOnly, false},
		{"existence_only", "env", devOnly, false},
		{"negated_existence", "!env", devOnly, false},
		{"not_equals", "env!=prod", devOnly, false},
		{"notin", "env notin (prod)", devOnly, false},
		{"in_includes_ungranted", "env in (dev, prod)", devOnly, false},
		{"empty_in_set", "env in ()", devOnly, false},
		{"trailing_comma", "env=dev,", devOnly, false},
		{"leading_comma", ",env=dev", devOnly, false},
		{"double_comma", "env=dev,,role=web", devOnly, false},
		{"unclosed_paren", "env in (dev", devOnly, false},
		{"nested_paren", "env in ((dev))", devOnly, false},
		{"or_syntax_rejected", "env=dev||env=prod", devOnly, false},
		{"semicolon_rejected", "env=dev;role=web", devOnly, false},
		{"control_char", "env=dev\n", devOnly, false},
		{"no_grants", "env=dev", nil, false},
		{"unknown_op", "env like (dev)", devOnly, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ProveSelectorInScope(tc.selector, tc.granted)
			if got != tc.want {
				t.Errorf("ProveSelectorInScope(%q, %+v) = %v, want %v", tc.selector, tc.granted, got, tc.want)
			}
		})
	}
}
