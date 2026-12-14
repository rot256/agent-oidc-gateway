// Package githubscopes answers GraphQL queries as GitHub answers a classic
// personal access token that lacks an OAuth scope a selected field needs.
//
// GitHub checks a classic token's scopes against the query before it runs
// it. A query that selects a field the token's scopes do not cover is
// refused whole: HTTP 200, no data, and one INSUFFICIENT_SCOPES error per
// such field that names the field and points at it with a location, but
// has no path. Recorded against github.com on 2026-12-14 with a token with
// scopes repo and workflow:
//
//	projectItems { nodes { id } }
//	{"errors":[{"type":"INSUFFICIENT_SCOPES","locations":[{"line":1,"column":125}],
//	  "message":"Your token has not been granted the required scopes to execute this query. The 'id' field requires one of the following scopes: ['read:project'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens."}]}
//
//	reviewRequests { nodes { requestedReviewer { ... on Team { slug name } } } }
//	two errors, "The 'slug' field requires one of the following scopes:
//	['read:org', 'read:discussion'], ..." and the same for 'name'.
package githubscopes

import (
	"regexp"
	"slices"
	"strings"
)

// Scope lists of the classic tokens the tests model.
var (
	// RepoWorkflow are the scopes of the real-GitHub test's
	// GW_E2E_GITHUB_PAT_NOPROJECT, as a production gateway token may
	// have: no project and no organization scopes.
	RepoWorkflow = []string{"repo", "workflow"}
	// NoProject are gh's login scopes (repo, read:org) and workflow,
	// without the project scopes.
	NoProject = []string{"read:org", "repo", "workflow"}
)

// requirement is a part of a query that GitHub serves only with one of
// scopes: the fields of the selection set after a match of start.
type requirement struct {
	start  *regexp.Regexp
	scopes []string
	// firstOnly: GitHub names only the first field (a project item's
	// fields all need the same scope; it names one).
	firstOnly bool
	// nodes: the fields are those of the connection's nodes.
	nodes bool
}

var (
	requirements = []requirement{
		{start: regexp.MustCompile(`\bprojectItems\b`), scopes: []string{"read:project"}, firstOnly: true, nodes: true},
		{start: regexp.MustCompile(`\.\.\.\s*on\s+Team\s*\{`), scopes: []string{"read:org", "read:discussion"}},
	}
	// implied: scopes that cover another (GitHub's scope hierarchy).
	implied = map[string][]string{
		"read:project":    {"project"},
		"read:org":        {"write:org", "admin:org"},
		"read:discussion": {"write:discussion"},
	}
	reName = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*`)
)

// ProjectRefusal is Refusal for a token with the NoProject scopes.
func ProjectRefusal(query string) (map[string]any, bool) {
	return Refusal(query, NoProject...)
}

// Refusal returns GitHub's answer to query for a classic token with scopes
// granted, and whether GitHub refuses the query.
func Refusal(query string, granted ...string) (map[string]any, bool) {
	var errs []any
	for _, req := range requirements {
		if covered(req.scopes, granted) {
			continue
		}
		for _, loc := range req.start.FindAllStringIndex(query, -1) {
			open := strings.IndexByte(query[loc[1]-1:], '{')
			if open < 0 {
				continue
			}
			body := loc[1] - 1 + open
			if req.nodes {
				if n := strings.Index(query[body:], "nodes"); n >= 0 {
					if b := strings.IndexByte(query[body+n:], '{'); b >= 0 {
						body += n + b
					}
				}
			}
			for _, offset := range fieldOffsets(query, body) {
				field := reName.FindString(query[offset:])
				line, column := Location(query, offset)
				errs = append(errs, map[string]any{
					"type":      "INSUFFICIENT_SCOPES",
					"locations": []any{map[string]any{"line": line, "column": column}},
					"message": "Your token has not been granted the required scopes to execute this query. The '" + field +
						"' field requires one of the following scopes: [" + quoted(req.scopes) + "], but your token has only been granted the: [" +
						quoted(granted) + "] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.",
				})
				if req.firstOnly {
					break
				}
			}
		}
	}
	if len(errs) == 0 {
		return nil, false
	}
	return map[string]any{"errors": errs}, true
}

func covered(scopes, granted []string) bool {
	for _, s := range scopes {
		if slices.Contains(granted, s) || slices.ContainsFunc(implied[s], func(i string) bool { return slices.Contains(granted, i) }) {
			return true
		}
	}
	return false
}

// fieldOffsets returns the offsets of the fields directly inside the
// selection set opening at query[open] ('{'), skipping arguments, nested
// selection sets and fragments.
func fieldOffsets(query string, open int) []int {
	var out []int
	depth, parens := 0, 0
	for i := open; i < len(query); i++ {
		switch c := query[i]; {
		case c == '(':
			parens++
		case c == ')':
			parens--
		case parens > 0:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return out
			}
		case depth == 1 && reName.MatchString(query[i:]) && (i == 0 || !isNameByte(query[i-1]) && query[i-1] != '.' && query[i-1] != '$'):
			name := reName.FindString(query[i:])
			if isFragmentKeyword(query, i) {
				i += len(name) - 1
				continue
			}
			// An alias "a: field" names the field after the colon.
			rest := strings.TrimLeft(query[i+len(name):], " \t\n")
			if strings.HasPrefix(rest, ":") {
				i += len(name)
				continue
			}
			out = append(out, i)
			i += len(name) - 1
		}
	}
	return out
}

// isFragmentKeyword reports whether the name at i is the "on" or the type
// of an inline fragment ("... on Type").
func isFragmentKeyword(query string, i int) bool {
	before := strings.TrimRight(query[:i], " \t\n")
	return strings.HasSuffix(before, "...") || strings.HasSuffix(before, "... on") || strings.HasSuffix(before, "...on")
}

func isNameByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func quoted(scopes []string) string {
	q := make([]string, len(scopes))
	for i, s := range scopes {
		q[i] = "'" + s + "'"
	}
	return strings.Join(q, ", ")
}

// Location returns the 1-based line and column of the byte at offset in
// query, as GraphQL error locations give them.
func Location(query string, offset int) (line, column int) {
	before := query[:offset]
	line = strings.Count(before, "\n") + 1
	column = offset - (strings.LastIndexByte(before, '\n') + 1) + 1
	return line, column
}
