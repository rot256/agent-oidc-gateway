// Package githubscopes answers GraphQL queries as GitHub answers a classic
// personal access token that lacks an OAuth scope a selected field needs.
//
// GitHub checks a classic token's scopes against the query before it runs
// it. A query that selects a field the token's scopes do not cover is
// refused whole: HTTP 200, no data, and one INSUFFICIENT_SCOPES error that
// names the field and points at it with a location, but has no path. For a
// token with scopes repo and workflow and a query selecting
// projectItems { nodes { id } }, GitHub answers
//
//	{"errors":[{"type":"INSUFFICIENT_SCOPES","locations":[{"line":1,"column":125}],
//	  "message":"Your token has not been granted the required scopes to execute this query. The 'id' field requires one of the following scopes: ['read:project'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens."}]}
//
// (recorded against github.com on 2026-12-14).
package githubscopes

import (
	"regexp"
	"strings"
)

// Granted is the scope list of the token the refusals describe: a classic
// token with repo and workflow, the scopes of the real-GitHub test's
// GW_E2E_GITHUB_PAT_NOPROJECT.
var Granted = []string{"repo", "workflow"}

var (
	reProjectItems = regexp.MustCompile(`\bprojectItems\b`)
	reName         = regexp.MustCompile(`[_A-Za-z][_0-9A-Za-z]*`)
)

// ProjectRefusal returns GitHub's answer to query for a classic token
// without read:project, and whether GitHub refuses it: it does when the
// query selects projectItems on an issue or pull request. The error points
// at the first field of the first project item selected, as GitHub's does.
func ProjectRefusal(query string) (map[string]any, bool) {
	loc := reProjectItems.FindStringIndex(query)
	if loc == nil {
		return nil, false
	}
	// The project item's first field: the first name after "nodes {"
	// (projectItems { nodes { id ... } }), else the first name inside the
	// connection's selection.
	rest := loc[1]
	open := strings.IndexByte(query[rest:], '{')
	if open < 0 {
		return nil, false
	}
	start := rest + open + 1
	if nodes := strings.Index(query[start:], "nodes"); nodes >= 0 {
		if brace := strings.IndexByte(query[start+nodes:], '{'); brace >= 0 {
			start += nodes + brace + 1
		}
	}
	name := reName.FindStringIndex(query[start:])
	if name == nil {
		return nil, false
	}
	offset := start + name[0]
	field := query[offset : start+name[1]]
	line, column := Location(query, offset)
	granted := make([]string, len(Granted))
	for i, s := range Granted {
		granted[i] = "'" + s + "'"
	}
	return map[string]any{"errors": []any{map[string]any{
		"type":      "INSUFFICIENT_SCOPES",
		"locations": []any{map[string]any{"line": line, "column": column}},
		"message": "Your token has not been granted the required scopes to execute this query. The '" + field +
			"' field requires one of the following scopes: ['read:project'], but your token has only been granted the: [" +
			strings.Join(granted, ", ") + "] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.",
	}}}, true
}

// Location returns the 1-based line and column of the byte at offset in
// query, as GraphQL error locations give them.
func Location(query string, offset int) (line, column int) {
	before := query[:offset]
	line = strings.Count(before, "\n") + 1
	column = offset - (strings.LastIndexByte(before, '\n') + 1) + 1
	return line, column
}
