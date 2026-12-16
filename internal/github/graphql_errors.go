package github

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// GraphQLError is a GraphQL response from GitHub that carried errors. It
// keeps only values whose shape Baxter has checked, so the audit log
// can record them as given: an error type that has the shape of GitHub's
// enum (else "other"), and path elements that are list indices or names
// Baxter's own fixed query contains (else "other"). GitHub's messages
// are never kept.
// It matches ErrUpstream with errors.Is, errChecksForbidden when GitHub
// refused only the check results the query selected, and
// errUpstreamForbidden when GitHub refused the query with FORBIDDEN errors
// only, not all of them at the check results, and errInsufficientScopes
// when GitHub refused it with INSUFFICIENT_SCOPES errors only.
type GraphQLError struct {
	Errors []GraphQLErrorEntry
	// rateLimitWait records the retry wait parsed from the original GraphQL
	// response headers (Retry-After / X-RateLimit-Reset) so a mixed response
	// whose ignorable project errors are stripped still classifies surviving
	// RATE_LIMITED errors with the original timing.
	rateLimitWait time.Duration
}

// GraphQLErrorEntry is one error of a GraphQL response.
type GraphQLErrorEntry struct {
	Type string
	Path []string
	// Scope is, for an INSUFFICIENT_SCOPES error, the classic-token scope
	// identified by a query location or a recognized required-scope
	// diagnostic. Empty when neither identifies a known selection.
	Scope string
}

// GraphQLLocation is a 1-based line and column in a GraphQL query.
type GraphQLLocation struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

// errChecksForbidden: GitHub refused Baxter's credential the head
// commit's check results (the statusCheckRollup field of checkSelection)
// and nothing else. GitHub serves them only to tokens with Checks and
// Commit statuses read access, which a fine-grained personal access token
// cannot have.
var errChecksForbidden = errors.New("github: credential cannot read checks")

// errUpstreamForbidden: GitHub refused the request as forbidden, with a
// GraphQL FORBIDDEN error or a REST 403 that is not a rate limit. Retrying
// does not change the answer: Baxter's credential lacks the
// permission, or GitHub does not allow the action on the target.
var errUpstreamForbidden = errors.New("github: request forbidden")

// errInsufficientScopes: GitHub refused the whole query because the
// Baxter's credential, a classic personal access token, lacks an OAuth
// scope a selected field needs. GitHub checks scopes before it runs the
// query, so it returns no data and INSUFFICIENT_SCOPES errors with
// locations but no path. Retrying does not change the answer.
var errInsufficientScopes = errors.New("github: credential lacks an OAuth scope the query needs")

// checksAlias is the response key checkSelection gives the head commit's
// checks. No other selection uses it.
const checksAlias = "checks"

const graphQLOther = "other"

var (
	reGraphQLErrorType = regexp.MustCompile(`^[A-Z][A-Z_]{0,63}$`)
	reGraphQLName      = regexp.MustCompile(`[_A-Za-z][_0-9A-Za-z]*`)
)

// Bounds on what logValues names. A list read can carry an error for every
// item (pr list -L 100 with checks gives 100 paths that differ only in the
// list index), and GitHub's paths can be arbitrarily deep: at most
// graphQLLogEntries distinct errors are named, each path with at most
// graphQLLogPathDepth elements, and no more than graphQLLogBytes of types
// and paths in all.
const (
	graphQLLogEntries   = 10
	graphQLLogPathDepth = 16
	graphQLLogBytes     = 2048
)

func (e *GraphQLError) Error() string {
	types, paths, omitted := e.logValues()
	msg := "github: GraphQL error (types " + types + ", paths " + paths
	if omitted > 0 {
		msg += ", " + strconv.Itoa(omitted) + " more"
	}
	return msg + ")"
}

func (e *GraphQLError) Is(target error) bool {
	switch target {
	case ErrUpstream:
		return true
	case errChecksForbidden:
		if len(e.Errors) == 0 {
			return false
		}
		for _, entry := range e.Errors {
			if entry.Type != "FORBIDDEN" || !isChecksRollupPath(entry.Path) {
				return false
			}
		}
		return true
	case errUpstreamForbidden:
		return len(e.Errors) > 0 && e.allOfType("FORBIDDEN") && !e.Is(errChecksForbidden)
	case errInsufficientScopes:
		return len(e.Errors) > 0 && e.allOfType("INSUFFICIENT_SCOPES")
	}
	return false
}

// isChecksRollupPath reports whether path ends at the statusCheckRollup
// field of checkSelection: checks.nodes.<index>.commit.statusCheckRollup.
func isChecksRollupPath(path []string) bool {
	n := len(path)
	if n < 5 {
		return false
	}
	_, err := strconv.Atoi(path[n-3])
	return path[n-5] == checksAlias && path[n-4] == "nodes" && err == nil &&
		path[n-2] == "commit" && path[n-1] == "statusCheckRollup"
}

// classify maps a GraphQLError to the same typed APIError used for unmixed
// GraphQL responses when every error is NOT_FOUND (404) or RATE_LIMITED (429
// with the original response's retry wait); otherwise it returns e unchanged.
func (e *GraphQLError) classify() error {
	if len(e.Errors) == 0 {
		return e
	}
	// Not found is an expected outcome, answered with 404 like a REST read.
	if e.allOfType("NOT_FOUND") {
		return &APIError{StatusCode: http.StatusNotFound}
	}
	// GitHub answers an exhausted GraphQL primary rate limit with HTTP 200,
	// a RATE_LIMITED error, and rate-limit headers.
	if e.allOfType("RATE_LIMITED") {
		return &APIError{StatusCode: http.StatusTooManyRequests, RateLimited: true, RetryAfter: e.rateLimitWait}
	}
	return e
}

// withoutIgnorableProjectErrors splits out errors that gh ignores when
// reading project items on a view (FORBIDDEN at or below prefix, or
// INSUFFICIENT_SCOPES pointing into the projectItems selection) and returns
// the remaining errors along with whether any ignorable project error was
// seen.
func (e *GraphQLError) withoutIgnorableProjectErrors(prefix ...string) (remaining []GraphQLErrorEntry, ignored bool) {
	for _, entry := range e.Errors {
		isForbiddenProject := entry.Type == "FORBIDDEN" && len(entry.Path) >= len(prefix) && slices.Equal(entry.Path[:len(prefix)], prefix)
		isMissingProjectScope := entry.Type == "INSUFFICIENT_SCOPES" && entry.Scope == "read:project"
		if isForbiddenProject || isMissingProjectScope {
			ignored = true
			continue
		}
		remaining = append(remaining, entry)
	}
	return remaining, ignored
}

// scopeSelections are the parts of Baxter's queries GitHub serves a
// classic personal access token only with a scope beyond repo: project
// items need read:project (or project), the fields of a team (a review
// requested from a team) read:org (or read:discussion, or the write and
// admin variants). Each starts at its marker and ends with the selection
// set that follows it.
var scopeSelections = []struct{ marker, scope string }{
	{"projectPage: projectItems", "read:project"},
	{"projectItems", "read:project"},
	{"... on Team {", "read:org"},
}

// selectionScope returns the scope of the scopeSelections entry whose
// selection in query contains offset, or "".
func selectionScope(query string, offset int) string {
	for _, sel := range scopeSelections {
		for from := 0; ; {
			i := strings.Index(query[from:], sel.marker)
			if i < 0 {
				break
			}
			start := from + i
			end := selectionEnd(query, start+len(sel.marker)-1)
			if offset >= start && offset < end {
				return sel.scope
			}
			from = start + len(sel.marker)
		}
	}
	return ""
}

// selectionEnd returns the offset just past the selection set that opens
// at or after from, or len(query) if it does not close.
func selectionEnd(query string, from int) int {
	depth := 0
	for i := from; i < len(query); i++ {
		switch query[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(query)
}

// errorScope returns the scope every location of an INSUFFICIENT_SCOPES
// error in query needs, or "" when a location points outside
// scopeSelections or they need different scopes.
func errorScope(query string, locations []GraphQLLocation) string {
	scope := ""
	for _, loc := range locations {
		offset, ok := queryOffset(query, loc)
		if !ok {
			return ""
		}
		s := selectionScope(query, offset)
		if s == "" || scope != "" && s != scope {
			return ""
		}
		scope = s
	}
	return scope
}

// diagnosticScope handles refusals with no query locations. Match
// only the required scopes, never the list of scopes the token already has.
// Retain only a known scope for a selection present in our own query.
func diagnosticScope(query, message string) string {
	_, rest, ok := strings.Cut(message, "' field requires one of the following scopes: [")
	if !ok {
		return ""
	}
	required, _, ok := strings.Cut(rest, "], but your token has only been granted the:")
	if !ok {
		return ""
	}
	switch required {
	case "'read:project'":
		if strings.Contains(query, "projectItems") {
			return "read:project"
		}
	case "'read:org'", "'read:org', 'read:discussion'":
		if strings.Contains(query, "... on Team {") {
			return "read:org"
		}
	}
	return ""
}

// missingScopes returns the scopes GitHub refused the query for, sorted,
// when every error is INSUFFICIENT_SCOPES with a recognized scope;
// otherwise nil.
func (e *GraphQLError) missingScopes() []string {
	if len(e.Errors) == 0 || !e.allOfType("INSUFFICIENT_SCOPES") {
		return nil
	}
	var scopes []string
	for _, entry := range e.Errors {
		if entry.Scope == "" {
			return nil
		}
		if !slices.Contains(scopes, entry.Scope) {
			scopes = append(scopes, entry.Scope)
		}
	}
	slices.Sort(scopes)
	return scopes
}

// queryOffset returns the byte offset in query of a GraphQL location. The
// Baxter's queries are ASCII, so a column counts bytes.
func queryOffset(query string, loc GraphQLLocation) (int, bool) {
	if loc.Line < 1 || loc.Column < 1 {
		return 0, false
	}
	lineStart := 0
	for range loc.Line - 1 {
		next := strings.IndexByte(query[lineStart:], '\n')
		if next < 0 {
			return 0, false
		}
		lineStart += next + 1
	}
	lineEnd := len(query)
	if next := strings.IndexByte(query[lineStart:], '\n'); next >= 0 {
		lineEnd = lineStart + next
	}
	offset := lineStart + loc.Column - 1
	if offset >= lineEnd {
		return 0, false
	}
	return offset, true
}

func (e *GraphQLError) allOfType(t string) bool {
	for _, entry := range e.Errors {
		if entry.Type != t {
			return false
		}
	}
	return true
}

// logValues joins the error types and the dotted paths, each list separated
// by commas, for the audit log. Repeated errors (same type and path) are
// named once. A path deeper than graphQLLogPathDepth is cut there and ends
// in ".+<n>", n the number of elements cut. Distinct errors are named in
// order until graphQLLogEntries are named or the next would take types and
// paths past graphQLLogBytes; omitted counts the distinct errors left out.
func (e *GraphQLError) logValues() (types, paths string, omitted int) {
	type key struct{ typ, path string }
	var t, p []string
	size := 0
	seen := make(map[key]bool)
	for _, entry := range e.Errors {
		k := key{entry.Type, strings.Join(entry.Path, ".")}
		if seen[k] {
			continue
		}
		seen[k] = true
		path := graphQLLogPath(entry.Path)
		// Each named error also adds a comma to both lists.
		if omitted > 0 || len(t) == graphQLLogEntries || size+len(k.typ)+len(path)+2 > graphQLLogBytes {
			omitted++
			continue
		}
		size += len(k.typ) + len(path) + 2
		t = append(t, k.typ)
		p = append(p, path)
	}
	return strings.Join(t, ","), strings.Join(p, ","), omitted
}

func graphQLLogPath(path []string) string {
	if len(path) <= graphQLLogPathDepth {
		return strings.Join(path, ".")
	}
	return strings.Join(path[:graphQLLogPathDepth], ".") + ".+" + strconv.Itoa(len(path)-graphQLLogPathDepth)
}

func graphQLErrorType(t string) string {
	if reGraphQLErrorType.MatchString(t) {
		return t
	}
	return graphQLOther
}

// queryNames returns every GraphQL name in Baxter's own query text:
// field names, aliases, types and keywords.
func queryNames(query string) map[string]bool {
	names := make(map[string]bool)
	for _, name := range reGraphQLName.FindAllString(query, -1) {
		names[name] = true
	}
	return names
}

func graphQLErrorPath(raw []json.RawMessage, names map[string]bool) []string {
	path := make([]string, 0, len(raw))
	for _, element := range raw {
		// Pointers tell a JSON null, which leaves them nil, from a name or
		// an index; null is logged as other.
		var name *string
		var index *int
		switch {
		case json.Unmarshal(element, &name) == nil && name != nil && names[*name]:
			path = append(path, *name)
		case json.Unmarshal(element, &index) == nil && index != nil && *index >= 0:
			path = append(path, strconv.Itoa(*index))
		default:
			path = append(path, graphQLOther)
		}
	}
	return path
}
