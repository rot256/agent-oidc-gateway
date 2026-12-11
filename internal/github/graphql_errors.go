package github

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// GraphQLError is a GraphQL response from GitHub that carried errors. Its
// values are upstream values bounded in shape, which the audit log records
// as given under rule 46: an error type that has the shape of GitHub's
// enum (else "other"), and path elements that are list indices or names
// the gateway's own fixed query contains (else "other"). GitHub's messages
// are never kept.
// It matches ErrUpstream with errors.Is, and errChecksForbidden when GitHub
// refused only the check results the query selected.
type GraphQLError struct {
	Errors []GraphQLErrorEntry
}

// GraphQLErrorEntry is one error of a GraphQL response.
type GraphQLErrorEntry struct {
	Type string
	Path []string
}

// errChecksForbidden: GitHub refused the gateway's credential the head
// commit's check results (the statusCheckRollup field of checkSelection)
// and nothing else. GitHub serves
// them only to tokens with Checks and Commit statuses read access, which a
// fine-grained personal access token cannot have.
var errChecksForbidden = errors.New("github: credential cannot read checks")

// checksAlias is the response key checkSelection gives the head commit's
// checks. No other selection uses it.
const checksAlias = "checks"

const graphQLOther = "other"

var (
	reGraphQLErrorType = regexp.MustCompile(`^[A-Z][A-Z_]{0,63}$`)
	reGraphQLName      = regexp.MustCompile(`[_A-Za-z][_0-9A-Za-z]*`)
)

// graphQLLogEntries bounds how many distinct errors logValues names. A list
// read can carry an error for every item (pr list -L 100 with checks gives
// 100 paths that differ only in the list index).
const graphQLLogEntries = 10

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
// named once, and only the first graphQLLogEntries distinct errors are
// named; omitted counts the distinct errors left out.
func (e *GraphQLError) logValues() (types, paths string, omitted int) {
	type key struct{ typ, path string }
	var t, p []string
	seen := make(map[key]bool)
	for _, entry := range e.Errors {
		k := key{entry.Type, strings.Join(entry.Path, ".")}
		if seen[k] {
			continue
		}
		seen[k] = true
		if len(t) == graphQLLogEntries {
			omitted++
			continue
		}
		t = append(t, k.typ)
		p = append(p, k.path)
	}
	return strings.Join(t, ","), strings.Join(p, ","), omitted
}

func graphQLErrorType(t string) string {
	if reGraphQLErrorType.MatchString(t) {
		return t
	}
	return graphQLOther
}

// queryNames returns every GraphQL name in the gateway's own query text:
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
