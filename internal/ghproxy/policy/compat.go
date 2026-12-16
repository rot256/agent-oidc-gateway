package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
)

const teamNameAlias = "gwProxyTeamName"

func usesReservedAlias(set ast.SelectionSet) bool {
	for _, sel := range set {
		switch s := sel.(type) {
		case *ast.Field:
			if strings.HasPrefix(s.Alias, reservedPrefix) || usesReservedAlias(s.SelectionSet) {
				return true
			}
		case *ast.InlineFragment:
			if usesReservedAlias(s.SelectionSet) {
				return true
			}
		}
	}
	return false
}

// gh's IssueByNumber selects both IssueState! and PullRequestState! under
// the shared state response key. An Issues grant can read the Issue arm.
// Select the concrete Issue with the same native response name and shape.
func normalizeIssue(f *ast.Field) bool {
	if f.Alias != "issue" || len(f.Directives) != 0 || len(f.SelectionSet) != 3 {
		return false
	}
	typename, ok := f.SelectionSet[0].(*ast.Field)
	if !ok || typename.Name != "__typename" || typename.Alias != "__typename" || len(typename.Arguments) != 0 || len(typename.Directives) != 0 || len(typename.SelectionSet) != 0 {
		return false
	}
	issue, ok := f.SelectionSet[1].(*ast.InlineFragment)
	if !ok || issue.TypeCondition != "Issue" || len(issue.Directives) != 0 {
		return false
	}
	pr, ok := f.SelectionSet[2].(*ast.InlineFragment)
	if !ok || pr.TypeCondition != "PullRequest" || len(pr.Directives) != 0 {
		return false
	}
	f.Name = "issue"
	f.SelectionSet = ast.SelectionSet{typename, issue}
	return true
}

// gh's native reviewer fragment requests name on User and Team. Only the
// latter is non-null, which conflicts under GraphQL response merge rules.
// Rename precisely the native Team field and restore the name in the reply.
func normalizeReviewers(set ast.SelectionSet) bool {
	for _, name := range []string{"reviewRequests", "nodes", "requestedReviewer"} {
		var matched *ast.Field
		for _, sel := range set {
			f, ok := sel.(*ast.Field)
			if ok && f.Name == name && f.Alias == name && len(f.Directives) == 0 {
				if matched != nil {
					return false
				}
				matched = f
			}
		}
		if matched == nil {
			return false
		}
		set = matched.SelectionSet
	}
	var teamName *ast.Field
	var typename, userName bool
	for _, sel := range set {
		if field, ok := sel.(*ast.Field); ok && field.Name == "__typename" && field.Alias == "__typename" && len(field.Directives) == 0 {
			typename = true
		}
		f, ok := sel.(*ast.InlineFragment)
		if !ok || len(f.Directives) != 0 {
			continue
		}
		for _, child := range f.SelectionSet {
			name, ok := child.(*ast.Field)
			if !ok || name.Name != "name" || name.Alias != "name" || len(name.Directives) != 0 {
				continue
			}
			switch f.TypeCondition {
			case "Team":
				if teamName != nil {
					return false
				}
				teamName = name
			case "User":
				userName = true
			}
		}
	}
	if teamName == nil || !typename || !userName {
		return false
	}
	teamName.Alias = teamNameAlias
	return true
}

// RestoreResponse restores native response keys after the compatibility
// transform. It does not check the repository or authorize related data.
func (p *GraphQL) RestoreResponse(data []byte) ([]byte, error) {
	if !p.restoreTeamName {
		return data, nil
	}
	var response map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&response); err != nil {
		return nil, err
	}
	payload := object(response["data"])
	pr := object(object(payload["repository"])["pullRequest"])
	nodes, _ := object(pr["reviewRequests"])["nodes"].([]any)
	for _, node := range nodes {
		reviewer := object(object(node)["requestedReviewer"])
		name, ok := reviewer[teamNameAlias]
		if !ok {
			continue
		}
		if _, present := reviewer["name"]; present || reviewer["__typename"] != "Team" {
			return nil, fmt.Errorf("invalid Team reviewer response")
		}
		reviewer["name"] = name
		delete(reviewer, teamNameAlias)
	}
	if errs, ok := response["errors"].([]any); ok {
		for _, err := range errs {
			path, _ := object(err)["path"].([]any)
			if len(path) == 7 && path[0] == "repository" && path[1] == "pullRequest" && path[2] == "reviewRequests" && path[3] == "nodes" && path[5] == "requestedReviewer" && path[6] == teamNameAlias {
				path[6] = "name"
			}
		}
	}
	return json.Marshal(response)
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
