package github

import (
	"encoding/json"
	"strings"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

const checkContexts = `contexts { nodes { __typename
	... on StatusContext { id context state targetUrl createdAt description }
	... on CheckRun { id name checkSuite { workflowRun { event workflow { name } } }
		status conclusion startedAt completedAt detailsUrl }
} }`

func checkSelection(cursorVar string) string {
	return `checks: commits(last:1) { nodes { commit { oid statusCheckRollup { ` +
		connectionSelection("page", checkContexts, cursorVar) + ` } } } }`
}

type headChecks struct {
	Nodes []*struct {
		Commit *struct {
			OID    string          `json:"oid"`
			Rollup json.RawMessage `json:"statusCheckRollup"`
		} `json:"commit"`
	} `json:"nodes"`
}

type viewCheck struct {
	api.CheckContext
	ID         string `json:"id"`
	CheckSuite *struct {
		WorkflowRun *struct {
			Event    string `json:"event"`
			Workflow *struct {
				Name string `json:"name"`
			} `json:"workflow"`
		} `json:"workflowRun"`
	} `json:"checkSuite"`
}

func (c headChecks) page(head string) (*graphConnection[viewCheck], error) {
	if c.Nodes != nil && len(c.Nodes) == 0 {
		return nil, nil
	}
	if len(c.Nodes) != 1 || c.Nodes[0] == nil || c.Nodes[0].Commit == nil ||
		!strings.EqualFold(c.Nodes[0].Commit.OID, head) {
		return nil, ErrUpstream
	}
	var rollup *struct {
		Page graphConnection[viewCheck] `json:"page"`
	}
	if err := strictjson.Unmarshal(c.Nodes[0].Commit.Rollup, &rollup); err != nil {
		return nil, ErrUpstream
	}
	if rollup == nil {
		return nil, nil
	}
	return &rollup.Page, nil
}

func (r *viewReader) statusChecks(initial headChecks, head string) ([]api.CheckContext, error) {
	first, err := initial.page(head)
	if err != nil || first == nil {
		return nil, err
	}
	checks, err := viewPages(r, *first, func(c viewCheck) string {
		switch c.Type {
		case "CheckRun":
			if c.CheckRun != nil && c.StatusContext == nil && nonempty(c.Name) && nonempty(c.Status) {
				return c.ID
			}
		case "StatusContext":
			if c.StatusContext != nil && c.CheckRun == nil && nonempty(c.Context) && nonempty(c.State) && nonempty(c.CreatedAt) {
				return c.ID
			}
		}
		return ""
	}, func(cursor string) (graphConnection[viewCheck], error) {
		out, err := viewGraph[struct {
			ID     string     `json:"id"`
			Checks headChecks `json:"checks"`
		}](r, "id "+checkSelection("cursor"), cursor)
		if err != nil {
			return graphConnection[viewCheck]{}, err
		}
		page, err := out.Checks.page(head)
		if err != nil || page == nil || out.ID != r.itemID {
			return graphConnection[viewCheck]{}, ErrUpstream
		}
		return *page, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]api.CheckContext, 0, len(checks))
	for _, c := range checks {
		if c.CheckRun != nil && c.CheckSuite != nil && c.CheckSuite.WorkflowRun != nil {
			run := c.CheckSuite.WorkflowRun
			c.WorkflowEvent = run.Event
			if run.Workflow != nil {
				c.WorkflowName = &run.Workflow.Name
			}
		}
		out = append(out, c.CheckContext)
	}
	return out, nil
}

func nonempty(s *string) bool { return s != nil && *s != "" }
