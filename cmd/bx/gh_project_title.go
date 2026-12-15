package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// ghProjectTitleContext is the gh 2.107.0 command whose wording a project
// title that matches no project takes.
type ghProjectTitleContext int

const (
	// issue create and pr create: pkg/cmd/pr/shared/params.go
	// AddMetadataToIssueParams wraps api.ProjectTitlesToPaths.
	ghProjectTitleOnCreate ghProjectTitleContext = iota
	// pr edit: the error of api.ProjectTitlesToPaths as it is.
	ghProjectTitleOnPREdit
	// issue edit: pkg/cmd/issue/edit reports the failed issue and a count.
	ghProjectTitleOnIssueEdit
)

// reportGHProjectTitleError prints err as gh 2.107.0 does when it is the
// Bxtion's project_not_found refusal naming one of the titles the agent
// sent ('%s' not found, api/queries_repo.go), and as any Bxtion error
// otherwise.
func reportGHProjectTitleError(stderr io.Writer, err error, sent []string, where ghProjectTitleContext) int {
	var apiErr *gwclient.RemoteAPIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != errcode.ProjectNotFound.String() ||
		!slices.Contains(sent, apiErr.ProjectTitle) {
		return reportGHError(stderr, err)
	}
	// The title printed is the agent's own, matched against what it sent.
	title := sent[slices.Index(sent, apiErr.ProjectTitle)]
	notFound := fmt.Sprintf("'%s' not found", title)
	switch where {
	case ghProjectTitleOnCreate:
		fmt.Fprintf(stderr, "could not add to project: %s\n", notFound)
	case ghProjectTitleOnIssueEdit:
		if apiErr.ItemURL == "" {
			return reportGHError(stderr, err)
		}
		fmt.Fprintf(stderr, "failed to update %s: %s\nfailed to update 1 issue\n", apiErr.ItemURL, notFound)
	default:
		fmt.Fprintln(stderr, notFound)
	}
	return exitGHError
}
