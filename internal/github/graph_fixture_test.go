package github

import (
	"encoding/json"
	"net/http"
	"strings"
)

type graphTestRequest struct {
	Query     string
	Variables struct {
		Number int
		Cursor string
	}
}

func testGraphRequest(r *http.Request) graphTestRequest {
	var request graphTestRequest
	if r.GetBody == nil {
		return request
	}
	body, err := r.GetBody()
	if err != nil {
		return request
	}
	defer body.Close()
	_ = json.NewDecoder(body).Decode(&request)
	return request
}

func graphItemResponse(repoID int64, item any) map[string]any {
	return map[string]any{"data": map[string]any{"repository": map[string]any{"databaseId": repoID, "nameWithOwner": "acme/widgets", "item": item}}}
}

func graphMergeResponse(n int, repoID int64, head, base, sha string, queue bool) map[string]any {
	return graphItemResponse(repoID, map[string]any{
		"number": n, "baseRefName": base, "headRefName": head, "headRefOid": sha,
		"baseRepository": map[string]any{"databaseId": repoID}, "headRepository": map[string]any{"databaseId": repoID},
		"isInMergeQueue": false, "isMergeQueueEnabled": queue,
	})
}

func graphViewResponse(req graphTestRequest, repoID int64) map[string]any {
	if req.Variables.Cursor != "" {
		return graphItemResponse(repoID, map[string]any{"page": graphPage(2, "", map[string]any{"id": "C2", "body": "second comment"})})
	}
	commentPage := graphPage(0, "")
	if strings.Contains(req.Query, "commentPage: comments(first:") {
		commentPage = graphPage(2, "comments-2", map[string]any{"id": "C1", "body": "first comment"})
	}
	return graphItemResponse(repoID, map[string]any{
		"id": "node-id", "number": req.Variables.Number, "title": "title", "state": "OPEN",
		"assigneePage": graphPage(0, ""), "labelPage": graphPage(0, ""), "projectPage": graphPage(0, ""),
		"reviewPage": graphPage(0, ""), "requestPage": graphPage(0, ""), "commentPage": commentPage,
	})
}

func graphPage(total int, next string, nodes ...any) map[string]any {
	if nodes == nil {
		nodes = []any{}
	}
	var cursor *string
	if next != "" {
		cursor = &next
	}
	return map[string]any{"totalCount": total, "pageInfo": map[string]any{"hasNextPage": next != "", "endCursor": cursor}, "nodes": nodes}
}
