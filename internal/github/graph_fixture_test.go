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
	return graphMergeResponseWithDefault(n, repoID, "main", head, base, sha, queue)
}

func graphMergeResponseWithDefault(n int, repoID int64, defaultBranch, head, base, sha string, queue bool) map[string]any {
	resp := graphItemResponse(repoID, map[string]any{
		"number": n, "baseRefName": base, "headRefName": head, "headRefOid": sha,
		"baseRepository": map[string]any{"databaseId": repoID}, "headRepository": map[string]any{"databaseId": repoID},
		"isInMergeQueue": false, "isMergeQueueEnabled": queue,
	})
	resp["data"].(map[string]any)["repository"].(map[string]any)["defaultBranchRef"] = map[string]any{"name": defaultBranch}
	return resp
}

func graphViewResponse(req graphTestRequest, repoID int64) map[string]any {
	if req.Variables.Cursor != "" {
		return graphItemResponse(repoID, map[string]any{"id": "node-id", "page": graphPage(2, "", graphComment("C2", "second comment"))})
	}
	commentPage := graphPage(0, "")
	if strings.Contains(req.Query, "commentPage: comments(first:") {
		commentPage = graphPage(2, "comments-2", graphComment("C1", "first comment"))
	}
	return graphItemResponse(repoID, map[string]any{
		"id": "node-id", "number": req.Variables.Number, "title": "title", "state": "OPEN", "body": "", "closed": false,
		"url": "https://github.com/acme/widgets/issues/7", "authorAssociation": "OWNER", "createdAt": fixtureDate, "updatedAt": fixtureDate,
		"reactionGroups": []any{}, "additions": 0, "deletions": 0, "changedFiles": 0,
		"isDraft": false, "merged": false, "isCrossRepository": false, "maintainerCanModify": false,
		"baseRefName": "main", "headRefName": "feature", "baseRefOid": concHeadSHA, "headRefOid": concHeadSHA,
		"mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN", "checks": graphCheckPage(nil),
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

const fixtureDate = "2024-01-01T00:00:00Z"

func graphComment(id, body string) map[string]any {
	return map[string]any{"id": id, "body": body, "createdAt": fixtureDate, "url": "https://github.com/acme/widgets/issues/7#comment", "authorAssociation": "OWNER"}
}

func graphCheckPage(page any) map[string]any {
	var rollup any
	if page != nil {
		rollup = map[string]any{"page": page}
	}
	return map[string]any{"nodes": []any{map[string]any{"commit": map[string]any{
		"oid": concHeadSHA, "statusCheckRollup": rollup,
	}}}}
}
