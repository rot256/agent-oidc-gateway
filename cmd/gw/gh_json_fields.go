package main

// gh 2.107.0's complete --json field lists, as "gh <command> --json" prints
// them (sorted, as gh lists them in its errors). gw gh refuses a field outside these lists locally, with
// gh's own message; a field gh knows but gw gh does not serve is refused
// as not supported through the gateway. TestGHJSONFieldListsMatchOracle pins them against the gh
// 2.107.0 oracle.
var (
	// cli/cli v2.107.0 api/query_builder.go PullRequestFields (pr view, pr list).
	ghPRJSONFields = []string{
		"additions",
		"assignees",
		"author",
		"autoMergeRequest",
		"baseRefName",
		"baseRefOid",
		"body",
		"changedFiles",
		"closed",
		"closedAt",
		"closingIssuesReferences",
		"comments",
		"commits",
		"createdAt",
		"deletions",
		"files",
		"fullDatabaseId",
		"headRefName",
		"headRefOid",
		"headRepository",
		"headRepositoryOwner",
		"id",
		"isCrossRepository",
		"isDraft",
		"labels",
		"latestReviews",
		"maintainerCanModify",
		"mergeCommit",
		"mergeStateStatus",
		"mergeable",
		"mergedAt",
		"mergedBy",
		"milestone",
		"number",
		"potentialMergeCommit",
		"projectCards",
		"projectItems",
		"reactionGroups",
		"reviewDecision",
		"reviewRequests",
		"reviews",
		"state",
		"statusCheckRollup",
		"title",
		"updatedAt",
		"url",
	}

	// cli/cli v2.107.0 api/query_builder.go IssueFields (issue view, issue list).
	ghIssueJSONFields = []string{
		"assignees",
		"author",
		"blockedBy",
		"blocking",
		"body",
		"closed",
		"closedAt",
		"closedByPullRequestsReferences",
		"comments",
		"createdAt",
		"id",
		"isPinned",
		"issueType",
		"labels",
		"milestone",
		"number",
		"parent",
		"projectCards",
		"projectItems",
		"reactionGroups",
		"state",
		"stateReason",
		"subIssues",
		"subIssuesSummary",
		"title",
		"updatedAt",
		"url",
	}

	// cli/cli v2.107.0 pkg/cmd/run/shared/shared.go RunFields (run list).
	ghRunListJSONFields = []string{
		"attempt",
		"conclusion",
		"createdAt",
		"databaseId",
		"displayTitle",
		"event",
		"headBranch",
		"headSha",
		"name",
		"number",
		"startedAt",
		"status",
		"updatedAt",
		"url",
		"workflowDatabaseId",
		"workflowName",
	}

	// cli/cli v2.107.0 pkg/cmd/run/shared/shared.go SingleRunFields (run view).
	ghRunViewJSONFields = []string{
		"attempt",
		"conclusion",
		"createdAt",
		"databaseId",
		"displayTitle",
		"event",
		"headBranch",
		"headSha",
		"jobs",
		"name",
		"number",
		"startedAt",
		"status",
		"updatedAt",
		"url",
		"workflowDatabaseId",
		"workflowName",
	}

	// cli/cli v2.107.0 api/query_builder.go RepositoryFields (repo view).
	ghRepoJSONFields = []string{
		"archivedAt",
		"assignableUsers",
		"codeOfConduct",
		"contactLinks",
		"createdAt",
		"defaultBranchRef",
		"deleteBranchOnMerge",
		"description",
		"diskUsage",
		"forkCount",
		"fundingLinks",
		"hasDiscussionsEnabled",
		"hasIssuesEnabled",
		"hasProjectsEnabled",
		"hasWikiEnabled",
		"homepageUrl",
		"id",
		"isArchived",
		"isBlankIssuesEnabled",
		"isEmpty",
		"isFork",
		"isInOrganization",
		"isMirror",
		"isPrivate",
		"isSecurityPolicyEnabled",
		"isTemplate",
		"isUserConfigurationRepository",
		"issueTemplates",
		"issues",
		"labels",
		"languages",
		"latestRelease",
		"licenseInfo",
		"mentionableUsers",
		"mergeCommitAllowed",
		"milestones",
		"mirrorUrl",
		"name",
		"nameWithOwner",
		"openGraphImageUrl",
		"owner",
		"parent",
		"primaryLanguage",
		"projects",
		"projectsV2",
		"pullRequestTemplates",
		"pullRequests",
		"pushedAt",
		"rebaseMergeAllowed",
		"repositoryTopics",
		"securityPolicyUrl",
		"squashMergeAllowed",
		"sshUrl",
		"stargazerCount",
		"templateRepository",
		"updatedAt",
		"url",
		"usesCustomOpenGraphImage",
		"viewerCanAdminister",
		"viewerDefaultCommitEmail",
		"viewerDefaultMergeMethod",
		"viewerHasStarred",
		"viewerPermission",
		"viewerPossibleCommitEmails",
		"viewerSubscription",
		"visibility",
		"watchers",
	}
)

// ghKnownJSONFields returns gh 2.107.0's --json fields for a gateway-routed
// command, or nil when the command has no --json flag.
func ghKnownJSONFields(group, canonSub string) []string {
	switch group + " " + canonSub {
	case "pr view", "pr list":
		return ghPRJSONFields
	case "issue view", "issue list":
		return ghIssueJSONFields
	case "run list":
		return ghRunListJSONFields
	case "run view":
		return ghRunViewJSONFields
	case "repo view":
		return ghRepoJSONFields
	default:
		return nil
	}
}
