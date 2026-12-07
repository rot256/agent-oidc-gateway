# GitHub operations

Use `POST /gw/v1/github/<operation>` with the workspace client certificate.
Every request includes `repo` as `owner/name` with the exact spelling from
GitHub. The gateway uses its configured
GitHub credentials. It does not expose a general GitHub API or accept a GitHub
token from the workspace.

| Operation | Additional request fields | Grant |
| --- | --- | --- |
| `pr-create` | `title`, `body`, `head`, optional `base` and `draft` | `github:pr` on the head branch or repo |
| `pr-view` | `number`, optional `include_comments` | `github:read` on the number or repo |
| `pr-edit` | `number` and `title` or `body`, or `state` (`open` or `closed`) | `github:pr` on the head branch, number, or repo |
| `pr-comment` | `number`, nonempty `body` | `github:pr` on the head branch, number, or repo |
| `pr-merge` | `number`, `method` (`merge`, `squash`, or `rebase`), `expected_head_sha` | `github:pr` and `github:merge` on the number or repo, or branch grants for the head and base respectively |
| `issue-view` | `number`, optional `include_comments` | `github:read` on the number or repo |
| `issue-create` | `title`, `body`, optional `labels` array | `github:issue` on the repo |
| `issue-comment` | `number`, nonempty `body` | `github:comment` on the number or repo |
| `issue-set-state` | `number`, `state` (`open` or `closed`), optional `state_reason` | `github:issue` on the number or repo |
| `ci-runs` | Optional `limit`, `branch`, `event`, `status`, `workflow`, `actor`, `created`, `commit` | `github:read` on the filtered branch or repo |
| `ci-log` | Exactly one of `run_id` and `job_id` | `github:read` on the repo |
| `ci-rerun` | `run_id` | `github:ci-rerun` on the applicable repo, branch, or PR |

Use `owner/name@branch` for a branch and `owner/name#123` for a number in a
`gw request` target. A matching grant does not make a PR yours. Its head and
base must be in the same repository, its head branch must be under
`agent/<your-name>/`, and its base must be the repository's default branch.
`pr-merge` only merges the supplied reviewed SHA and does not enqueue a PR or
turn on auto-merge. The gateway may return a `need` hint for a missing grant.

Supply `body` on both create routes even when it is empty. On edit, omit
unchanged fields. `body: ""` clears an existing PR body. For issue close,
`state_reason` can be `completed` or `not_planned`. For reopen, omit it or use
`reopened`. State changes report `changed`, `unchanged`, or, for PRs that are
already merged, `merged` with no write.

Requests are capped at 256 KiB of encoded JSON, including JSON escaping. Omit
unused optional fields instead of sending `null`. Response bodies are capped
at 1 MiB. A view returns up to 10 pages of 100 per collection. If a complete
view cannot fit the limits, the request fails instead of returning a partial
view. The authoritative `commentsCount` is available even when
`include_comments` is false. PR review summaries and reviewer requests are
separate from conversation comments and inline review comments.

## View fields

The gateway makes these native `gh --json` fields available to a client. A
client must format the fields to match gh, including author and review
objects. Request `include_comments` to use `comments`.

- Issue and PR views provide `assignees`, `author`, `body`, `closed`,
  `closedAt`, `comments`, `createdAt`, `id`, `labels`, `milestone`, `number`,
  `projectItems`, `state`, `title`, `updatedAt`, and `url`.
- PR views also provide `additions`, `autoMergeRequest`, `baseRefName`,
  `changedFiles`, `deletions`, `headRefName`, `headRefOid`, `headRepository`,
  `headRepositoryOwner`, `isCrossRepository`, `isDraft`, `maintainerCanModify`,
  `mergeable`, `mergeCommit`, `mergedAt`, `mergedBy`, `mergeStateStatus`,
  `potentialMergeCommit`, `reviewDecision`, `reviewRequests`, and `reviews`.
- Run results provide `name`, `displayTitle`, `headBranch`, `headSha`,
  `createdAt`, `updatedAt`, `startedAt`, `status`, `conclusion`, `event`,
  `number`, `databaseId`, `workflowDatabaseId`, `workflowName`, and `url`.
  In run responses the wire keys include `id`, `workflow_id`, `workflow_name`,
  `display_title`, `started_at`, and `html_url`.

GitHub retired Projects (classic). Views return current `projectItems`, not
legacy `projectCards`.

## Workflow runs and logs

`ci-runs` defaults to 20 results and accepts up to 100. `workflow` can be an
ID, a file name, or an unambiguous active workflow name. `ci-log` returns an
excerpt, not the full log. For a run it favors archived logs with failure
markers. If `truncated` is true, the returned text hit the excerpt limit.
The gateway bounds the archive download and expansion and does not send its
GitHub credentials to the archive host. `ci-rerun` only requests a whole-run
rerun and does not dispatch workflows.
