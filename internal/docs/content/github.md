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

Views return structured author, review, check, and reaction data. Set
`include_comments` to load conversation comments and pull request inline
review comments.

- Issue and PR views provide `assignees`, `author`, `body`, `closed`,
  `closedAt`, `comments`, `createdAt`, `id`, `labels`, `milestone`, `number`,
  `projectItems`, `reactionGroups`, `state`, `title`, `updatedAt`, and `url`.
  Issue views also provide `stateReason`.
- PR views also provide `additions`, `autoMergeRequest`, `baseRefName`,
  `changedFiles`, `deletions`, `headRefName`, `headRefOid`, `headRepository`,
  `headRepositoryOwner`, `isCrossRepository`, `isDraft`, `maintainerCanModify`,
  `mergeable`, `mergeCommit`, `mergedAt`, `mergedBy`, `mergeStateStatus`,
  `potentialMergeCommit`, `reviewComments`, `reviewDecision`, `reviewRequests`,
  `reviews`, and `statusCheckRollup`. Checks refer to the displayed head commit.
- Run results provide `name`, `displayTitle`, `headBranch`, `headSha`,
  `createdAt`, `updatedAt`, `startedAt`, `status`, `conclusion`, `event`,
  `number`, `databaseId`, `workflowDatabaseId`, `workflowName`, and `url`.
  In run responses the wire keys include `id`, `workflow_id`, `workflow_name`,
  `display_title`, `started_at`, and `html_url`.

GitHub retired Projects (classic). Views return current `projectItems`, not
legacy `projectCards`.

## Workflow runs and logs

`ci-runs` defaults to 20 results and accepts up to 100. `workflow` can be an
ID, a file name, or an unambiguous active workflow name. Historical runs
retain their recorded names when the workflow is unavailable.

`ci-log` returns a bounded excerpt. For a run it uses logs from jobs that
GitHub reports as failed. Use a job ID to read that job's log directly.
`truncated` indicates that the excerpt or job limit was reached.

`ci-rerun` requests a whole-run rerun for an owned branch push or an owned
pull request in the same repository.
