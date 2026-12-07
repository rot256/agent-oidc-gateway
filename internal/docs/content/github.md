# GitHub operations

Use `POST /gw/v1/github/<operation>` with the workspace client certificate.
Every request includes `repo` as `owner/name` with the exact spelling from
GitHub. The gateway uses its configured
GitHub credentials. It does not expose a general GitHub API or accept a GitHub
token from the workspace.

| Operation | Additional request fields | Grant |
| --- | --- | --- |
| `pr-create` | `title`, `body`, `head`, optional `base` and `draft` | `github:pr` on the head branch or repo |
| `pr-list` | Optional `state`, `head`, `base`, `author`, `assignee`, `labels`, `draft`, `search`, `limit`, `fields` | `github:read` on the repo or the exact filtered head |
| `pr-view` | `number`, optional `include_comments` | `github:read` on the number or repo |
| `pr-diff` | `number`, optional `name_only` | `github:read` on the number or repo |
| `pr-edit` | `number` and `title` or `body`, `state` (`open` or `closed`), or `draft` | `github:pr` on the head branch, number, or repo |
| `pr-comment` | `number`, nonempty `body` | `github:pr` on the head branch, number, or repo |
| `pr-merge` | `number`, `method` (`merge`, `squash`, or `rebase`), `expected_head_sha` | `github:pr` and `github:merge` on the number or repo, or branch grants for the head and base respectively |
| `issue-list` | Optional `state`, `author`, `assignee`, `labels`, `milestone`, `mention`, `search`, `limit`, `fields` | `github:read` on the repo |
| `issue-view` | `number`, optional `include_comments` | `github:read` on the number or repo |
| `issue-create` | `title`, `body`, optional `labels` array | `github:issue` on the repo |
| `issue-comment` | `number`, nonempty `body` | `github:comment` on the number or repo |
| `issue-set-state` | `number`, `state` (`open` or `closed`), optional `state_reason` | `github:issue` on the number or repo |
| `ci-runs` | Optional `limit`, `branch`, `event`, `status`, `workflow`, `actor`, `created`, `commit` | `github:read` on the filtered branch or repo |
| `ci-run-view` | `run_id`, optional `attempt`, `metadata_only`, `include_details` | `github:read` on the repo |
| `ci-log` | Exactly one of `run_id` and `job_id` | `github:read` on the repo |
| `ci-rerun` | `run_id`, optional `failed_only` | `github:ci-rerun` on the applicable repo, branch, or PR |
| `repo-view` | Optional `include_readme` and `branch` | `github:read` on the repo |

Use `owner/name@branch` for a branch and `owner/name#123` for a number in a
`gw request` target. A matching grant does not make a PR yours. Its head and
base must be in the same repository, its head branch must be under
`agent/<your-name>/`, and its base must be the repository's default branch.
`pr-merge` only merges the supplied reviewed SHA and does not enqueue a PR or
turn on auto-merge. The gateway may return a `need` hint for a missing grant.

Supply `body` on both create routes even when it is empty. On edit, omit
unchanged fields. `body: ""` clears an existing PR body. Set `draft` to
`false` to mark an open PR ready for review, or to `true` to return it to
draft. Supply draft changes on their own. Repeating the current draft status
returns `unchanged`. For issue close,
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

## Lists, diffs, and repository metadata

`pr-list` and `issue-list` default to open items and a limit of 30. The
maximum limit is 100. PR lists also accept `closed`, `merged`, and `all`.
Issue lists accept `closed` and `all`. An exact `head` filter allows
`pr-list` to use a branch grant for same-repository PRs from that branch.
An issue milestone can be a number or title.

Use `search` for plain keywords such as `socket timeout`. Supply filters in
their named fields, including `state` for closed or merged work. People
filters require explicit GitHub logins. GitHub query qualifiers, Boolean
operators, parentheses, and `@me` are rejected.

List responses contain `pull_requests` or `issues`. By default they include
the number, title, state, URL, and other columns used in the CLI list.
Specify `fields` to select the returned fields. Both lists support the
corresponding
view fields below, including `body`, `assignees`, `comments`, `labels`, and
`projectItems`. Issue lists include labels by default. PR lists also support
`commits`, `files`, and `latestReviews`. Use `pr-view` for inline review
comments.

`pr-diff` returns the unified diff in `diff`, or in `diff_base64` when the
diff contains non-UTF-8 bytes. With `name_only` it returns `files`, an array
of changed paths from one PR revision. The diff download and encoded
response are each capped at 1 MiB. A diff that exceeds a size limit fails
with `result_too_large`. A diff that contains credentials fails with
`diff_contains_credentials` so a successful patch can be used byte for byte.

`repo-view` returns the canonical name, owner, URL, SSH URL, description,
default branch, visibility, archive and fork status, and star and fork
counts. Set `include_readme` to fetch the repository README. Set `branch`
with that option to select the README from a specific branch.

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

`ci-run-view` returns one run and its jobs, including job IDs, statuses,
conclusions, start and completion times, and steps. It defaults to the
latest attempt and accepts a positive `attempt` to inspect an earlier one.
The run and its head must belong to the requested repository. Use
`metadata_only` to read status without loading jobs. Use `include_details`
to load the associated PR number when available, artifact names and expiry,
and job annotations. Use a job ID with `ci-log` to inspect that job's log.

`ci-rerun` applies to an owned branch push or an owned pull request in the
same repository. Set `failed_only` to rerun failed jobs. The default reruns
the whole workflow.

## Using `gw gh` and `gw ci-log`

`gw gh` provides a non-interactive subset of `gh` backed by these routes. It
never invokes a local `gh` binary or connects directly to GitHub. Select the
`github.com` repository with `-R OWNER/REPO`, `GH_REPO`, or an unambiguous
local Git remote (`remote.<name>.gh-resolved` or the repository's raw GitHub
remote URL).

Supported commands:

- `gw gh pr create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--draft`, `--head`, `--base`
- `gw gh pr view <number>`: optional `--comments`, `--json`
- `gw gh pr edit <number>`: `--title` and/or `--body` or `--body-file`
- `gw gh pr close <number>`, `gw gh pr reopen <number>`
- `gw gh pr comment <number>`: `--body` or `--body-file`
- `gw gh pr merge <number>`: `--merge`, `--squash`, or `--rebase`, plus `--match-head-commit <sha>`
- `gw gh issue view <number>`: optional `--comments`, `--json`
- `gw gh issue create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--label`
- `gw gh issue comment <number>`: `--body` or `--body-file`
- `gw gh issue close <number>` (optional `--reason completed` or `--reason "not planned"`), `gw gh issue reopen <number>`
- `gw gh run list` (alias `ls`): optional `--branch`, `--commit`, `--created`, `--event`, `--limit` (1-100), `--status`, `--user`, `--workflow`, `--json`
- `gw gh run rerun <run_id>`
- `gw ci-log --run <run_id>` or `gw ci-log --job <job_id>`: prints the bounded log excerpt to stdout; exits 1 with a stderr notice when truncated

Allowlisted `--json` fields:

- `issue view --json`: `assignees`, `author`, `body`, `closed`, `closedAt`, `comments`, `createdAt`, `id`, `labels`, `milestone`, `number`, `projectItems`, `reactionGroups`, `state`, `title`, `updatedAt`, `url`
- `pr view --json`: all `issue view --json` fields plus `additions`, `autoMergeRequest`, `baseRefName`, `changedFiles`, `deletions`, `headRefName`, `headRefOid`, `headRepository`, `headRepositoryOwner`, `isCrossRepository`, `isDraft`, `maintainerCanModify`, `mergeCommit`, `mergeStateStatus`, `mergeable`, `mergedAt`, `mergedBy`, `potentialMergeCommit`, `reviewDecision`, `reviewRequests`, `reviews`, `statusCheckRollup`
- `run list --json`: `conclusion`, `createdAt`, `databaseId`, `displayTitle`, `event`, `headBranch`, `headSha`, `name`, `number`, `startedAt`, `status`, `updatedAt`, `url`, `workflowDatabaseId`, `workflowName`
