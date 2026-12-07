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
| `ci-run-view` | Exactly one of `run_id` and `job_id`, optional `attempt`, `metadata_only`, `include_details`, `exclude_artifacts` | `github:read` on the repo |
| `ci-log` | Exactly one of `run_id` and `job_id`, optional `attempt`, `failed_only`, `step_logs` | `github:read` on the repo |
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

List responses contain `pull_requests` or `issues` (plus `total_count` under a
repository grant). By default they include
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

`ci-log` returns a bounded 16 KiB excerpt for raw job or failed-job logs. By
default a run request reads logs from jobs that GitHub reports as failed, and a
job request reads that job's log directly. Set `step_logs` to extract
`<job>\t<step>\t<line>` step logs (up to a 256 KiB tail excerpt) from the
completed run attempt's immutable log archive (for the whole run or one
`job_id`, optionally scoped to an `attempt` or `failed_only` steps). `truncated`
indicates that the excerpt or job limit was reached.

`ci-run-view` returns one run and its jobs, including job IDs, statuses,
conclusions, start and completion times, and steps. Supply `run_id` to inspect
a run or `job_id` to inspect one job within its parent run (pinned to that
job's run attempt). It defaults to the latest attempt and accepts a positive
`attempt` to inspect an earlier one. The run and its head must belong to the
requested repository. Use `metadata_only` to read status without loading jobs.
Use `include_details` to load the associated PR number when available, artifact
names and expiry (unless `exclude_artifacts` is set), and job annotations.

`ci-rerun` applies to an owned branch push or an owned pull request in the
same repository. Set `failed_only` to rerun failed jobs. The default reruns
the whole workflow.

## Using `gw gh`

`gw gh` runs gateway-supported `gh` commands through these routes without
exposing a GitHub token in the workspace. Select the `github.com` repository
with `-R [github.com/]OWNER/REPO` (on `pr`, `issue`, and `run`), a positional
`[github.com/]OWNER/REPO` argument (on `repo view`), `GH_REPO`, or an
unambiguous local `github.com` remote (`remote.<name>.gh-resolved` on a
`github.com` remote, or the repository's raw `github.com` remote URL).

Before reading `stdin` or `--body-file`, validating gateway-only constraints, or
opening a gateway session, `gw gh` parses `argv` with `pflag` using `gh 2.46.0`'s
flag definitions and decides from `argv`, environment (`GH_HOST`, `GH_REPO`,
`NO_COLOR`, `GH_PROMPT_DISABLED`), terminal state, and git remotes whether the
gateway can handle the invocation identically to `gh`. Whenever an invocation
uses a command, flag, value, host, interactive prompt, or terminal rendering
mode outside the gateway subset below (including any flag or argument syntax that
`pflag` or `gh` rejects), `gw gh` executes native `gh` unchanged with `gw`'s
bootstrap environment variables removed.

Gateway-routed commands and flags:

- `gw gh pr create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--draft`, same-owner `--head`, `--base`
- `gw gh pr list` (alias `ls`): optional `--state` (`open`, `closed`, `merged`, `all`), `--head`, `--base`, `--author`, `--assignee`, `--label`, `--draft`, `--search` (plain keywords), `--limit` (1-100), `--json`
- `gw gh pr view <number>`: non-TTY text output (optional `--comments`), or `--json` when color output is disabled
- `gw gh pr checks <number>`: exits `0` when checks pass or skip, `8` when any check is pending without failures, and `1` when any check fails or no checks are reported
- `gw gh pr diff <number>`: optional `--name-only`, `--color` (`always`, `never`, `auto`)
- `gw gh pr edit <number>`: `--title` and/or `--body` or `--body-file`
- `gw gh pr ready <number>`: optional `--undo`
- `gw gh pr close <number>`, `gw gh pr reopen <number>`
- `gw gh pr comment <number>`: `--body` or `--body-file`
- `gw gh pr merge <number>`: `--merge`, `--squash`, or `--rebase`, optional `--match-head-commit <sha>`
- `gw gh issue list` (alias `ls`): optional `--state` (`open`, `closed`, `all`), `--author`, `--assignee`, `--label`, `--milestone`, `--mention`, `--search` (plain keywords), `--limit` (1-100), `--json`
- `gw gh issue view <number>`: non-TTY text output (optional `--comments`), or `--json` when color output is disabled
- `gw gh issue create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--label`
- `gw gh issue comment <number>`: `--body` or `--body-file`
- `gw gh issue close <number>` (optional `--reason completed` or `--reason "not planned"`), `gw gh issue reopen <number>`
- `gw gh run list` (alias `ls`): optional `--branch`, `--commit`, `--created`, `--event`, `--limit` (1-100), `--status`, `--user`, `--workflow`, `--json`
- `gw gh run view [<run_id>]`: optional `--job <job_id>`, `--attempt`, `--verbose`, `--exit-status`, `--log` or `--log-failed`, `--json`
- `gw gh run rerun <run_id>`: optional `--failed`
- `gw gh run watch <run_id>`: optional `--exit-status`, `--interval` (seconds `>= 1`, default 3; capped at 1200 status polls)
- `gw gh repo view [<owner/repo>]`: non-TTY text output (optional `--branch`), or `--json` when color output is disabled

On `gw gh pr merge`, passing `--match-head-commit <40-char-sha>` binds the
merge to the exact commit SHA you reviewed. When `--match-head-commit` is
omitted, `gw` reads the pull request's current `headRefOid` via `pr-view`
immediately before calling `pr-merge`; GitHub's atomic head check still guards
against concurrent pushes after that read, without binding to an earlier review.

`gw gh run view ... --log` and `--log-failed` print step logs in `gh` format
(`<job>\t<step>\t<line>`) subject to a 256 KiB tail excerpt limit. When an
excerpt is truncated, `gw gh` prints a one-line notice to `stderr` and keeps
exit status `0`.

Invocations delegated unchanged to native `gh`:

- Non-`github.com` targets, malformed or non-exact repository selectors, and personal `gh` configurations: explicit `-R`/`GH_REPO`/`repo view` selectors targeting another host or outside `gh 2.46.0`'s accepted `github.com` syntax (such as uppercase URL schemes, trailing slashes on `[HOST/]OWNER/REPO`, unstripped `.git` suffixes, or extra path segments), git repositories whose only remotes use non-`github.com` hosts, or any unqualified selector (`-R OWNER/REPO`, `GH_REPO=OWNER/REPO`, bare `OWNER/REPO` on `repo view`, or git remote inference) when `GH_HOST` is set to another host or `gh`'s configuration directory (`GH_CONFIG_DIR`, `$XDG_CONFIG_HOME/gh`, `$AppData/GitHub CLI` on Windows, or `~/.config/gh`) has either `config.yml` or `hosts.yml` present (checked with `Lstat` only, never opened or parsed). If you have your own `gh` configuration, unqualified commands use your native `gh`; pass `github.com/OWNER/REPO` (or `https://github.com/OWNER/REPO`) to route via the gateway
- Selector forms requiring viewer or branch discovery (URLs, branch names on `pr`, bare `<repo>` without `OWNER/` on `repo view`, or 0-arg current-branch PR commands) and cross-owner `--head <owner>:<branch>` on `pr create`
- Output- and diagnostic-affecting environment variables in the active output mode: `GH_FORCE_TTY`, `CLICOLOR_FORCE`, `GH_DEBUG`, and `DEBUG` always delegate to native `gh` (even when stdout is piped); TTY-only paging, color, and styling variables (`PAGER`, `GH_PAGER`, `NO_COLOR`, `CLICOLOR`, `COLORTERM`, `GLAMOUR_STYLE`, `GH_SPINNER_DISABLED`, `GH_ACCESSIBLE_PROMPTS`, `ACCESSIBLE_PROMPTS`, and `TERM=dumb` or 24-bit/truecolor `TERM`) delegate to native `gh` only when stdout is a terminal and are ignored when stdout is piped; and interactive TTY invocations (when stdin and stdout are terminals, including when `GH_PROMPT_DISABLED` suppresses the prompt) that omit required non-interactive arguments or flags (`run view`, `run rerun`, `run watch`, `pr create`, `pr edit`, `pr comment`, `pr merge`, `issue create`, `issue comment`) delegate to native `gh`
- Terminal rendering modes that use `gh`'s Markdown or colorized JSON formatters: TTY `pr view`, `issue view`, and `repo view` without `--json`, and `--json` when terminal color is enabled (piped `--json` without override variables uses the gateway)
- List, branch, and workflow filters outside the gateway's validation rules (`--limit > 100`, branch names rejected by gateway ref-target rules such as `fix#42`, non-positive numeric milestones such as `-m 0`, GitHub search qualifiers/Boolean operators/parentheses/quotes, `@me` filters, and filter strings over 256 bytes), and valid `gh` `--json` fields not served by the gateway (such as `projectCards` or `usesCustomOpenGraphImage`)
- Browser and formatting flags (`--web`, `--jq`, `--template`), `pr list`/`issue list --app`, `pr checks --watch`/`--fail-fast`/`--interval`/`--required`, `pr diff --patch`, `run rerun --job`/`--debug`, and other flags not listed above

Allowlisted `--json` fields on gateway routes:

- `issue view --json` and `issue list --json`: `assignees`, `author`, `body`, `closed`, `closedAt`, `comments`, `createdAt`, `id`, `labels`, `milestone`, `number`, `projectItems`, `reactionGroups`, `state`, `title`, `updatedAt`, `url`
- `pr view --json`: all `issue view --json` fields plus `additions`, `autoMergeRequest`, `baseRefName`, `changedFiles`, `deletions`, `headRefName`, `headRefOid`, `headRepository`, `headRepositoryOwner`, `isCrossRepository`, `isDraft`, `maintainerCanModify`, `mergeCommit`, `mergeStateStatus`, `mergeable`, `mergedAt`, `mergedBy`, `potentialMergeCommit`, `reviewDecision`, `reviewRequests`, `reviews`, `statusCheckRollup`
- `pr list --json`: all `pr view --json` fields plus `commits`, `files`, `latestReviews`
- `run list --json`: `conclusion`, `createdAt`, `databaseId`, `displayTitle`, `event`, `headBranch`, `headSha`, `name`, `number`, `startedAt`, `status`, `updatedAt`, `url`, `workflowDatabaseId`, `workflowName`
- `run view --json`: all `run list --json` fields plus `jobs`
- `repo view --json`: `defaultBranchRef`, `description`, `forkCount`, `homepageUrl`, `id`, `isArchived`, `isEmpty`, `isFork`, `isPrivate`, `name`, `nameWithOwner`, `owner`, `sshUrl`, `stargazerCount`, `url`, `visibility`
