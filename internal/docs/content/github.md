# GitHub operations

Use `gw gh` to run pull request, issue, repository, and workflow commands
through the gateway without exposing a GitHub token in the workspace:

```sh
gw request github:read=OWNER/REPO --wait
gw gh pr list -R OWNER/REPO
gw gh pr view 42 -R OWNER/REPO
gw gh run view 123456789 --log-failed -R OWNER/REPO
```

Select the `github.com` repository with `-R [github.com/]OWNER/REPO` (on `pr`,
`issue`, and `run`), a positional `[github.com/]OWNER/REPO` argument (on
`repo view`), `GH_REPO`, or an unambiguous local `github.com` remote
(`remote.<name>.gh-resolved` on a `github.com` remote, or the repository's raw
`github.com` remote URL). Unqualified selectors (`-R OWNER/REPO`, `GH_REPO`,
positional `OWNER/REPO`, or remote inference) always mean `github.com`
regardless of local `gh` configuration files (`config.yml` or `hosts.yml`).

In `gw request` targets, use `owner/name` for a repository, `owner/name@branch`
for a branch, and `owner/name#123` for a pull request or issue number. For
`github:write`, `owner/name` covers only your `agent/<your-name>/` branch
prefix, while an exact `owner/name@branch` grant can authorize pushing to a
non-agent branch (other agents' `agent/` prefixes are always refused). Pull request creation and mutations (`pr create`,
`pr edit`, `pr ready`, `pr close`, `pr reopen`, `pr comment`, `pr merge`) still
require an owned PR: its head and base must be in the same repository, its head
branch must be under `agent/<your-name>/`, and its base must be an allowed base
branch (defaulting to the repository's default branch).

Before reading `stdin` or `--body-file`, validating gateway-only constraints, or
opening a gateway session, `gw gh` parses `argv` with `pflag` using `gh 2.46.0`'s
flag definitions and decides from `argv`, environment (`GH_HOST`, `GH_REPO`,
`NO_COLOR`, `GH_PROMPT_DISABLED`), terminal state, and git remotes whether the
gateway can handle the invocation identically to `gh`.

`gw gh` supports `github.com` only (normalizing hostnames the same way as
`gh 2.46.0`: case-insensitive, stripping a leading `www.`, and mapping SSH
remotes on `ssh.github.com` to `github.com`):

- Setting `GH_HOST` to any other host fails with exit status `3` across every
  `gw gh` subcommand (including subcommands not routed through the gateway and
  invocations with unparsed flags), unless a parsed gateway-routed command below
  explicitly overrides the host with a `github.com` selector or item URL.
- On the gateway-routed commands below, any non-`github.com` target via
  `-R HOST/OWNER/REPO`, `GH_REPO=HOST/OWNER/REPO`, a positional repository or
  `http(s)` item URL, or a git repository whose only remotes use
  non-`github.com` hosts also fails with exit status `3` and tells you to run
  `gh` directly for that host.
- For subcommands or flag combinations `gw` cannot parse generically (such as
  `gw gh pr checkout 1 -R HOST/OWNER/REPO` or unknown flags when `GH_HOST` is
  unset), `gw` does not inspect subcommand-specific `-R`/`--repo` or
  `--hostname` (`gw gh api`, `gw gh auth`) flags before executing native `gh`.
  When `GH_HOST` names another host, such commands exit with status `3` even if
  a flag selects `github.com`.

Whenever an invocation targeting `github.com` uses a command, flag, value,
interactive prompt, or terminal rendering mode outside the gateway subset below
(including any flag or argument syntax that `pflag` or `gh` rejects), `gw gh`
executes native `gh` unchanged with `gw`'s bootstrap environment variables
removed.

## Gateway-routed `gw gh` commands

- `gw gh pr create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--draft`, same-owner `--head`, `--base` (`github:pr`)
- `gw gh pr list` (alias `ls`): optional `--state` (`open`, `closed`, `merged`, `all`), `--head`, `--base`, `--author`, `--assignee`, `--label`, `--draft`, `--search` (plain keywords), `--limit` (1–100), `--json` (`github:read`)
- `gw gh pr view <number>`: non-TTY text output (optional `--comments`), or `--json` when color output is disabled (`github:read`)
- `gw gh pr checks <number>`: exits `0` when checks pass or skip, `8` when any check is pending without failures, and `1` when any check fails or no checks are reported (`github:read`)
- `gw gh pr diff <number>`: optional `--name-only`, `--color` (`always`, `never`, `auto`) (`github:read`)
- `gw gh pr edit <number>`: `--title` and/or `--body` or `--body-file` (`github:pr` on owned PR)
- `gw gh pr ready <number>`: optional `--undo` (`github:pr` on owned PR)
- `gw gh pr close <number>`, `gw gh pr reopen <number>` (`github:pr` on owned PR)
- `gw gh pr comment <number>`: `--body` or `--body-file` (`github:pr` on owned PR)
- `gw gh pr merge <number>`: `--merge`, `--squash`, or `--rebase`, optional `--match-head-commit <sha>` (`github:pr` and `github:merge` on owned PR)
- `gw gh issue list` (alias `ls`): optional `--state` (`open`, `closed`, `all`), `--author`, `--assignee`, `--label`, `--milestone`, `--mention`, `--search` (plain keywords), `--limit` (1–100), `--json` (`github:read`)
- `gw gh issue view <number>`: non-TTY text output (optional `--comments`), or `--json` when color output is disabled (`github:read`)
- `gw gh issue create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--label` (`github:issue`)
- `gw gh issue comment <number>`: `--body` or `--body-file` (`github:comment`)
- `gw gh issue close <number>` (optional `--reason completed` or `--reason "not planned"`), `gw gh issue reopen <number>` (`github:issue`)
- `gw gh run list` (alias `ls`): optional `--branch`, `--commit`, `--created`, `--event`, `--limit` (1–100), `--status`, `--user`, `--workflow`, `--json` (`github:read`)
- `gw gh run view [<run_id>]`: optional `--job <job_id>`, `--attempt`, `--verbose`, `--exit-status`, `--log` or `--log-failed`, `--json` (`github:read`)
- `gw gh run rerun <run_id>`: optional `--failed` (`github:ci-rerun` on owned push or PR)
- `gw gh run watch <run_id>`: optional `--exit-status`, `--interval` (seconds `>= 1`, default 3; capped at 1200 status polls) (`github:read`)
- `gw gh repo view [<owner/repo>]`: non-TTY text output (optional `--branch`), or `--json` when color output is disabled (`github:read`)

On `gw gh pr merge`, passing `--match-head-commit <40-char-sha>` binds the
merge to the exact commit SHA you reviewed (without enqueuing or enabling
auto-merge). When `--match-head-commit` is omitted, `gw` reads the pull
request's current `headRefOid` immediately before merging; GitHub's atomic head
check still guards against concurrent pushes after that read, without binding
to an earlier review.

`gw gh run view ... --log` and `--log-failed` print step logs in `gh` format
(`<job>\t<step>\t<line>`) subject to a 256 KiB tail excerpt limit. When an
excerpt is truncated, `gw gh` prints a one-line notice to `stderr` and keeps
exit status `0`.

Invocations delegated unchanged to native `gh`:

- Malformed or non-exact `github.com` repository selectors outside `gh 2.46.0`'s accepted syntax (such as uppercase URL schemes, trailing slashes on `[HOST/]OWNER/REPO`, unstripped `.git` suffixes, or extra path segments)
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

## HTTP API

Direct API clients call `POST /gw/v1/github/<operation>` with the workspace
client certificate. Every request includes `repo` as `owner/name` with the exact
GitHub spelling. The gateway uses its configured GitHub credentials and never
exposes a general GitHub API or accepts a GitHub token from the workspace.

| Route suffix | Additional request fields | Grant |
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

Supply `body` on both create routes even when empty. On `pr-edit`, omit
unchanged fields (`body: ""` clears an existing PR body); send `draft` changes
on their own (`false` marks ready, `true` converts to draft, repeating current
state returns `unchanged`). On `issue-set-state`, `state_reason` can be
`completed` or `not_planned` when closing (omit or `reopened` when reopening);
state changes return `changed`, `unchanged`, or `merged` (for already-merged
PRs, with no write). A missing grant may include a `need` hint.

Requests are capped at 256 KiB of encoded JSON (omit unused optional fields
instead of sending `null`). Responses are capped at 1 MiB, with up to 10 pages
of 100 items per collection on views (failing explicitly rather than returning
partial data; `commentsCount` is authoritative even when `include_comments` is
false).

- `pr-list` and `issue-list` default to `open` and `limit` 30 (max 100). `search` accepts plain keywords only (qualifiers, Boolean operators, parentheses, and `@me` are rejected). Responses return `pull_requests` or `issues` (plus `total_count` under a repository grant) and accept `fields` from the view field sets (plus `commits`, `files`, and `latestReviews` on `pr-list`).
- `pr-diff` returns `diff` (or `diff_base64` for non-UTF-8 bytes), or `files` when `name_only` is true, capped at 1 MiB; diffs containing credentials fail with `diff_contains_credentials`.
- `repo-view` returns repository metadata and optionally `readme` (`include_readme`, optional `branch`).
- `ci-runs` defaults to 20 results (max 100). `ci-run-view` returns one run and its jobs/steps by `run_id` or `job_id` (optional `attempt`, `metadata_only`, `include_details`, `exclude_artifacts`). The `/gw/v1/github/ci-log` HTTP endpoint returns a bounded 16 KiB raw job excerpt, or up to a 256 KiB `<job>\t<step>\t<line>` tail excerpt when `step_logs` is true, setting `truncated` when capped. `ci-rerun` reruns a whole workflow or `failed_only` jobs for an owned branch push or owned PR.
