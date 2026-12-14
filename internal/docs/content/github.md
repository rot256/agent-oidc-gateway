# GitHub operations

Use `gw gh` to run pull request, issue, repository, and workflow commands
through the gateway without exposing a GitHub token in the workspace:

```sh
gw add github:read=OWNER/REPO
gw wait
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

## GitHub permissions

GitHub permissions mirror GitHub's repository permission categories:

| Permission | Scope | Covers |
| --- | --- | --- |
| `github:contents:read` | `OWNER/REPO` | Git fetch/clone (`git-upload-pack`) and `repo view` |
| `github:contents:write` | `OWNER/REPO[@<branch-pattern>][ delete]` or `OWNER/REPO@tag:<tag-pattern>[ delete][ update]` | Git push (`git-receive-pack`) for matching refs, plus PR merge into a matching base branch. Bare `OWNER/REPO` means any branch (`@*`), never tags. Also allows modifying `.github/workflows/` files over SSH Git (as on GitHub with an SSH key; there is no separate workflows permission—use GitHub push rulesets to protect paths). |
| `github:pull-requests:read` | `OWNER/REPO` | `pr list`, `pr view`, `pr checks`, `pr diff` |
| `github:pull-requests:write` | `OWNER/REPO` | `pr create`, `pr edit`, `pr ready`, `pr close`, `pr reopen`, `pr comment`, `pr review` (including approvals as the gateway's GitHub account), and the PR side of `pr merge` |
| `github:issues:read` | `OWNER/REPO` | `issue list`, `issue view` |
| `github:issues:write` | `OWNER/REPO` | `issue create`, `issue comment`, `issue close`, `issue reopen` |
| `github:actions:read` | `OWNER/REPO` | `run list`, `run view`, `run watch`, `ci-log` |
| `github:actions:write` | `OWNER/REPO` | `run rerun` |
| `github:projects:read` | `OWNER/NUMBER` | GitHub Projects (v2) of a user or organization: `project view`, `project field-list`, `project item-list`; `project list` shows only the projects this covers |
| `github:projects:write` | `OWNER/NUMBER` | `project item-add`, `item-create`, `item-edit`, `item-archive`, `item-delete`, `project edit`, `project close`, and `--project`/`--add-project`/`--remove-project` on `issue create`, `issue edit`, `pr create` and `pr edit`; implies `github:projects:read` |

`github:read=OWNER/REPO` is a shorthand that expands to all four read permissions
(`github:contents:read`, `github:pull-requests:read`, `github:issues:read`, and
`github:actions:read`). Each write permission also implies its corresponding
read permission on the same repository.

A project belongs to a user or an organization, not to a repository, so the
project permissions name the owner's login and the project number
(`github:projects:read=OWNER/NUMBER`). `github:read` does not include them, and
a `github:*` rule does not cover them; credential group rules name them
explicitly, with `OWNER/*` for every project of an owner.

For `github:contents:write`, specify a branch pattern (`OWNER/REPO@agent/<your-name>/*`,
`OWNER/REPO@main`, `OWNER/REPO@release/*`), bare `OWNER/REPO` (meaning any branch
`OWNER/REPO@*`, never tags), or a tag pattern (`OWNER/REPO@tag:v*`),
with at most a single trailing `*`. To delete matching branches or tags, include
the `delete` option (for example `'github:contents:write=OWNER/REPO@agent/<your-name>/* delete'`).
To overwrite existing tags, include `update` (for example
`'github:contents:write=OWNER/REPO@tag:v* update'`). Pull request creation
defaults to the repository's default branch when `--base` is omitted. When
`allowed_bases` is configured for the repository, PR creation and merge require
the base branch to appear in `allowed_bases` (the repository's default branch
is not implicitly added); when `allowed_bases` is unset, any valid base branch
is allowed. Merging also requires `github:contents:write` covering that base
branch.

Before reading `stdin` or `--body-file`, validating gateway-only constraints, or
opening a gateway session, `gw gh` parses `argv` with `pflag` using `gh 2.107.0`'s
flag definitions and decides from `argv`, environment (`GH_HOST`, `GH_REPO`,
`NO_COLOR`, `GH_PROMPT_DISABLED`), terminal state, and git remotes whether the
gateway can handle the invocation identically to `gh`.

`gw gh` supports `github.com` only (normalizing hostnames the same way as
`gh 2.107.0`: case-insensitive, stripping a leading `www.`, and mapping SSH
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
- Commands and flags `gw gh` does not serve (such as `gw gh pr checkout` or
  `gw gh api`) exit with status `3` when `GH_HOST` names another host, even if
  a flag selects `github.com`.

`gw gh` never runs native `gh`. An invocation it cannot serve through the
gateway exits with status `1` and one message naming what is not supported
and the supported alternative (see "Refused invocations" below). Status `1` is
what `gh` 2.107.0 exits with on its own usage errors; `2`, `3` and `4` keep
their meanings (canceled, non-`github.com` host, authentication).

## Gateway-routed `gw gh` commands

- `gw gh pr create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--draft`, same-owner `--head`, `--base`, `--project <title>` (`github:pull-requests:write`, and `github:projects:write` on each project)
- `gw gh pr list` (alias `ls`): optional `--state` (`open`, `closed`, `merged`, `all`), `--head`, `--base`, `--author`, `--assignee`, `--label`, `--draft`, `--search` (plain keywords), `--limit` (1–100), `--json` (`github:pull-requests:read`)
- `gw gh pr view <number>`: non-TTY text output (optional `--comments`), or `--json` (`github:pull-requests:read`)
- `gw gh pr checks <number>`: exits `0` when checks pass or skip, `8` when any check is pending without failures, and `1` when any check fails or no checks are reported (`github:pull-requests:read`); when the gateway's GitHub token cannot read checks (it needs Checks and Commit statuses read access) it fails with `checks_forbidden`, as does `pr view`/`pr list` with `--json statusCheckRollup`
- `gw gh pr diff <number>`: optional `--name-only`, `--color` (`always`, `never`, `auto`), `--allow-escape-sequences` (`github:pull-requests:read`). Piped uncolored output that carries terminal escape sequences is refused unless `--allow-escape-sequences` is passed, as with `gh`
- `gw gh pr edit <number>`: `--title` and/or `--body` or `--body-file`, and/or `--add-project <title>`, `--remove-project <title>` (`github:pull-requests:write`, and `github:projects:write` on each project)
- `gw gh pr ready <number>`: optional `--undo` (`github:pull-requests:write`)
- `gw gh pr close <number>`, `gw gh pr reopen <number>` (`github:pull-requests:write`)
- `gw gh pr comment <number>`: `--body` or `--body-file` (`github:pull-requests:write`)
- `gw gh pr review <number>`: `--approve`, `--comment`, or `--request-changes`, with optional/required `--body` or `--body-file` (`github:pull-requests:write`; upstream GitHub 422 rejections such as self-approval return `422 upstream_rejected`)
- `gw gh pr merge <number>`: `--merge`, `--squash`, or `--rebase`, optional `--match-head-commit <sha>` (`github:pull-requests:write` on the repo and `github:contents:write` covering the base branch)
- `gw gh issue list` (alias `ls`): optional `--state` (`open`, `closed`, `all`), `--author`, `--assignee`, `--label`, `--milestone`, `--mention`, `--search` (plain keywords), `--limit` (1–100), `--json` (`github:issues:read`)
- `gw gh issue view <number>`: non-TTY text output (optional `--comments`), or `--json` (`github:issues:read`); the parent, sub-issues, blocked-by and blocking lines list only linked issues in repositories the agent holds `github:issues:read` for
- `gw gh issue create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--label`, `--project <title>` (`github:issues:write`, and `github:projects:write` on each project)
- `gw gh issue edit <number>`: `--add-project <title>` and/or `--remove-project <title>` only (`github:issues:write`, and `github:projects:write` on each project)
- `gw gh issue comment <number>`: `--body` or `--body-file` (`github:issues:write`)
- `gw gh issue close <number>` (optional `--reason completed` or `--reason "not planned"`), `gw gh issue reopen <number>` (`github:issues:write`)
- `gw gh run list` (alias `ls`): optional `--branch`, `--commit`, `--created`, `--event`, `--limit` (1–100), `--status`, `--user`, `--workflow`, `--json` (`github:actions:read`)
- `gw gh run view [<run_id>]`: optional `--job <job_id>`, `--attempt`, `--verbose`, `--exit-status`, `--log` or `--log-failed`, `--json` (`github:actions:read`)
- `gw gh run rerun <run_id>`: optional `--failed` (`github:actions:write`); GitHub refuses re-runs of a run created more than 30 days ago or re-run 50 times, and gw reports that refusal as `403 upstream_forbidden`
- `gw gh run watch <run_id>`: optional `--exit-status`, `--interval` (seconds `>= 1`, default 3; capped at 1200 status polls) (`github:actions:read`)
- `gw gh repo view [<owner/repo>]`: non-TTY text output (optional `--branch`), or `--json` (`github:contents:read`)
- `gw gh project list` (alias `ls`) `--owner <login>`: optional `--closed`, `--limit` (1–1000); lists only the owner's projects the agent holds `github:projects:read` for, and counts only those in `totalCount`
- `gw gh project view <number> --owner <login>`: non-TTY Markdown output, or `--format json` (`github:projects:read`)
- `gw gh project field-list <number> --owner <login>`: optional `--limit` (1–1000) (`github:projects:read`)
- `gw gh project item-list <number> --owner <login>`: optional `--limit` (1–1000), `--field <name>` or `--field-id <id>` columns (`github:projects:read`); items whose issue or pull request is in a repository the agent may not read show without content (empty type, title, number and repository in the table, no `content` in JSON) and without field values derived from it (title, labels, milestone, repository, assignees, reviewers, linked pull requests); the project's own values (single select, text, number, date, iteration) stay; a readable item's linked pull requests show only those in repositories the agent may read (`github:pull-requests:read`)
- `gw gh project item-add <number> --owner <login> --url <url>`: `--url` of the form `https://github.com/OWNER/REPO/issues/N` or `.../pull/N` (`github:projects:write`, and `github:issues:read` or `github:pull-requests:read` on the item's repository)
- `gw gh project item-create <number> --owner <login> --title <title>`: optional `--body` (`github:projects:write`)
- `gw gh project item-edit`: by node ID (`--id`, `--project-id`, `--field-id` and one of `--text`, `--number`, `--date`, `--single-select-option-id`, `--iteration-id`, `--clear`), by name (`<number> --owner --url --field --value`, which also needs read of the issue or pull request), or a draft issue's `--title`/`--body` by its `DI_` ID (`github:projects:write` on the project)
- `gw gh project item-archive <number> --owner <login> --id <item-id>`: optional `--undo`; `gw gh project item-delete <number> --owner <login> --id <item-id>` (`github:projects:write`)
- `gw gh project edit <number> --owner <login>`: `--title`, `--description`, `--readme`, `--visibility PUBLIC|PRIVATE`; `gw gh project close <number> --owner <login>`: optional `--undo` (`github:projects:write`)

Every `gw gh project` command takes `--format json` with `--jq` or `--template`
and renders as `gh` 2.107.0 does (tables, Markdown, JSON, jq and Go templates,
through the same `go-gh` packages `gh` uses). `--project`, `--add-project` and `--remove-project` match titles
(case-insensitively) among the open projects linked to the repository or owned
by its organization; `gh` also searches the viewer's own projects, which the
gateway does not (the viewer is the gateway's account).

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

On a color terminal, `gw gh` asks the terminal for its background color
(OSC 11) and cursor position (CSI 6n) before it prints, as `gh` 2.107.0 does,
and picks `gh`'s light or dark table header style from the reply. A terminal
that does not answer is treated as dark after `gh`'s 5 second wait.

Every command that takes `--json` also takes `gh`'s `-q, --jq <expression>`
and `-t, --template <template>`, and `gw gh` renders them itself as `gh`
2.107.0 does, through the same libraries at the same versions (`go-gh` v2.17.1
`pkg/jq` with `gojq` v0.12.20, and `pkg/template` with its helper functions
`tablerow`, `tablerender`, `timeago`, `timefmt`, `truncate`, `hyperlink`,
`color`, `autocolor`, `pluck`, `join`, and Sprig's `contains`, `hasPrefix`,
`hasSuffix`, `regexMatch` and `replace`). `--jq`
wins over `--template` when both are given; jq output is indented and colored
on a color terminal; jq and template errors are `gh`'s, byte for byte. On a
color terminal plain `--json` is colored and indented as `gh` does it. See
`gh help formatting` for the syntax.

Refused invocations (exit status `1`, a message naming the form and the
supported alternative; native `gh` never runs):

| Refused | Why | Use instead |
| --- | --- | --- |
| Commands not listed above (`gh api`, `gh auth`, `gh repo clone`, `gh pr checkout`, `gh project create`, ...), `gh --version`, and `gh help` for them | not served by the gateway | the commands listed above (`gw gh --help`); `gw --version` |
| Flags not listed above (`--web`, `--editor`, `--fill`, `pr list --app`, `pr checks --watch`, `pr diff --patch`, `run rerun --job`, `project item-list --query`, ...), and `issue close --reason duplicate` | not served by the gateway | `--json url` for a URL, `--body`/`--body-file`, `--title`; `gw gh <command> --help` lists the flags |
| `--json` fields `gh` knows but the gateway does not serve (such as `projectCards` or `stateReason`) | not served by the gateway | the fields listed below |
| Selecting a pull request or issue other than by number (no argument for the current branch's pull request, a branch name, or a URL), a repository without its owner on `repo view`, a cross-owner `--head OWNER:BRANCH` on `pr create`, `--owner @me` or no `--owner` on `project` commands | needs the gateway account's own identity or local branch discovery | the number with `-R OWNER/REPO`; `OWNER/REPO`; the owner's login |
| Repository selectors outside `gh` 2.107.0's exact `github.com` syntax (such as an uppercase URL scheme, a trailing slash or `.git` on `OWNER/REPO`, or extra path segments) | not resolved by `gw gh` | `OWNER/REPO` or `https://github.com/OWNER/REPO` |
| Prompts: a terminal invocation that leaves out what `gh` would prompt for (title and body, review type, merge method, run ID, edits, project owner or number) | interactive prompts are not served | pass the flags or arguments |
| `pr merge` without `--merge`, `--squash` or `--rebase` | `gh` prompts, or looks up a merge queue | pass one of them |
| `pr view`, `issue view` and `repo view` without `--json` on a terminal | `gh`'s terminal Markdown views are not ported | pipe the output, or `--json` |
| `GH_FORCE_TTY`, `CLICOLOR_FORCE`, `GH_DEBUG` and `DEBUG` in any mode; `PAGER`, `GH_PAGER`, `NO_COLOR`, `CLICOLOR`, `COLORTERM`, `COLORFGBG`, `GLAMOUR_STYLE`, `GH_SPINNER_DISABLED`, `GH_ACCESSIBLE_COLORS`, `GH_COLOR_LABELS`, `GH_ACCESSIBLE_PROMPTS`, `ACCESSIBLE_PROMPTS`, `GH_ACCESSIBLE_PROMPTER`, `GH_EXPERIMENTAL_PROMPTER`, and `TERM=dumb` or a 24-bit/truecolor `TERM`, when stdout is a terminal | these change `gh`'s output in ways `gw gh` does not reproduce (`gh` ignores the second group when stdout is piped, and so does `gw gh`) | unset them, or pipe the output |
| Filters outside the gateway's validation: `--limit` above 100 (1000 on `project`), invalid git branch names (`foo..bar`), milestone numbers that are not positive, search qualifiers, Boolean operators, parentheses or quotes in `--search`, `@me` in filters, filter values over 256 bytes, run, job or attempt IDs that are not positive numbers, and an item URL other than `https://github.com/OWNER/REPO/issues/N` or `.../pull/N` on `project` | not validated by the gateway | values inside these bounds; filter the `--json` output with `--jq` |

A missing permission is not a refusal: the gateway answers it, and `gw gh`
prints the `gw add` command for the permission.

`gh` 2.107.0 checks most flag combinations only after it has required its
own login. On the commands listed above, `gw gh` refuses these combinations
itself, before contacting the gateway, whatever the selector form: it prints `gh`'s
message (without the usage or help text `gh` adds after it) and exits with
status 1. They include an empty `--body` or `--body-file` on a comment or
request-changes `pr review`, more than one review type or merge method,
`--body` together with `--body-file`, `-R` without a pull request argument
where `gh` requires one, `--comments` together with `--json`, a `--limit`
below 1, an unknown `--json` field (with `gh`'s list of fields), and, when
`gh` cannot prompt (stdin or stdout is not a terminal, or
`GH_PROMPT_DISABLED` is set), a missing review type, body, title, run ID or
edit. Errors `gh` reports while parsing flags or arguments (an invalid flag
value, a wrong argument count, `--json` without fields) are printed the same
way, with `gh`'s message.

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
| `pr-create` | `title`, `body`, `head`, optional `base`, `draft` and `projects` (titles) | `github:pull-requests:write` on the repo, and `github:projects:write` on each project |
| `pr-list` | Optional `state`, `head`, `base`, `author`, `assignee`, `labels`, `draft`, `search`, `limit`, `fields` | `github:pull-requests:read` on the repo |
| `pr-view` | `number`, optional `include_comments` | `github:pull-requests:read` on the repo |
| `pr-diff` | `number`, optional `name_only` | `github:pull-requests:read` on the repo |
| `pr-edit` | `number` and `title` or `body` (with optional `add_projects`/`remove_projects` titles, alone too), `state` (`open` or `closed`), or `draft` | `github:pull-requests:write` on the repo, and `github:projects:write` on each project |
| `pr-comment` | `number`, nonempty `body` | `github:pull-requests:write` on the repo |
| `pr-review` | `number`, `event` (`APPROVE`, `COMMENT`, or `REQUEST_CHANGES`), optional/required `body` | `github:pull-requests:write` on the repo |
| `pr-merge` | `number`, `method` (`merge`, `squash`, or `rebase`), `expected_head_sha` | `github:pull-requests:write` on the repo and `github:contents:write` covering the base branch |
| `issue-list` | Optional `state`, `author`, `assignee`, `labels`, `milestone`, `mention`, `search`, `limit`, `fields` | `github:issues:read` on the repo |
| `issue-view` | `number`, optional `include_comments` | `github:issues:read` on the repo |
| `issue-create` | `title`, `body`, optional `labels` and `projects` (titles) arrays | `github:issues:write` on the repo, and `github:projects:write` on each project |
| `issue-comment` | `number`, nonempty `body` | `github:issues:write` on the repo |
| `issue-set-state` | `number`, `state` (`open` or `closed`), optional `state_reason` | `github:issues:write` on the repo |
| `issue-edit` | `number`, `add_projects` and/or `remove_projects` (project titles) | `github:issues:write` on the repo and `github:projects:write` on each project |
| `ci-runs` | Optional `limit`, `branch`, `event`, `status`, `workflow`, `actor`, `created`, `commit` | `github:actions:read` on the repo |
| `ci-run-view` | Exactly one of `run_id` and `job_id`, optional `attempt`, `metadata_only`, `include_details`, `exclude_artifacts` | `github:actions:read` on the repo |
| `ci-log` | Exactly one of `run_id` and `job_id`, optional `attempt`, `failed_only`, `step_logs` | `github:actions:read` on the repo |
| `ci-rerun` | `run_id`, optional `failed_only` | `github:actions:write` on the repo |
| `repo-view` | Optional `include_readme` and `branch` | `github:contents:read` on the repo |
| `project-list` | `owner`, `limit` (1-1000); no `repo` | `github:projects:read` on each listed project; only those are returned |
| `project-view` | `owner`, `number`, optional `include_fields`; no `repo` | `github:projects:read` on the project |
| `project-field-list` | `owner`, `number`, `limit` (1-1000); no `repo` | `github:projects:read` on the project |
| `project-item-list` | `owner`, `number`, `limit` (1-1000); no `repo` | `github:projects:read` on the project; items of repositories without read are redacted |
| `project-item-find` | `owner`, `number`, issue or pull request `url`; no `repo` | `github:projects:read` on the project and `github:issues:read` or `github:pull-requests:read` on the item's repo |
| `project-item-add` | `owner`, `number`, issue or pull request `url`; no `repo` | `github:projects:write` on the project and `github:issues:read` or `github:pull-requests:read` on the item's repo |
| `project-item-create` | `owner`, `number`, `title`, `body`; no `repo` | `github:projects:write` on the project |
| `project-item-archive` | `owner`, `number`, `item_id`, optional `undo`; no `repo` | `github:projects:write` on the project |
| `project-item-delete` | `owner`, `number`, `item_id`; no `repo` | `github:projects:write` on the project |
| `project-item-edit` | `project_id`, `item_id`, `field_id` and one of `text`, `number`, `date`, `single_select_option_id`, `iteration_id`, or `clear`; no `repo` | `github:projects:write` on the project `project_id` names |
| `project-draft-edit` | `draft_id` (`DI_...`), `title` and/or `body`; no `repo` | `github:projects:write` on the draft issue's project |
| `project-edit` | `owner`, `number` and any of `title`, `short_description`, `readme`, `public`, `closed`; no `repo` | `github:projects:write` on the project |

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
- `pr-diff` returns `diff` (or `diff_base64` for non-UTF-8 bytes), or `files` when `name_only` is true, capped at 1 MiB.
- `repo-view` returns repository metadata and optionally `readme` (`include_readme`, optional `branch`).
- `ci-runs` defaults to 20 results (max 100). `ci-run-view` returns one run and its jobs/steps by `run_id` or `job_id` (optional `attempt`, `metadata_only`, `include_details`, `exclude_artifacts`). The `/gw/v1/github/ci-log` HTTP endpoint returns a bounded 16 KiB raw job excerpt, or up to a 256 KiB `<job>\t<step>\t<line>` tail excerpt when `step_logs` is true, setting `truncated` when capped. `ci-rerun` reruns a whole workflow or `failed_only` jobs for the given run ID.
