# GitHub operations

Use `bx gh` to run pull request, issue, repository, and workflow commands
through Bastion without exposing a GitHub token in the workspace:

```sh
bx add github:pull-requests:read=OWNER/REPO github:actions:read=OWNER/REPO
bx wait
bx gh pr list -R OWNER/REPO
bx gh pr view 42 -R OWNER/REPO
bx gh run view 123456789 --log-failed -R OWNER/REPO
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
| `github:pull-requests:write` | `OWNER/REPO` | `pr create`, `pr edit`, `pr ready`, `pr close`, `pr reopen`, `pr comment`, `pr review` (including approvals as Bastion's GitHub account), and the PR side of `pr merge` |
| `github:issues:read` | `OWNER/REPO` | `issue list`, `issue view` |
| `github:issues:write` | `OWNER/REPO` | `issue create`, `issue comment`, `issue close`, `issue reopen` |
| `github:actions:read` | `OWNER/REPO` | `run list`, `run view`, `run watch`, `ci-log` |
| `github:actions:write` | `OWNER/REPO` | `run rerun` |
| `github:projects:read` | `OWNER/NUMBER` | GitHub Projects (v2) of a user or organization: `project view`, `project field-list`, `project item-list`; `project list` shows only the projects this covers |
| `github:projects:write` | `OWNER/NUMBER` | `project item-add`, `item-create`, `item-edit`, `item-archive`, `item-delete`, `project edit`, `project close`, and `--project`/`--add-project`/`--remove-project` on `issue create`, `issue edit`, `pr create` and `pr edit`; implies `github:projects:read` |

Each write permission implies its corresponding read permission on the same
repository. Check `bx caps` for operator-defined capabilities (such as
`github-read=OWNER/REPO`) that group several GitHub permissions under one name.

A project belongs to a user or an organization, not to a repository, so the
project permissions name the owner's login and the project number
(`github:projects:read=OWNER/NUMBER`). Name project permissions explicitly
in credential group rules, using `OWNER/*` for every project of an owner.
The `github:*` wildcard covers repository permissions.

For `github:contents:write`, specify a branch pattern (`OWNER/REPO@agent/<your-name>/*`,
`OWNER/REPO@main`, `OWNER/REPO@release/*`), bare `OWNER/REPO` (meaning any branch
`OWNER/REPO@*`, never tags), or a tag pattern (`OWNER/REPO@tag:v*`),
with at most a single trailing `*`. To delete matching branches or tags, include
the `delete` option (for example `'github:contents:write=OWNER/REPO@agent/<your-name>/* delete'`).
To overwrite existing tags, include `update` (for example
`'github:contents:write=OWNER/REPO@tag:v* update'`). Pull request creation
defaults to the repository's default branch when `--base` is omitted. When
`allowed-bases` is configured for the repository, PR creation and merge require
the base branch to appear in `allowed-bases` (the repository's default branch
is not implicitly added); when `allowed-bases` is unset, any valid base branch
is allowed. Merging also requires `github:contents:write` covering that base
branch.

Before reading `stdin` or `--body-file`, validating Bastion-only constraints, or
opening a Bastion session, `bx gh` parses `argv` with `pflag` using `gh 2.107.0`'s
flag definitions and decides from `argv`, environment (`GH_HOST`, `GH_REPO`,
`NO_COLOR`, `GH_PROMPT_DISABLED`), terminal state, and git remotes whether the
Bastion can handle the invocation identically to `gh`.

`bx gh` supports `github.com` only (normalizing hostnames the same way as
`gh 2.107.0`: case-insensitive, stripping a leading `www.`, and mapping SSH
remotes on `ssh.github.com` to `github.com`):

- Setting `GH_HOST` to any other host fails with exit status `3` across every
  `bx gh` subcommand (including subcommands not routed through Bastion and
  invocations with unparsed flags), unless a parsed Bastion-routed command below
  explicitly overrides the host with a `github.com` selector or item URL.
- On Bastion-routed commands below, any non-`github.com` target via
  `-R HOST/OWNER/REPO`, `GH_REPO=HOST/OWNER/REPO`, a positional repository or
  `http(s)` item URL, or a git repository whose only remotes use
  non-`github.com` hosts also fails with exit status `3` and tells you to run
  `gh` directly for that host.
- For subcommands or flag combinations `bx` cannot parse generically (such as
  `bx gh pr checkout 1 -R HOST/OWNER/REPO` or unknown flags when `GH_HOST` is
  unset), `bx` does not inspect subcommand-specific `-R`/`--repo` or
  `--hostname` (for example on `bx gh auth`) flags before executing native `gh`.
  When `GH_HOST` names another host, such commands exit with status `3` even if
  a flag selects `github.com`.

Whenever an invocation targeting `github.com` uses a command, flag, value,
interactive prompt, or terminal rendering mode outside the Bastion subset below
(including any flag or argument syntax that `pflag` or `gh` rejects), `bx gh`
executes native `gh` unchanged with `bx`'s bootstrap environment variables
removed.

`bx gh api` is refused. `bx run gh` also works without `github:token` for
supported read-only views (repository and README views, issue and pull request
views and lists, Actions and release metadata) when you hold the matching scoped
read grant, for example `github:issues:read=OWNER/REPO`. Try that first; ask for
`github:token` only for operations outside that set. For `bx run gh api` and
other operations outside that set, use an approved `github:token` grant and a
Bastion configured for the public GitHub API, or run native `gh api` directly
with your own GitHub credential. Under `bx run gh`, `GH_BROWSER`/`BROWSER`
launches are stripped of Bastion's proxy credentials and environment before
executing the browser; other child processes spawned by `gh` (such as `gh`
extensions) inherit the per-invocation proxy environment scoped to allowed
GitHub hosts for the lifetime of the command.

## Bastion-routed `bx gh` commands

- `bx gh pr create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--draft`, same-owner `--head`, `--base`, `--project <title>` (`github:pull-requests:write`, and `github:projects:write` on each project)
- `bx gh pr list` (alias `ls`): optional `--state` (`open`, `closed`, `merged`, `all`), `--head`, `--base`, `--author`, `--assignee`, `--label`, `--draft`, `--search` (plain keywords), `--limit` (1–100), `--json` (`github:pull-requests:read`)
- `bx gh pr view <number>`: non-TTY text output (optional `--comments`), or `--json` when color output is disabled (`github:pull-requests:read`)
- `bx gh pr checks <number>`: exits `0` when checks pass or skip, `8` when any check is pending without failures, and `1` when any check fails or no checks are reported (`github:pull-requests:read`); when Bastion's GitHub token cannot read checks (it needs Checks and Commit statuses read access) it fails with `checks_forbidden`, as do plain `pr view`, `pr view -c`, and `pr view`/`pr list` with `--json statusCheckRollup` (use `--json` without `statusCheckRollup` to read PR metadata)
- `bx gh pr diff <number>`: optional `--name-only`, `--color` (`always`, `never`, `auto`), `--allow-escape-sequences` (`github:pull-requests:read`). Piped uncolored output that carries terminal escape sequences is refused unless `--allow-escape-sequences` is passed, as with `gh`
- `bx gh pr edit <number>`: `--title` and/or `--body` or `--body-file`, and/or `--add-project <title>`, `--remove-project <title>` (`github:pull-requests:write`, and `github:projects:write` on each project)
- `bx gh pr ready <number>`: optional `--undo` (`github:pull-requests:write`)
- `bx gh pr close <number>`, `bx gh pr reopen <number>` (`github:pull-requests:write`)
- `bx gh pr comment <number>`: `--body` or `--body-file` (`github:pull-requests:write`)
- `bx gh pr review <number>`: `--approve`, `--comment`, or `--request-changes`, with optional/required `--body` or `--body-file` (`github:pull-requests:write`; upstream GitHub 422 rejections such as self-approval return `422 upstream_rejected`)
- `bx gh pr merge <number>`: `--merge`, `--squash`, or `--rebase`, optional `--match-head-commit <sha>` (`github:pull-requests:write` on the repo and `github:contents:write` covering the base branch)
- `bx gh issue list` (alias `ls`): optional `--state` (`open`, `closed`, `all`), `--author`, `--assignee`, `--label`, `--milestone`, `--mention`, `--search` (plain keywords), `--limit` (1–100), `--json` (`github:issues:read`)
- `bx gh issue view <number>`: non-TTY text output (optional `--comments`), or `--json` when color output is disabled (`github:issues:read`); the parent, sub-issues, blocked-by and blocking lines list only linked issues in repositories the agent holds `github:issues:read` for
- `bx gh issue create` (alias `new`): `--title`, `--body` or `--body-file`, optional `--label`, `--project <title>` (`github:issues:write`, and `github:projects:write` on each project)
- `bx gh issue edit <number>`: `--add-project <title>` and/or `--remove-project <title>` only; other `issue edit` flags run native `gh` (`github:issues:write`, and `github:projects:write` on each project)
- `bx gh issue comment <number>`: `--body` or `--body-file` (`github:issues:write`)
- `bx gh issue close <number>` (optional `--reason completed` or `--reason "not planned"`), `bx gh issue reopen <number>` (`github:issues:write`)
- `bx gh run list` (alias `ls`): optional `--branch`, `--commit`, `--created`, `--event`, `--limit` (1–100), `--status`, `--user`, `--workflow`, `--json` (`github:actions:read`)
- `bx gh run view [<run_id>]`: optional `--job <job_id>`, `--attempt`, `--verbose`, `--exit-status`, `--log` or `--log-failed`, `--json` (`github:actions:read`)
- `bx gh run rerun <run_id>`: optional `--failed` (`github:actions:write`); GitHub refuses re-runs of a run created more than 30 days ago or re-run 50 times, and bx reports that refusal as `403 upstream_forbidden`
- `bx gh run watch <run_id>`: optional `--exit-status`, `--interval` (seconds `>= 1`, default 3; capped at 1200 status polls) (`github:actions:read`)
- `bx gh repo view [<owner/repo>]`: non-TTY text output (optional `--branch`), or `--json` when color output is disabled (`github:contents:read`)
- `bx gh project list` (alias `ls`) `--owner <login>`: optional `--closed`, `--limit` (1–1000); lists only the owner's projects the agent holds `github:projects:read` for, and counts only those in `totalCount`
- `bx gh project view <number> --owner <login>`: Markdown output (with the terminal's theme on a color terminal), or `--format json` (`github:projects:read`)
- `bx gh project field-list <number> --owner <login>`: optional `--limit` (1–1000) (`github:projects:read`)
- `bx gh project item-list <number> --owner <login>`: optional `--limit` (1–1000), `--field <name>` or `--field-id <id>` columns (`github:projects:read`); items whose issue or pull request is in a repository the agent may not read show without content (empty type, title, number and repository in the table, no `content` in JSON) and without field values derived from it (title, labels, milestone, repository, assignees, reviewers, linked pull requests); the project's own values (single select, text, number, date, iteration) stay; a readable item's linked pull requests show only those in repositories the agent may read (`github:pull-requests:read`)
- `bx gh project item-add <number> --owner <login> --url <url>`: `--url` of the form `https://github.com/OWNER/REPO/issues/N` or `.../pull/N` (`github:projects:write`, and `github:issues:read` or `github:pull-requests:read` on the item's repository)
- `bx gh project item-create <number> --owner <login> --title <title>`: optional `--body` (`github:projects:write`)
- `bx gh project item-edit`: by node ID (`--id`, `--project-id`, `--field-id` and one of `--text`, `--number`, `--date`, `--single-select-option-id`, `--iteration-id`, `--clear`), by name (`<number> --owner --url --field --value`, which also needs read of the issue or pull request), or a draft issue's `--title`/`--body` by its `DI_` ID (`github:projects:write` on the project)
- `bx gh project item-archive <number> --owner <login> --id <item-id>`: optional `--undo`; `bx gh project item-delete <number> --owner <login> --id <item-id>` (`github:projects:write`)
- `bx gh project edit <number> --owner <login>`: `--title`, `--description`, `--readme`, `--visibility PUBLIC|PRIVATE`; `bx gh project close <number> --owner <login>`: optional `--undo` (`github:projects:write`)

Every `bx gh project` command takes `--format json`, alone or with `--jq` or
`--template`, and renders as `gh` 2.107.0 does, on a pipe or a terminal (tables,
Markdown with the terminal's theme, colored JSON, jq and Go templates, through
the same `go-gh` packages `gh` uses), with `gh`'s messages for refusals, flag
errors and what GitHub does not resolve. `--web`, `--query` on `item-list`, an
owner of `@me` (or none on `project list`), interactive prompts, limits above
1000, and the environment variables that change `gh`'s output (`GH_FORCE_TTY`,
`CLICOLOR_FORCE` or `GH_DEBUG`, and on a terminal ones such as `TERM=dumb`,
`NO_COLOR`, `GLAMOUR_STYLE` or a pager) run native `gh`. `project create`, `delete`,
`copy`, `link`, `unlink`, `mark-template`, `field-create` and `field-delete` are
not routed. `--project`, `--add-project` and `--remove-project` match titles
(case-insensitively) among the open projects linked to the repository or owned
by its organization; `gh` also searches the viewer's own projects, which the
Bastion does not (the viewer is Bastion's account).

On `bx gh pr merge`, passing `--match-head-commit <40-char-sha>` binds the
merge to the exact commit SHA you reviewed (without enqueuing or enabling
auto-merge). When `--match-head-commit` is omitted, `bx` reads the pull
request's current `headRefOid` immediately before merging; GitHub's atomic head
check still guards against concurrent pushes after that read, without binding
to an earlier review.

`bx gh run view ... --log` and `--log-failed` print step logs in `gh` format
(`<job>\t<step>\t<line>`) subject to a 256 KiB tail excerpt limit. When an
excerpt is truncated, `bx gh` prints a one-line notice to `stderr` and keeps
exit status `0`.

On a color terminal, `bx gh` asks the terminal for its background color
(OSC 11) and cursor position (CSI 6n) before it prints, as `gh` 2.107.0 does,
and picks `gh`'s light or dark table header style from the reply. A terminal
that does not answer is treated as dark after `gh`'s 5 second wait.

Invocations delegated unchanged to native `gh`:

- Malformed or non-exact `github.com` repository selectors outside `gh 2.107.0`'s accepted syntax (such as uppercase URL schemes, trailing slashes on `[HOST/]OWNER/REPO`, unstripped `.git` suffixes, or extra path segments)
- Selector forms requiring viewer or branch discovery (URLs, branch names on `pr`, bare `<repo>` without `OWNER/` on `repo view`, or 0-arg current-branch PR commands) and cross-owner `--head <owner>:<branch>` on `pr create`
- Output- and diagnostic-affecting environment variables in the active output mode: `GH_FORCE_TTY`, `CLICOLOR_FORCE`, `GH_DEBUG`, and `DEBUG` always delegate to native `gh` (even when stdout is piped); TTY-only paging, color, styling, and prompter variables (`PAGER`, `GH_PAGER`, `NO_COLOR`, `CLICOLOR`, `COLORTERM`, `COLORFGBG`, `GLAMOUR_STYLE`, `GH_SPINNER_DISABLED`, `GH_ACCESSIBLE_COLORS`, `GH_COLOR_LABELS`, `GH_ACCESSIBLE_PROMPTS`, `ACCESSIBLE_PROMPTS`, `GH_ACCESSIBLE_PROMPTER`, `GH_EXPERIMENTAL_PROMPTER`, and `TERM=dumb` or 24-bit/truecolor `TERM`) delegate to native `gh` only when stdout is a terminal and are ignored when stdout is piped; and interactive TTY invocations (when stdin and stdout are terminals, including when `GH_PROMPT_DISABLED` suppresses the prompt) that omit required non-interactive arguments or flags (`run view`, `run rerun`, `run watch`, `pr create`, `pr edit`, `pr comment`, `pr merge`, `issue create`, `issue comment`) delegate to native `gh`
- Terminal rendering modes that use `gh`'s Markdown or colorized JSON formatters: TTY `pr view`, `issue view`, and `repo view` without `--json`, and `--json` when terminal color is enabled (piped `--json` without override variables uses Bastion)
- List, branch, and workflow filters outside Bastion's validation rules (`--limit > 100`, invalid git branch names such as `foo..bar`, non-positive numeric milestones such as `-m 0`, GitHub search qualifiers/Boolean operators/parentheses/quotes, `@me` filters, and non-branch filter strings over 256 bytes), and valid `gh` `--json` fields not served by Bastion (such as `projectCards` or `usesCustomOpenGraphImage`)
- Browser and formatting flags (`--web`, `--jq`, `--template`), `pr list`/`issue list --app`, `pr checks --watch`/`--fail-fast`/`--interval`/`--required`, `pr diff --patch`, `run rerun --job`/`--debug`, and other flags not listed above

`gh` 2.107.0 checks most flag combinations only after it has required its
own login, so native `gh` without one answers them with "gh auth login"
(exit status 4) instead of the usage error. On the commands listed above,
`bx gh` refuses these combinations itself, before handing anything to native
`gh` or contacting Bastion, whatever the selector form: it prints `gh`'s
message (without the usage or help text `gh` adds after it) and exits with
status 1. They include an empty `--body` or `--body-file` on a comment or
request-changes `pr review`, more than one review type or merge method,
`--body` together with `--body-file`, `-R` without a pull request argument
where `gh` requires one, `--comments` together with `--json`, a `--limit`
below 1, an unknown `--json` field (with `gh`'s list of fields), and, when
`gh` cannot prompt (stdin or stdout is not a terminal, or
`GH_PROMPT_DISABLED` is set), a missing review type, body, title, run ID or
edit. Errors `gh` reports while parsing flags or arguments come before its
login check and still come from native `gh`.

Allowlisted `--json` fields on Bastion routes:

- `issue view --json` and `issue list --json`: `assignees`, `author`, `body`, `closed`, `closedAt`, `comments`, `createdAt`, `id`, `labels`, `milestone`, `number`, `projectItems`, `reactionGroups`, `state`, `title`, `updatedAt`, `url`
- `pr view --json`: all `issue view --json` fields plus `additions`, `autoMergeRequest`, `baseRefName`, `changedFiles`, `deletions`, `headRefName`, `headRefOid`, `headRepository`, `headRepositoryOwner`, `isCrossRepository`, `isDraft`, `maintainerCanModify`, `mergeCommit`, `mergeStateStatus`, `mergeable`, `mergedAt`, `mergedBy`, `potentialMergeCommit`, `reviewDecision`, `reviewRequests`, `reviews`, `statusCheckRollup`
- `pr list --json`: all `pr view --json` fields plus `commits`, `files`, `latestReviews`
- `run list --json`: `conclusion`, `createdAt`, `databaseId`, `displayTitle`, `event`, `headBranch`, `headSha`, `name`, `number`, `startedAt`, `status`, `updatedAt`, `url`, `workflowDatabaseId`, `workflowName`
- `run view --json`: all `run list --json` fields plus `jobs`
- `repo view --json`: `defaultBranchRef`, `description`, `forkCount`, `homepageUrl`, `id`, `isArchived`, `isEmpty`, `isFork`, `isPrivate`, `name`, `nameWithOwner`, `owner`, `sshUrl`, `stargazerCount`, `url`, `visibility`

## HTTP API

Direct API clients call `POST /gw/v1/github/<operation>` with the workspace
client certificate. Every request includes `repo` as `owner/name` with the exact
GitHub spelling. Bastion uses its configured GitHub credentials and never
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
