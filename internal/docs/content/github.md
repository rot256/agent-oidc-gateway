# GitHub operations

Use `gh` when it is symlinked to `bx`, or invoke `bx gh` explicitly. Install
the native GitHub CLI later on `PATH`. Both forms and `bx run gh` launch
that binary with the same per-command HTTPS proxy. Native `gh` handles
arguments, help, output and exit status. Use `bx help gh` for wrapper help.

```sh
bx gh repo view OWNER/REPO --json nameWithOwner
bx gh pr list -R OWNER/REPO
bx gh issue view 7 -R OWNER/REPO
```

Every invocation uses the same placeholder for `GH_TOKEN`. On the first
GitHub request, the proxy opens the workspace session. Baxter checks the
enrolled agent's grants and attaches its GitHub credential upstream.
Use separate workspace enrollments for agents that need independent grants.
Extensions and child processes can use the same proxy during the invocation. Browser launches lose the proxy settings.

Baxter checks each API request separately. Repository permissions apply to
`OWNER/REPO`. For example, creating a PR can require both a metadata read and
a PR write. A PR write grant covers the repository, including other PRs.

| Native command | Repository permission |
| --- | --- |
| `repo view`, README, `release view` | `github:contents:read` |
| `issue list`, `issue view` | `github:issues:read` |
| `issue create`, `issue comment` | `github:issues:write` |
| `pr list`, `pr view` | `github:pull-requests:read` |
| `pr create` (including drafts), `pr comment` | `github:pull-requests:write` |
| `workflow list`, `workflow view`, `run list`, `run view`, jobs and annotations | `github:actions:read` |
| `run rerun`, `run rerun --failed` | `github:actions:write` |
| `workflow run` | `github:actions:write` plus an exact operator rule for workflow ID, ref and inputs |

Under an approved intent, run the command directly. A dispatch requires its
own decision for the exact workflow, ref and inputs. A rerun decision cannot
authorize it. For `bx git push`, Baxter checks each destination ref and requests
automatic access for the exact target, such as
`github:contents:write=OWNER/REPO@agent/alice/fix`.

Use a same-repository head and an allowed base for PR creation. Extra options
can require unsupported requests. Check GitHub before retrying an unconfirmed
write. For an operation without a scoped permission, Baxter can request
`github:full` under an intent when the operator allows automatic approval
for it. This grants access across the entire configured account, including
operations outside the dispatch rules. A denied scoped request does not
trigger a broader automatic request.
Use `bx git` for scoped pushes and signing.

## Permissions for the typed HTTP API and Git transport

These operations remain available to direct API clients. The native CLI uses the proxy policy described above.

GitHub permissions mirror GitHub's repository permission categories:

| Permission | Scope | Covers |
| --- | --- | --- |
| `github:contents:read` | `OWNER/REPO` | Git fetch/clone (`git-upload-pack`) and `repo view` |
| `github:contents:write` | `OWNER/REPO[@<branch-pattern>][ delete]` or `OWNER/REPO@tag:<tag-pattern>[ delete][ update]` | Git push (`git-receive-pack`) for matching refs, plus PR merge into a matching base branch. Bare `OWNER/REPO` means any branch (`@*`), never tags. Also allows modifying `.github/workflows/` files over SSH Git (as on GitHub with an SSH key; there is no separate workflows permission—use GitHub push rulesets to protect paths). |
| `github:pull-requests:read` | `OWNER/REPO` | `pr list`, `pr view`, `pr checks`, `pr diff` |
| `github:pull-requests:write` | `OWNER/REPO` | `pr create`, `pr edit`, `pr ready`, `pr close`, `pr reopen`, `pr comment`, `pr review` (including approvals as Baxter's GitHub account), and the PR side of `pr merge` |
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

## HTTP API

Direct API clients call `POST /gw/v1/github/<operation>` with the workspace
client certificate. Every request includes `repo` as `owner/name` with the exact
GitHub spelling. Baxter uses its configured GitHub credentials and never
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
