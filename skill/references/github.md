# GitHub and git

Use `bx git` for clone, fetch and push, and `bx gh` for pull requests, issues
and CI. Both work only for github.com.

## Examples

Start a feature on your own branches. Under the usual policy reading and
pushing `agent/<name>/*` is standing access, so there is nothing to add:

```sh
bx git clone https://github.com/OWNER/REPO.git && cd REPO
bx git checkout -b agent/<name>/feat/login
bx git commit -am "feat: add login"
bx git push -u origin HEAD
```

Open a pull request for it (`pull-requests:write` needs approval under the
usual policy):

```sh
bx add github:pull-requests:write=OWNER/REPO   # needs approval
bx wait                       # send the approval message first
bx gh pr create -R OWNER/REPO --title "feat: add login" --body "Adds login."
```

Start a feature on a shared branch pattern (needs approval):

```sh
bx add 'github:contents:write=OWNER/REPO@feat/*' github:pull-requests:write=OWNER/REPO   # needs approval
bx wait                       # send the approval message first
bx git clone https://github.com/OWNER/REPO.git && cd REPO
bx git checkout -b feat/login
bx git commit -am "feat: add login"
bx git push -u origin HEAD
```

`bx add` exits 10 while a request is pending, so do not chain it with `&&`.
If it prints an `approval_url`, send the
[approval message](../SKILL.md#asking-the-human-to-approve) before running
`bx wait`.

Read-only work (standing access under the usual policy, nothing to add):

```sh
bx git clone https://github.com/OWNER/REPO.git
bx gh pr list -R OWNER/REPO --state open
bx gh pr view 42 -R OWNER/REPO --comments
bx gh pr diff 42 -R OWNER/REPO --name-only
bx gh issue view 7 -R OWNER/REPO
```

Review, comment on and merge a PR (merge needs `contents:write` on the base
branch, so approval):

```sh
bx add github:pull-requests:write=OWNER/REPO 'github:contents:write=OWNER/REPO@main'   # needs approval
bx wait
bx gh pr review 42 -R OWNER/REPO --approve --body "Looks good."
bx gh pr comment 42 -R OWNER/REPO --body "Rebased on main."
bx gh pr merge 42 -R OWNER/REPO --squash --match-head-commit <sha>
```

CI: read logs, wait for a run, rerun failed jobs (`actions:write` needs approval):

```sh
bx gh pr checks 42 -R OWNER/REPO          # exit 0 pass, 8 pending, 1 failed
bx gh run list -R OWNER/REPO --branch agent/<name>/feat/login --limit 5
bx gh run view <run_id> -R OWNER/REPO --log-failed
bx gh run watch <run_id> -R OWNER/REPO --exit-status
bx add github:actions:write=OWNER/REPO   # needs approval
bx wait
bx gh run rerun <run_id> -R OWNER/REPO --failed
```

Issues (`issues:write` needs approval):

```sh
bx add github:issues:write=OWNER/REPO    # needs approval
bx wait
bx gh issue create -R OWNER/REPO --title "Crash on empty input" --body "Steps: ..."
bx gh issue comment 7 -R OWNER/REPO --body "Fixed in #42."
bx gh issue close 7 -R OWNER/REPO --reason completed
```

Projects (GitHub Projects v2, owned by a user or an organization; ask the
human for the owner and number, `projects:write` needs approval):

```sh
bx add github:projects:write=OWNER/NUMBER github:issues:write=OWNER/REPO    # needs approval
bx wait
bx gh project item-list NUMBER --owner OWNER --format json --jq '.items[].content.title'
bx gh project item-add NUMBER --owner OWNER --url https://github.com/OWNER/REPO/issues/12
bx gh project item-edit NUMBER --owner OWNER --url https://github.com/OWNER/REPO/issues/12 --field Status --value Done
bx gh issue create -R OWNER/REPO --title "Crash" --body "Steps: ..." --project "Roadmap"
```

`project list --owner OWNER` shows only projects you hold `projects:read` for.
Items from repositories you may not read show without their content (empty
type, title, number and repository; `"content"` absent in JSON), keeping the
project's own fields such as Status; linked pull requests show only where you
may read them. `item-add` needs read of the issue or pull request. `--project`, `--add-project` and `--remove-project` match open
projects linked to the repository or owned by its organization, by title, and
need `projects:write` on each.

Delete your branch after merge, or push a release tag. Both need the option on
the grant and a config rule that allows it. The usual policy has no such rule,
so there `bx add` refuses these pairs with `permission_denied`:

```sh
bx add 'github:contents:write=OWNER/REPO@agent/<name>/* delete'   # refused
bx add 'github:contents:write=OWNER/REPO@tag:v*'                  # refused
```

Where the operator added such a rule, the same `bx add` needs approval. Once
it is granted:

```sh
bx git push origin --delete agent/<name>/feat/login
bx git tag v1.2.0 && bx git push origin v1.2.0
```

## Permissions

Target is `OWNER/REPO` with GitHub's exact spelling, or `OWNER/NUMBER` for a
project. Write implies read of the same category. Projects require their own
permissions.

| Permission | Target | Covers |
| --- | --- | --- |
| `github:token` | None | Dangerous. Full access through the proxy as the configured GitHub account. |
| `github:contents:read` | `OWNER/REPO` | Clone, fetch, `gh repo view`. |
| `github:contents:write` | `OWNER/REPO[@<branch-pattern>][ delete]` or `OWNER/REPO@tag:<tag-pattern>[ delete][ update]` | Push matching branches or tags; merge into a matching base branch. Bare `OWNER/REPO` means every branch (`@*`), never tags. Pattern: exact name or one trailing `*`. `delete` allows deleting matching refs, `update` moving existing tags. Also lets pushes change `.github/workflows/`. |
| `github:pull-requests:read` | `OWNER/REPO` | `pr list`, `pr view`, `pr checks`, `pr diff`. |
| `github:pull-requests:write` | `OWNER/REPO` | `pr create`, `edit`, `ready`, `close`, `reopen`, `comment`, `review` (including approve), the PR side of `merge`. |
| `github:issues:read` | `OWNER/REPO` | `issue list`, `issue view`. |
| `github:issues:write` | `OWNER/REPO` | `issue create`, `comment`, `close`, `reopen`. |
| `github:actions:read` | `OWNER/REPO` | `run list`, `run view` (logs), `run watch`. |
| `github:actions:write` | `OWNER/REPO` | `run rerun`. |
| `github:projects:read` | `OWNER/NUMBER` | A GitHub project (user or organization): `project view`, `field-list`, `item-list`; `project list` shows only these projects. |
| `github:projects:write` | `OWNER/NUMBER` | `project item-add`, `item-create`, `item-edit`, `item-archive`, `item-delete`, `edit`, `close`, and `--project` on `issue`/`pr create` and `edit`. Implies read. |

Under the usual policy the four GitHub read permissions (also defined as the
`github-read` capability) and `github:contents:write` on
`OWNER/REPO@agent/<name>/*` are standing access: used without `bx add`. Check
`standing` in `bx caps`. Quote targets containing `*` or a space.

## `bx git`

Use `bx git <args>` for the SSH relay and Bastion signing. GitHub URLs
(`https://github.com/...`, `git@github.com:...`) are routed through Bastion
for the invocation. With a `github:token` grant, see [Native GitHub
tools](#native-github-tools) for Git over HTTPS. Other remotes use your own
transport. With `BX_ORIGIN` and a bootstrap token set, `bx git` enrolls once
before starting Git when the workspace has no usable enrollment. It warns
and continues if that attempt fails. With a usable enrollment, local commands
run locally. While routing is active,
`git remote -v` shows `ssh://git@bx.invalid/`.

Push refusals show per ref, for example
`! [remote rejected] feat/x -> feat/x (Bastion: access denied: missing github:contents:write OWNER/REPO@feat/x; run: bx add 'github:contents:write=OWNER/REPO@feat/x')`.

When policy would refuse that pair, the refusal says so and names your own
branches instead (push there, or ask the human). Under the usual policy they
are standing access, so no `bx add` is needed, for example
`! [remote rejected] HEAD -> main (Bastion: access denied: missing github:contents:write OWNER/REPO@main; Bastion policy does not allow it: ask the human, or use github:contents:write OWNER/REPO@agent/<name>/* instead (standing access: no bx add needed))`.

Refs outside `refs/heads/` and `refs/tags/` are always refused. Deletes need
`delete`; tags need a `@tag:` grant, moving a tag needs `update`. Force pushes
and file-path rules are GitHub's (rulesets), not Bastion's.

When the grant ends during a fetch or push (a human revokes it, `bx rm`, or it
expires) or your session ends, Bastion drops the connection and `bx git`
prints `Connection to github.com closed by remote host.`. git's result
depends on how far it got: dropped early it prints
`fatal: Could not read from remote repository.` and exits 128; later it may
exit 1 or even 0. Add the grant again with `bx add` and retry.

Git LFS is not supported: Bastion relays git objects only. git-lfs's SSH
commands are refused (`Git LFS is not supported through Bastion: git
fetch and push work, LFS objects do not`), so LFS downloads and uploads fail.
To clone or fetch without LFS content, run
`GIT_LFS_SKIP_SMUDGE=1 bx git clone ...`; LFS-tracked files stay pointer
files. Pushing new LFS objects is not possible; ask the human.

## `bx gh`

Only the commands below go through Bastion. Give `-R OWNER/REPO` (or run
inside a clone with a github.com remote) and the PR, issue or run number; for
`bx gh project`, give `--owner <login>` and the project number. Anything else,
including `--web`, `--jq` and `--template` (except on `project` commands),
interactive prompts and other flags, runs native `gh` with your own credentials
(normally none). Always pass `--title` and `--body` (or `--body-file`) where
listed.

| Command | Flags | Permission |
| --- | --- | --- |
| `bx gh pr create` (alias `new`) | `--title`, `--body`, `--body-file`, `--base`, `--head` (same owner; default current branch), `--draft`, `--project <title>` | pull-requests:write (+ projects:write per project) |
| `bx gh pr list` (alias `ls`) | `--state open\|closed\|merged\|all`, `--base`, `--head`, `--author`, `--assignee`, `--label`, `--draft`, `--search` (plain words), `--limit` (1-100), `--json` | pull-requests:read |
| `bx gh pr view <number>` | `--comments`, `--json` | pull-requests:read |
| `bx gh pr checks <number>` | | pull-requests:read |
| `bx gh pr diff <number>` | `--name-only`, `--color always\|never\|auto`, `--allow-escape-sequences` | pull-requests:read |
| `bx gh pr edit <number>` | `--title`, `--body`, `--body-file`, `--add-project <title>`, `--remove-project <title>` | pull-requests:write (+ projects:write per project) |
| `bx gh pr ready <number>` | `--undo` | pull-requests:write |
| `bx gh pr close <number>` | | pull-requests:write |
| `bx gh pr reopen <number>` | | pull-requests:write |
| `bx gh pr comment <number>` | `--body`, `--body-file` | pull-requests:write |
| `bx gh pr review <number>` | `--approve`, `--comment`, `--request-changes`, `--body`, `--body-file` | pull-requests:write |
| `bx gh pr merge <number>` | `--merge`, `--squash`, `--rebase`, `--match-head-commit <sha>` | pull-requests:write + contents:write on the base |
| `bx gh issue list` (alias `ls`) | `--state open\|closed\|all`, `--author`, `--assignee`, `--label`, `--milestone`, `--mention`, `--search`, `--limit` (1-100), `--json` | issues:read |
| `bx gh issue view <number>` | `--comments`, `--json` | issues:read |
| `bx gh issue create` (alias `new`) | `--title`, `--body`, `--body-file`, `--label`, `--project <title>` | issues:write (+ projects:write per project) |
| `bx gh issue edit <number>` | `--add-project <title>`, `--remove-project <title>` (no other flag) | issues:write + projects:write per project |
| `bx gh issue comment <number>` | `--body`, `--body-file` | issues:write |
| `bx gh issue close <number>` | `--reason completed\|"not planned"` | issues:write |
| `bx gh issue reopen <number>` | | issues:write |
| `bx gh run list` (alias `ls`) | `--branch`, `--commit`, `--created`, `--event`, `--status`, `--user`, `--workflow`, `--limit` (1-100), `--json` | actions:read |
| `bx gh run view <run_id>` | `--job <job_id>`, `--attempt`, `--verbose`, `--exit-status`, `--log`, `--log-failed`, `--json` | actions:read |
| `bx gh run rerun <run_id>` | `--failed` | actions:write |
| `bx gh run watch <run_id>` | `--exit-status`, `--interval <seconds>` | actions:read |
| `bx gh repo view [<OWNER/REPO>]` | `--branch`, `--json` | contents:read |
| `bx gh project list` (alias `ls`) | `--owner <login>` (required), `--closed`, `--limit` (1-1000), `--web` (native), `--format json`, `--jq`, `--template` | lists only projects you hold projects:read for |
| `bx gh project view <number>` | `--owner <login>`, `--web` (native), `--format json`, `--jq`, `--template` | projects:read |
| `bx gh project field-list <number>` | `--owner <login>`, `--limit` (1-1000), `--format json`, `--jq`, `--template` | projects:read |
| `bx gh project item-list <number>` | `--owner <login>`, `--limit` (1-1000), `--field <name>`, `--field-id <id>`, `--query` (native), `--format json`, `--jq`, `--template` | projects:read |
| `bx gh project item-add <number>` | `--owner <login>`, `--url https://github.com/OWNER/REPO/issues/N` (or `/pull/N`), `--format json`, `--jq`, `--template` | projects:write + issues:read or pull-requests:read on the item's repo |
| `bx gh project item-create <number>` | `--owner <login>`, `--title`, `--body`, `--format json`, `--jq`, `--template` | projects:write |
| `bx gh project item-edit [<number>]` | `--id`, `--project-id`, `--field-id`, `--text`, `--number`, `--date`, `--single-select-option-id`, `--iteration-id`, `--clear`; or `--owner`, `--url`, `--field`, `--value`; drafts: `--title`, `--body`; `--format json`, `--jq`, `--template` | projects:write (by `--url`: also read of the item) |
| `bx gh project item-archive <number>` | `--owner <login>`, `--id <item-id>`, `--undo`, `--format json`, `--jq`, `--template` | projects:write |
| `bx gh project item-delete <number>` | `--owner <login>`, `--id <item-id>`, `--format json`, `--jq`, `--template` | projects:write |
| `bx gh project edit <number>` | `--owner <login>`, `--title`, `--description`, `--readme`, `--visibility PUBLIC\|PRIVATE`, `--format json`, `--jq`, `--template` | projects:write |
| `bx gh project close <number>` | `--owner <login>`, `--undo`, `--format json`, `--jq`, `--template` | projects:write |

Every routed command also takes `-R`/`--repo OWNER/REPO` (not `repo view`) and
`--help`. `pr checks` exits 0 when checks pass, 8 while pending, 1 on failure.
`run view --log`/`--log-failed` print the last 256 KiB. `pr merge` without
`--match-head-commit` merges the head as it is right before the call.
`bx gh` exits 3 for a host other than github.com, 4 when the workspace is not
enrolled, 2 when canceled (interrupted, or stdin closed while it reads a body). A missing grant prints `Bastion error (403 grant_missing)` with the
`run: bx add ...` to fix it. A policy refusal prints
`Bastion error (403 permission_denied): request denied by Bastion policy: <what to do>`,
for example `#7 is a pull request, not an issue. Use bx gh pr comment 7 (needs github:pull-requests:write=OWNER/REPO).`


## Native GitHub tools

`bx run gh` also works without `github:token` for supported read-only views (repository and README views, issue and pull request views and lists, Actions and release metadata) when you hold the matching scoped read grant, for example `github:issues:read=OWNER/REPO`. Try that first; ask for `github:token` only for operations outside that set.

With an approved `github:token` grant, use `bx run gh` for native GitHub CLI
commands and `bx run git` for HTTPS clone, fetch, ls-remote and push.
Bastion's native proxy requires the public GitHub API. The grant
gives full access to everything the configured GitHub token can reach.
`bx add github:token` requests it. `bx caps --full` lists it under the
`GitHub:Token` label. Use the existing `bx gh` and `bx git`
commands for repository-scoped API and SSH access.

`github_proxy_host` means the HTTPS target is outside the proxy's GitHub host
list. `github_proxy_operation` means there is no scoped policy for the requested
operation.

Under `bx run gh`, browser launches (`GH_BROWSER`, `gh`'s configured `browser`,
`BROWSER`, and the platform default) run without Bastion's proxy URL, token,
CA, or git-config overrides, with the caller's own proxy and TLS settings
restored. Other children spawned by `gh` (such as extensions) inherit the
per-invocation proxy environment scoped to allowed GitHub hosts until the
command exits.
