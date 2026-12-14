# GitHub and git

Use `gw git` for clone, fetch and push, and `gw gh` for pull requests, issues
and CI. Both work only for github.com.

## Examples

Start a feature on your own branches. Under the usual policy reading and
pushing `agent/<name>/*` is standing access, so there is nothing to add:

```sh
gw git clone https://github.com/OWNER/REPO.git && cd REPO
gw git checkout -b agent/<name>/feat/login
gw git commit -am "feat: add login"
gw git push -u origin HEAD
```

Open a pull request for it (`pull-requests:write` needs approval under the
usual policy):

```sh
gw add github:pull-requests:write=OWNER/REPO   # needs approval
gw wait                       # pass the approval_url to the human first
gw gh pr create -R OWNER/REPO --title "feat: add login" --body "Adds login."
```

Start a feature on a shared branch pattern (needs approval):

```sh
gw add 'github:contents:write=OWNER/REPO@feat/*' github:pull-requests:write=OWNER/REPO   # needs approval
gw wait                       # pass the approval_url to the human first
gw git clone https://github.com/OWNER/REPO.git && cd REPO
gw git checkout -b feat/login
gw git commit -am "feat: add login"
gw git push -u origin HEAD
```

`gw add` exits 10 while a request is pending, so do not chain it with `&&`.
Run `gw wait` only when it printed an `approval_url`.

Read-only work (standing access under the usual policy, nothing to add):

```sh
gw git clone https://github.com/OWNER/REPO.git
gw gh pr list -R OWNER/REPO --state open
gw gh pr view 42 -R OWNER/REPO --comments
gw gh pr diff 42 -R OWNER/REPO --name-only
gw gh issue view 7 -R OWNER/REPO
```

Review, comment on and merge a PR (merge needs `contents:write` on the base
branch, so approval):

```sh
gw add github:pull-requests:write=OWNER/REPO 'github:contents:write=OWNER/REPO@main'   # needs approval
gw wait
gw gh pr review 42 -R OWNER/REPO --approve --body "Looks good."
gw gh pr comment 42 -R OWNER/REPO --body "Rebased on main."
gw gh pr merge 42 -R OWNER/REPO --squash --match-head-commit <sha>
```

CI: read logs, wait for a run, rerun failed jobs (`actions:write` needs approval):

```sh
gw gh pr checks 42 -R OWNER/REPO          # exit 0 pass, 8 pending, 1 failed
gw gh run list -R OWNER/REPO --branch agent/<name>/feat/login --limit 5
gw gh run view <run_id> -R OWNER/REPO --log-failed
gw gh run watch <run_id> -R OWNER/REPO --exit-status
gw add github:actions:write=OWNER/REPO   # needs approval
gw wait
gw gh run rerun <run_id> -R OWNER/REPO --failed
```

Issues (`issues:write` needs approval):

```sh
gw add github:issues:write=OWNER/REPO    # needs approval
gw wait
gw gh issue create -R OWNER/REPO --title "Crash on empty input" --body "Steps: ..."
gw gh issue comment 7 -R OWNER/REPO --body "Fixed in #42."
gw gh issue close 7 -R OWNER/REPO --reason completed
```

Create a new repository (`repos:create` needs approval under the usual
policy, and the grant creates that one repository once). It gives no access
to the new repository: clone and push it under the usual rules.

```sh
gw add 'github:repos:create=OWNER/REPO private'   # needs approval
gw wait
gw gh repo create OWNER/REPO --private --description "Internal tool"
gw git clone https://github.com/OWNER/REPO.git    # may need gw add github:contents:read=OWNER/REPO
```

Delete your branch after merge, or push a release tag. Both need the option on
the grant and a config rule that allows it. The usual policy has no such rule,
so there `gw add` refuses these pairs with `permission_denied`:

```sh
gw add 'github:contents:write=OWNER/REPO@agent/<name>/* delete'   # refused
gw add 'github:contents:write=OWNER/REPO@tag:v*'                  # refused
```

Where the operator added such a rule, the same `gw add` needs approval. Once
it is granted:

```sh
gw git push origin --delete agent/<name>/feat/login
gw git tag v1.2.0 && gw git push origin v1.2.0
```

## Permissions

Target is `OWNER/REPO` with GitHub's exact spelling. Write implies read of the
same category.

| Permission | Target | Covers |
| --- | --- | --- |
| `github:read` | `OWNER/REPO` | Shorthand for the four reads below. |
| `github:contents:read` | `OWNER/REPO` | Clone, fetch, `gh repo view`. |
| `github:contents:write` | `OWNER/REPO[@<branch-pattern>][ delete]` or `OWNER/REPO@tag:<tag-pattern>[ delete][ update]` | Push matching branches or tags; merge into a matching base branch. Bare `OWNER/REPO` means every branch (`@*`), never tags. Pattern: exact name or one trailing `*`. `delete` allows deleting matching refs, `update` moving existing tags. Also lets pushes change `.github/workflows/`. |
| `github:pull-requests:read` | `OWNER/REPO` | `pr list`, `pr view`, `pr checks`, `pr diff`. |
| `github:pull-requests:write` | `OWNER/REPO` | `pr create`, `edit`, `ready`, `close`, `reopen`, `comment`, `review` (including approve), the PR side of `merge`. |
| `github:issues:read` | `OWNER/REPO` | `issue list`, `issue view`. |
| `github:issues:write` | `OWNER/REPO` | `issue create`, `comment`, `close`, `reopen`. |
| `github:actions:read` | `OWNER/REPO` | `run list`, `run view` (logs), `run watch`. |
| `github:actions:write` | `OWNER/REPO` | `run rerun`. |
| `github:repos:create` | `OWNER/REPO[ public\|private\|internal][ template=OWNER/REPO][ init]` | Create this one new repository, once. Visibility defaults to `private`. `template=` copies a template repository (also needs `github:contents:read` on it); `init` lets GitHub add a README, license or `.gitignore`. Never changes or deletes a repository and gives no access to the new one: request read or write on it like any other repository. |

Under the usual policy `github:read` and `github:contents:write` on
`OWNER/REPO@agent/<name>/*` are standing access: used without `gw add`. Check
`standing` in `gw caps`. Quote targets containing `*` or a space.

## `gw git`

Run any git command as `gw git <args>`. GitHub URLs (`https://github.com/...`,
`git@github.com:...`) are routed through the gateway; nothing is written to git
config. Other remotes use your own transport. Local commands never contact the
gateway. While routing is active, `git remote -v` shows `ssh://git@gw.invalid/`.

Push refusals show per ref, for example
`! [remote rejected] feat/x -> feat/x (gateway: access denied: missing github:contents:write OWNER/REPO@feat/x; run: gw add 'github:contents:write=OWNER/REPO@feat/x')`.

When policy would refuse that pair, the refusal says so and names your own
branches instead (push there, or ask the human). Under the usual policy they
are standing access, so no `gw add` is needed, for example
`! [remote rejected] HEAD -> main (gateway: access denied: missing github:contents:write OWNER/REPO@main; gateway policy does not allow it: ask the human, or use github:contents:write OWNER/REPO@agent/<name>/* instead (standing access: no gw add needed))`.

Refs outside `refs/heads/` and `refs/tags/` are always refused. Deletes need
`delete`; tags need a `@tag:` grant, moving a tag needs `update`. Force pushes
and file-path rules are GitHub's (rulesets), not the gateway's.

When the grant ends during a fetch or push (a human revokes it, `gw rm`, or it
expires) or your session ends, the gateway drops the connection and `gw git`
prints `Connection to github.com closed by remote host.`. git's result
depends on how far it got: dropped early it prints
`fatal: Could not read from remote repository.` and exits 128; later it may
exit 1 or even 0. Add the grant again with `gw add` and retry.

Git LFS is not supported: the gateway relays git objects only. git-lfs's SSH
commands are refused (`Git LFS is not supported through the gateway: git
fetch and push work, LFS objects do not`), so LFS downloads and uploads fail.
To clone or fetch without LFS content, run
`GIT_LFS_SKIP_SMUDGE=1 gw git clone ...`; LFS-tracked files stay pointer
files. Pushing new LFS objects is not possible; ask the human.

## `gw gh`

Only the commands below go through the gateway. Give `-R OWNER/REPO` (or run
inside a clone with a github.com remote) and the PR, issue or run number.
Anything else, including `--web`, `--jq`, `--template`, interactive prompts and
other flags, runs native `gh` with your own credentials (normally none), except
`repo create`: what it cannot serve fails (exit 1) with an error that says
what `is not supported through the gateway` and what to run instead.
Always pass `--title` and `--body` (or `--body-file`) where listed.

| Command | Flags | Permission |
| --- | --- | --- |
| `gw gh pr create` (alias `new`) | `--title`, `--body`, `--body-file`, `--base`, `--head` (same owner; default current branch), `--draft` | pull-requests:write |
| `gw gh pr list` (alias `ls`) | `--state open\|closed\|merged\|all`, `--base`, `--head`, `--author`, `--assignee`, `--label`, `--draft`, `--search` (plain words), `--limit` (1-100), `--json` | pull-requests:read |
| `gw gh pr view <number>` | `--comments`, `--json` | pull-requests:read |
| `gw gh pr checks <number>` | | pull-requests:read |
| `gw gh pr diff <number>` | `--name-only`, `--color always\|never\|auto`, `--allow-escape-sequences` | pull-requests:read |
| `gw gh pr edit <number>` | `--title`, `--body`, `--body-file` | pull-requests:write |
| `gw gh pr ready <number>` | `--undo` | pull-requests:write |
| `gw gh pr close <number>` | | pull-requests:write |
| `gw gh pr reopen <number>` | | pull-requests:write |
| `gw gh pr comment <number>` | `--body`, `--body-file` | pull-requests:write |
| `gw gh pr review <number>` | `--approve`, `--comment`, `--request-changes`, `--body`, `--body-file` | pull-requests:write |
| `gw gh pr merge <number>` | `--merge`, `--squash`, `--rebase`, `--match-head-commit <sha>` | pull-requests:write + contents:write on the base |
| `gw gh issue list` (alias `ls`) | `--state open\|closed\|all`, `--author`, `--assignee`, `--label`, `--milestone`, `--mention`, `--search`, `--limit` (1-100), `--json` | issues:read |
| `gw gh issue view <number>` | `--comments`, `--json` | issues:read |
| `gw gh issue create` (alias `new`) | `--title`, `--body`, `--body-file`, `--label` | issues:write |
| `gw gh issue comment <number>` | `--body`, `--body-file` | issues:write |
| `gw gh issue close <number>` | `--reason completed\|"not planned"` | issues:write |
| `gw gh issue reopen <number>` | | issues:write |
| `gw gh run list` (alias `ls`) | `--branch`, `--commit`, `--created`, `--event`, `--status`, `--user`, `--workflow`, `--limit` (1-100), `--json` | actions:read |
| `gw gh run view <run_id>` | `--job <job_id>`, `--attempt`, `--verbose`, `--exit-status`, `--log`, `--log-failed`, `--json` | actions:read |
| `gw gh run rerun <run_id>` | `--failed` | actions:write |
| `gw gh run watch <run_id>` | `--exit-status`, `--interval <seconds>` | actions:read |
| `gw gh repo view [<OWNER/REPO>]` | `--branch`, `--json` | contents:read |
| `gw gh repo create <OWNER/NAME>` (alias `new`) | one of `--public`, `--private`, `--internal`; `--description`, `--homepage`, `--team`, `--template OWNER/REPO`, `--include-all-branches`, `--add-readme`, `--license`, `--gitignore`, `--disable-issues`, `--disable-wiki`, `--hash-algorithm`; deprecated as in gh: `--confirm`, `--enable-issues`, `--enable-wiki`; refused: `--clone`, `--source`, `--push`, `--remote` | repos:create (`OWNER/NAME <visibility>`, plus ` template=OWNER/REPO` or ` init` for `--add-readme`/`--license`/`--gitignore`); a template also needs contents:read on it |

Every routed command also takes `-R`/`--repo OWNER/REPO` (not `repo view` or
`repo create`) and `--help`. `repo create` refuses interactive mode, a name or
template without `OWNER/`, `--clone` (clone afterwards with `gw git clone`),
`--source`/`--push`/`--remote` (add the remote and push with `gw git`),
`--internal` with `--template`, and names GitHub would rewrite. On success it
prints the URL like gh and, on stderr, that the new repository needs its own
grants. An existing name fails with `repo_exists` and changes nothing. `pr checks` exits 0 when checks pass, 8 while pending, 1 on failure.
`run view --log`/`--log-failed` print the last 256 KiB. `pr merge` without
`--match-head-commit` merges the head as it is right before the call.
`gw gh` exits 3 for a host other than github.com, 4 when the workspace is not
enrolled, 2 when canceled (interrupted, or stdin closed while it reads a body). A missing grant prints `gateway error (403 grant_missing)` with the
`run: gw add ...` to fix it. A policy refusal prints
`gateway error (403 permission_denied): request denied by gateway policy: <what to do>`,
for example `#7 is a pull request, not an issue. Use gw gh pr comment 7 (needs github:pull-requests:write=OWNER/REPO).`
