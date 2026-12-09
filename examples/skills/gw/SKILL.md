---
name: gw
description: "Ask the credential gateway for access with `gw` whenever you need GitHub, signed commits, SSH to a box, or raw secrets. Never ask for or handle raw tokens or keys."
---

# Using `gw`

You hold no credentials. Ask the gateway for the permissions you need with `gw add`, pass the approval link to the human once, wait with `gw wait`, do the work, and release grants with `gw rm --all`.

## Git and PR workflow

Work out every permission you need up front and pass them in one `gw add` call:

```sh
gw add github:read=OWNER/REPO github:write=OWNER/REPO github:pr=OWNER/REPO sign:commit
# Pass the printed approval_url to the human once, then wait:
gw wait

gw git clone https://github.com/OWNER/REPO.git
cd REPO
gw git checkout -b agent/<name>/<topic>
# ... make changes, stage files ...
gw git commit -m "fix: describe change"
gw git push -u origin HEAD
gw gh pr create -R OWNER/REPO --head agent/<name>/<topic> --base main --title "..." --body "..."
gw rm --all
```

A repo-wide `github:write=OWNER/REPO` grant pushes only to branches under `agent/<name>/`.

If `git`, `gh`, `ssh`, `aws`, or `hcloud` are installed as symlinks to `gw` earlier in `PATH`, running them directly (`git`, `gh`, …) routes through the gateway the same as `gw git` or `gw gh`. Without those symlinks, prefix each command with `gw`.

## Commands

- `gw init [--name <slug>]` — enroll the workspace once (prints `<name>` and `agent/<name>/`). Never print, copy, or commit `.gw/`.
- `gw add <pair>...` — grant auto-approved pairs immediately and add manual pairs to the single pending request (or start one), printing the approval link when manual approval is needed. Calling `gw add` again with manual pairs while pending appends to the same request and prints the same link (the human must refresh an open page before approving). Processes sharing one enrollment share that single pending request. Once decided or cleared, the next manual `gw add` starts a new request with a new link. Exits `0` if approved, `10` when pending.
- `gw wait` — wait on the latest `gw add` if it is pending (including the manual pairs of a mixed add), or report its outcome immediately if it was already decided (`0` approved, `11` declined, `12` expired, `1` canceled or none).
- `gw clear` — cancel the pending request without touching active grants.
- `gw rm <pair>...` / `gw rm --all` — release matching grants or all grants without touching any pending request.
- `gw status` / `gw caps` / `gw docs` — show live grants and requests, available targets, and reference topics.

## Signing without `sign:commit`

Without a live `sign:commit` grant, `gw git` does not enable gateway commit signing (direct signing fails with a `gw add sign:commit` hint). Add it before committing—or after an unsigned commit, add it and re-sign:

```sh
gw add sign:commit
# Pass the new approval_url to the human, then:
gw wait
gw git commit --amend --no-edit
```

## SSH to a box

```sh
gw add ssh:<box>:<account>:exec
# Pass the approval_url to the human, then:
gw wait
gw ssh <box>+<account>@<host> <command> [args...]
```

Gateway SSH allows `exec` commands only (no interactive shells, PTYs, SFTP, or port forwarding).

## Raw secret with `gw run`

```sh
gw add token:raw=<secret> --max-redemptions 1
# Pass the approval_url to the human, then:
gw wait
API_KEY=gwref:raw/<secret> gw run <program> [args...]
```

`gw run` passes the secret into that program's environment only. Never print, log, or copy the value.

## On a refusal

- If `gw add` is rejected (invalid target, policy denial, or conflicting terms), nothing is changed on your pending request. Check `gw caps`, fix the pair, or ask the human if policy forbids it.
- If a tool refuses an action (missing grant, branch outside `agent/<name>/`, or protected path), run the printed `gw add` hint when a grant is missing, or ask the human when policy forbids it.
- Run `gw clear` to discard a pending request and start a clean one.
