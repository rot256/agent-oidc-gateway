---
name: gw
description: "Ask the credential gateway for access with `gw` whenever you need GitHub, signed commits, SSH to a box, or raw secrets. Never ask for or handle raw tokens or keys."
---

# Using `gw`

You hold no credentials. Ask the gateway for the permissions you need with `gw`, pass the approval link to the human once, wait for approval, do the work, and release the grants when done. Run `gw caps` to see what permissions are configured and what you hold; run `gw docs` for full reference topics.

## Commands

- `gw init [--name <slug>]` — enroll the workspace once (prints your `<name>` and `agent/<name>/` branch prefix). Never print, copy, or commit `.gw/`.
- `gw add <pair>...` — add permissions to your pending request (or start one) and print the approval link. Automatic grants take effect immediately (exit `0`); manual ones exit `10`.
- `gw wait` — block until the pending request is decided (`0` approved, `11` declined, `12` expired, `1` canceled or none pending).
- `gw clear` — cancel the pending request without touching active grants.
- `gw rm <pair>...` / `gw rm --all` — release specific grants or all grants.
- `gw status` — show live grants and the pending or recent request.

Work out every permission you need up front and pass them in one `gw add` call. Calling `gw add` again while a request is pending appends to it and prints the same link (the human must refresh an open page before approving). Send the link once. Once a request is approved, declined, expired, or cleared, the next `gw add` starts a new request with a new link.

## Git and PR workflow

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

Only `gw git` and `gw gh` use gateway access; plain `git` and `gh` do not. A repo-wide `github:write=OWNER/REPO` grant pushes only to branches under `agent/<name>/`.

## Signing without `sign:commit`

Without a live `sign:commit` grant, `gw git` does not enable gateway commit signing (and any direct signing attempt fails telling you to run `gw add sign:commit`). Request it before committing—or after an unsigned commit, add it and re-sign:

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

`gw run` places the secret into that program's environment only. Never print, log, or copy the value.

## On a refusal

- If `gw add` is rejected (invalid target, disallowed by policy, or conflicting terms), nothing is changed on your pending request. Check `gw caps` for allowed targets and syntax, fix the pair, or ask the human if policy does not allow it.
- If a tool refuses an action (missing grant, branch outside `agent/<name>/`, or protected path), follow the printed `gw add` hint when a grant is missing, or ask the human when gateway policy forbids the operation.
- Use `gw clear` if you want to discard a pending request and build a clean one.
