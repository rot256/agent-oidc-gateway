---
name: gw
description: Get access and credentials (GitHub, commit signing, SSH, cloud APIs, secrets) through the credential gateway with `gw`. Use whenever a task needs access you do not hold. Never ask for or handle raw tokens or keys.
---

# Access through the credential gateway

You hold no credentials. The gateway holds them, a human approves your requests, and `gw` runs your tools with the access granted.
`gw docs <topic>` is the reference; read it instead of guessing.

## Enroll (once per workspace)

```sh
gw init --name <topic>   # your name becomes <topic>-NNNNNNNN
gw caps                  # branch_prefix, what can be requested, what is approval-free, what you hold
```

State lives in `$GW_DIR` when set, otherwise in a `.gw/` that `gw init` creates. Never read, print or commit it; inside a repository, `git add -A` would stage it.

## Request

```sh
gw request github:read=OWNER/REPO github:write=OWNER/REPO github:pr=OWNER/REPO sign:commit --reason "<why>"
```

- Before starting, work out every permission the task is likely to need and ask for them in one request, so the human can approve once and leave.
- Targets are exact; no wildcards.
- `github:write=OWNER/REPO` covers only your own `agent/<name>/` branches. Use `OWNER/REPO@BRANCH` for another branch; other agents' branches cannot be requested.
- Pending (exit 10): send the human the `approval_url` right away, with what you asked for and why. Then `gw status <request_id> --wait`.

## When a request is refused

- A request is all or nothing: one refused pair creates nothing. Each refused pair is listed with a code and message.
- `no_batch_approver`: request those pairs separately.
- `permission_denied`: the gateway's policy refuses the pair. Do not guess why or work around it; tell the human the exact pair, code and message.
- Exit codes: 1 error or canceled, 2 usage, 3 `gw gh` host is not github.com, 4 no matching grant, 10 pending, 11 declined, 12 expired.

## Use

```sh
gw git clone https://github.com/OWNER/REPO.git && cd REPO
gw git checkout -b agent/<name>/<topic>   # from the current default branch
gw git commit -m "..."                    # signed while you hold sign:commit
gw git push -u origin HEAD
gw gh pr create --head agent/<name>/<topic> --title "..." --body "..."
```

- Only `gw` and its wrappers use the gateway.
- Pushes: branches only, never tags or deletions. By default no force pushes and no `.github/` changes. A push refusal names its reason (`non_fast_forward`, `not_descendant_of_default`, `delete_denied`, ...).
- `gw release --all` when you are done.
