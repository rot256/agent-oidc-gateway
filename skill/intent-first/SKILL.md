---
name: bx-github-ssh-cloud-access
description: "How to get credentials and remote access through Baxter's `bx` client by describing the task once as an intent: GitHub repositories, pull requests, issues and CI, git push and commit signing, SSH to configured boxes, AWS, Cloudflare, Hetzner and secrets. Use whenever a task needs any of these."
---

# Using `bx`, intent first

You hold no credentials. Baxter holds them. Instead of asking for each
permission, you describe your task once. A human approves that description
(your intent), and Baxter then decides the individual requests you make while
working on it.

## 1. Describe your task

At the start of a task, run `bx intent` with what you are trying to do and
which access you expect to need. Be concrete: repositories, branches, boxes,
cloud projects, secrets.

```sh
bx intent "Fix the flaky TestRelayCompletionGrid test in acme/widgets.
Read the CI logs and related issues, push the fix to my own branch,
open a pull request and answer review comments."
```

For a longer plan, pipe it in: `bx intent < plan.md`.

If no automatic rules apply to you, Baxter disables intents. Use `bx add`
for each permission instead
(see [Requests and refusals](references/requests.md)).

## 2. Ask the human to approve

Send one message as soon as `bx intent` prints an `approval_url`:

```text
Please approve <approval_url>
```

Replace `approval_url` with the full URL exactly as `bx` printed it. Keep the
angle brackets. Then run `bx wait` in the same turn (command timeout of at
least 60 seconds). If the human declines, report it and stop.

## 3. Work

Once approved, just use your tools. Baxter decides each request against your
intent; you do not need `bx add` for things your intent covers.

```sh
bx git clone https://github.com/acme/widgets.git && cd widgets
bx git checkout -b agent/<name>/fix-flaky-relay-test
# edit, then:
bx git commit -am "test: make relay completion grid deterministic"
bx git push -u origin HEAD
bx gh pr list -R acme/widgets
```

Native `gh` supports scoped issue and PR creation, comments and reruns.
For workflow dispatch, the operator must allow the exact workflow ID, ref
and inputs. Baxter can then evaluate that dispatch under your intent.
The same intent flow applies to `bx ssh`, `bx aws`, `bx cf`, `bx hcloud` and
`bx run` with secrets.

## When something is refused

- If the refusal suggests `bx add ...` to ask a human for access, run it,
  send its `approval_url` with the same message, and `bx wait`.
- If your task has changed or expanded, run `bx intent` again with the whole
  updated task instead of asking for permissions one by one; once approved, it
  replaces your current intent.
- "Rate limited, retry after N s": wait that long and retry.
- If policy refuses outright, it says so; ask the human.

## Rules

- One intent per task. Describe the task honestly and completely; the human
  approves exactly what you wrote.
- An intent ends when its lifetime ends or the human revokes it; grants made
  under it end with it. Start a new `bx intent` for a new task.
- Never print, copy or commit Baxter state (`BX_DIR` or `.bx/`), bearer values
  or raw secret values.

## References

The reference pages are the same as for the main skill:
[GitHub and git](references/github.md), [Commit and tag signing](references/signing.md),
[SSH](references/ssh.md), [Secrets and `bx run`](references/secrets.md),
[AWS](references/aws.md), [Cloudflare](references/cloudflare.md),
[Hetzner](references/hetzner.md), [Requests and refusals](references/requests.md).
