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
(see [Requests and refusals](/usr/local/share/baxter/references/requests.md)).

### Declare the access you need

After the description, list the access you expect to need, one line each, in
the form `bx add` takes: `<permission> <target>`. Baxter grants a request that
matches a listed line without further questions; anything else is judged
against your description, and may be refused. List only what the task needs:
the human sees every line and approves exactly those.

```sh
bx intent "Fix the flaky TestRelayCompletionGrid test in acme/widgets.
Read the CI logs and related issues, push the fix to my own branch,
open a pull request and answer review comments.

github:contents:read acme/widgets
github:contents:write acme/widgets@agent/<name>/fix-flaky-relay-test
github:pull-requests:write acme/widgets
github:actions:read acme/widgets
sign:commit"
```

Permissions and targets:

| Access | Line |
| --- | --- |
| Read a repository (clone, fetch) | `github:contents:read <owner>/<repo>` |
| Push to a branch | `github:contents:write <owner>/<repo>@<branch>` (a trailing `*` matches a prefix) |
| Delete a branch | `github:contents:write <owner>/<repo>@<branch> delete` |
| Create a tag | `github:contents:write <owner>/<repo>@tag:<tag>` |
| Move or delete a tag | `github:contents:write <owner>/<repo>@tag:<tag> update` or `... delete` |
| Read pull requests, diffs and checks | `github:pull-requests:read <owner>/<repo>` |
| Open or comment on pull requests | `github:pull-requests:write <owner>/<repo>` |
| Open or comment on issues | `github:issues:write <owner>/<repo>` |
| Read Actions runs and logs | `github:actions:read <owner>/<repo>` |
| Rerun or dispatch workflows | `github:actions:write <owner>/<repo>` |
| Sign commits, sign tags | `sign:commit`, `sign:tag` |
| SSH commands, file transfer | `ssh:<box>:<account>:exec <box>`, `ssh:<box>:<account>:sftp <box>` |
| AWS role | `aws:assume <template>` or `aws:assume <template>@<resource-arn>` |
| Cloudflare | `cloudflare:<scope> <zone>` or `cloudflare:<scope> account` |
| Hetzner | `hcloud:read <project>`, `hcloud:write <project>` |
| Secret through a proxy, or raw | `token:use <secret>@<https-url>`, `token:raw <secret>` |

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
[GitHub and git](/usr/local/share/baxter/references/github.md), [Commit and tag signing](/usr/local/share/baxter/references/signing.md),
[SSH](/usr/local/share/baxter/references/ssh.md), [Secrets and `bx run`](/usr/local/share/baxter/references/secrets.md),
[AWS](/usr/local/share/baxter/references/aws.md), [Cloudflare](/usr/local/share/baxter/references/cloudflare.md),
[Hetzner](/usr/local/share/baxter/references/hetzner.md), [Requests and refusals](/usr/local/share/baxter/references/requests.md).

## Machine-specific section (omitted)

The authors were also given a short section specific to the machine the
intents were written on: how to select accounts and projects there, which
branches an agent may push to by default (`agent/<name>/*`), that other
branches, signing, deletions and tag changes must be named in the intent, that
account-wide GitHub access needs a separate human-approved request, and how to
reach the OpenAI API through a proxied secret. It is left out here because it
names the operator's accounts and repositories.
