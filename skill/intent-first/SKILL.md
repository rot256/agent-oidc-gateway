---
name: bx-github-ssh-cloud-access
description: "Credentials and remote access via `bx` (intent-first workflow): submit a task intent with `bx intent`, wait for approval, then use `bx git`, `bx gh`, `bx ssh`, `bx aws`, `bx cf`, `bx hcloud`, and `bx run` while Bxtion decides covered requests automatically. Never ask for or handle raw tokens or keys."
---

# Using `bx` (intent-first)

You hold no credentials. Bxtion holds them. Some access is standing: Bxtion's
policy allows it whenever you use it, with no request and no grant (under the
usual policy this includes, for example, reading repositories and pushing your
own `agent/<name>/*` branches; see `standing:` in `bx caps` for your Bxtion's
full list). For everything else, start the task by submitting an intent with
`bx intent` so Bxtion can decide covered requests automatically.

## Asking the human to approve

Send one message per pending request as soon as `bx intent` or `bx add` prints
an `approval_url` (exit 10).

```text
Please approve <approval_url>
```

Replace `approval_url` with the full URL exactly as `bx` printed it. Keep the
angle brackets so the human sees the full address as a Markdown autolink.
Then run `bx wait` in the same turn. Do not retry the operation or work around
the request while it is pending. If the human declines, report it and stop.
Ask for the same access again only when there is new information.

Give `bx wait` a command timeout of at least 60 seconds. You can do work
covered by standing access, such as cloning a repository, or make local
edits before or while waiting.

## Workflow

1. At the start of a task, describe what you are trying to do and which access
   you expect to need with `bx intent "<text>"` (or pipe a plan on stdin, up to
   16 KiB).
2. If it prints an `approval_url` (exit 10), follow
   [Asking the human to approve](#asking-the-human-to-approve).
3. Once `bx wait` returns approved (exit 0), just use your tools (`bx git`,
   `bx gh`, `bx ssh`, `bx aws`, `bx cf`, `bx hcloud`, `bx run`) — Bxtion
   decides covered requests automatically within your approved intent and the
   operator's rules.
4. If a command is refused, follow the printed hint (`bx add ...` for human
   approval) or submit a new `bx intent` if the task changed.
5. If `bx intent` reports that no automatic access rules apply to this client,
   fall back to `bx add` and `bx wait` for permissions beyond standing access
   (check `bx caps` for a named capability or `bx caps --full` for every
   permission).

```sh
bx intent "Fix the typo in OWNER/REPO on my agent branch and open a pull request"
bx wait
bx git clone https://github.com/OWNER/REPO.git && cd REPO
bx git checkout -b agent/<name>/fix-typo
# edit, then:
bx git commit -am "fix: correct typo"
bx git push -u origin HEAD
bx gh pr create -R OWNER/REPO --title "fix: correct typo" --body "Fixes a typo."
```

You can also include an intent and concrete pairs in a single request with
`bx add --intent "<text>" <pair>...` (or `--intent-file <file|->`) when you
already know a permission needs human approval alongside the intent.

When the task or repository requires commits signed by Bxtion, or when your git
config already opts in to `user.signingKey bx:bxtion` with `commit.gpgSign
true`, follow [Commit signing](references/signing.md) (`gpg.format ssh`,
`user.signingKey bx:bxtion`, and matching `user.name`/`user.email`, either in
git config or per command with `bx git -c ... commit -S`). Without the
`bx:bxtion` opt-in, `bx git` follows your local git signing settings unchanged
without contacting Bxtion.

Bxtion chooses your name the first time a command needs enrollment.
`bx` prints `bx: enrolled with Bxtion as <name>` on stderr. `bx caps` prints
the name and `bx caps --full` prints `branch_prefix:`. If `git`, `gh`, `ssh`,
`aws`, `cf` or `hcloud` are links to `bx` earlier in `PATH`, the bare command
is the same as the `bx` form, except explicit `bx ssh` appends one hint line to
stderr after OpenSSH's `Permission denied (publickey).` on a `<box>+<account>`
refusal. Use `bx help ssh` for Bxtion SSH usage (`--help` and `-h` on `bx ssh`
pass through to native `ssh`).

Rules of thumb:

- Standing access needs no request: just use it.
- Prefer `bx intent` once at the start of a task over requesting each
  permission up front when automatic rules are configured; fall back to
  `bx add` when a specific use is refused or when `bx intent` reports no
  automatic access rules apply to your client.
- Use `bx git` for the SSH relay and Bxtion signing. `bx run gh` also works
  without `github:token` for supported read-only views (repository and README
  views, issue and pull request views and lists, Actions and release metadata)
  when you hold the matching scoped read grant, for example
  `github:issues:read=OWNER/REPO`. Try that first; ask for `github:token` only
  for operations outside that set. With a `github:token` grant, `bx run git`
  runs native Git over HTTPS. See [GitHub](references/github.md).
- Configured SSH boxes (build or deploy machines) are listed in
  `bx caps --full` and reached through
  `bx ssh <box>+<account>@<ssh_host> <command>`, not DNS or `~/.ssh/config`
  (see [SSH](references/ssh.md)).
- Do not pass `--lifetime` or `--refresh`: the operator configures how long
  intents and grants last (`lifetimes` in `bx caps --full`). Grants and intents
  expire on their own; you do not need to release them when finished.
- One pending access request per agent (which may hold an intent and/or
  concrete pairs, approved or declined together). Later `bx add` or `bx intent`
  calls update it and print the same link and `expires_at` (when it expires
  undecided), and `bx wait` follows that single pending request. Once it is
  decided, expired, or canceled with `bx clear`, the next `bx add` or
  `bx intent` starts a new request with a new link.
- When a command fails for a missing grant it prints the exact
  `run: bx add ...` to fix it. When policy refuses, it says so and names an
  allowed alternative with its `bx add` (or says it is standing access) if
  there is one; otherwise ask the human.
- Delete secrets you stored with `bx tokenize` once you no longer need them
  (`bx tokenize --delete`).
- Never print, copy or commit Bxtion state directory (`BX_DIR` or `.bx/`),
  bearer values or raw secret values.

## This skill

This is the intent-first skill shipped with bx. `bx skill --intent-first`
prints this page as built into the installed bx;
`bx skill install --intent-first <dir>` writes the whole intent-first skill
(this page and `references/`) as `<dir>`, replacing any earlier copy (including
the default permission-by-permission skill installed by
`bx skill install <dir>`). If this copy differs from what
`bx skill --intent-first` prints, the skill and bx on this host are from
different versions: `bx skill --intent-first` matches the bx you run.

## References

Read the page for the area you need; each starts with copy-paste examples.

- [GitHub and git](references/github.md): clone, branch, push, PRs, issues, CI.
- [Commit and tag signing](references/signing.md): signed commits and annotated tags through Bxtion.
- [SSH](references/ssh.md): run commands on a configured box.
- [Secrets and `bx run`](references/secrets.md): raw secrets, stored secrets, forwarded API tokens.
- [AWS](references/aws.md): `aws:assume`, `bx aws`, SDKs and Terraform.
- [Cloudflare](references/cloudflare.md): `bx cf` and scoped Cloudflare API tokens.
- [Hetzner](references/hetzner.md): `hcloud`, Storage Boxes, DNS, Terraform.
- [Requests and refusals](references/requests.md): `bx add`, `intent`, `wait`, `clear`, `rm`, `status`, `caps`, exit codes, refusal codes.
