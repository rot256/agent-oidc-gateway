---
name: bx-github-ssh-cloud-access
description: "How to get credentials and remote access through Bxtion's `bx` client: GitHub repositories, pull requests, issues and CI, git push and commit signing, SSH to configured boxes, AWS, Cloudflare, Hetzner and secrets. Use whenever a task needs any of these."
---

# Using `bx`

You hold no credentials. Bxtion holds them. Always use `bx` and check `bx caps`
instead of running raw `gh`, `git push`, `ssh`, `scp`, or assuming a box
hostname is unreachable; never ask for or handle raw tokens or keys. Some
access is standing: the
Bxtion's policy allows it whenever you use it, with no request and no grant
(under the usual policy this includes, for example, reading repositories and
pushing your own `agent/<name>/*` branches; see `standing:` in `bx caps` for
your Bxtion's full list). Access not covered by standing rules needs a grant.

## Asking the human to approve

Send one message per pending request as soon as `bx add` prints an
`approval_url` (exit 10).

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

1. Check `bx caps` for a named capability that fits your task; otherwise work
   out every permission the task needs beyond standing access (`bx caps --full`
   lists every permission) and add them in one `bx add`.
2. If it prints an `approval_url` (exit 10), follow
   [Asking the human to approve](#asking-the-human-to-approve).
3. Do the work with `bx git`, `bx gh`, `bx ssh`, `bx aws`, `bx cf`, `bx hcloud` or `bx run`.

```sh
bx add github:pull-requests:write=OWNER/REPO   # needs approval (exit 10)
bx wait
bx git clone https://github.com/OWNER/REPO.git && cd REPO
bx git checkout -b agent/<name>/fix-typo
# edit, then:
bx git commit -am "fix: correct typo"
bx git push -u origin HEAD
bx gh pr create -R OWNER/REPO --title "fix: correct typo" --body "Fixes a typo."
```

Add `sign:commit` when the task or repository requires commits signed by Bxtion,
or when your git config already opts in to `user.signingKey bx:bxtion` with
`commit.gpgSign true`; then follow [Commit signing](references/signing.md)
(`gpg.format ssh`, `user.signingKey bx:bxtion`, and matching `user.name`/
`user.email`, either in git config or per command with `bx git -c ... commit -S`).
Without the `bx:bxtion` opt-in, `bx git` follows your local git signing
settings unchanged without contacting Bxtion.

Bxtion chooses your name the first time a command needs enrollment.
`bx` prints `bx: enrolled with Bxtion as <name>` on stderr. `bx caps`
prints the name and `bx caps --full` prints `branch_prefix:`. If `git`, `gh`, `ssh`, `aws`, `cf` or `hcloud` are
links to `bx` earlier in `PATH`, the bare command is the same as the `bx` form,
except explicit `bx ssh` appends one hint line to stderr after OpenSSH's
`Permission denied (publickey).` on a `<box>+<account>` refusal. Use
`bx help ssh` for Bxtion SSH usage (`--help` and `-h` on `bx ssh`
pass through to native `ssh`).

Each `bx add` in these pages ends with what the usual policy does with it:
`# standing` (no `bx add` needed), `# no approval` (granted at once),
`# needs approval` or `# refused`, sometimes with the exit status, as in
`(exit 10)`, or the refusal code when it is not `permission_denied`, as in
`(invalid_pairs)`. Your Bxtion's policy may differ; `bx caps` lists its
capabilities and `standing` rules, and `bx caps --full` lists its `instant`
rules and full catalog.

Rules of thumb:

- Prefer a configured capability from `bx caps` (`bx add <name>=OWNER/REPO` or
  `bx add <name>`) when one fits.
- If the operator configured automatic decision rules, you can include a task
  intent in your access request with `bx add --intent "<text>" <pair>...` (or
  `--intent-file <file|->`) or submit an intent-only request with
  `bx intent "<text>"` (or on stdin), send its `approval_url` with the same
  `Please approve <approval_url>` message, and wait with `bx wait`; Bxtion can
  then auto-approve pairs within that intent and the configured rule ceiling
  (auto grants never outlive the intent). At most one active intent per agent:
  if the task changes or expands, run `bx intent` again with the whole updated
  task, which replaces the current intent once approved. If an implicit wrapper command
  (`bx gh`, `bx git`, etc.) is not auto-approved it fails closed without
  creating a request—run `bx add` explicitly when human approval is needed.
  `bx add` still works normally without an intent.
- Standing access needs no `bx add`: just use it. `bx add` of a standing pair
  prints `standing` and creates nothing.
- Use `bx git` for the SSH relay and Bxtion signing. `bx run gh` also works
  without `github:token` for supported read-only views (repository and README
  views, issue and pull request views and lists, Actions and release metadata)
  when you hold the matching scoped read grant, for example
  `github:issues:read=OWNER/REPO`. Try that first; ask for `github:token` only
  for operations outside that set. With a `github:token` grant, `bx run git`
  runs native Git over HTTPS. See [GitHub](references/github.md).
- Configured SSH boxes (build or deploy machines) are listed in `bx caps --full` and
  reached through `bx ssh <box>+<account>@<ssh_host> <command>`, not DNS or
  `~/.ssh/config` (see [SSH](references/ssh.md)).
- Pairs matching an `instant` rule (`bx caps --full`) are granted at once.
- Do not pass `--lifetime` or `--refresh`: the operator configures how long
  grants last (`lifetimes` in `bx caps --full`). A grant ends at its maximum lifetime
  even while in use; `bx add` it again then.
- Other pairs wait for a human when a config rule lets someone approve them,
  and are refused otherwise. The usual policy refuses, for example, branch
  deletes, tags, unconfigured raw secrets (secrets not marked `raw=true` and
  covered by policy), Hetzner Storage Boxes and DNS, and `hcloud:write` on
  `staging`.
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

This skill ships with bx. `bx skill` prints this page as built into the
installed bx; `bx skill install <dir>` writes the whole skill (this page and
`references/`) as `<dir>`, replacing an earlier copy completely (use
`bx skill --intent-first` or `bx skill install --intent-first <dir>` for the
alternative intent-first skill). If this copy
differs from what `bx skill` prints, the skill and bx on this host are from
different versions: `bx skill` matches the bx you run.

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
