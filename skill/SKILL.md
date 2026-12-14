---
name: gw-github-ssh-cloud-access
description: "Credentials and remote access via `gw`: GitHub repos, PRs, issues and CI, git clone/push and commit signing, SSH and file transfer to configured build/deploy boxes, AWS, Cloudflare, Hetzner, and raw secrets. Always use `gw` and check `gw caps` instead of running raw `gh`, `git push`, `ssh`, `scp`, or assuming a box hostname is unreachable. Never ask for or handle raw tokens or keys."
---

# Using `gw`

You hold no credentials. Bastion holds them. Some access is standing: the
Bastion's policy allows it whenever you use it, with no request and no grant
(under the usual policy this includes, for example, reading repositories and
pushing your own `agent/<name>/*` branches; see `standing:` in `gw caps` for
your Bastion's full list). Access not covered by standing rules needs a grant.

## Asking the human to approve

Send one message per pending request as soon as `gw add` prints an
`approval_url` (exit 10).

```text
Please approve <approval_url>
```

Replace `approval_url` with the full URL exactly as `gw` printed it. Keep the
angle brackets so the human sees the full address as a Markdown autolink.
Then run `gw wait` in the same turn. Do not retry the operation or work around
the request while it is pending. If the human declines, report it and stop.
Ask for the same access again only when there is new information.

Give `gw wait` a command timeout of at least 60 seconds. You can do work
covered by standing access, such as cloning a repository, or make local
edits before or while waiting.

## Workflow

1. Check `gw caps` for a named capability that fits your task; otherwise work
   out every permission the task needs beyond standing access (`gw caps --full`
   lists every permission) and add them in one `gw add`.
2. If it prints an `approval_url` (exit 10), follow
   [Asking the human to approve](#asking-the-human-to-approve).
3. Do the work with `gw git`, `gw gh`, `gw ssh`, `gw aws`, `gw cf`, `gw hcloud` or `gw run`.
4. Release what you hold with `gw rm --all`.

```sh
gw add github:pull-requests:write=OWNER/REPO   # needs approval (exit 10)
gw wait
gw git clone https://github.com/OWNER/REPO.git && cd REPO
gw git checkout -b agent/<name>/fix-typo
# edit, then:
gw git commit -am "fix: correct typo"
gw git push -u origin HEAD
gw gh pr create -R OWNER/REPO --title "fix: correct typo" --body "Fixes a typo."
gw rm --all
```

Add `sign:commit` when the task or repository requires commits signed by Bastion,
or when your git config already opts in to `user.signingKey gw:gateway` with
`commit.gpgSign true`; then follow [Commit signing](references/signing.md)
(`gpg.format ssh`, `user.signingKey gw:gateway`, and matching `user.name`/
`user.email`, either in git config or per command with `gw git -c ... commit -S`).
Without the `gw:gateway` opt-in, `gw git` follows your local git signing
settings unchanged without contacting Bastion.

Bastion chooses your name the first time a command needs enrollment.
`gw` prints `gw: enrolled with Bastion as <name>` on stderr. `gw caps`
prints the name and `gw caps --full` prints `branch_prefix:`. If `git`, `gh`, `ssh`, `aws`, `cf` or `hcloud` are
links to `gw` earlier in `PATH`, the bare command is the same as the `gw` form,
except explicit `gw ssh` appends one hint line to stderr after OpenSSH's
`Permission denied (publickey).` on a `<box>+<account>` refusal. Use
`gw help ssh` for Bastion SSH usage (`--help` and `-h` on `gw ssh`
pass through to native `ssh`).

Each `gw add` in these pages ends with what the usual policy does with it:
`# standing` (no `gw add` needed), `# no approval` (granted at once),
`# needs approval` or `# refused`, sometimes with the exit status, as in
`(exit 10)`, or the refusal code when it is not `permission_denied`, as in
`(invalid_pairs)`. Your Bastion's policy may differ; `gw caps` lists its
capabilities and `standing` rules, and `gw caps --full` lists its `instant`
rules and full catalog.

Rules of thumb:

- Prefer a configured capability from `gw caps` (`gw add <name>=OWNER/REPO` or
  `gw add <name>`) when one fits; `gw rm <name>[=<target>]` releases it.
- Standing access needs no `gw add`: just use it. `gw add` of a standing pair
  prints `standing` and creates nothing; `gw rm` does not remove it.
- Use `gw git` for the SSH relay and Bastion signing. With a `github:token`
  grant, `gw run git` runs native Git over HTTPS. See [GitHub](references/github.md).
- Configured SSH boxes (build or deploy machines) are listed in `gw caps --full` and
  reached through `gw ssh <box>+<account>@<ssh_host> <command>`, not DNS or
  `~/.ssh/config` (see [SSH](references/ssh.md)).
- Pairs matching an `instant` rule (`gw caps --full`) are granted at once.
- Do not pass `--lifetime` or `--refresh`: the operator configures how long
  grants last (`lifetimes` in `gw caps --full`). A grant ends at its maximum lifetime
  even while in use; `gw add` it again then.
- Other pairs wait for a human when a config rule lets someone approve them,
  and are refused otherwise. The usual policy refuses, for example, branch
  deletes, tags, unconfigured raw secrets (secrets not marked `raw=true` and
  covered by policy), Hetzner Storage Boxes and DNS, and `hcloud:write` on
  `staging`.
- One pending request per agent. Later `gw add` calls append to it and print
  the same link and `expires_at` (when it expires undecided). Once it is
  decided or expired, the next `gw add` starts a new request with a new link.
- When a command fails for a missing grant it prints the exact
  `run: gw add ...` to fix it. When policy refuses, it says so and names an
  allowed alternative with its `gw add` (or says it is standing access) if
  there is one; otherwise ask the human.
- `gw rm --all` also ends your grants on secrets you stored with
  `gw tokenize`; the secrets stay, and using them again needs a new grant
  (usually a human's approval). Delete secrets you no longer need first (`gw tokenize --delete`).
- Never print, copy or commit Bastion state directory (`GW_DIR` or `.gw/`),
  bearer values or raw secret values.

## This skill

This skill ships with gw. `gw skill` prints this page as built into the
installed gw; `gw skill install <dir>` writes the whole skill (this page and
`references/`) as `<dir>`, replacing an earlier copy completely. If this copy
differs from what `gw skill` prints, the skill and gw on this host are from
different versions: `gw skill` matches the gw you run.

## References

Read the page for the area you need; each starts with copy-paste examples.

- [GitHub and git](references/github.md): clone, branch, push, PRs, issues, CI.
- [Commit and tag signing](references/signing.md): signed commits and annotated tags through Bastion.
- [SSH](references/ssh.md): run commands on a configured box.
- [Secrets and `gw run`](references/secrets.md): raw secrets, stored secrets, forwarded API tokens.
- [AWS](references/aws.md): `aws:assume`, `gw aws`, SDKs and Terraform.
- [Cloudflare](references/cloudflare.md): `gw cf` and scoped Cloudflare API tokens.
- [Hetzner](references/hetzner.md): `hcloud`, Storage Boxes, DNS, Terraform.
- [Requests and refusals](references/requests.md): `gw add`, `wait`, `clear`, `rm`, `status`, `caps`, exit codes, refusal codes.
