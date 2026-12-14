---
name: gw
description: "Get GitHub, git push and commit signing, SSH to a box, AWS, Cloudflare, Hetzner, or a raw secret through the credential gateway with `gw`. Use whenever a task needs credentials. Never ask for or handle raw tokens or keys."
---

# Using `gw`

You hold no credentials. The gateway holds them. Some access is standing: the
gateway's policy allows it whenever you use it, with no request and no grant.
Under the usual policy that is reading repositories and pushing your own
`agent/<name>/*` branches. Everything else needs a grant. The loop:

1. Check `gw caps` for a named capability that fits your task; otherwise work
   out every permission the task needs beyond standing access (`gw caps --full`
   lists every permission) and add them in one `gw add`.
2. If it prints an `approval_url`, give that link to the human once and run `gw wait`.
3. Do the work with `gw git`, `gw gh`, `gw ssh`, `gw aws`, `gw cf`, `gw hcloud` or `gw run`.
4. Release what you hold with `gw rm --all`.

```sh
gw add github:pull-requests:write=OWNER/REPO sign:commit   # needs approval (exit 10)
gw wait
gw git clone https://github.com/OWNER/REPO.git && cd REPO
gw git checkout -b agent/<name>/fix-typo
# edit, then:
gw git commit -am "fix: correct typo"
gw git push -u origin HEAD
gw gh pr create -R OWNER/REPO --title "fix: correct typo" --body "Fixes a typo."
gw rm --all
```

`sign:commit` only lets the gateway sign: the commit above is signed only after
the one-time opt-in in [Commit signing](references/signing.md)
(`gpg.format ssh`, `user.signingKey gw:gateway` and `commit.gpgSign true`);
without it git commits unsigned.

`<name>` is your agent name: `gw caps` prints it as `name:` and `gw caps --full`
prints your own branch prefix as `branch_prefix:`. If `git`, `gh`, `ssh`, `aws`,
`cf` or `hcloud` are links to `gw` earlier in `PATH`, the bare command is the
same as the `gw` form.

Each `gw add` in these pages ends with what the usual policy does with it:
`# standing` (no `gw add` needed), `# no approval` (granted at once),
`# needs approval` or `# refused`, sometimes with the exit status, as in
`(exit 10)`, or the refusal code when it is not `permission_denied`, as in
`(invalid_pairs)`. Your gateway's policy may differ; `gw caps` lists its
capabilities and `standing` rules, and `gw caps --full` lists its `instant`
rules and full catalog.

Rules of thumb:

- Prefer a configured capability from `gw caps` (`gw add <name>=OWNER/REPO` or
  `gw add <name>`) when one fits; `gw rm <name>[=<target>]` releases it.
- Standing access needs no `gw add`: just use it. `gw add` of a standing pair
  prints `standing` and creates nothing; `gw rm` does not remove it.
- Pairs matching an `instant` rule (`gw caps --full`) are granted at once.
- Do not pass `--lifetime` or `--refresh`: the operator configures how long
  grants last (`lifetimes` in `gw caps --full`). A grant ends at its maximum lifetime
  even while in use; `gw add` it again then.
- Other pairs wait for a human when a config rule lets someone approve them,
  and are refused otherwise. The usual policy refuses, for example, branch
  deletes, tags, raw secrets, Hetzner Storage Boxes and DNS, and `hcloud:write`
  on `staging`.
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
- Never print, copy or commit the gateway state directory (`GW_DIR` or `.gw/`),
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
- [Commit and tag signing](references/signing.md): signed commits and annotated tags through the gateway.
- [SSH](references/ssh.md): run commands on a configured box.
- [Secrets and `gw run`](references/secrets.md): raw secrets, stored secrets, forwarded API tokens.
- [AWS](references/aws.md): `aws:assume`, `gw aws`, SDKs and Terraform.
- [Cloudflare](references/cloudflare.md): `gw cf` and scoped Cloudflare API tokens.
- [Hetzner](references/hetzner.md): `hcloud`, Storage Boxes, DNS, Terraform.
- [Requests and refusals](references/requests.md): `gw add`, `wait`, `clear`, `rm`, `status`, `caps`, exit codes, refusal codes.
