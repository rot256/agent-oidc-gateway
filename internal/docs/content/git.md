# Git and commit/tag signing

Opt into Bastion commit and tag signing once in your own Git config:

```sh
git config --global gpg.format ssh
git config --global user.signingKey bx:bastion
```

Add `git config --global commit.gpgSign true` if you want every commit signed
automatically, and `git config --global tag.gpgSign true` if you want every
annotated tag signed automatically. Commit signing needs `sign:commit` and tag
signing needs `sign:tag`; neither permission implies the other. Then use
`bx git <args>` for GitHub remotes and Bastion signing:

```sh
bx add github:contents:read=OWNER/REPO 'github:contents:write=OWNER/REPO@agent/<your-name>/*' sign:commit
bx wait
bx git clone https://github.com/OWNER/REPO.git
bx git -C REPO checkout -b agent/<your-name>/change
bx git -C REPO commit -S -m "fix: handle empty response"
bx git -C REPO push -u origin HEAD
```

## What `bx git` adds per invocation

`bx git` never writes any Git config file. When `BX_ORIGIN` and a bootstrap
token are set and the workspace has no usable enrollment (none yet, or an
expired certificate), `bx git` enrolls once before starting `git`, warning
and continuing if enrollment fails; once enrolled, adding routing costs no
Bastion request. It adds transient environment settings
(`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` and
`GIT_SSH_COMMAND`):

- `url.ssh://git@bx.invalid/.insteadOf` for GitHub URLs and `GIT_SSH_COMMAND`
  for Bastion SSH transport (non-GitHub hosts keep your own SSH launcher).
- `gpg.ssh.program` pointing to `bx`.

`bx git` never sets `gpg.format`, `gpg.ssh.defaultKeyCommand`,
`user.signingKey`, `user.name`, `user.email`, `commit.gpgSign`, `tag.gpgSign`,
or `push.gpgSign`. Once enrolled (or without a bootstrap token), local
commands that neither sign nor talk to a remote (`status`, `diff`, `log`,
unsigned commits) never contact Bastion and work while it is locked or
unreachable (and still run with a warning if initial enrollment fails). Plain `git` run outside `bx`'s environment
never uses Bastion credentials; a native `git` started inside `bx git` (for
example by a hook or alias) inherits its routing environment.

## Signing with Bastion

Without the `gpg.format` and `user.signingKey` opt-in above, `bx git` signs
exactly like plain `git` (or not at all). With `user.signingKey` set to
`bx:bastion`, `bx git` routes signing to Bastion while plain `git` fails
instead of signing locally.

Run `bx caps --full` to print the setup line and Bastion's real
`signing_public_key` for GitHub registration or `gpg.ssh.allowedSignersFile`
(`<email> <signing_public_key>`).

## Signing with your own key

Your existing signing setups work unchanged while fetching or pushing through
`bx git`, with zero Bastion calls:

- `gpg.format=openpgp` and `gpg.format=x509` are untouched and sign via your
  configured OpenPGP or X.509 tool.
- Your own SSH `user.signingKey` (key file or `ssh-agent` with `SSH_AUTH_SOCK`
  preserved), `gpg.ssh.defaultKeyCommand`, and `gpg.ssh.program` (such as
  `op-ssh-sign`, in global, repo-local, or `-c` config) pass through unchanged.
- Signature verification (`verify-commit`, `verify-tag`, `log --show-signature`) passes
  through to your configured `gpg.ssh.program` (or `ssh-keygen`) offline.

## Grants, identity, tags, and caveats

- **Missing `sign:commit` grant**: commit signing fails naming
  `bx add sign:commit` (or advising to ask the human when Bastion policy
  refuses `sign:commit`) and committing unsigned (`--no-gpg-sign` or
  `commit.gpgSign=false`). If Bastion has no signing key configured,
  signing fails suggesting `--no-gpg-sign`.
- **Missing `sign:tag` grant**: tag signing (`git tag -s`, `tag.gpgSign=true`)
  is separate from `sign:commit`. Without `sign:tag`, signing fails naming
  `bx add sign:tag` (or advising to ask the human when Bastion policy refuses
  `sign:tag`) and tagging unsigned (`--no-sign` or `tag.gpgSign=false`).
  Lightweight tags and unsigned annotated tags never contact Bastion.
- **Mismatched identity**: both commit author and committer (for commits) or
  tagger (for tags) must match Bastion's `commit_identity` (shown by
  `bx caps --full`). Otherwise signing fails naming the required `user.name` /
  `user.email` and how to sign unsigned (`--no-gpg-sign` / `--no-sign`).
- **Signed pushes**: signed pushes (`git push --signed`, `push.gpgSign`) are
  not supported.
- **Git LFS**: not supported. Bastion relays git objects only and
  refuses git-lfs's SSH commands (`git-lfs-authenticate`, `git-lfs-transfer`)
  with "Git LFS is not supported", so LFS downloads and uploads fail. Set
  `GIT_LFS_SKIP_SMUDGE=1` to clone or fetch without LFS content (LFS-tracked
  files stay pointer files); pushing new LFS objects is not possible.
- **`bx:bastion` file caveat**: a local key file literally named `bx:bastion`
  in the working directory is shadowed by the sentinel; reference it by path
  (for example `./bx:bastion`).

See [SSH](/gw/v1/docs/ssh) for GitHub push policy, URL rewrite precedence, and
the SSH protocol.
