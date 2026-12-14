# Git and commit/tag signing

Opt into gateway commit and tag signing once in your own Git config:

```sh
git config --global gpg.format ssh
git config --global user.signingKey gw:gateway
```

Add `git config --global commit.gpgSign true` if you want every commit signed
automatically, and `git config --global tag.gpgSign true` if you want every
annotated tag signed automatically. Commit signing needs `sign:commit` and tag
signing needs `sign:tag`; neither permission implies the other. Then use
`gw git <args>` for GitHub remotes and gateway signing:

```sh
gw add github:contents:read=OWNER/REPO 'github:contents:write=OWNER/REPO@agent/<your-name>/*' sign:commit
gw wait
gw git clone https://github.com/OWNER/REPO.git
gw git -C REPO checkout -b agent/<your-name>/change
gw git -C REPO commit -S -m "fix: handle empty response"
gw git -C REPO push -u origin HEAD
```

## What `gw git` adds per invocation

`gw git` never writes any Git config file. When `GW_ORIGIN` and a bootstrap
token are set and the workspace has no usable enrollment (none yet, or an
expired certificate), `gw git` enrolls once before starting `git`, warning
and continuing if enrollment fails; once enrolled, adding routing costs no
gateway request. It adds transient environment settings
(`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` and
`GIT_SSH_COMMAND`):

- `url.ssh://git@gw.invalid/.insteadOf` for GitHub URLs and `GIT_SSH_COMMAND`
  for gateway SSH transport (non-GitHub hosts keep your own SSH launcher).
- `gpg.ssh.program` pointing to `gw`.

`gw git` never sets `gpg.format`, `gpg.ssh.defaultKeyCommand`,
`user.signingKey`, `user.name`, `user.email`, `commit.gpgSign`, `tag.gpgSign`,
or `push.gpgSign`. Once enrolled (or without a bootstrap token), local
commands that neither sign nor talk to a remote (`status`, `diff`, `log`,
unsigned commits) never contact the gateway and work while it is locked or
unreachable (and still run with a warning if initial enrollment fails). Plain `git` run outside `gw`'s environment
never uses gateway credentials; a native `git` started inside `gw git` (for
example by a hook or alias) inherits its routing environment.

## Signing with the gateway

Without the `gpg.format` and `user.signingKey` opt-in above, `gw git` signs
exactly like plain `git` (or not at all). With `user.signingKey` set to
`gw:gateway`, `gw git` routes signing to the gateway while plain `git` fails
instead of signing locally.

Run `gw caps --full` to print the setup line and the gateway's real
`signing_public_key` for GitHub registration or `gpg.ssh.allowedSignersFile`
(`<email> <signing_public_key>`).

## Signing with your own key

Your existing signing setups work unchanged while fetching or pushing through
`gw git`, with zero gateway calls:

- `gpg.format=openpgp` and `gpg.format=x509` are untouched and sign via your
  configured OpenPGP or X.509 tool.
- Your own SSH `user.signingKey` (key file or `ssh-agent` with `SSH_AUTH_SOCK`
  preserved), `gpg.ssh.defaultKeyCommand`, and `gpg.ssh.program` (such as
  `op-ssh-sign`, in global, repo-local, or `-c` config) pass through unchanged.
- Signature verification (`verify-commit`, `verify-tag`, `log --show-signature`) passes
  through to your configured `gpg.ssh.program` (or `ssh-keygen`) offline.

## Grants, identity, tags, and caveats

- **Missing `sign:commit` grant**: commit signing fails naming
  `gw add sign:commit` (or advising to ask the human when gateway policy
  refuses `sign:commit`) and committing unsigned (`--no-gpg-sign` or
  `commit.gpgSign=false`). If the gateway has no signing key configured,
  signing fails suggesting `--no-gpg-sign`.
- **Missing `sign:tag` grant**: tag signing (`git tag -s`, `tag.gpgSign=true`)
  is separate from `sign:commit`. Without `sign:tag`, signing fails naming
  `gw add sign:tag` (or advising to ask the human when gateway policy refuses
  `sign:tag`) and tagging unsigned (`--no-sign` or `tag.gpgSign=false`).
  Lightweight tags and unsigned annotated tags never contact the gateway.
- **Mismatched identity**: both commit author and committer (for commits) or
  tagger (for tags) must match the gateway's `commit_identity` (shown by
  `gw caps --full`). Otherwise signing fails naming the required `user.name` /
  `user.email` and how to sign unsigned (`--no-gpg-sign` / `--no-sign`).
- **Signed pushes**: signed pushes (`git push --signed`, `push.gpgSign`) are
  not supported.
- **Git LFS**: not supported. The gateway relays git objects only and
  refuses git-lfs's SSH commands (`git-lfs-authenticate`, `git-lfs-transfer`)
  with "Git LFS is not supported", so LFS downloads and uploads fail. Set
  `GIT_LFS_SKIP_SMUDGE=1` to clone or fetch without LFS content (LFS-tracked
  files stay pointer files); pushing new LFS objects is not possible.
- **`gw:gateway` file caveat**: a local key file literally named `gw:gateway`
  in the working directory is shadowed by the sentinel; reference it by path
  (for example `./gw:gateway`).

See [SSH](/gw/v1/docs/ssh) for GitHub push policy, URL rewrite precedence, and
the SSH protocol.
