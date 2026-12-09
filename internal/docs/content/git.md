# Git and commit signing

Use `gw git <args>` for GitHub remotes and gateway commit signing:

```sh
gw request github:read=OWNER/REPO github:write=OWNER/REPO sign:commit --wait
gw git clone https://github.com/OWNER/REPO.git
gw git -C REPO checkout -b agent/<your-name>/change
gw git -C REPO commit -S -m "fix: handle empty response"
gw git -C REPO push -u origin HEAD
```

## What `gw git` adds per invocation

`gw git` never writes any Git config file. In an enrolled workspace it adds
transient environment settings (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` /
`GIT_CONFIG_VALUE_n` and `GIT_SSH_COMMAND`) locally without contacting the
gateway:

- `url.ssh://git@gw.invalid/.insteadOf` for GitHub URLs and `GIT_SSH_COMMAND`
  for gateway SSH transport (non-GitHub hosts keep your own SSH launcher).
- `gpg.ssh.program` pointing to `gw`.
- `gpg.format=ssh` and `gpg.ssh.defaultKeyCommand` (`'<gw>' --gw-signing-key`)
  only when unset in your effective Git config.

`gw git` never sets `user.signingKey`, `user.name`, `user.email`,
`commit.gpgSign`, `tag.gpgSign`, or `push.gpgSign`. Local commands that neither
sign nor talk to a remote (`status`, `diff`, `log`, unsigned commits) never
contact the gateway and work while it is locked or unreachable. Plain `git`
never uses gateway credentials.

## Signing with the gateway

Set the sentinel once in your Git config so `gw git` signs via the gateway and
plain `git` fails instead of signing locally:

```sh
git config --global user.signingKey gw:gateway
```

Optionally also set `gpg.format` and default commit signing:

```sh
git config --global gpg.format ssh
git config --global commit.gpgSign true
```

If both `user.signingKey` and `gpg.ssh.defaultKeyCommand` are unset, `gw git`
supplies `key::gw:gateway` only when Git signs. Run `gw caps` to print the
`git config` line and the gateway's real `signing_public_key` for GitHub
registration or `gpg.ssh.allowedSignersFile` (`<email> <signing_public_key>`).

## Signing with your own key

Nothing to configure: your existing signing settings are respected while
fetching or pushing through `gw git`.

- `gpg.format=openpgp` and `gpg.format=x509` are left untouched and sign via
  your configured OpenPGP/X.509 tool.
- Your `gpg.ssh.defaultKeyCommand`, `user.signingKey` (key file or `ssh-agent`
  with `SSH_AUTH_SOCK` preserved), and `gpg.ssh.program` (such as
  `op-ssh-sign`) pass through unchanged with zero gateway calls.
- Signature verification (`verify-commit`, `log --show-signature`) also passes
  through to your configured `gpg.ssh.program` (or `ssh-keygen`) offline.

## Grants, identity, tags, and caveats

- **Missing `sign:commit` grant**: signing fails naming
  `gw request sign:commit` and committing unsigned (`--no-gpg-sign` or
  `commit.gpgSign=false`). If the gateway has no signing key configured,
  signing fails suggesting `--no-gpg-sign`.
- **Mismatched identity**: both commit author and committer must match the
  gateway's `commit_identity` (shown by `gw caps`). Otherwise signing fails
  naming the required `user.name` / `user.email`, `--reset-author` (for
  cherry-pick/rebase/amend), or `--no-gpg-sign`.
- **Tags**: tag signing (`git tag -s`, `tag.gpgSign=true`) is not supported by
  the gateway and fails locally (use `--no-sign` or `tag.gpgSign=false`).
- **Signed pushes**: signed pushes (`git push --signed`, `push.gpgSign`) are
  not supported.
- **`gw:gateway` file caveat**: a local key file literally named `gw:gateway`
  in the working directory is shadowed by the sentinel; reference it by path
  (for example `./gw:gateway`).

See [SSH](/gw/v1/docs/ssh) for GitHub push policy, URL rewrite precedence, and
the SSH protocol.
