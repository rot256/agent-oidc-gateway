# Commit signing

The gateway holds the signing key. `gw git` sends signing requests to it when
your git config names the key `gw:gateway`.

## Examples

Always run signed commits with `gw git commit` (never plain `git commit`, which
cannot use `gw:gateway` and fails with `Couldn't load public key gw:gateway`).

One-shot signing (works even when `.git/config` and `~/.gitconfig` are read-only
in a sandbox):

```sh
gw add sign:commit   # needs approval
gw wait
gw caps | grep -E '^(commit_identity|git_signing_oneshot|signing_public_key):'
cd REPO
gw git -c gpg.format=ssh -c user.signingKey=gw:gateway -c user.name="<name>" -c user.email="<email>" commit -S -m "fix: handle empty input"
```

Sign every commit in a clone when `.git/config` is writable:

```sh
gw add sign:commit   # needs approval
gw wait
gw caps | grep -E '^(commit_identity|git_signing_config):'
cd REPO
gw git config gpg.format ssh
gw git config user.signingKey gw:gateway
gw git config commit.gpgSign true
gw git config user.name "<name from commit_identity>"
gw git config user.email "<email from commit_identity>"
gw git commit -m "fix: handle empty input"
```

Verify the signature (`git log --show-signature` needs `allowedSignersFile`):

```sh
git cat-file -p HEAD | head -12   # confirms the gpgsig block is present
printf '%s %s\n' "<email>" "<signing_public_key>" > /tmp/allowed_signers
git -c gpg.ssh.allowedSignersFile=/tmp/allowed_signers verify-commit HEAD
```

Sign a single commit without `commit.gpgSign`:

```sh
gw git commit -S -m "fix: handle empty input"
```

You committed before the grant arrived; sign the last commit afterwards:

```sh
gw add sign:commit   # needs approval
gw wait
gw git commit --amend --no-edit -S
```

Use `--global` instead of the repo-local `config` to opt in everywhere when
`~/.gitconfig` is writable.

## Reference

| Item | Value |
| --- | --- |
| Permission | `sign:commit` (no target) |
| Opt-in | `gpg.format ssh` and `user.signingKey gw:gateway` in your own git config; `commit.gpgSign true` to sign by default |
| Identity | Author and committer must both equal `commit_identity` from `gw caps` |
| Public key | `signing_public_key` in `gw caps` (for GitHub or `gpg.ssh.allowedSignersFile`) |
| Signs | Commits only. Tag signing fails: use `git tag --no-sign` or `tag.gpgSign=false`. Signed pushes are not supported. |

- `gw git` only adds routing for the run (`url.*.insteadOf` for GitHub,
  `GIT_SSH_COMMAND`, `gpg.ssh.program`). It never sets `gpg.format`,
  `user.signingKey`, `user.name`, `user.email` or `*.gpgSign`.
- Without the opt-in, `gw git` signs exactly like plain git: your own SSH key,
  `ssh-agent`, OpenPGP or X.509 setup works unchanged and never contacts the
  gateway.
- Plain `git` (not `gw git`) cannot sign with `gw:gateway`; it fails.
- A local file literally named `gw:gateway` is shadowed; refer to it as
  `./gw:gateway`.

## Errors

| Message starts with | What to do |
| --- | --- |
| `commit signing failed: missing sign:commit grant` | `gw add sign:commit`, `gw wait`, retry; or commit with `--no-gpg-sign`. If it says `gateway policy does not allow it: ask the human`, ask the human or commit with `--no-gpg-sign`. |
| `commit author/committer does not match gateway commit identity` | Set `user.name`/`user.email` to the printed identity; for amend, rebase or cherry-pick of others' commits add `--reset-author`; or `--no-gpg-sign`. |
| `commit signing is not configured on this gateway` | No signing key on this gateway. Commit with `--no-gpg-sign` and tell the human. |
| `tag signing is not supported by the gateway` | `git tag --no-sign`. |
| `commit signing refused: payload is not an unsigned git commit` | Merge tags and already-signed payloads cannot be signed. |
