# Commit and tag signing

The gateway holds the signing key. `gw git` sends signing requests to it when
your git config names the key `gw:gateway`. Commit signing (`sign:commit`) and
tag signing (`sign:tag`) are separate permissions; neither implies the other.

## Examples

Run signed commits with `gw git commit` when you use the gateway signing key.

Sign a commit with settings for this invocation:

```sh
gw add sign:commit   # needs approval
gw wait
gw caps --full | grep -E '^(commit_identity|git_signing_oneshot|signing_public_key):'
cd REPO
gw git -c gpg.format=ssh -c user.signingKey=gw:gateway -c user.name="<name>" -c user.email="<email>" commit -S -m "fix: handle empty input"
```

Sign every commit in a clone when `.git/config` is writable:

```sh
gw add sign:commit   # needs approval
gw wait
gw caps --full | grep -E '^(commit_identity|git_signing_config):'
cd REPO
gw git config gpg.format ssh
gw git config user.signingKey gw:gateway
gw git config commit.gpgSign true
gw git config user.name "<name from commit_identity>"
gw git config user.email "<email from commit_identity>"
gw git commit -m "fix: handle empty input"
```

Sign a single commit without `commit.gpgSign`:

```sh
gw git commit -S -m "fix: handle empty input"
```

Sign an annotated tag (needs `sign:tag`, separate from `sign:commit`; the usual
policy has no `sign:tag` rule, so there `gw add` refuses it):

```sh
gw add sign:tag   # refused
```

When your gateway's policy allows `sign:tag` and the grant is approved:

```sh
gw git tag -s v1.0.0 -m "Release v1.0.0"
```

To verify signatures locally with `git verify-tag` or `git verify-commit`,
append `<email> <signing_public_key>` from `gw caps --full` to an allowed-signers file
and point `gpg.ssh.allowedSignersFile` at it:

```sh
gw caps --full | grep -E '^(commit_identity|signing_public_key):'
mkdir -p ~/.config/git
if [ -s ~/.config/git/allowed_signers ] && [ -n "$(tail -c 1 ~/.config/git/allowed_signers)" ]; then printf '\n' >> ~/.config/git/allowed_signers; fi
printf '%s %s\n' "<email from commit_identity>" "<signing_public_key>" >> ~/.config/git/allowed_signers
gw git config gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
gw git verify-tag v1.0.0
```

You committed before the grant arrived; sign the last commit afterwards:

```sh
gw add sign:commit   # needs approval
gw wait
gw git commit --amend --no-edit -S
```

Use `--global` instead of the repo-local `config` to opt in everywhere when
`~/.gitconfig` is writable. Add
`tag.gpgSign true` to sign annotated tags automatically.

## Reference

| Item | Value |
| --- | --- |
| Permissions | `sign:commit` (commits, no target) and `sign:tag` (annotated tags, no target); neither implies the other |
| Opt-in | `gpg.format ssh` and `user.signingKey gw:gateway` in your own git config; `commit.gpgSign true` / `tag.gpgSign true` to sign by default |
| Identity | Commit author and committer, or tagger, must equal `commit_identity` from `gw caps --full` |
| Public key | `signing_public_key` in `gw caps --full` (for GitHub or `gpg.ssh.allowedSignersFile`) |
| Signs | Commits (`sign:commit`) and annotated tags (`sign:tag`). Lightweight tags and `--no-sign` do not sign. Signed pushes are not supported. |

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
| `tag signing failed: missing sign:tag grant` | `gw add sign:tag`, `gw wait`, retry; or tag with `git tag --no-sign` (or `tag.gpgSign=false`). If it says `gateway policy does not allow it: ask the human`, ask the human or tag with `--no-sign`. |
| `commit author/committer does not match gateway commit identity` | Set `user.name`/`user.email` to the printed identity; for amend, rebase or cherry-pick of others' commits add `--reset-author`; or `--no-gpg-sign`. |
| `tagger does not match gateway commit identity` | Set `user.name`/`user.email` to the printed identity (and clear `GIT_COMMITTER_*` overrides), or tag with `--no-sign`. |
| `commit signing is not configured on this gateway` / `tag signing is not configured on this gateway` | No signing key on this gateway. Commit with `--no-gpg-sign` or tag with `--no-sign` and tell the human. |
| `signing refused: payload is not an unsigned git commit or tag` / `tag signing refused: payload is not an unsigned git tag` | Merge tags and already-signed payloads cannot be signed. |
