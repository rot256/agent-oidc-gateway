# SSH, Git, and commit signing

## Using `gw git`

Use `gw git <args>` for Git operations on gateway-managed GitHub repositories
(including `gw git clone`, partial clones, lazy blob fetches, pushes, and
submodules):

```sh
gw request github:read=OWNER/REPO github:write=OWNER/REPO sign:commit --wait
gw git clone https://github.com/OWNER/REPO.git
gw git -C REPO checkout -b agent/<your-name>/change
gw git -C REPO commit -S -m "fix: handle empty response"
gw git -C REPO push -u origin HEAD
```

- `gw git` adds transient gateway routing for GitHub URLs in the child process
  environment and never writes routing config or credentials into a repository.
  A repo-wide `github:write=OWNER/REPO` grant allows pushes only within your
  `branch_prefix` (`agent/<name>/`). Pushing to a non-agent branch requires an
  exact branch grant (`gw request github:write=OWNER/REPO@BRANCH`); branches
  under `agent/` outside your `branch_prefix` are always refused. Every push rejects branch
  deletions, tags, non-`refs/heads/` refs, protected paths, and new branches
  that do not descend from the default branch; non-fast-forward pushes outside
  your `branch_prefix` are always rejected.
- Plain `git` on a cloned repository has no gateway routing or gateway
  credentials; it uses Git's normal transport and your own credentials (so
  public repositories can still be read anonymously, and private operations use
  whatever local Git credentials are configured, never gateway ones).

### Behavior and precedence

- Git chooses its SSH command in order: `GIT_SSH_COMMAND`, then
  `core.sshCommand`, then `GIT_SSH`, then `ssh`. Under `gw git`, your
  `GIT_SSH_COMMAND`, config-file `core.sshCommand`, `GIT_SSH`, or `ssh` is
  preserved for non-GitHub hosts (command-line `-c core.sshCommand=...` is not
  inspected for non-GitHub hosts). When a non-GitHub SSH command uses shell
  syntax, `gw` passes it via the environment rather than shell arguments so
  `$0` inside the shell snippet is `sh`.
- Longer caller URL rewrites always take precedence over `gw` (in config files,
  `GIT_CONFIG_COUNT`, or command-line `-c`). On an equal-length prefix tie,
  Git picks the first-read rule: config-file and caller `GIT_CONFIG_COUNT`
  rules are read before `gw` and take precedence (rewrites to GitHub SSH still
  route through the gateway, while rewrites to HTTPS or another host go
  directly using your own credentials), whereas command-line `-c` rules are
  read after `gw`'s environment entries so `gw` wins an equal-length tie
  against `-c` (use a longer matching prefix with `-c` to override `gw`).
- Remotes configured with both GitHub and non-GitHub URLs push to all
  configured destinations (routing GitHub URLs through the gateway and
  non-GitHub URLs via your SSH launcher) and fetch from the first URL as
  native Git does.
- Gateway access errors are reported at connection time.
- When `GW_DIR` is set, `gw git` and its SSH and signing helpers always use
  `GW_DIR`. When `GW_DIR` is unset, `gw git` finds `.gw` starting from the
  current directory rather than `<dir>` in `git -C <dir>`; run `gw git` from
  inside the enrolled workspace (or a parent directory that holds `.gw`) or set
  `GW_DIR`.
- While `gw git` routing is active, GitHub remote URLs show the routed
  `ssh://git@gw.invalid/` alias in commands such as `git remote -v` and
  `git remote get-url` (and command-level routing settings appear in
  `git config --list --show-origin` and hook environments). Read
  `git config --get remote.<name>.url` or call the native `git` binary path
  for the unexpanded URL, and use plain `git` for non-OpenSSH SSH variants
  such as `plink` or `simple` or when inspecting unmodified Git configuration.

### Commit signing under `gw git`

In an enrolled workspace, `gw git` prepares routing strictly locally (never
contacting the gateway or writing any Git config file) by adding transient
settings per invocation via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` /
`GIT_CONFIG_VALUE_n` and `GIT_SSH_COMMAND`:

- The complete set of transient settings `gw git` adds in an enrolled workspace
  is: `url.*.insteadOf` for GitHub, `GIT_SSH_COMMAND`, `gpg.format=ssh`,
  `gpg.ssh.program` (the absolute path of `gw`), and
  `gpg.ssh.defaultKeyCommand` (`'<gw>' --gw-signing-key`).
- `gw git` never sets `user.signingKey`, `user.name`, `user.email`,
  `commit.gpgSign`, `tag.gpgSign`, or `push.gpgSign`. Commit identity, signing
  key, and whether Git signs follow your Git configuration and flags.
- To pin gateway commit signing in your Git configuration (so `gw git` signs
  through the gateway and plain `git` fails instead of signing locally):

```sh
git config --global gpg.format ssh
git config --global user.signingKey gw:gateway
git config --global commit.gpgSign true
```

- Commands that neither sign nor talk to a remote (such as `status`, `diff`,
  `log`, or unsigned commits) never contact the gateway and work while the
  gateway is locked or unreachable.
- When `user.signingKey` is unset, Git runs `gpg.ssh.defaultKeyCommand` only
  when signing, which prints `key::gw:gateway` locally without contacting the
  gateway.
- When `user.signingKey` is set to a personal key (a private key file, `.pub`
  file, or `key::ssh-...` key in `ssh-agent`), `gw` passes the `ssh-keygen`
  invocation through unchanged (preserving `-U` and `SSH_AUTH_SOCK`) with zero
  gateway calls, so personal keys work identically to plain `git` even when the
  gateway is locked or unreachable.
- Nothing is written into `.git/config`. `gw git` omits signing routing only
  when `GW_DIR` is unset (not present in the environment) and no `.gw` workspace
  exists anywhere upward.
- Local workspace errors—an empty, missing, or invalid explicit `GW_DIR`, a
  discovered `.gw` that disappears or cannot be opened, or an existing `.gw`
  with no active enrollment or damaged state—stop before starting Git, with no
  network calls. Invalid or overflowing `GIT_CONFIG_COUNT` values are left
  untouched without adding config entries so native Git handles or reports them.
- When Git invokes `gpg.ssh.program` (`gw -Y sign -n git -f <key> [-U] <file>`)
  with the `gw:gateway` sentinel (either `-f gw:gateway` or a key file whose
  trimmed content is `gw:gateway`, such as `key::gw:gateway` or
  `defaultKeyCommand`), `gw` fetches live gateway capabilities and signs the
  commit over `sign@`:
  - If the gateway has no signing key configured, signing fails with an error
    suggesting `--no-gpg-sign`.
  - If the workspace lacks a live `sign:commit` grant, signing fails with an
    error naming `gw request sign:commit` and committing unsigned
    (`git commit --no-gpg-sign` or `commit.gpgSign=false`).
  - If the commit's author or committer identity differs from the gateway's
    `commit_identity` (including `--author`, `GIT_AUTHOR_*`, or
    cherry-picking/rebasing others' commits), signing is refused with an error
    stating that both author and committer must be the gateway identity and
    offering `git config user.name` / `user.email` (or `-c` flags),
    `--reset-author`, or committing unsigned with `--no-gpg-sign`.
  - Tag signing (`tag.gpgSign` / `git tag -s`) and signed push certificates
    (`push.gpgSign` / `git push --signed`) are not supported by the gateway;
    `gw` refuses them locally with a typed error.
- Every other `-Y` invocation (including `verify`, `find-principals`,
  `check-novalidate`, and `match-principals`) execs native `ssh-keygen`
  unchanged without workspace discovery or contacting the gateway.
- Run `gw caps` to inspect `signing_public_key` (for GitHub registration or
  `git verify-commit` via `<email> <signing_public_key>` in an
  `allowed_signers` file with `gpg.ssh.allowedSignersFile`) and
  `git_signing_config`.

## Using `gw ssh`

Run remote exec commands on configured SSH boxes through the gateway:

```sh
gw request ssh:<box>:<account>:exec --wait
gw ssh <box>+<account>@<host> <command> [arg ...]
gw ssh -o SendEnv=GIT_PROTOCOL git@<host> <git-command>
```

Gateway mode applies only when the destination host literally matches
`GW_SSH_HOST` (or the `GW_ORIGIN` host if `GW_SSH_HOST` is unset) in plain
`<user>@<host>` or `ssh://<user>@<host>[:<port>]` form with user
`<box>+<account>`, `git`, or `sign`. In `ssh://` URIs, OpenSSH decodes literal
`+` in userinfo as a space, so encode `+` as `%2B` (for example
`ssh://box%2Bops@<host>:<port>`) or use `<box>+<account>@<host>`.

Supported gateway options are `-4`, `-6`, `-T`, numeric `-p <port>` (1–65535;
service names are not resolved), and `-o SendEnv=GIT_PROTOCOL` for `git@`.
Other flags that alter user, host, routing, PTY, or forwarding (`-l`, `-F`,
`-J`, `-t`, `-L`, unsupported `-o`, and missing commands) are rejected with
exit code 255 before minting a certificate or dialing.

Set `GW_KNOWN_HOSTS_FILE` if the gateway does not advertise a `known_hosts`
path, and set `GW_SSH_HOST` when the gateway SSH hostname differs from
`GW_ORIGIN`. Foreign destinations, indirect SSH config aliases, and `-V`,
`-Q`, and `-G` queries run native `ssh` unchanged; indirect aliases pointing
at the gateway fail authentication without a gateway certificate.

## HTTP and SSH protocol

`POST /gw/v1/ssh/cert` mints a short-lived SSH user certificate for an
ephemeral public key in `authorized_keys` format:

```json
{"public_key":"ssh-ed25519 AAAA..."}
```

The response returns `certificate`, `valid_after`, and `valid_before`. Each
certificate is valid for up to 15 minutes, capped by the client certificate and
enrollment deadlines, and bound to this identity's active authority generation.
Releasing all access or revoking the identity's authority invalidates earlier
SSH certificates even if new grants are requested afterward.

Connections to the gateway's SSH listener use `mlkem768x25519-sha256` key
exchange and a pinned host key:

- `git@<host>` serves `git-upload-pack` (`github:read`) and `git-receive-pack`
  (`github:write`) for configured repositories, including Git protocol v2 and
  `--filter` partial clones (which require `SendEnv GIT_PROTOCOL`; protocol
  v0/v1 connections receive complete clones).
- `sign@<host>` serves `exec sign` (`sign:commit`) for commits matching the
  configured `commit_identity`.
- `<box>+<account>@<host>` runs exec commands on a configured box
  (`ssh:<box>:<account>:exec` or `ssh:<box>:<account>`). Subsystems such as
  SFTP, shells, PTYs, and port forwarding are refused.

An enrolled identity with no grants can authenticate over SSH; grants are
checked at exec admission, and a missing grant writes the required `gw request`
command to stderr and exits nonzero.
