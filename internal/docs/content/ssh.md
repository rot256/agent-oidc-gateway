# SSH, Git, and commit signing

## Using `gw git`

Use `gw git <args>` for Git operations on gateway-managed GitHub repositories
(including `gw git clone`, partial clones, lazy blob fetches, pushes, and
submodules):

```sh
gw add github:contents:read=OWNER/REPO 'github:contents:write=OWNER/REPO@agent/<your-name>/*' sign:commit
gw wait
gw git clone https://github.com/OWNER/REPO.git
gw git -C REPO checkout -b agent/<your-name>/change
gw git -C REPO commit -S -m "fix: handle empty response"
gw git -C REPO push -u origin HEAD
```

- `gw git` adds transient gateway routing for GitHub URLs in the child process
  environment and never writes routing config or credentials into a repository.
  Push scope is governed by `github:contents:write` grants naming branch
  patterns (`OWNER/REPO@agent/<your-name>/*`, `OWNER/REPO@release/*`), bare
  `OWNER/REPO` (meaning any branch `OWNER/REPO@*`, never tags), or tag
  patterns (`OWNER/REPO@tag:v*`), with optional `delete` (branches and tags)
  and `update` (tags only) permissions. By default deletions are refused and
  tags are immutable (and pushing tags requires a matching `@tag:` grant). Refs outside `refs/heads/` and `refs/tags/`
  are always refused; history and file-path restrictions (such as blocking
  force pushes or protecting `.github/workflows/` paths—which
  `github:contents:write` can otherwise modify over SSH Git) are enforced by
  GitHub repository rulesets.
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
- When the grant ends during a fetch or push (revoked, released with `gw rm`,
  or expired) or the session ends, the gateway closes the connection before
  the GitHub one. The SSH command `gw git` runs for git prints OpenSSH's
  `Connection to github.com closed by remote host.` and exits 255, as `ssh`
  does. What git then reports depends on how far it got, as when GitHub
  drops a connection: dropped before GitHub answered, git prints
  `fatal: Could not read from remote repository.` and exits 128; dropped
  later, git may report another error (a push with nothing left to send
  exits 1) or none (a fetch that already had what it needed exits 0).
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

### Commit and tag signing under `gw git`

See [Git and signing](/gw/v1/docs/git) (`gw docs git`) for commit and tag signing setup and behavior.

## Using `gw ssh`

Run remote exec commands on configured SSH boxes through the gateway:

```sh
gw add ssh:<box>:<account>:exec
gw wait
gw ssh <box>+<account>@<host> <command> [arg ...]
gw ssh -o SendEnv=GIT_PROTOCOL git@<host> <git-command>
```

Gateway mode applies only when the destination host literally matches
`GW_SSH_HOST` (or the `GW_ORIGIN` host if `GW_SSH_HOST` is unset) in plain
`<user>@<host>` or `ssh://<user>@<host>[:<port>]` form with user
`<box>+<account>`, `git`, or `sign`. In `ssh://` URIs, OpenSSH decodes literal
`+` in userinfo as a space, so encode `+` as `%2B` (for example
`ssh://box%2Bops@<host>:<port>`) or use `<box>+<account>@<host>`.

The user can also be given with `-l <user>` and a destination without user
(`gw ssh -l <box>+<account> <host> <command>`). As in OpenSSH, the first of a
`-l` before the destination, the destination's user, and a `-l` after the
destination is used; a `-l` value is taken literally (no `%2B` decoding).

Supported gateway options are `-4`, `-6`, `-T`, `-l <user>`, numeric
`-p <port>` (1–65535; service names are not resolved), and
`-o SendEnv=GIT_PROTOCOL` for `git@`. Other flags that alter host, routing,
PTY, subsystem, or forwarding (`-F`, `-J`, `-t`, `-s`, `-L`, unsupported `-o`,
and missing commands) are rejected with exit code 255 before minting a
certificate or dialing.

The remote command's output and exit status are passed through. A missing
grant writes the required `gw add` command to stderr and exits 1. A box or
account the gateway does not have fails like OpenSSH authentication:
`<box>+<account>@<host>: Permission denied (publickey).` and exit 255. When
the grant ends during a command (revoked, released, or expired), the gateway
closes the connection and `gw ssh` prints OpenSSH's
`Connection to <host> closed by remote host.` and exits 255. When the
gateway cannot reach or log in to the box, the command does not run: the
gateway writes the reason and a log id to stderr and the command exits 255,
as ssh does when it cannot connect. The reason is one of
`gateway: could not connect to box <box>: the box is unreachable (log <id>)`,
`gateway: could not connect to box <box>: its host key does not match the
gateway's configuration (log <id>)`, `gateway: could not connect to box <box>:
the box refused the login as <account> (log <id>)`, or
`gateway: could not run the command on box <box> (log <id>)`. The gateway log
line with that `log_id` (`gw logs`) records the underlying error. A connection
closed during login prints OpenSSH's `Connection closed by <address> port
<port>`, naming the address connected to; through `HTTPS_PROXY` that is
`UNKNOWN port 65535`, as OpenSSH prints through a `ProxyCommand`.

### Copying files

Use `rsync` with `gw ssh` as its remote shell, or `tar` over `gw ssh`; both
need only the exec grant and `rsync` (or `tar`) on the box:

```sh
rsync -a -e 'gw ssh' ./site/ <box>+<account>@<host>:/srv/site/
rsync -a -e 'gw ssh -p 2222' <box>+<account>@<host>:/var/log/app/ ./logs/
tar -cf - ./site | gw ssh <box>+<account>@<host> tar -xf - -C /srv
```

rsync runs `gw ssh -l <box>+<account> <host> rsync --server ...`, so all of
rsync's options work as with native `ssh`. `scp` and `sftp` do not work: the
gateway runs commands only. Plain `scp` and `sftp` run the system `ssh`
(`/usr/bin/ssh`), not gw, even with gw's `ssh` link first on `PATH`, so they
fail without gw printing anything. When directed through gw with `-S` and
gw's `ssh` link, scp's default SFTP mode (and `sftp`) fails with
`gw ssh: subsystems such as sftp (used by scp and sftp) are not supported
through the gateway; copy files with rsync -e 'gw ssh' or tar over gw ssh`,
and `scp -O` with `gw ssh: unsupported gateway flag -x`; scp then exits
nonzero. Either way, use `rsync -e 'gw ssh'` or `tar` over `gw ssh`.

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

- `git@<host>` serves `git-upload-pack` (`github:contents:read`) and `git-receive-pack`
  (`github:contents:write`) for configured repositories, including Git protocol v2 and
  `--filter` partial clones (which require `SendEnv GIT_PROTOCOL`; protocol
  v0/v1 connections receive complete clones). Pushes cap the buffered
  receive-pack command list and push options at 64 MiB before forwarding, while
  pack data and fetches stream without a gateway size limit.
- `sign@<host>` serves `exec sign` (`sign:commit`) for commits and
  `exec sign-tag` (`sign:tag`) for annotated tags matching the configured
  `commit_identity`.
- `<box>+<account>@<host>` runs exec commands on a configured box
  (`ssh:<box>:<account>:exec` or `ssh:<box>:<account>`). Subsystems such as
  SFTP, shells, PTYs, and port forwarding are refused.

An enrolled identity with no grants can authenticate over SSH; grants are
checked at exec admission, and a missing grant writes the required `gw add`
command to stderr and exits nonzero.
