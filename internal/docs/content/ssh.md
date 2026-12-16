# SSH, Git, and commit signing

## Using `bx git`

Use `bx git <args>` for Git operations on GitHub repositories managed by Baxter
(including `bx git clone`, partial clones, lazy blob fetches, pushes, and
submodules):

```sh
bx add github:contents:read=OWNER/REPO 'github:contents:write=OWNER/REPO@agent/<your-name>/*' sign:commit
bx wait
bx git clone https://github.com/OWNER/REPO.git
bx git -C REPO checkout -b agent/<your-name>/change
bx git -C REPO commit -S -m "fix: handle empty response"
bx git -C REPO push -u origin HEAD
```

- `bx git` adds transient Baxter routing for GitHub URLs in the child process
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
- Plain `git` on a cloned repository has no Baxter routing or Baxter
  credentials; it uses Git's normal transport and your own credentials (so
  public repositories can still be read anonymously, and private operations use
  whatever local Git credentials are configured, never Baxter ones).

### Behavior and precedence

- Git chooses its SSH command in order: `GIT_SSH_COMMAND`, then
  `core.sshCommand`, then `GIT_SSH`, then `ssh`. Under `bx git`, your
  `GIT_SSH_COMMAND`, config-file `core.sshCommand`, `GIT_SSH`, or `ssh` is
  preserved for non-GitHub hosts (command-line `-c core.sshCommand=...` is not
  inspected for non-GitHub hosts). When a non-GitHub SSH command uses shell
  syntax, `bx` passes it via the environment rather than shell arguments so
  `$0` inside the shell snippet is `sh`.
- Longer caller URL rewrites always take precedence over `bx` (in config files,
  `GIT_CONFIG_COUNT`, or command-line `-c`). On an equal-length prefix tie,
  Git picks the first-read rule: config-file and caller `GIT_CONFIG_COUNT`
  rules are read before `bx` and take precedence (rewrites to GitHub SSH still
  route through Baxter, while rewrites to HTTPS or another host go
  directly using your own credentials), whereas command-line `-c` rules are
  read after `bx`'s environment entries so `bx` wins an equal-length tie
  against `-c` (use a longer matching prefix with `-c` to override `bx`).
- Remotes configured with both GitHub and non-GitHub URLs push to all
  configured destinations (routing GitHub URLs through Baxter and
  non-GitHub URLs via your SSH launcher) and fetch from the first URL as
  native Git does.
- Baxter access errors are reported at connection time.
- When the grant ends during a fetch or push (revoked, released with `bx rm`,
  or expired) or the session ends, Baxter closes the connection before
  the GitHub one. The SSH command `bx git` runs for git prints OpenSSH's
  `Connection to github.com closed by remote host.` and exits 255, as `ssh`
  does. What git then reports depends on how far it got, as when GitHub
  drops a connection: dropped before GitHub answered, git prints
  `fatal: Could not read from remote repository.` and exits 128; dropped
  later, git may report another error (a push with nothing left to send
  exits 1) or none (a fetch that already had what it needed exits 0).
- When `BX_DIR` is set, `bx git` and its SSH and signing helpers always use
  `BX_DIR`. When `BX_DIR` is unset, `bx git` finds `.bx` starting from the
  current directory rather than `<dir>` in `git -C <dir>`; run `bx git` from
  inside the enrolled workspace (or a parent directory that holds `.bx`) or set
  `BX_DIR`.
- While `bx git` routing is active, GitHub remote URLs show the routed
  `ssh://git@bx.invalid/` alias in commands such as `git remote -v` and
  `git remote get-url` (and command-level routing settings appear in
  `git config --list --show-origin` and hook environments). Read
  `git config --get remote.<name>.url` or call the native `git` binary path
  for the unexpanded URL, and use plain `git` for non-OpenSSH SSH variants
  such as `plink` or `simple` or when inspecting unmodified Git configuration.

### Commit and tag signing under `bx git`

See [Git and signing](/gw/v1/docs/git) (`bx docs git`) for commit and tag signing setup and behavior.

## Using `bx ssh`

Use an account and box name from `bx caps --full`. With the `ssh` symlink
on your `PATH`, the first two commands below are equivalent.

```sh
ssh ops@build1 uptime
bx ssh ops@build1 uptime
bx ssh -l ops build1 uptime
```

For `user@host` and `ssh://user@host[:port]`, `bx` looks up the boxes
advertised to this agent. A box name takes precedence over a hostname.
Hostnames and IP addresses match literally after normalization, without DNS
lookups. If several boxes share a hostname, use the box name or a port
that selects just one. An explicit `-p` or URI port must match the box's port.

Unmatched hosts and bare aliases go to native SSH. A failed catalog request,
an ambiguous destination or a refusal for a matched box stops the command.
Baxter never retries a refused command directly.

The explicit forms `<box>+<account>@<host>`, `git@<host>` and `sign@<host>`
still select the Baxter listener. Here the host must match `BX_SSH_HOST`
(defaults to the `BX_ORIGIN` host) and the port refers to the listener.
Encode `+` as `%2B` in a URI.

Supported Baxter options are `-4`, `-6`, `-T`, `-l <user>`, numeric
`-p <port>` (1–65535; service names are not resolved), and
`-o SendEnv=GIT_PROTOCOL` for `git@`. Other flags that alter host, routing,
PTY, subsystem, or forwarding (`-F`, `-J`, `-t`, `-s`, `-L`, unsupported `-o`,
and missing commands) are rejected with exit code 255 before minting an SSH
certificate or starting a remote command.

The remote command's output and exit status are passed through. A missing
grant writes the required `bx add` command to stderr and exits 1. A box or
account Baxter does not have fails like OpenSSH authentication:
`<user>@<host>: Permission denied (publickey).` and exit 255. When
the grant ends during a command (revoked, released, or expired), Baxter
closes the connection and `bx ssh` prints OpenSSH's
`Connection to <host> closed by remote host.` and exits 255. When the
Baxter cannot reach or log in to the box, the command does not run: the
Baxter writes the reason and a log id to stderr and the command exits 255,
as ssh does when it cannot connect. The reason is one of
`Baxter: could not connect to box <box>: the box is unreachable (log <id>)`,
`Baxter: could not connect to box <box>: its host key does not match the
Baxter's configuration (log <id>)`, `Baxter: could not connect to box <box>:
the box refused the login as <account> (log <id>)`, or
`Baxter: could not run the command on box <box> (log <id>)`. Baxter log
line with that `log_id` (`bx logs`) records the underlying error. A connection
closed during login prints OpenSSH's `Connection closed by <address> port
<port>`, naming the address connected to; through `HTTPS_PROXY` that is
`UNKNOWN port 65535`, as OpenSSH prints through a `ProxyCommand`.

### Copying files

Use `rsync` with `bx ssh` as its remote shell, or `tar` over `bx ssh`; both
need only the exec grant and `rsync` (or `tar`) on the box:

```sh
rsync -a -e 'bx ssh' ./site/ <account>@<box>:/srv/site/
rsync -a -e 'bx ssh -p 2222' <account>@<box>:/var/log/app/ ./logs/
tar -cf - ./site | bx ssh <account>@<box> tar -xf - -C /srv
```

rsync runs `bx ssh -l <account> <box> rsync --server ...`, so all of
rsync's options work as with native `ssh`. `scp` and `sftp` do not work: the
Baxter runs commands only. Plain `scp` and `sftp` run the system `ssh`
(`/usr/bin/ssh`), not bx, even with bx's `ssh` link first on `PATH`, so they
fail without bx printing anything. When directed through bx with `-S` and
bx's `ssh` link, scp's default SFTP mode (and `sftp`) fails with
`bx ssh: subsystems such as sftp (used by scp and sftp) are not supported
through Baxter; copy files with rsync -e 'bx ssh' or tar over bx ssh`,
and `scp -O` with `bx ssh: unsupported Baxter flag -x`; scp then exits
nonzero. Either way, use `rsync -e 'bx ssh'` or `tar` over `bx ssh`.

Set `BX_KNOWN_HOSTS_FILE` if Baxter does not advertise a `known_hosts`
path, and set `BX_SSH_HOST` when Baxter SSH hostname differs from
`BX_ORIGIN`. Foreign destinations, indirect SSH config aliases, and `-V`,
`-Q`, and `-G` queries run native `ssh` unchanged; indirect aliases pointing
at Baxter fail authentication without a Baxter certificate.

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

Connections to Baxter's SSH listener use `mlkem768x25519-sha256` key
exchange and a pinned host key:

- `git@<host>` serves `git-upload-pack` (`github:contents:read`) and `git-receive-pack`
  (`github:contents:write`) for configured repositories, including Git protocol v2 and
  `--filter` partial clones (which require `SendEnv GIT_PROTOCOL`; protocol
  v0/v1 connections receive complete clones). Pushes cap the buffered
  receive-pack command list and push options at 64 MiB before forwarding, while
  pack data and fetches stream without a Baxter size limit.
- `sign@<host>` serves `exec sign` (`sign:commit`) for commits and
  `exec sign-tag` (`sign:tag`) for annotated tags matching the configured
  `commit_identity`.
- `<box>+<account>@<host>` runs exec commands on a configured box
  (`ssh:<box>:<account>:exec` or `ssh:<box>:<account>`). Subsystems such as
  SFTP, shells, PTYs, and port forwarding are refused.

An enrolled identity with no grants can authenticate over SSH; grants are
checked at exec admission, and a missing grant writes the required `bx add`
command to stderr and exits nonzero.
