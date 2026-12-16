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

Use an account and the box name or hostname from `bx caps --full`. A box name
takes precedence over a hostname. Baxter uses the port configured for that
box. Unmatched destinations go to system SSH. A refusal for a configured box
stops the session.

```sh
bx ssh ops@web
bx ssh ops@web uptime
bx ssh -t ops@web top
```

OpenSSH handles the local terminal, including `-t`, `-T`, resizing and
signals. Shells and commands require `ssh:web:ops:exec` in this example.
Baxter opens the upstream SSH connection with the account key and verifies
the box's pinned host key. It refuses port, agent and X11 forwarding.

### Copying files

```sh
bx scp ./report.txt ops@web:/tmp/
bx scp -r ops@web:/var/log/app/ ./logs/
rsync -a -e 'bx ssh' ./site/ ops@web:/srv/site/
```

Modern `scp` uses SFTP, which requires `ssh:web:ops:sftp`. Legacy
`scp -O` and rsync run commands, so they require `ssh:web:ops:exec`.
The account permission `ssh:web:ops` covers both.

## Agent transport

Baxter accepts QUIC on the agent's UDP port. The client pins the server
certificate and uses its enrolled identity for both protocols.

- HTTP/3 carries enrollment, control requests and signing. The commit and
  annotated tag routes require `sign:commit` and `sign:tag` respectively.
  The signed identity must match the configured identity.
- `baxter-ssh/1` carries a command, shell, SFTP session or Git operation.
  For box sessions, OpenSSH talks to a local helper over private pipes.
  Baxter checks the requested operation before connecting to the box.
  Expiry and revocation also end active streams.
- Git uses `git-upload-pack` for reads and `git-receive-pack` for pushes.
  Protocol v2 supports partial clones with `--filter`. Baxter checks the
  refs in a push before forwarding its pack. The command list and push
  options have a 64 MiB limit. Pack data and fetches stream separately.
