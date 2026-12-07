# SSH, Git, and commit signing

Request a short-lived SSH user certificate with `POST /gw/v1/ssh/cert` and a
JSON body containing an ephemeral public key in `authorized_keys` format:

```json
{"public_key":"ssh-ed25519 AAAA..."}
```

The response returns `certificate`, `valid_after`, and `valid_before`. Each
certificate is valid for up to 15 minutes, capped by the client certificate and
enrollment deadlines, and bound to this identity's active authority generation.
Releasing all access or revoking the identity's authority invalidates earlier
SSH certificates even if new grants are requested afterward.

Connect to the gateway's SSH listener with `mlkem768x25519-sha256` key exchange
and a pinned host key:

- `git@<host>` serves `git-upload-pack` (`github:read`) and `git-receive-pack`
  (`github:write`) for configured repositories, including Git protocol v2 and
  `--filter` partial clones. Partial clones require protocol v2 (`SendEnv
  GIT_PROTOCOL`); protocol v0/v1 connections receive complete clones. Pushes
  are restricted to your `branch_prefix` (`agent/<name>/`).
- `sign@<host>` serves `exec sign` (`sign:commit`) for commits matching the
  configured `commit_identity`.
- `<box>+<account>@<host>` runs exec commands on a configured box
  (`ssh:<box>:<account>:exec` or `ssh:<box>:<account>`). Subsystems such as
  SFTP, shells, PTYs, and port forwarding are refused.

An enrolled identity with no grants can authenticate over SSH. Grants are
checked at exec admission; a missing grant writes the required `gw request`
command to stderr and exits nonzero.

## Using `gw ssh`

Run remote exec commands through the gateway directly:

```sh
gw ssh <box>+<account>@<host> <command> [arg ...]
gw ssh -o SendEnv=GIT_PROTOCOL git@<host> <git-command>
```

Gateway mode applies only when the destination host literally matches
`GW_SSH_HOST` (or the `GW_ORIGIN` host if `GW_SSH_HOST` is unset) in plain
`<user>@<host>` or `ssh://<user>@<host>[:<port>]` form with user
`<box>+<account>`, `git`, or `sign`. In `ssh://` URIs, OpenSSH decodes literal
`+` in userinfo as a space, so encode `+` as `%2B` (for example
`ssh://box%2Bops@<host>:<port>`) or use `<box>+<account>@<host>`.

Supported gateway options are `-4`, `-6`, `-T`, numeric `-p <port>` (1-65535;
service names are not resolved), and `-o SendEnv=GIT_PROTOCOL` for `git@`.
Other flags that alter user, host, routing, PTY, or forwarding (`-l`, `-F`,
`-J`, `-t`, `-L`, unsupported `-o`, and missing commands) are rejected with
exit code 255 before minting a certificate or dialing.

Set `GW_KNOWN_HOSTS_FILE` if the gateway does not advertise a `known_hosts`
path, and set `GW_SSH_HOST` when the gateway SSH hostname differs from
`GW_ORIGIN`. Foreign destinations, indirect SSH config aliases, and `-V`,
`-Q`, and `-G` queries run native `ssh` unchanged; indirect aliases pointing
at the gateway fail authentication without a gateway certificate.

## Using `gw git`

Use `gw git <args>` for Git operations on gateway-managed GitHub repositories
(including `gw git clone`, partial clones, lazy blob fetches, pushes, and
submodules).

- `gw git` adds transient gateway routing for GitHub URLs in the child process
  environment and never writes routing config or credentials into a repository.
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
- `gw git` appends command-level routing settings (visible to local commands
  such as `git config --list --show-origin` and inherited by hooks) and uses
  OpenSSH-style SSH arguments. Use plain `git` for non-OpenSSH SSH variants
  such as `plink` or `simple`, or when inspecting unmodified Git configuration.
