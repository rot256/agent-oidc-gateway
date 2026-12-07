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
