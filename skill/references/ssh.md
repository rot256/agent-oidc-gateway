# SSH

`gw ssh` runs one command on a configured box through the gateway. Exec only:
no interactive shell, PTY, SFTP or port forwarding.

## Examples

```sh
gw caps --full                        # boxes: <box> accounts=... ssh=<box>+<account>@<ssh_host>
gw add ssh:<box>:<account>:exec       # needs approval
gw wait
gw ssh <box>+<account>@<ssh_host> uptime
gw ssh <box>+<account>@<ssh_host> 'df -h && free -m'
gw ssh <box>+<account>@<ssh_host> journalctl -u app --since today
```

Put the box name first (`<box>+<account>@<ssh_host>`, not `<account>+<box>`).
Omit `-p`: `gw ssh` reads `ssh_port` automatically, and any explicit `-p` must
equal `ssh_port` (other ports are rejected). When `ssh_host` differs from the
HTTPS `GW_ORIGIN` host, set `GW_SSH_HOST=<ssh_host>` or `gw ssh` runs native
`ssh` instead. Use `gw help ssh` for gateway-specific SSH usage (`--help` and
`-h` on `gw ssh` run native `ssh`).

Copy files with rsync or tar (scp and sftp do not work; rsync needs rsync on the box):

```sh
rsync -a -e 'gw ssh' ./site/ <box>+<account>@<ssh_host>:/srv/site/
rsync -a -e 'gw ssh' <box>+<account>@<ssh_host>:/var/log/app/ ./logs/
tar -cf - ./site | gw ssh <box>+<account>@<ssh_host> tar -xf - -C /srv
gw ssh <box>+<account>@<ssh_host> cat /var/log/app.log > app.log
```

## Reference

| Item | Value |
| --- | --- |
| Permissions | `ssh:<box>:<account>:exec` (commands only), `ssh:<box>:<account>` (the account on that box); optional target `=<box>` |
| Destination | `<box>+<account>@<host>` or `ssh://<box>%2B<account>@<host>[:<port>]` (encode `+` as `%2B` in URIs) |
| Host | `ssh_host` from `gw caps --full`; `GW_SSH_HOST`, else the `GW_ORIGIN` host |
| Options | `-4`, `-6`, `-T` (no-op), `-l <user>` (as in OpenSSH; what rsync passes), `-p <port>` (numeric), `-o SendEnv=GIT_PROTOCOL` (only for `git@`) |
| Pinned host key | `known_hosts_path` from `gw caps --full`, or `GW_KNOWN_HOSTS_FILE` |

- The gateway is used only when the user is `<box>+<account>`, `git` or `sign`
  and the host is literally the gateway SSH host. Anything else runs native
  `ssh` unchanged with your own keys.
- Other options (`-F`, `-J`, `-t`, `-s`, `-L`, other `-o`) or a missing
  command fail with exit 255 before anything is sent.
- scp and sftp do not work. Plain scp runs the system ssh, not gw, and fails
  without a gw message; directed through gw (`-S` with gw's `ssh` link) it
  fails with `subsystems such as sftp ... are not supported` (or, with `-O`,
  `unsupported gateway flag -x`). Use `rsync -e 'gw ssh'` or tar over
  `gw ssh` instead.
- The remote command's exit status is `gw ssh`'s exit status.
- A `<box>+<account>` destination the gateway refuses: `<box>+<account>@<host>: Permission denied (publickey).` (followed under explicit `gw ssh` by one hint line asking you to check the destination and account via `gw caps --full`), exit 255.
- When the grant ends mid-command: `Connection to <host> closed by remote host.`, exit 255.
- When the gateway cannot reach or log in to the box, the command does not run
  and `gw ssh` exits 255 with one of
  `gateway: could not connect to box <box>: the box is unreachable (log <id>)`,
  `...: its host key does not match the gateway's configuration (log <id>)`,
  `...: the box refused the login as <account> (log <id>)`, or
  `gateway: could not run the command on box <box> (log <id>)`. Retrying will
  not help unless the box was down; give the human the log id. Through rsync
  the line is followed by rsync's own `connection unexpectedly closed` report.
- A missing grant prints `gateway: access denied: missing ssh:<box>:<account>:exec <box>; run: gw add 'ssh:<box>:<account>:exec=<box>'` and exits 1. When no rule allows that pair it ends `gateway policy does not allow it: ask the human` instead.
