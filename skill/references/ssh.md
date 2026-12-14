# SSH

`bx ssh` runs one command on a configured box through Bastion. Exec only:
no interactive shell, PTY, SFTP or port forwarding.

## Examples

```sh
bx caps --full                        # boxes: <box> accounts=... ssh=<box>+<account>@<ssh_host>
bx add ssh:<box>:<account>:exec       # needs approval
bx wait
bx ssh <box>+<account>@<ssh_host> uptime
bx ssh <box>+<account>@<ssh_host> 'df -h && free -m'
bx ssh <box>+<account>@<ssh_host> journalctl -u app --since today
```

Put the box name first (`<box>+<account>@<ssh_host>`, not `<account>+<box>`).
Omit `-p`: `bx ssh` reads `ssh_port` automatically, and any explicit `-p` must
equal `ssh_port` (other ports are rejected). When `ssh_host` differs from the
HTTPS `BX_ORIGIN` host, set `BX_SSH_HOST=<ssh_host>` or `bx ssh` runs native
`ssh` instead. Use `bx help ssh` for Bastion SSH usage (`--help` and
`-h` on `bx ssh` run native `ssh`).

Copy files with rsync or tar (scp and sftp do not work; rsync needs rsync on the box):

```sh
rsync -a -e 'bx ssh' ./site/ <box>+<account>@<ssh_host>:/srv/site/
rsync -a -e 'bx ssh' <box>+<account>@<ssh_host>:/var/log/app/ ./logs/
tar -cf - ./site | bx ssh <box>+<account>@<ssh_host> tar -xf - -C /srv
bx ssh <box>+<account>@<ssh_host> cat /var/log/app.log > app.log
```

## Reference

| Item | Value |
| --- | --- |
| Permissions | `ssh:<box>:<account>:exec` (commands only), `ssh:<box>:<account>` (the account on that box); optional target `=<box>` |
| Destination | `<box>+<account>@<host>` or `ssh://<box>%2B<account>@<host>[:<port>]` (encode `+` as `%2B` in URIs) |
| Host | `ssh_host` from `bx caps --full`; `BX_SSH_HOST`, else the `BX_ORIGIN` host |
| Options | `-4`, `-6`, `-T` (no-op), `-l <user>` (as in OpenSSH; what rsync passes), `-p <port>` (numeric), `-o SendEnv=GIT_PROTOCOL` (only for `git@`) |
| Pinned host key | `known_hosts_path` from `bx caps --full`, or `BX_KNOWN_HOSTS_FILE` |

- Bastion is used only when the user is `<box>+<account>`, `git` or `sign`
  and the host is literally Bastion SSH host. Anything else runs native
  `ssh` unchanged with your own keys.
- Other options (`-F`, `-J`, `-t`, `-s`, `-L`, other `-o`) or a missing
  command fail with exit 255 before anything is sent.
- scp and sftp do not work. Plain scp runs the system ssh, not bx, and fails
  without a bx message; directed through bx (`-S` with bx's `ssh` link) it
  fails with `subsystems such as sftp ... are not supported` (or, with `-O`,
  `unsupported Bastion flag -x`). Use `rsync -e 'bx ssh'` or tar over
  `bx ssh` instead.
- The remote command's exit status is `bx ssh`'s exit status.
- A `<box>+<account>` destination Bastion refuses: `<box>+<account>@<host>: Permission denied (publickey).` (followed under explicit `bx ssh` by one hint line asking you to check the destination and account via `bx caps --full`), exit 255.
- When the grant ends mid-command: `Connection to <host> closed by remote host.`, exit 255.
- When Bastion cannot reach or log in to the box, the command does not run
  and `bx ssh` exits 255 with one of
  `Bastion: could not connect to box <box>: the box is unreachable (log <id>)`,
  `...: its host key does not match Bastion's configuration (log <id>)`,
  `...: the box refused the login as <account> (log <id>)`, or
  `Bastion: could not run the command on box <box> (log <id>)`. Retrying will
  not help unless the box was down; give the human the log id. Through rsync
  the line is followed by rsync's own `connection unexpectedly closed` report.
- A missing grant prints `Bastion: access denied: missing ssh:<box>:<account>:exec <box>; run: bx add 'ssh:<box>:<account>:exec=<box>'` and exits 1. When no rule allows that pair it ends `Bastion policy does not allow it: ask the human` instead.
