# SSH

`bx ssh` runs one command on a configured box through Baxter. Exec only:
no interactive shell, PTY, SFTP or port forwarding.

## Examples

```sh
bx caps --full                        # boxes: <box> accounts=... ssh=<account>@<box>
bx add ssh:<box>:<account>:exec       # needs approval
bx wait
bx ssh <account>@<box> uptime
bx ssh <account>@<box> 'df -h && free -m'
bx ssh <account>@<box> journalctl -u app --since today
```

Use the box name or its configured hostname. Omit `-p` to use the box’s
configured port. Use `bx help ssh` for Baxter SSH usage. The `--help` and
`-h` options on `bx ssh` run native `ssh`.

Copy files with rsync or tar (scp and sftp do not work; rsync needs rsync on the box):

```sh
rsync -a -e 'bx ssh' ./site/ <account>@<box>:/srv/site/
rsync -a -e 'bx ssh' <account>@<box>:/var/log/app/ ./logs/
tar -cf - ./site | bx ssh <account>@<box> tar -xf - -C /srv
bx ssh <account>@<box> cat /var/log/app.log > app.log
```

## Reference

| Item | Value |
| --- | --- |
| Permissions | `ssh:<box>:<account>:exec` (commands only), `ssh:<box>:<account>` (the account on that box); optional target `=<box>` |
| Destination | `<account>@<box>` or `ssh://<account>@<box>[:<port>]` |
| Host | A box name or unambiguous hostname from `bx caps --full` |
| Options | `-4`, `-6`, `-T` (no-op), `-l <user>` (as in OpenSSH; what rsync passes), `-p <port>` (numeric), `-o SendEnv=GIT_PROTOCOL` (only for `git@`) |
| Pinned host key | `known_hosts_path` from `bx caps --full`, or `BX_KNOWN_HOSTS_FILE` |

- A box name takes precedence over a hostname. Unmatched hosts and bare
  aliases run native `ssh`. A refusal for a matched box stops the command.
- Other options (`-F`, `-J`, `-t`, `-s`, `-L`, other `-o`) or a missing
  command fail with exit 255 before the remote command starts.
- scp and sftp do not work. Plain scp runs the system ssh, not bx, and fails
  without a bx message; directed through bx (`-S` with bx's `ssh` link) it
  fails with `subsystems such as sftp ... are not supported` (or, with `-O`,
  `unsupported Baxter flag -x`). Use `rsync -e 'bx ssh'` or tar over
  `bx ssh` instead.
- The remote command's exit status is `bx ssh`'s exit status.
- A refused account can give `<account>@<box>: Permission denied (publickey).` and exit 255. Check the box and account in `bx caps --full`.
- When the grant ends mid-command: `Connection to <host> closed by remote host.`, exit 255.
- When Baxter cannot reach or log in to the box, the command does not run
  and `bx ssh` exits 255 with one of
  `Baxter: could not connect to box <box>: the box is unreachable (log <id>)`,
  `...: its host key does not match Baxter's configuration (log <id>)`,
  `...: the box refused the login as <account> (log <id>)`, or
  `Baxter: could not run the command on box <box> (log <id>)`. Retrying will
  not help unless the box was down; give the human the log id. Through rsync
  the line is followed by rsync's own `connection unexpectedly closed` report.
- A missing grant prints `Baxter: access denied: missing ssh:<box>:<account>:exec <box>; run: bx add 'ssh:<box>:<account>:exec=<box>'` and exits 1. When no rule allows that pair it ends `Baxter policy does not allow it: ask the human` instead.
