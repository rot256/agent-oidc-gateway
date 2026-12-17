# SSH

Use the box name or its configured hostname. Baxter checks the account and
the requested operation, then connects to the box and verifies its host key.
Unmatched destinations go to system SSH. A refusal on a matched box stops
the command.

```sh
bx caps --full
bx ssh <account>@<box>
bx ssh <account>@<box> uptime
bx ssh -t <account>@<box> top
bx scp ./report.txt <account>@<box>:/tmp/
rsync -a -e 'bx ssh' ./site/ <account>@<box>:/srv/site/
```

| Access | Permission |
| --- | --- |
| Commands, shells, rsync and legacy scp (`-O`) | `ssh:<box>:<account>:exec` |
| File transfers with modern scp (SFTP) | `ssh:<box>:<account>:sftp` |
| Both | `ssh:<box>:<account>` |

If Baxter asks for approval, request the indicated permission and wait.

```sh
bx add ssh:<box>:<account>:exec       # needs approval
bx wait
```

## Options

Use `-l <user>` for an explicit account or `-p <port>` for a numeric port.
Omit the port to use the configured one. OpenSSH handles terminal allocation
(`-t`, `-tt`, `-T`) and resizing. Other supported flags include
`-4`, `-6`, `-a`, `-x`, `-C`, `-n`, `-q` and `-v`.
Use `-s` for the SFTP subsystem. Git can pass `-o SendEnv=GIT_PROTOCOL`.
Baxter does not forward ports, X11 or your SSH agent.

`bx help ssh` explains Baxter routing. For native SSH help, use `-h` with `bx ssh`.
