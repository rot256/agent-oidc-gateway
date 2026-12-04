# Setup

## Session Key

Your first `request_access` call creates a session and returns a `session_key` prefixed with `gws_`.
Store it in `.gw/session` inside your workspace (excluded from git by the harness global excludes) and pass it as `session_key` to subsequent MCP tool calls.
Session keys are shown once and never echoed again. Never print or commit them.

## Transport (`gw-connect`)

All git and SSH traffic to the gateway passes through `/usr/local/bin/gw-connect`, which:
- connects over TLS 1.3 with X25519MLKEM768;
- reads `.gw/session` from the workspace and authenticates with `Authorization: Bearer <key>`;
- refuses redirects and unexpected hosts.

## Git and Commit Signing

The harness configures `GIT_CONFIG_*` to rewrite GitHub remotes through `gw-connect ssh`, and sets `gpg.format=ssh` with `gpg.ssh.program=gw-sign` (a mode of `gw-connect`).
Request `sign:commit` when you need commits signed.
