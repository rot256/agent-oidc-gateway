# Setup

## Session Key

Your first `request_access` call creates a session and returns a `session_key` prefixed with `gws_`.
Store it in `.gw/session` inside your workspace (excluded from git by the harness global excludes) and pass it as `session_key` to subsequent MCP tool calls.
Session keys are shown once and never echoed again. Never print or commit them.

## Transport

- MCP requests connect over TLS 1.3 with `X25519MLKEM768` to the gateway's agent listener.
- Direct SSH connections (planned for git, box SSH, and commit signing) use SSH with `mlkem768x25519-sha256` and short-lived SSH user certificates bound to the session.

## Git and Commit Signing

When enabled in later phases, the harness configures `GIT_SSH_COMMAND` and `gpg.format=ssh` to connect directly to the gateway over SSH (`git@`, `<box>+<account>@`, and `sign@`).
Request `sign:commit` when you need commits signed.
