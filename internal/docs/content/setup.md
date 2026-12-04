# Setup

## Session Key

Your first `request_access` call creates a session and returns a `session_key` prefixed with `gws_`.
Store it in `.gw/session` inside your workspace (excluded from git by the harness global excludes) and pass it as `session_key` to subsequent MCP tool calls.
Session keys are shown once and never echoed again. Never print or commit them.

## Transport

- MCP requests connect over TLS 1.3 with `X25519MLKEM768` to the gateway's agent listener.
- Direct SSH connections use SSH with `mlkem768x25519-sha256` and short-lived OpenSSH user certificates bound to the session.

## Direct SSH and Box Bastion

1. Generate an ephemeral Ed25519 key pair in your workspace (for example `.gw/id_ed25519`).
2. Request access for `ssh:<box>:<account>` (or `:exec` / `:sftp`) and wait until approved.
3. Call `ssh_certificate(session_key, public_key)` with the contents of `.gw/id_ed25519.pub` and write the returned certificate to `.gw/id_ed25519-cert.pub`.
4. Configure SSH with `IdentityFile`, `CertificateFile`, `UserKnownHostsFile` (pinning the gateway's Ed25519 host key), and `mlkem768x25519-sha256`:

```sshconfig
Host gateway.internal
  HostName gateway.internal
  Port 2222
  KexAlgorithms mlkem768x25519-sha256
  IdentityFile .gw/id_ed25519
  CertificateFile .gw/id_ed25519-cert.pub
  IdentitiesOnly yes
  UserKnownHostsFile /etc/gateway/known_hosts
  StrictHostKeyChecking yes
```

Connect to a configured box with username `<box>+<account>`:

```sh
ssh -T -F .gw/ssh_config box1+agent@gateway.internal uname -a
sftp -F .gw/ssh_config box1+agent@gateway.internal
```

Only `exec` and the `sftp` subsystem are permitted; interactive shells, PTYs, port forwarding, agent forwarding, X11, and environment variables are refused. Certificates are valid at most until the session's idle timeout; call `ssh_certificate` again when a certificate expires.

## Tokenized API Secrets

1. Call `capabilities()` to see registered secret names and their allowed `https://host[:port]` destinations.
2. Request `token:use` with target `<secret>@https://host[:port]` via `request_access`.
3. After approval, `access_status` (or `request_access` for immediate grants) returns one `gwt_...` token per approved pair, shown once.
4. Point your HTTP client or SDK at the gateway's forwarding path and pass the `gwt_` token in the secret's configured position:

```sh
EXAMPLE_API_BASE_URL=https://<gateway>/fwd/https/api.example.com/v1
EXAMPLE_API_KEY=gwt_...
```

Each token works only for its exact approved destination while its grant and session remain live. Place the token only in its declared header or query parameter; requests that echo the token in another header, the query string, or the request body are refused.

## Git and Commit Signing

When enabled in later phases, the harness configures `GIT_SSH_COMMAND` and `gpg.format=ssh` to connect directly to the gateway over SSH (`git@` and `sign@`).
Request `sign:commit` when you need commits signed.
