# Baxter overview

Use `bx` to enroll a workspace, request access, and run tools with Baxter
credentials:

```sh
bx init   # optional: the first command that needs Baxter enrolls
bx caps
bx add github:contents:read=OWNER/REPO github:pull-requests:read=OWNER/REPO
bx wait
bx git clone https://github.com/OWNER/REPO.git
bx gh pr list -R OWNER/REPO
bx status
bx rm --all
```

Run `bx docs <topic>` to read any topic below:

- `enrollment` ([/gw/v1/docs/enrollment](/gw/v1/docs/enrollment)) — how `bx` enrolls a workspace identity with a name assigned by Baxter, on first use or with `bx init` (stores state in `BX_DIR` or `.bx/`; authenticated `bx` commands renew the leaf certificate automatically on demand up to the enrollment deadline).
- `requests` ([/gw/v1/docs/requests](/gw/v1/docs/requests)) — inspect, request, wait on, cancel, and release access with `bx caps`, `bx add`, `bx wait`, `bx clear`, `bx status`, and `bx rm`.
- `run` ([/gw/v1/docs/run](/gw/v1/docs/run)) — run programs with provider access, forwarding bearers, raw secrets, or stored secrets via `bx run`.
- `github` ([/gw/v1/docs/github](/gw/v1/docs/github)) — run pull request, issue, repository, and workflow operations with `bx gh`.
- `git` ([/gw/v1/docs/git](/gw/v1/docs/git)) — use `bx git` for GitHub remotes and commit signing.
- `ssh` ([/gw/v1/docs/ssh](/gw/v1/docs/ssh)) — use `bx ssh` and inspect Git/SSH routing details and protocol.
- `aws` ([/gw/v1/docs/aws](/gw/v1/docs/aws)) — run the AWS CLI and SDK consumers with `bx aws` and `bx run`.
- `hcloud` ([/gw/v1/docs/hcloud](/gw/v1/docs/hcloud)) — run `hcloud` and Terraform with `bx hcloud` and `bx run`.
- `cloudflare` ([/gw/v1/docs/cloudflare](/gw/v1/docs/cloudflare)) — run Cloudflare's `cf` CLI with `bx cf`, and other Cloudflare clients with `bx run`.
- `bearers` ([/gw/v1/docs/bearers](/gw/v1/docs/bearers)) — use forwarding and project bearers via `bx run` or the bearer HTTP routes.
- `raw` ([/gw/v1/docs/raw](/gw/v1/docs/raw)) — request and redeem raw secrets into child environments with `bx run`.
- `tokenize` ([/gw/v1/docs/tokenize](/gw/v1/docs/tokenize)) — store encrypted agent-supplied secrets on Baxter with `bx tokenize`, share them by approval with `token:redeem` and `token:delete`, and redeem them with `bx run`.
- `logs` ([/gw/v1/docs/logs](/gw/v1/docs/logs)) — read Baxter's log of the last 24 hours with `bx logs` (needs a `gateway:logs` grant).

When `bx` is invoked through a symlink named `aws`, `cf`, `gh`, `git`, `hcloud`,
`scp` or `ssh`, it behaves the same as `bx <tool> <args...>`. Global installations create
these links in a dedicated directory placed earlier in `PATH` than native tools
(for example `install -d /usr/local/lib/bx/bin` and plain `ln -s /usr/local/bin/bx`
for `aws`, `cf`, `gh`, `git`, `hcloud`, `scp` and `ssh`), leaving native tool locations intact;
`bx` never creates these links at runtime. To run a native tool with your own
credentials, call its native path or omit the wrapper directory from `PATH` (a
native `git` started inside a wrapped `bx git` process still inherits transient
`GIT_CONFIG_*` and `GIT_SSH_COMMAND` unless cleared). When `bx` starts the
underlying binary, it skips any `PATH` entry that resolves to the running `bx`
executable and caps wrapper nesting depth via `BX_WRAP_DEPTH`.

## HTTP API and version compatibility

`bx` communicates with Baxter's agent HTTPS listener (`/gw/v1/*`); the
owner UI runs on a separate listener. Only enrollment accepts a bootstrap token.
All other routes, including `/gw/v1/docs/{topic}` and
[capabilities](/gw/v1/capabilities), require the workspace's client certificate.
While Baxter is locked, valid workspace certificates still complete the
mTLS handshake and receive HTTP 503 `locked` on control and renewal routes
(unknown routes return 404, wrong methods return 405, control and renewal
routes without a certificate return 401, and `/gw/v1/enroll`,
`/gw/v1/enroll/check`, and proxy routes return 503 `locked` even without a
certificate).

`bx --help` lists built-in commands and wrappers for tools found on your
`PATH`. A symlink back to `bx` alone doesn’t count. Use `bx caps --full` to see
which services Baxter has enabled and which permissions you can request.

Use `bx --version` to check your installed version. Capabilities reports
`gateway_version` and `min_gw_version`. If Baxter returns HTTP 426,
upgrade `bx` to the reported minimum or later. This compatibility check uses
the `bx/<version>` `User-Agent` header on `/gw/v1/` requests carrying a
semantic version; Baxter checks access before returning an upgrade
instruction, and clients without a recognizable version proceed through the
normal access checks.
