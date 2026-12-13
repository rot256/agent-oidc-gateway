# Gateway overview

Use `gw` to enroll a workspace, request access, and run tools with gateway
credentials:

```sh
gw init   # optional: the first command that needs the gateway enrolls
gw caps
gw add github:contents:read=OWNER/REPO github:pull-requests:read=OWNER/REPO
gw wait
gw git clone https://github.com/OWNER/REPO.git
gw gh pr list -R OWNER/REPO
gw status
gw rm --all
```

Run `gw docs <topic>` to read any topic below:

- `enrollment` ([/gw/v1/docs/enrollment](/gw/v1/docs/enrollment)) — how `gw` enrolls a workspace identity with a gateway-chosen name, on first use or with `gw init` (stores state in `GW_DIR` or `.gw/`; authenticated `gw` commands renew the leaf certificate automatically on demand up to the enrollment deadline).
- `requests` ([/gw/v1/docs/requests](/gw/v1/docs/requests)) — inspect, request, wait on, cancel, and release access with `gw caps`, `gw add`, `gw wait`, `gw clear`, `gw status`, and `gw rm`.
- `run` ([/gw/v1/docs/run](/gw/v1/docs/run)) — run programs with provider access, forwarding bearers, raw secrets, or stored secrets via `gw run`.
- `github` ([/gw/v1/docs/github](/gw/v1/docs/github)) — run pull request, issue, repository, and workflow operations with `gw gh`.
- `git` ([/gw/v1/docs/git](/gw/v1/docs/git)) — use `gw git` for GitHub remotes and commit signing.
- `ssh` ([/gw/v1/docs/ssh](/gw/v1/docs/ssh)) — use `gw ssh` and inspect Git/SSH routing details and protocol.
- `aws` ([/gw/v1/docs/aws](/gw/v1/docs/aws)) — run the AWS CLI and SDK consumers with `gw aws` and `gw run`.
- `hcloud` ([/gw/v1/docs/hcloud](/gw/v1/docs/hcloud)) — run `hcloud` and Terraform with `gw hcloud` and `gw run`.
- `cloudflare` ([/gw/v1/docs/cloudflare](/gw/v1/docs/cloudflare)) — run Cloudflare's `cf` CLI with `gw cf`, and other Cloudflare clients with `gw run`.
- `bearers` ([/gw/v1/docs/bearers](/gw/v1/docs/bearers)) — use forwarding and project bearers via `gw run` or the bearer HTTP routes.
- `raw` ([/gw/v1/docs/raw](/gw/v1/docs/raw)) — request and redeem raw secrets into child environments with `gw run`.
- `tokenize` ([/gw/v1/docs/tokenize](/gw/v1/docs/tokenize)) — store agent-supplied secrets in gateway memory with `gw tokenize`, share them by approval with `token:redeem` and `token:delete`, and redeem them with `gw run`.
- `logs` ([/gw/v1/docs/logs](/gw/v1/docs/logs)) — read the gateway's log of the last 24 hours with `gw logs` (needs a `gateway:logs` grant).

When `gw` is invoked through a symlink named `aws`, `cf`, `gh`, `git`, `hcloud`,
or `ssh`, it behaves the same as `gw <tool> <args...>`. Global installations create
these links in a dedicated directory placed earlier in `PATH` than native tools
(for example `install -d /usr/local/lib/gw/bin` and plain `ln -s /usr/local/bin/gw`
for `aws`, `cf`, `gh`, `git`, `hcloud`, and `ssh`), leaving native tool locations intact;
`gw` never creates these links at runtime. To run a native tool with your own
credentials, call its native path or omit the wrapper directory from `PATH` (a
native `git` started inside a wrapped `gw git` process still inherits transient
`GIT_CONFIG_*` and `GIT_SSH_COMMAND` unless cleared). When `gw` starts the
underlying binary, it skips any `PATH` entry that resolves to the running `gw`
executable and caps wrapper nesting depth via `GW_WRAP_DEPTH`.

## HTTP API and version compatibility

`gw` communicates with the gateway's agent HTTPS listener (`/gw/v1/*`); the
owner UI runs on a separate listener. Only enrollment accepts a bootstrap token.
All other routes, including `/gw/v1/docs/{topic}` and
[capabilities](/gw/v1/capabilities), require the workspace's client certificate.
While the gateway is locked, valid workspace certificates still complete the
mTLS handshake and receive HTTP 503 `locked` on control and renewal routes
(unknown routes return 404, wrong methods return 405, control and renewal
routes without a certificate return 401, and `/gw/v1/enroll`,
`/gw/v1/enroll/check`, and proxy routes return 503 `locked` even without a
certificate). The permission
catalog in `gw caps --full` describes what can be requested; check enabled services
(`gw --help` or `gw caps --full`) to see which provider integrations are configured on
this gateway.

Use `gw --version` to check your installed version. Capabilities reports
`gateway_version` and `min_gw_version`. If the gateway returns HTTP 426,
upgrade `gw` to the reported minimum or later. This compatibility check uses
the `gw/<version>` `User-Agent` header on `/gw/v1/` requests carrying a
semantic version; the gateway checks access before returning an upgrade
instruction, and clients without a recognizable version proceed through the
normal access checks.
