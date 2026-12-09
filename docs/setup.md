# Setting up `gw` on an agent host

This guide covers the agent side: installing `gw`, the environment it reads,
the wrapper symlinks, and enrolling a workspace. To deploy the gateway itself,
see [deploy.md](deploy.md). For the architecture, see [design.md](design.md).
The gateway serves per-topic reference docs through `gw docs <topic>`
(`gw docs` shows the overview and topic list); they are fetched from the
gateway, so they work once the workspace is enrolled.

## 1. What you need

From the gateway operator:

| Item | Used as | Notes |
| --- | --- | --- |
| Agent HTTPS origin | `GW_ORIGIN` | `https://host[:port]` of the agent listener (example port `8443`), not the owner UI. |
| Pinned server leaf certificate (PEM) | `GW_SERVER_CERT` | `gw` pins this certificate's public key; it does not use the system trust store for the gateway. |
| Bootstrap token | `GW_CLIENT_TOKEN_FILE` or `GW_CLIENT_TOKEN` | 47 characters, `gwc_` prefix. One per client; used only by `gw init`. See [deploy.md §2](deploy.md#2-generate-keys-and-client-tokens). |
| Gateway service CA (optional) | `GW_CA_FILE` | Only for bearer tools (`gw hcloud`, bearers in `gw run`). |

And the `gw` binary. It builds and runs on Linux only (`amd64`, `arm64`):

```sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gw ./cmd/gw
install -m 0755 gw /usr/local/bin/gw
gw --version
```

Release binaries are named `gw_<tag>_linux_<arch>`; see
[deploy.md](deploy.md#install-the-gw-cli-and-wrapper-symlinks).

## 2. Environment variables

`gw` reads its configuration only from the environment, on every invocation.
Nothing here is persisted and there are no equivalent flags.

### Connection and enrollment

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `GW_ORIGIN` | yes | — | Gateway agent origin, `https://host[:port]`. |
| `GW_SERVER_CERT` | yes | — | Clean absolute path to the pinned server leaf certificate PEM. |
| `GW_CLIENT_TOKEN` | `gw init` only | — | Bootstrap token inline. Set exactly one of this or `GW_CLIENT_TOKEN_FILE`. |
| `GW_CLIENT_TOKEN_FILE` | `gw init` only | — | Path to a regular file holding the bootstrap token (one trailing newline is stripped). |
| `GW_DIR` | no | upward `.gw` search | Clean absolute path of the state directory, used exactly (no search, no fallback to `.gw`). Set-but-empty is an error. |
| `GW_CEILING_DIRECTORIES` | no | — | Colon-separated clean absolute paths that stop the upward `.gw` search. |

`gw` strips `GW_CLIENT_TOKEN`, `GW_CLIENT_TOKEN_FILE` and `GATEWAY_MCP_TOKEN`
from every child process it starts.

### Networking and TLS

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `HTTPS_PROXY` / `https_proxy` | no | — | HTTP/HTTPS CONNECT proxy for gateway connections. |
| `NO_PROXY` / `no_proxy` | no | — | Proxy exclusions. |
| `GW_PROXY_CA_FILE` | no | — | CA bundle for an outer HTTPS proxy. Not for the gateway itself (that is `GW_SERVER_CERT`). |
| `GW_CA_FILE` | for bearer tools | — | Gateway service CA PEM (clean absolute path), or `system` if the tools already trust the gateway. Needed by `gw hcloud` and bearer use in `gw run`. |

### Tool-specific

| Variable | Default | Purpose |
| --- | --- | --- |
| `GW_GIT` | `/usr/bin/git`, `/bin/git`, `/usr/local/bin/git` | Absolute path to a trusted `git`. `gw git` never takes `git` from `PATH`. |
| `GW_SSH_HOST` | host of `GW_ORIGIN` | Gateway SSH hostname, when it differs from the origin host. |
| `GW_KNOWN_HOSTS_FILE` | path advertised by the gateway | Absolute path to the pinned gateway `known_hosts` file. |
| `GW_AWS_TARGET` | — | Select an AWS template or `template@arn` when several grants match. |
| `GW_AWS_SOURCE_IP` | — | Source IP bound to the AWS grant (requires `GW_AWS_TARGET`). |
| `GW_HCLOUD_PROJECT` | — | Select a Hetzner project when several are available. |
| `GW_ALLOW_MISSING` | unset | `1`: `gw run` omits variables whose raw grants or stored secrets are unavailable. |
| `GW_WRAP_DEPTH` | managed by `gw` | Wrapper nesting counter (max 16). Do not set it yourself. |

`gw --help` prints the same list.

Typical shell profile for an agent:

```sh
export GW_ORIGIN=https://gateway.internal:8443
export GW_SERVER_CERT=/etc/gateway/gateway.crt
export GW_DIR=/var/lib/agents/$USER/gw      # private, outside the workspace
export PATH=/usr/local/lib/gw/bin:$PATH     # wrapper symlinks, see below
# export GW_CA_FILE=/etc/gateway/ca.crt     # only for hcloud / bearer tools
```

## 3. Wrapper symlinks

When `gw` is invoked through a symlink whose basename is `aws`, `gh`, `git`,
`hcloud` or `ssh`, it behaves exactly like `gw <tool> <args...>`. No other
names are recognised. Put the links in a dedicated directory that comes
before the native tools in `PATH`, and use plain `ln -s` (no `-f`) so native
binaries are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/gw/bin
for tool in aws gh git hcloud ssh; do
  ln -s /usr/local/bin/gw "/usr/local/lib/gw/bin/$tool"
done
export PATH="/usr/local/lib/gw/bin:$PATH"
```

Install only the links you want; `gw <tool> ...` works without any links.

- `gw` never creates these links itself.
- When it starts the real tool, `gw` skips every `PATH` entry that resolves to
  its own executable, so the wrapper directory cannot recurse into itself.
  `GW_WRAP_DEPTH` caps nesting at 16 in case several `gw` installs overlap.
- `git` is the exception: `gw git` runs the trusted git from `GW_GIT` or the
  fixed system paths above, never from `PATH`.
- To use a native tool with your own credentials, call its full path (for
  example `/usr/bin/git`) or drop the wrapper directory from `PATH`. A native
  `git` started from inside `gw git` still inherits the transient
  `GIT_CONFIG_*` and `GIT_SSH_COMMAND` settings unless you clear them.

`gw` is also invoked as an SSH signing program by Git (`gpg.ssh.program`, see
[Git](#5-git)); that is set per invocation and needs no symlink.

## 4. Enroll a workspace

```sh
GW_CLIENT_TOKEN_FILE=/run/secrets/gw_token gw init [--name my-app]
gw caps     # identity, permission catalog, live grants
gw status   # grants and requests
```

- `--name` sets the workspace name prefix (1–40 lowercase letters, digits,
  hyphens); the gateway appends an eight-digit suffix. Default: the current
  directory's name with `GW_DIR`, or the directory holding `.gw`.
- `gw init` generates an ML-DSA-65 key locally, enrolls, and stores the key and
  a short-lived client certificate in the state directory. Later commands use
  mutual TLS and renew the certificate automatically until
  `enrollment_expires_at` (shown by `gw caps` and `gw status`).
- **State location.** With `GW_DIR` set, exactly that path (created `0700`).
  Otherwise `gw` searches upward from the working directory for `.gw`
  (stopping at `GW_CEILING_DIRECTORIES`), and `gw init` creates `.gw` in the
  current directory.
- **Do not commit `.gw`.** `gw` does not write `.gitignore` files or check Git
  tracking. Prefer `GW_DIR` outside the workspace; otherwise add `.gw/` to
  your ignore file. Sandboxed or shared setups should always use `GW_DIR`
  (see [deploy.md](deploy.md#sandboxed-agents)).
- Re-run `gw init` when the enrollment expires, is disabled, or the origin or
  client CA changes.

## 5. Git

Use `gw git` (or the `git` symlink) for GitHub remotes:

```sh
gw request github:read=OWNER/REPO github:write=OWNER/REPO sign:commit --wait
gw git clone https://github.com/OWNER/REPO.git
gw git -C REPO checkout -b agent/<your-name>/change
gw git -C REPO commit -S -m "fix: handle empty response"
gw git -C REPO push -u origin HEAD
```

**What `gw git` changes.** Nothing on disk. For each invocation it adds
transient environment settings (`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/
`GIT_CONFIG_VALUE_n` and `GIT_SSH_COMMAND`): a `url.ssh://git@gw.invalid/.insteadOf`
rewrite for GitHub URLs, gateway SSH transport, and `gpg.ssh.program` pointing
to `gw`. It never sets `gpg.format`, `user.signingKey`, `user.name`,
`user.email` or `*.gpgSign`. Local commands that neither sign nor contact a
remote never contact the gateway. Plain `git` never uses gateway credentials.

**Pushing.** A repo-wide `github:write=OWNER/REPO` grant covers only branches
under your `branch_prefix` (`agent/<name>/`). Other branches need
`github:write=OWNER/REPO@BRANCH`.

**Signing with the gateway key (opt-in, once):**

```sh
git config --global gpg.format ssh
git config --global user.signingKey gw:gateway
git config --global commit.gpgSign true     # optional: sign every commit
```

This needs a `sign:commit` grant, and the commit author and committer must
match the gateway's `commit_identity` (shown by `gw caps`). With
`user.signingKey gw:gateway`, plain `git` fails to sign rather than signing
locally. Tag signing and signed pushes are not supported.

**Registering the key on GitHub.** `gw caps` prints `signing_public_key` and a
ready-made `git_signing_config` line. Add `signing_public_key` to GitHub as an
SSH *signing* key, or to `gpg.ssh.allowedSignersFile` as
`<email> <signing_public_key>`.

**Signing with your own key.** Leave `user.signingKey` pointing at your own key
(or use `gpg.format=openpgp`/`x509`). `gw git` passes these through unchanged
and makes no gateway calls for signing.

Details: `gw docs git`, `gw docs ssh`.

## 6. Requesting access

| Command | Purpose |
| --- | --- |
| `gw caps [--json]` | Permission catalog, `approval_free` rules, live grants. |
| `gw request <perm>[=<target>]... [--wait]` | Request access. Options: `--lifetime`, `--refresh`, `--reason`, `--source-ip`, `--max-redemptions`, `--json <file\|->`. |
| `gw status [<request_id>] [--wait]` | List grants and requests, or check/wait on one request. |
| `gw release <perm>[=<target>]... \| --grant <id>... \| --all` | Release grants or cancel pending requests. |

Exit codes: `0` approved/done, `10` pending approval, `11` declined, `12`
expired, `4` no matching provider grant. Details: `gw docs requests`.

## 7. Other tools

| Command | What it does | Docs |
| --- | --- | --- |
| `gw gh ...` | GitHub CLI operations (PRs, issues, runs) via the gateway, or native `gh`. | `gw docs github` |
| `gw aws ...` | Native AWS CLI with an isolated home and gateway credentials. | `gw docs aws` |
| `gw hcloud ...` | Native `hcloud` with gateway credentials; needs `GW_CA_FILE`. | `gw docs hcloud` |
| `gw ssh <box>+<account>@<host> <cmd>` | Remote exec on configured boxes through the gateway SSH listener; other destinations run native `ssh`. | `gw docs ssh` |
| `gw run PROG [ARGS...]` | Run a program with AWS/Hetzner access, forwarding bearers, raw or tokenized secrets. | `gw docs run`, `bearers`, `raw`, `tokenize` |

## 8. Troubleshooting

| Message | Fix |
| --- | --- |
| `GW_ORIGIN is not set` / `GW_SERVER_CERT is not set` | Export both (section 2). `GW_SERVER_CERT` must be a clean absolute path. |
| `set GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE to enroll` | `gw init` needs exactly one of them. |
| `bootstrap token must be 47 characters with prefix "gwc_" ...` | Wrong or truncated token; get a fresh one from the operator. |
| `GW_DIR is set but empty; ...` | Unset `GW_DIR` or give it an absolute path. |
| `workspace not found; run "gw init" to enroll` | No `.gw` above the working directory and no `GW_DIR`. Run `gw init`, or set `GW_DIR` to the existing state directory. |
| `enrollment has expired; run "gw init"` / `enrollment is disabled; ...` / `client certificate issuer changed; ...` | Re-enroll with `gw init` (needs the bootstrap token again). |
| `the gateway is locked; an operator must unlock it before agents can use it` | Ask the operator to unlock the gateway. Offline `gw git` commands still work. |
| `gw <version> is too old. Upgrade gw to <min> or later.` | Install a newer `gw` (gateway returned HTTP 426). |
| `missing sign:commit grant` | `gw request sign:commit --wait`, or commit with `--no-gpg-sign`. |
| `gw <tool>: <tool> not found in PATH` | Install the native tool; the wrapper directory alone is not enough. |
| `wrapper nesting limit exceeded (max 16); check PATH for duplicate gw binaries` | Remove duplicate `gw` installs or wrapper directories from `PATH`. |
| `no SSH known_hosts file configured; set GW_KNOWN_HOSTS_FILE` | Set `GW_KNOWN_HOSTS_FILE` to the gateway's pinned `known_hosts`. |
| `SSH destination host does not match gateway SSH host; ...` | Use the gateway SSH hostname in the destination and in `GW_SSH_HOST`. |
| `invalid gateway service CA: set GW_CA_FILE ...` | Set `GW_CA_FILE` to the service CA PEM or `system`. |
