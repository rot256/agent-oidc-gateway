# Setting up `gw` on an agent host

This guide covers the agent side: installing `gw`, the environment it reads,
the wrapper symlinks, and enrolling a workspace. To deploy Bastion itself,
see [deploy.md](deploy.md). For the architecture, see [design.md](design.md).
Bastion serves per-topic reference docs through `gw docs <topic>`
(`gw docs` shows the overview and topic list); they are fetched from the
Bastion, so they work once the workspace is enrolled.

## 1. What you need

Ask the Bastion operator for the following.

| Item | Used as | Notes |
| --- | --- | --- |
| Agent HTTPS origin | `GW_ORIGIN` | `https://host[:port]` of the agent listener (example port `8443`), not the owner UI. |
| Pinned server leaf certificate (PEM) | `GW_SERVER_CERT` | `gw` pins this certificate's public key; it does not use the system trust store for Bastion. |
| Bootstrap token | `GW_CLIENT_TOKEN_FILE` or `GW_CLIENT_TOKEN` | 47 characters, `gwc_` prefix. One per client; used only to enroll (by `gw init`, or by the first command that needs Bastion). See [deploy.md §2](deploy.md#2-generate-keys-and-client-tokens). |
| Bastion SSH host-key pin (`known_hosts`) | `GW_KNOWN_HOSTS_FILE` or Bastion-advertised path | OpenSSH `known_hosts` file pinning the Bastion SSH host key directly (no `@cert-authority`). Required on the agent host for Bastion SSH connections: `gw git` to GitHub remotes through Bastion, Bastion commit signing, and `gw ssh` to configured boxes (not needed for foreign Git remotes, local/file remotes, or native `ssh`). `gw` reads `GW_KNOWN_HOSTS_FILE`, falling back to `known_hosts_path` advertised in `gw caps --full`. Without a readable file matching Bastion host and port, those Bastion SSH operations fail before connecting. |
| Bastion service CA (optional) | `GW_CA_FILE` | Only for bearer tools (`gw hcloud`, bearers in `gw run`). |

And the `gw` binary with its agent skill. `gw` builds and runs on Linux only
(`amd64`, `arm64`):

```sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gw ./cmd/gw
install -m 0755 gw /usr/local/bin/gw
gw --version
gw skill install "$HOME/.claude/skills/gw-github-ssh-cloud-access"
```

`gw skill install <dir>` writes the skill (`SKILL.md` and `references/`) that
tells agents how to use `gw` as the directory `<dir>`, wherever your agents read
skills, replacing an earlier copy completely; `gw skill` prints `SKILL.md`.
From v0.4.0 each release ships `gw_<tag>_linux_<arch>.tar.gz` with the `gw`
binary and the skill; [deploy.md](deploy.md#install-the-gw-cli-and-wrapper-symlinks)
has the command that checks its signature and installs or updates both.

## 2. Environment variables

`gw` reads its configuration from the environment on every invocation; there
are no equivalent flags. Only the canonical Bastion origin is persisted in the
workspace enrollment record when `gw` enrolls (and checked against `GW_ORIGIN`
on later commands).

### Connection and enrollment

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `GW_ORIGIN` | yes | — | Bastion agent origin, `https://host[:port]`. |
| `GW_SERVER_CERT` | yes | — | Clean absolute path to the pinned server leaf certificate PEM. |
| `GW_CLIENT_TOKEN` | to enroll | — | Bootstrap token inline. Set exactly one of this or `GW_CLIENT_TOKEN_FILE`. With either set, `gw` enrolls on its own when a command needs Bastion. |
| `GW_CLIENT_TOKEN_FILE` | to enroll | — | Path to a regular file holding the bootstrap token (one trailing newline is stripped). |
| `GW_DIR` | no | upward `.gw` search | Clean absolute path of the state directory, used exactly (no search, no fallback to `.gw`). Set-but-empty is an error. |
| `GW_CEILING_DIRECTORIES` | no | — | Colon-separated clean absolute paths that stop the upward `.gw` search. As with `GIT_CEILING_DIRECTORIES`, an entry cannot contain `:`; use `GW_DIR` for a workspace below such a path. |

`gw` strips `GW_CLIENT_TOKEN`, `GW_CLIENT_TOKEN_FILE` and `GATEWAY_MCP_TOKEN`
from every child process it starts.

### Networking and TLS

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `HTTPS_PROXY` / `https_proxy` | no | — | HTTP/HTTPS CONNECT proxy for Bastion connections. |
| `NO_PROXY` / `no_proxy` | no | — | Proxy exclusions. |
| `GW_PROXY_CA_FILE` | no | — | CA bundle for an outer HTTPS proxy. Not for Bastion itself (that is `GW_SERVER_CERT`). |
| `GW_CA_FILE` | for bearer tools | — | Bastion service CA PEM (clean absolute path), or `system` if the tools already trust Bastion. Needed by `gw hcloud` and bearer use in `gw run`. |

### Tool-specific

| Variable | Default | Purpose |
| --- | --- | --- |
| `GW_SSH_HOST` | host of `GW_ORIGIN` | Bastion SSH hostname, when it differs from the origin host. |
| `GW_KNOWN_HOSTS_FILE` | `known_hosts_path` advertised by Bastion | Absolute path to the pinned Bastion `known_hosts` file (needed for Bastion SSH connections: `gw git` to GitHub through Bastion, Bastion signing, and `gw ssh` to configured boxes; not needed for foreign or file Git remotes). |
| `GW_AWS_TARGET` | — | Select an AWS template or `template@arn` when several grants match. |
| `GW_AWS_SOURCE_IP` | — | Source IP of the AWS grant to use; for standing AWS access, the public IP to report instead of looking it up. |
| `GW_HCLOUD_PROJECT` | — | Select a Hetzner project when several are available. |
| `GW_ALLOW_MISSING` | unset | `1`: `gw run` omits variables whose raw grants or stored secrets are unavailable. |
| `GW_WRAP_DEPTH` | internal, managed by `gw` | Internal wrapper nesting counter (max 16). Do not set it yourself; omitted from `gw --help`. |

`gw --help` prints the same list (excluding internal `GW_WRAP_DEPTH`).

Typical shell profile for an agent:

```sh
export GW_ORIGIN=https://bastion.internal:8443
export GW_SERVER_CERT=/etc/bastion/tls/bastion.crt
export GW_DIR=/var/lib/agents/$USER/gw      # private, outside the workspace
export PATH=/usr/local/lib/gw/bin:$PATH     # wrapper symlinks, see below
# export GW_KNOWN_HOSTS_FILE=/etc/bastion/known_hosts  # if not at Bastion-advertised path
# export GW_CA_FILE=/etc/bastion/ca.crt     # only for hcloud / cf / bearer tools
```

## 3. Wrapper symlinks

When `gw` is invoked through a symlink whose basename is `aws`, `cf`, `gh`,
`git`, `hcloud` or `ssh`, it runs `gw <tool> <args...>`, with one exception for `gh`
help: invoking the `gh` symlink with no arguments, `-h`/`--help`, or `help`
(including group/subcommand help) forwards to native `gh` and exits `127` when
native `gh` is absent, whereas `gw gh --help` (and bare `gw gh` / `gw gh help`
for Bastion-supported commands) prints `gw`'s built-in help without needing
native `gh`. No other names are recognised. Put the links in a dedicated
directory that comes before the native tools in `PATH`, and use plain `ln -s`
(no `-f`) so native binaries are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/gw/bin
for tool in aws cf gh git hcloud ssh; do
  ln -s /usr/local/bin/gw "/usr/local/lib/gw/bin/$tool"
done
export PATH="/usr/local/lib/gw/bin:$PATH"
```

Install only the links you want; `gw <tool> ...` works without any links.
Leave out the `cf` link on machines where `cf` is Cloud Foundry's CLI: the
link comes first in `PATH`, so it would hide Cloud Foundry's `cf`.

- `gw` never creates these links itself.
- All wrappers, including `git`, find the native tool on `PATH` after skipping
  every `PATH` entry that resolves to `gw` itself, so the wrapper directory
  cannot recurse into itself. `GW_WRAP_DEPTH` caps nesting at 16 in case several
  `gw` installs overlap.
- To use a native tool with your own credentials, call its full path (for
  example `/usr/bin/git`) or drop the wrapper directory from `PATH`. A native
  `git` started from inside `gw git` still inherits the transient
  `GIT_CONFIG_*` and `GIT_SSH_COMMAND` settings unless you clear them.

`gw` is also invoked as an SSH signing program by Git (`gpg.ssh.program`, see
[Git](#5-git)); that is set per invocation and needs no symlink.

## 4. Enroll a workspace

```sh
export GW_CLIENT_TOKEN_FILE=/run/secrets/gw_token
gw init     # optional: the first command that needs Bastion enrolls too
gw caps     # capabilities, live grants and standing access (use --full for full catalog)
gw status   # grants and requests
```

- **Names.** Bastion names every agent; no one picks a name. It hands out
  an adjective-noun pair from word lists built into Bastion (for example
  `brisk-otter`), with a numeric suffix (`brisk-otter-2`) only when it cannot
  find an unused pair, and never hands out a name twice. The name identifies
  the agent in the audit log and on the approval and Agents pages, and gives
  it the branch namespace `agent/<name>/`.
- **Automatic enrollment.** With a bootstrap token set, any `gw` command that
  needs Bastion and finds no enrollment enrolls first, prints
  `gw: enrolled with Bastion as <name>` once on stderr, and continues.
  Without a token it fails with the usual "not enrolled" error.
- `gw init` generates an ML-DSA-65 key locally, enrolls, and stores the key,
  recorded origin, and a short-lived client certificate in the state directory.
  Later commands use mutual TLS and renew the certificate on demand until
  `enrollment_expires_at` (shown by `gw caps --full` and `gw status`). Renewal only
  runs when `gw` contacts Bastion, so an idle workspace whose certificate
  passes `not_after` without being renewed cannot authenticate; its next
  command enrolls a new identity (with a bootstrap token set) even before
  `enrollment_expires_at`.
- **State location.** With `GW_DIR` set, `gw` uses that exact path and creates
  it `0700` when it enrolls; the parent directory of `GW_DIR` must already exist,
  pass ownership and permission checks, and be writable by the agent. With
  `GW_DIR` unset, `gw` searches upward from the working directory for `.gw`
  (stopping at `GW_CEILING_DIRECTORIES`) and uses the nearest `.gw` it finds.
  A new enrollment always goes to `.gw` in the current directory, never into
  an ancestor `.gw` that holds none.
- **Do not commit `.gw`.** `gw` does not write `.gitignore` files or check Git
  tracking. Prefer `GW_DIR` outside the workspace; otherwise add `.gw/` to
  your ignore file. Sandboxed or shared setups should always use `GW_DIR`
  (see [deploy.md](deploy.md#sandboxed-agents)).
- **Never replaced while valid.** `gw init` on an identity Bastion accepts
  reports it (`status: unchanged`) and changes nothing. An identity Bastion
  rejects (expired, client CA rotated, client cut off or removed) is replaced
  by `gw init`, or by the next command when its certificate expired or its
  renewal is refused. An enrollment for a different origin, or a rejected one
  found in a parent directory, is replaced only by `gw init --replace`.

## 5. Git

**Bastion signing and commit identity (opt-in, once).** To sign commits or
annotated tags with Bastion key, configure SSH signing and set `user.name`
and `user.email` to match the `commit_identity` printed by `gw caps --full`:

```sh
git config --global gpg.format ssh
git config --global user.signingKey gw:gateway
git config --global user.name "Bastion Bot"      # match commit_identity in gw caps --full
git config --global user.email "bot@example.com" # match commit_identity in gw caps --full
git config --global commit.gpgSign true          # optional: sign every commit
git config --global tag.gpgSign true             # optional: sign every annotated tag
```

Commit signing needs a `sign:commit` grant, tag signing needs a separate
`sign:tag` grant (neither implies the other), and both need Bastion SSH
host-key pin file (`known_hosts`). With `user.signingKey gw:gateway`, native
`git` outside `gw`'s environment fails to sign rather than signing locally.
Signed pushes are not supported.

**Walkthrough.** Use `gw git` (or the `git` symlink) for GitHub remotes.
Replace `OWNER/REPO` with your repository; `branch_prefix` from `gw caps --full`
already ends with `/`. If `gw add` prints an approval URL, send
`Please approve <approval_url>` with the full URL inside the angle brackets,
then run `gw wait`.

```sh
PREFIX=$(gw caps --full | awk '/^branch_prefix: / { print $2; exit }')
gw add github:contents:read=OWNER/REPO "github:contents:write=OWNER/REPO@${PREFIX}*" sign:commit
gw wait
gw git clone https://github.com/OWNER/REPO.git
gw git -C REPO checkout -b "${PREFIX}change"
gw git -C REPO commit --allow-empty -S -m "fix: handle empty response"
gw git -C REPO push -u origin HEAD
```

(In real work, stage files with `gw git -C REPO add ...` instead of passing
`--allow-empty`.)

**What `gw git` changes.** No git configuration on disk (when an invocation
contacts Bastion, `gw` may still renew the workspace certificate and update
its enrollment record in the state directory). For each invocation it adds
transient environment settings (`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/
`GIT_CONFIG_VALUE_n` and `GIT_SSH_COMMAND`): a `url.ssh://git@gw.invalid/.insteadOf`
rewrite for GitHub URLs, Bastion SSH transport, and `gpg.ssh.program` pointing
to `gw`. It never sets `gpg.format`, `user.signingKey`, `user.name`,
`user.email` or `*.gpgSign`. When `GW_ORIGIN` and a bootstrap token are set and the workspace has no usable
enrollment, `gw git` enrolls once before starting `git` (warning and continuing
on failure); once enrolled, local commands that neither sign nor contact a
remote never contact Bastion. Native `git` run outside `gw`'s environment
never uses Bastion credentials for GitHub or signing (with the wrapper symlink
on `PATH`, bare `git` invokes `gw git`, and a native `git` started inside a
wrapped `gw git` inherits its routing environment). With the `ssh` symlink on
`PATH`, any `git` that talks SSH to Bastion host, `/usr/bin/git` included,
goes through `gw ssh`.

**Pushing.** A push needs a `github:contents:write` grant covering each ref:
`github:contents:write=OWNER/REPO@agent/<name>/*` covers branches under your
`branch_prefix`, `@BRANCH` or `@PATTERN*` covers other branches, a bare
`OWNER/REPO` covers every branch, and `@tag:PATTERN` covers tags. Deleting a
ref needs the `delete` option and moving an existing tag needs `update`.

**Registering the key on GitHub.** `gw caps --full` prints `signing_public_key` and a
ready-made `git_signing_config` line. Add `signing_public_key` to GitHub as an
SSH *signing* key, or to `gpg.ssh.allowedSignersFile` as
`<email> <signing_public_key>`.

**Signing with your own key.** Leave `user.signingKey` pointing at your own key
(or use `gpg.format=openpgp`/`x509`). `gw git` passes these through unchanged
and makes no Bastion calls for signing.

Details: `gw docs git`, `gw docs ssh`.

## 6. Requesting access

| Command | Purpose |
| --- | --- |
| `gw caps [--full] [--json]` | Capabilities, live grants and standing access (`--full` adds the permission catalog, `standing` and `instant` rules, and each pair of every capability and grant). |
| `gw add <perm>[=<target>]...` | Add permissions. Pairs with standing access are reported as `standing` and need no grant; pairs matching an `instant` rule (or a standing pair given `--lifetime`/`--refresh`) are granted at once; others are added to the pending request (created if none is pending). Options: `--lifetime`, `--refresh`, `--source-ip`, `--max-redemptions`. |
| `gw add --json <file\|->` | Submit a raw JSON request from a file or stdin. Separate form: rejects positional pairs and term flags (`--lifetime`, `--refresh`, `--source-ip`, `--max-redemptions`). |
| `gw wait` | Wait for the most recent request to be decided. |
| `gw status [--full] \| <request_id>` | List live grants and requests (`--full` expands capability groups into their pairs), or inspect one request. |
| `gw clear` | Cancel the pending request without touching active grants. |
| `gw rm <perm>[=<target>]... \| --grant <id> [--grant <id> ...] \| --all` | Release active grants (repeat `--grant` for each grant ID). |

Exit codes: `0` approved/done, `10` pending approval, `11` declined, `12`
expired, `4` no matching provider grant. Details: `gw docs requests`.

## 7. Other tools

| Command | What it does | Docs |
| --- | --- | --- |
| `gw gh ...` | GitHub CLI operations (PRs, issues, runs) via Bastion, or native `gh`. | `gw docs github` |
| `gw aws ...` | Native AWS CLI with an isolated home and Bastion credentials. | `gw docs aws` |
| `gw hcloud ...` | Native `hcloud` with Bastion credentials; needs `GW_CA_FILE`. | `gw docs hcloud` |
| `gw cf ...` | Native Cloudflare `cf` with its API requests sent through Bastion; needs `GW_CA_FILE`. | `gw docs cloudflare` |
| `gw ssh <box>+<account>@<host> <cmd>` | Remote exec on configured boxes through Bastion SSH listener; other destinations run native `ssh`. | `gw docs ssh` |
| `gw run PROG [ARGS...]` | Run a program with AWS/Hetzner access, forwarding bearers, raw or stored secrets. | `gw docs run`, `bearers`, `raw`, `tokenize` |

## 8. Troubleshooting

| Message | Fix |
| --- | --- |
| `GW_ORIGIN is not set` / `GW_SERVER_CERT is not set` | Export both (section 2). `GW_SERVER_CERT` must be a clean absolute path. |
| `no bootstrap token; set GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE to enroll` | Enrolling needs exactly one of them. |
| `bootstrap token must be 47 characters with prefix "gwc_" ...` | Wrong or truncated token; get a fresh one from the operator. |
| `GW_DIR is set but empty; ...` | Unset `GW_DIR` or give it an absolute path. |
| `workspace not found; run "gw init" to enroll` | No bootstrap token is set and the explicitly set `GW_DIR` does not exist yet, or (when `GW_DIR` is unset) no `.gw` exists above the working directory. Set the bootstrap token (then any command enrolls), or point `GW_DIR` at the existing state directory. |
| `client certificate expired; ...` / `enrollment has expired; run "gw init" ...` / `enrollment is disabled; ...` / `client certificate issuer changed; ...` | Run `gw init` (needs the bootstrap token) to replace the identity; the new identity has a new name and no grants. |
| `... holds the enrollment <name> for <origin>, not for <GW_ORIGIN> ...` / `Bastion no longer accepts <name> (...), and its enrollment is in the parent directory ...` | `gw` does not replace these on its own. Run `gw init --replace` to replace that enrollment, or set `GW_DIR` to a different directory to keep it. |
| `the Bastion server is locked; an operator must unlock it before agents can use it` | Ask the operator to unlock Bastion. Offline `gw git` commands still work. |
| `gw <version> is too old. Upgrade gw to <min> or later.` | Install a newer `gw` (Bastion returned HTTP 426). |
| `missing sign:commit grant` | `gw add sign:commit` then `gw wait`, or commit with `--no-gpg-sign`. |
| `missing sign:tag grant` | `gw add sign:tag` then `gw wait`, or tag with `git tag --no-sign` (or `tag.gpgSign=false`). |
| `gw <tool>: <tool> not found in PATH` | Install the native tool; the wrapper directory alone is not enough. |
| `wrapper nesting limit exceeded (max 16); check PATH for duplicate gw binaries` | Remove duplicate `gw` installs or wrapper directories from `PATH`. |
| `no SSH known_hosts file configured; set GW_KNOWN_HOSTS_FILE` | Set `GW_KNOWN_HOSTS_FILE` to Bastion's pinned `known_hosts` file (needed for Bastion SSH connections: `gw git` to GitHub through Bastion, Bastion signing, and `gw ssh` to configured boxes; not needed for foreign or file Git remotes). |
| `SSH destination host does not match Bastion SSH host; ...` | Use the Bastion SSH hostname in the destination and in `GW_SSH_HOST`. |
| `invalid Bastion service CA: set GW_CA_FILE ...` | Set `GW_CA_FILE` to the service CA PEM or `system`. |
