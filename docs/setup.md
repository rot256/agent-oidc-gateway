# Setting up `bx` on an agent host

This guide covers the agent side: installing `bx`, the environment it reads,
the wrapper symlinks, and enrolling a workspace. To deploy Bxtion itself,
see [deploy.md](deploy.md). For the architecture, see [design.md](design.md).
Bxtion serves per-topic reference docs through `bx docs <topic>`
(`bx docs` shows the overview and topic list); they are fetched from the
Bxtion, so they work once the workspace is enrolled.

## 1. What you need

Ask the Bxtion operator for the following.

| Item | Used as | Notes |
| --- | --- | --- |
| Agent HTTPS origin | `BX_ORIGIN` | `https://host[:port]` of the agent listener (example port `8443`), not the owner UI. |
| Pinned server leaf certificate (PEM) | `BX_SERVER_CERT` | `bx` pins this certificate's public key; it does not use the system trust store for Bxtion. |
| Bootstrap token | `BX_CLIENT_TOKEN_FILE` or `BX_CLIENT_TOKEN` | 47 characters, `gwc_` prefix. One per client; used only to enroll (by `bx init`, or by the first command that needs Bxtion). See [deploy.md §2](deploy.md#2-generate-keys-and-client-tokens). |
| Bxtion SSH host-key pin (`known_hosts`) | `BX_KNOWN_HOSTS_FILE` or Bxtion-advertised path | OpenSSH `known_hosts` file pinning the Bxtion SSH host key directly (no `@cert-authority`). Required on the agent host for Bxtion SSH connections: `bx git` to GitHub remotes through Bxtion, Bxtion commit signing, and `bx ssh` to configured boxes (not needed for foreign Git remotes, local/file remotes, or native `ssh`). `bx` reads `BX_KNOWN_HOSTS_FILE`, falling back to `known_hosts_path` advertised in `bx caps --full`. Without a readable file matching Bxtion host and port, those Bxtion SSH operations fail before connecting. |
| Bxtion service CA (optional) | `BX_CA_FILE` | Only for bearer tools (`bx hcloud`, bearers in `bx run`). |

And the `bx` binary with its agent skill. `bx` builds and runs on Linux
(`amd64`, `arm64`) and macOS (`amd64`, `arm64`):

```sh
# Linux (set GOOS=darwin on macOS):
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bx ./cmd/bx
install -m 0755 bx /usr/local/bin/bx
# Omit if you do not need the deprecated gw alias; use ln -sfn only when
# replacing a confirmed older Bxtion gw binary:
ln -s bx /usr/local/bin/gw
bx --version
gw --version
bx skill install "$HOME/.claude/skills/bx-github-ssh-cloud-access"
```

`bx skill install <dir>` writes the default permission-by-permission skill
(`SKILL.md` and `references/`) that tells agents how to use `bx` as the
directory `<dir>`, wherever your agents read skills, replacing an earlier copy
completely; pass `--intent-first` (`bx skill install --intent-first <dir>`) to
install the alternative intent-first skill instead (switching replaces the
other copy so an agent never has both). `bx skill` (or `bx skill --intent-first`)
prints `SKILL.md`.
From v0.4.0 each release ships `bx_<tag>_linux_<arch>.tar.gz` and
`bx_<tag>_darwin_<arch>.tar.gz` with the `bx` binary, the `gw -> bx`
compatibility symlink, and the skill;
[deploy.md](deploy.md#install-the-bx-cli-and-wrapper-symlinks) has the commands
that check its signature and install or update all of them on Linux and macOS.

### macOS notes

- **Release tarballs:** download `bx_<tag>_darwin_arm64.tar.gz` (Apple Silicon)
  or `bx_<tag>_darwin_amd64.tar.gz` (Intel). macOS ships `shasum -a 256` rather
  than GNU `sha256sum`; see
  [deploy.md](deploy.md#install-the-bx-cli-and-wrapper-symlinks) for the exact
  verification and install snippet.
- **Runtime differences from Linux:**
  - **No kernel parent-death signal:** macOS has no `PR_SET_PDEATHSIG`
    equivalent. When `bx aws` supervises `aws`, a group-wide `SIGKILL` (for
    example from a terminal or `kill -9 -<pgid>`) still kills both `bx` and
    `aws` because they share a process group, but a `SIGKILL` sent to `bx`'s
    PID alone leaves the child running until it exits on its own.
  - **Core dumps and signal replay:** macOS has no per-process `PR_SET_DUMPABLE`
    flag that resets across `exec`. Before replaying a terminating signal from a
    supervised child, `bx` zeroes `RLIMIT_CORE` and replaces itself via
    `execve` (`/bin/kill`) so its address space (holding client keys) is
    discarded and Go's runtime handlers are reset to `SIG_DFL` before the
    signal fires. macOS also disables core dumps by default unless `ulimit -c`
    is raised and `/cores` is writable.
  - **Offline isolation and exec limits:** for offline isolation on macOS,
    `bx aws` sets `HOME` to `/var/empty` (with null AWS config/credential paths)
    and `bx hcloud` sets both `HOME` and `XDG_CONFIG_HOME` to `/var/empty`
    (Linux uses `/proc/self/fd`). For `bx run` argument/environment sizing,
    macOS reads `sysctl kern.argmax` and reserves a conservative 4 KiB margin
    (Linux uses `RLIMIT_STACK/4` and 32-page strings).
  - **Native `bx run gh` proxy CA:** on macOS, `bx run gh` requires `gh >= 2.107.0`
    (built with Go 1.27 or later, where `x509sslcertoverrideplatform=1` is the
    default on darwin); older `gh` builds ignore `SSL_CERT_FILE`/`SSL_CERT_DIR`
    and reject the local proxy CA.
- **Verification status:** macOS builds (`darwin/arm64`, `darwin/amd64`),
  cross-compiled `go vet -tags=e2e ./...`, reproducible darwin release tarballs,
  and pure-Go unit tests for the darwin exec-limit, wait-status decoding, and
  signal-replay helpers are verified locally on Linux. The `macos-latest` CI job
  runs `go vet -tags=e2e ./...` and the untagged `-race` test suite on real
  macOS hardware; behaviors that depend on live macOS host configuration or
  external tools (such as SIP-protected `/var/empty` permissions with real `aws`
  or `hcloud` CLIs, APFS crash behavior, and executing the shipped Mach-O
  release binaries) are only proven when exercised directly on macOS.

## 2. Environment variables

`bx` reads its configuration from the environment on every invocation; there
are no equivalent flags. Only the canonical Bxtion origin is persisted in the
workspace enrollment record when `bx` enrolls (and checked against `BX_ORIGIN`
on later commands).

### Connection and enrollment

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `BX_ORIGIN` | yes | — | Bxtion agent origin, `https://host[:port]`. |
| `BX_SERVER_CERT` | yes | — | Clean absolute path to the pinned server leaf certificate PEM. |
| `BX_CLIENT_TOKEN` | to enroll | — | Bootstrap token inline. Set exactly one of this or `BX_CLIENT_TOKEN_FILE`. With either set, `bx` enrolls on its own when a command needs Bxtion. |
| `BX_CLIENT_TOKEN_FILE` | to enroll | — | Path to a regular file holding the bootstrap token (one trailing newline is stripped). |
| `BX_DIR` | no | upward `.bx` search | Clean absolute path of the state directory, used exactly (no search, no fallback to `.bx`). Set-but-empty is an error. |
| `BX_CEILING_DIRECTORIES` | no | — | Colon-separated clean absolute paths that stop the upward `.bx` search. As with `GIT_CEILING_DIRECTORIES`, an entry cannot contain `:`; use `BX_DIR` for a workspace below such a path. |

`bx` strips `BX_CLIENT_TOKEN`, `BX_CLIENT_TOKEN_FILE` and `GATEWAY_MCP_TOKEN`
from every child process it starts.

### Networking and TLS

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `HTTPS_PROXY` / `https_proxy` | no | — | HTTP/HTTPS CONNECT proxy for Bxtion connections. |
| `NO_PROXY` / `no_proxy` | no | — | Proxy exclusions. |
| `BX_PROXY_CA_FILE` | no | — | CA bundle for an outer HTTPS proxy. Not for Bxtion itself (that is `BX_SERVER_CERT`). |
| `BX_CA_FILE` | for bearer tools | — | Bxtion service CA PEM (clean absolute path), or `system` if the tools already trust Bxtion. Needed by `bx hcloud` and bearer use in `bx run`. |

### Tool-specific

| Variable | Default | Purpose |
| --- | --- | --- |
| `BX_SSH_HOST` | host of `BX_ORIGIN` | Bxtion SSH hostname, when it differs from the origin host. |
| `BX_KNOWN_HOSTS_FILE` | `known_hosts_path` advertised by Bxtion | Absolute path to the pinned Bxtion `known_hosts` file (needed for Bxtion SSH connections: `bx git` to GitHub through Bxtion, Bxtion signing, and `bx ssh` to configured boxes; not needed for foreign or file Git remotes). |
| `BX_AWS_TARGET` | — | Select an AWS template or `template@arn` when several grants match. |
| `BX_AWS_SOURCE_IP` | — | Source IP of the AWS grant to use; for standing AWS access, the public IP to report instead of looking it up. |
| `BX_HCLOUD_PROJECT` | — | Select a Hetzner project when several are available. |
| `BX_CLOUDFLARE_GRANT` | — | Select a Cloudflare grant for `bx cf` (`<scope>@<zone>` or `<scope>@account`). |
| `BX_ALLOW_MISSING` | unset | `1`: `bx run` omits variables whose raw grants or stored secrets are unavailable. |
| `BX_WRAP_DEPTH` | internal, managed by `bx` | Internal wrapper nesting counter (max 16). Do not set it yourself; omitted from `bx --help`. |

`bx --help` prints the same list (excluding internal `BX_WRAP_DEPTH`).

Typical shell profile for an agent:

```sh
export BX_ORIGIN=https://bxtion.internal:8443
export BX_SERVER_CERT=/etc/bxtion/tls/bxtion.crt
export BX_DIR=/var/lib/agents/$USER/bx      # private, outside the workspace
export PATH=/usr/local/lib/bx/bin:$PATH     # wrapper symlinks, see below
# export BX_KNOWN_HOSTS_FILE=/etc/bxtion/known_hosts  # if not at Bxtion-advertised path
# export BX_CA_FILE=/etc/bxtion/ca.crt     # only for hcloud / cf / bearer tools
```

## 3. Wrapper symlinks

When `bx` is invoked through a symlink whose basename is `aws`, `cf`, `gh`,
`git`, `hcloud` or `ssh`, it runs `bx <tool> <args...>`, with one exception for `gh`
help: invoking the `gh` symlink with no arguments, `-h`/`--help`, or `help`
(including group/subcommand help) forwards to native `gh` and exits `127` when
native `gh` is absent, whereas `bx gh --help` (and bare `bx gh` / `bx gh help`
for Bxtion-supported commands) prints `bx`'s built-in help without needing
native `gh`. No other names are recognised. Put the links in a dedicated
directory that comes before the native tools in `PATH`, and use plain `ln -s`
(no `-f`) so native binaries are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/bx/bin
for tool in aws cf gh git hcloud ssh; do
  ln -s /usr/local/bin/bx "/usr/local/lib/bx/bin/$tool"
done
export PATH="/usr/local/lib/bx/bin:$PATH"
```

Install only the links you want; `bx <tool> ...` works without any links.
Leave out the `cf` link on machines where `cf` is Cloud Foundry's CLI: the
link comes first in `PATH`, so it would hide Cloud Foundry's `cf`.

- `bx` never creates these links itself.
- All wrappers, including `git`, find the native tool on `PATH` after skipping
  every `PATH` entry that resolves to `bx` itself, so the wrapper directory
  cannot recurse into itself. `BX_WRAP_DEPTH` caps nesting at 16 in case several
  `bx` installs overlap.
- To use a native tool with your own credentials, call its full path (for
  example `/usr/bin/git`) or drop the wrapper directory from `PATH`. A native
  `git` started from inside `bx git` still inherits the transient
  `GIT_CONFIG_*` and `GIT_SSH_COMMAND` settings unless you clear them.

`bx` is also invoked as an SSH signing program by Git (`gpg.ssh.program`, see
[Git](#5-git)); that is set per invocation and needs no symlink.

## 4. Enroll a workspace

```sh
export BX_CLIENT_TOKEN_FILE=/run/secrets/bx_token
bx init     # optional: the first command that needs Bxtion enrolls too
bx caps     # capabilities, live grants and standing access (use --full for full catalog)
bx status   # grants and requests
```

- **Names.** Bxtion names every agent; no one picks a name. It hands out
  an adjective-noun pair from word lists built into Bxtion (for example
  `brisk-otter`), with a numeric suffix (`brisk-otter-2`) only when it cannot
  find an unused pair, and never hands out a name twice. The name identifies
  the agent in the audit log and on the approval and Agents pages, and gives
  it the branch namespace `agent/<name>/`.
- **Automatic enrollment.** With a bootstrap token set, any `bx` command that
  needs Bxtion and finds no enrollment enrolls first, prints
  `bx: enrolled with Bxtion as <name>` once on stderr, and continues.
  Without a token it fails with the usual "not enrolled" error.
- `bx init` generates an ML-DSA-65 key locally, enrolls, and stores the key,
  recorded origin, and a short-lived client certificate in the state directory.
  Later commands use mutual TLS and renew the certificate on demand until
  `enrollment_expires_at` (shown by `bx caps --full` and `bx status`). Renewal only
  runs when `bx` contacts Bxtion, so an idle workspace whose certificate
  passes `not_after` without being renewed cannot authenticate; its next
  command enrolls a new identity (with a bootstrap token set) even before
  `enrollment_expires_at`.
- **State location.** With `BX_DIR` set, `bx` uses that exact path and creates
  it `0700` when it enrolls; the parent directory of `BX_DIR` must already exist,
  pass ownership and permission checks, and be writable by the agent. With
  `BX_DIR` unset, `bx` searches upward from the working directory for `.bx`
  (stopping at `BX_CEILING_DIRECTORIES`) and uses the nearest `.bx` it finds.
  A new enrollment always goes to `.bx` in the current directory, never into
  an ancestor `.bx` that holds none. An existing `.gw` workspace is still found
  (with a deprecation warning); run `bx migrate-workspace` to rename it to `.bx`.
- **Do not commit `.bx`.** `bx` does not write `.gitignore` files or check Git
  tracking. Prefer `BX_DIR` outside the workspace; otherwise add `.bx/` to
  your ignore file. Sandboxed or shared setups should always use `BX_DIR`
  (see [deploy.md](deploy.md#sandboxed-agents)).
- **Never replaced while valid.** `bx init` on an identity Bxtion accepts
  reports it (`status: unchanged`) and changes nothing. An identity Bxtion
  rejects (expired, client CA rotated, client cut off or removed) is replaced
  by `bx init`, or by the next command when its certificate expired or its
  renewal is refused. An enrollment for a different origin, or a rejected one
  found in a parent directory, is replaced only by `bx init --replace`.

## 5. Git

**Bxtion signing and commit identity (opt-in, once).** To sign commits or
annotated tags with Bxtion key, configure SSH signing and set `user.name`
and `user.email` to match the `commit_identity` printed by `bx caps --full`:

```sh
git config --global gpg.format ssh
git config --global user.signingKey bx:bxtion
git config --global user.name "Bxtion Bot"      # match commit_identity in bx caps --full
git config --global user.email "bot@example.com" # match commit_identity in bx caps --full
git config --global commit.gpgSign true          # optional: sign every commit
git config --global tag.gpgSign true             # optional: sign every annotated tag
```

Commit signing needs a `sign:commit` grant, tag signing needs a separate
`sign:tag` grant (neither implies the other), and both need Bxtion SSH
host-key pin file (`known_hosts`). With `user.signingKey bx:bxtion`, native
`git` outside `bx`'s environment fails to sign rather than signing locally.
Signed pushes are not supported.

**Walkthrough.** Use `bx git` (or the `git` symlink) for GitHub remotes.
Replace `OWNER/REPO` with your repository; `branch_prefix` from `bx caps --full`
already ends with `/`. If `bx add` prints an approval URL, send
`Please approve <approval_url>` with the full URL inside the angle brackets,
then run `bx wait`.

```sh
PREFIX=$(bx caps --full | awk '/^branch_prefix: / { print $2; exit }')
bx add github:contents:read=OWNER/REPO "github:contents:write=OWNER/REPO@${PREFIX}*" sign:commit
bx wait
bx git clone https://github.com/OWNER/REPO.git
bx git -C REPO checkout -b "${PREFIX}change"
bx git -C REPO commit --allow-empty -S -m "fix: handle empty response"
bx git -C REPO push -u origin HEAD
```

(In real work, stage files with `bx git -C REPO add ...` instead of passing
`--allow-empty`.)

**What `bx git` changes.** No git configuration on disk (when an invocation
contacts Bxtion, `bx` may still renew the workspace certificate and update
its enrollment record in the state directory). For each invocation it adds
transient environment settings (`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/
`GIT_CONFIG_VALUE_n` and `GIT_SSH_COMMAND`): a `url.ssh://git@bx.invalid/.insteadOf`
rewrite for GitHub URLs, Bxtion SSH transport, and `gpg.ssh.program` pointing
to `bx`. It never sets `gpg.format`, `user.signingKey`, `user.name`,
`user.email` or `*.gpgSign`. When `BX_ORIGIN` and a bootstrap token are set and the workspace has no usable
enrollment, `bx git` enrolls once before starting `git` (warning and continuing
on failure); once enrolled, local commands that neither sign nor contact a
remote never contact Bxtion. Native `git` run outside `bx`'s environment
never uses Bxtion credentials for GitHub or signing (with the wrapper symlink
on `PATH`, bare `git` invokes `bx git`, and a native `git` started inside a
wrapped `bx git` inherits its routing environment). With the `ssh` symlink on
`PATH`, any `git` that talks SSH to Bxtion host, `/usr/bin/git` included,
goes through `bx ssh`.

**Pushing.** A push needs a `github:contents:write` grant covering each ref:
`github:contents:write=OWNER/REPO@agent/<name>/*` covers branches under your
`branch_prefix`, `@BRANCH` or `@PATTERN*` covers other branches, a bare
`OWNER/REPO` covers every branch, and `@tag:PATTERN` covers tags. Deleting a
ref needs the `delete` option and moving an existing tag needs `update`.

**Registering the key on GitHub.** `bx caps --full` prints `signing_public_key` and a
ready-made `git_signing_config` line. Add `signing_public_key` to GitHub as an
SSH *signing* key, or to `gpg.ssh.allowedSignersFile` as
`<email> <signing_public_key>`.

**Signing with your own key.** Leave `user.signingKey` pointing at your own key
(or use `gpg.format=openpgp`/`x509`). `bx git` passes these through unchanged
and makes no Bxtion calls for signing.

Details: `bx docs git`, `bx docs ssh`.

## 6. Requesting access

| Command | Purpose |
| --- | --- |
| `bx caps [--full] [--json]` | Capabilities, live grants and standing access (`--full` adds the permission catalog, `standing` and `instant` rules, and each pair of every capability and grant). |
| `bx add [--intent <text>\|--intent-file <file\|->] [<perm>[=<target>]...]` | Add permissions and/or a task intent. Pairs with standing access are reported as `standing` and need no grant; pairs matching an `instant` rule (or a standing pair given `--lifetime`/`--refresh`) are granted at once; pairs whose rule lists `auto` in `approvers:` are decided by the configured decider when an already-approved intent covers them (unless the same `bx add` also submits a new pending intent, in which case they go to the human together with the intent): approved pairs are granted at once, limited to the intent's remaining lifetime. Denied, low-confidence, rate-limited or failed decisions go to human approval when the rule also lists human approvers and `auto-fallback` is `escalate` (the default); otherwise the whole `bx add` is refused (`permission_denied`, or `limit_reached` when the decider is rate limited; exit 1, nothing changes). A pair whose rule is `approvers: auto` alone, with no approved intent covering it, is refused (`permission_denied`). All other pairs and any submitted intent are added to the single pending request (created if none is pending; exit 10) and approved or declined together. Options: `--intent`, `--intent-file`, `--lifetime`, `--refresh`, `--source-ip`, `--max-redemptions` (`--lifetime` and `--refresh` apply to every entry including any intent; use `--json` for per-entry terms). |
| `bx add --json <file\|->` | Submit a raw JSON request from a file or stdin (supports per-entry terms on pairs and any `intent` entry). Separate form: rejects positional pairs, intent flags, and term flags (`--intent`, `--intent-file`, `--lifetime`, `--refresh`, `--source-ip`, `--max-redemptions`). |
| `bx intent "<text>" \| list \| rm <id>` | Shorthand for an intent-only request (`bx add --intent`), reading the argument or UTF-8 stdin up to 16 KiB with optional `--lifetime <duration>` and `--refresh[=<bool>]` for rules whose `approvers:` include `auto`, or list/revoke intents. `bx add` still works without an intent. |
| `bx wait` | Wait for the most recent request to be decided. |
| `bx status [--full] \| <request_id>` | List live grants and requests (`--full` expands capability groups into their pairs), or inspect one request. |
| `bx clear` | Cancel the pending request without touching active grants. |
| `bx rm <perm>[=<target>]... \| --grant <id> [--grant <id> ...] \| --all` | Release active grants (repeat `--grant` for each grant ID). |

Exit codes: `0` approved/done (including pairs approved automatically under an intent), `1` refused, `10` pending approval, `11` declined, `12`
expired, `13` pending request gone, `4` no matching provider grant. Details: `bx docs requests`.

### Operator configuration for automatic deciders (`deciders:`)

To enable intents and automatic permission decisions, add top-level `deciders:` entries and opt specific `access:` entries in by adding `auto` to `approvers:`. Each `access:` key must name a credential group that exists under `credential-groups:` (built-in `gateway:*` permissions cannot use `auto`). Merge these entries into your existing `credential-groups:` and `access:` maps; do not add second copies of those keys.

```yaml
deciders:
  jev-main:
    kind: jev                   # or openai
    model: jev-latest           # pin e.g. jev-1.14.0 or jev-1 once chosen
    # accept-models: []         # optional extra answering models/families to accept
    api-key: "<secret>"         # cleartext or SOPS-encrypted
    # endpoint: https://...     # optional; defaults to the provider's HTTPS endpoint
    # timeout: 30s              # optional; default 30s, max 120s (effective cap ~22s on bx add: 25s budget minus 3s reserve)
    # max-calls-per-minute: 20  # optional per-intent rate limit; default 20, max 1000
    # approval-cache: intent    # optional; "intent" (default) or duration (e.g. 10m, max 365d)
    # denial-cache: intent      # optional; "intent" (default) or duration (e.g. 30s, max 365d)

credential-groups:
  auto-read:                  # the pairs automatic decisions may grant; must exist
    - "github:issues:write acme/*"
    - "github:actions:write acme/*"
  auto-stored-secrets:        # optional: allow intents to auto-grant stored secrets
    - "token:redeem"

access:
  auto-read:
    approvers: ["user:alice", "auto"]
    decider: jev-main           # required when 2+ deciders exist; optional when 1 exists
    auto-min-confidence: 0.85   # Jev only, in (0, 1]; default 0.8
    auto-fallback: escalate     # escalate (default) or refuse
  auto-stored-secrets:
    approvers: ["user:alice", "auto"]
    decider: jev-main
    auto-min-confidence: 0.85
```

- **Answering model matching (`model:` and `accept-models:`):** Bxtion accepts an answering `model` only when it matches `model:` (or an entry in `accept-models:`) by exact match, dated snapshot suffix (`-YYYY-MM-DD` or `-YYYYMMDD`, e.g., `gpt-5` matches `gpt-5-2025-08-07`), dotted version under a versioned family (`jev-1` matches `jev-1.14.0`, never `jev-10.0`), or a `-latest` family alias (`jev-latest` matches `jev-1.14.0` and `jev-2026-12-01`). Sibling models (such as `gpt-5-mini` when `gpt-5` is configured) are rejected with `model_mismatch`.
- `approvers: [user:alice, auto]` lets `alice` approve intents covering that group, and escalates denied/uncertain `bx add` requests to human approval unless `auto-fallback: refuse` is set.
- `approvers: auto` alone (no human principals) can be activated only by an intent approved by a `gateway:revoke` principal, and any request that is not auto-approved is refused immediately rather than escalated.
- **Intent lifetimes:** Intents use the same lifetime model as grants (fixed lifetime, or an idle lifetime extended on each use — automatic decisions, cache hits, or grants issued under the intent — up to a hard maximum; `never` is not allowed). Effective intent lifetime bounds come from the tightest `lifetimes:` among the `auto` access rules available to the client (smallest `max`, and shortest `idle` among equal maximums), falling back to Bxtion-wide `lifetimes:`. Agents can override with `--lifetime` / `--refresh` on `bx intent` or `bx add` (or per-entry in `bx add --json`) within those bounds. An intent is submitted as part of the agent's single pending access request (alone or alongside concrete pairs), shown at the top of the approval page and approved or declined together with any requested pairs. Each agent holds at most one active intent at a time: submitting a new intent while one is active creates a replacement request showing the current and proposed text side by side with line-level differences; approving ends the old intent (`intent_replaced`), starts the new intent with a fresh lifetime and empty decision cache, and lets already-issued grants finish within the old intent's hard maximum, while declining leaves the old intent unchanged.
- Auto-issued grants are clamped to the intent's current remaining lifetime (never `never`, never refreshing past the intent's current expiry or hard maximum). Config reloads can only narrow an already-approved intent's ceiling and never widen it. Deciders receive only the approved intent text, permission, canonical target (omitted for stored secrets), requesting `agent_id`, resource qualifiers (`hetzner_scope`, `cloudflare_resource`), and any credential `description`; Bxtion enforces the rule ceiling and all lifetime, refresh, redemption-budget, and AWS source-IP constraints itself.
- Stored secrets (`token:redeem` and `token:delete` on `bxref:stored/<id>`) can be auto-granted under an approved intent when an `auto` access rule covers them, both explicitly (`bx add`) and implicitly (`bx run` / `bx tokenize --delete`). For any credential or resource with a description (operator-configured `description:` on secrets, SSH boxes, AWS templates, Hetzner projects, Cloudflare scopes, and named capabilities, or a stored secret's `--description`), Bxtion sends the description in the decider request and includes it in the decision cache key (omitted when empty); operator-written descriptions are shown to the decider, so operators should describe what each resource is for. For stored secrets, the opaque `bxref:stored/<id>` reference is omitted from the decider input and kept internal. Every auto-shared stored secret emits `stored_secret_auto_shared` in the audit log (without the value or description).

## 7. Other tools

| Command | What it does | Docs |
| --- | --- | --- |
| `bx gh ...` | GitHub CLI operations (PRs, issues, runs) via Bxtion, or native `gh`. | `bx docs github` |
| `bx aws ...` | Native AWS CLI with an isolated home and Bxtion credentials. | `bx docs aws` |
| `bx hcloud ...` | Native `hcloud` with Bxtion credentials; needs `BX_CA_FILE`. | `bx docs hcloud` |
| `bx cf ...` | Native Cloudflare `cf` with its API requests sent through Bxtion; needs `BX_CA_FILE`. | `bx docs cloudflare` |
| `bx ssh <box>+<account>@<host> <cmd>` | Remote exec on configured boxes through Bxtion SSH listener; other destinations run native `ssh`. | `bx docs ssh` |
| `bx run PROG [ARGS...]` | Run a program with AWS/Hetzner access, forwarding bearers, raw or stored secrets. | `bx docs run`, `bearers`, `raw`, `tokenize` |

### AWS credential lifetime

Each AWS template can set `scope-seconds` under `aws.templates`. It defaults
to 300 seconds (5 minutes) and accepts values of at least 60 seconds. The
credential helper reports the earlier of the scoped deadline and STS expiry
so SDKs can refresh while the grant is live. A grant that ends sooner also
shortens the scoped deadline.

To allow a two-hour window, set `scope-seconds: 7200` and
`max-duration-seconds: 7200` on the template. The latter is the
`AssumeRole` duration limit and accepts 900–43,200 seconds, with a default of
900. The role's `MaxSessionDuration`, AWS's one-hour role-chaining limit,
and any scope-down limits in your IAM policies still apply.
[AWS AssumeRole duration limits](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)

## 8. Troubleshooting

| Message | Fix |
| --- | --- |
| `BX_ORIGIN is not set` / `BX_SERVER_CERT is not set` | Export both (section 2). `BX_SERVER_CERT` must be a clean absolute path. |
| `no bootstrap token; set BX_CLIENT_TOKEN or BX_CLIENT_TOKEN_FILE to enroll` | Enrolling needs exactly one of them. |
| `bootstrap token must be 47 characters with prefix "gwc_" ...` | Wrong or truncated token; get a fresh one from the operator. |
| `BX_DIR is set but empty; ...` | Unset `BX_DIR` or give it an absolute path. |
| `workspace not found; run "bx init" to enroll` | No bootstrap token is set and the explicitly set `BX_DIR` does not exist yet, or (when `BX_DIR` is unset) no `.bx` exists above the working directory. Set the bootstrap token (then any command enrolls), or point `BX_DIR` at the existing state directory. |
| `client certificate expired; ...` / `enrollment has expired; run "bx init" ...` / `enrollment is disabled; ...` / `client certificate issuer changed; ...` | Run `bx init` (needs the bootstrap token) to replace the identity; the new identity has a new name and no grants. |
| `... holds the enrollment <name> for <origin>, not for <BX_ORIGIN> ...` / `Bxtion no longer accepts <name> (...), and its enrollment is in the parent directory ...` | `bx` does not replace these on its own. Run `bx init --replace` to replace that enrollment, or set `BX_DIR` to a different directory to keep it. |
| `the Bxtion server is locked; an operator must unlock it before agents can use it` | Ask the operator to unlock Bxtion. Offline `bx git` commands still work. |
| `bx <version> is too old. Upgrade bx to <min> or later.` | Install a newer `bx` (Bxtion returned HTTP 426). |
| `missing sign:commit grant` | `bx add sign:commit` then `bx wait`, or commit with `--no-gpg-sign`. |
| `missing sign:tag grant` | `bx add sign:tag` then `bx wait`, or tag with `git tag --no-sign` (or `tag.gpgSign=false`). |
| `bx <tool>: <tool> not found in PATH` | Install the native tool; the wrapper directory alone is not enough. |
| `wrapper nesting limit exceeded (max 16); check PATH for duplicate bx binaries` | Remove duplicate `bx` installs or wrapper directories from `PATH`. |
| `no SSH known_hosts file configured; set BX_KNOWN_HOSTS_FILE` | Set `BX_KNOWN_HOSTS_FILE` to Bxtion's pinned `known_hosts` file (needed for Bxtion SSH connections: `bx git` to GitHub through Bxtion, Bxtion signing, and `bx ssh` to configured boxes; not needed for foreign or file Git remotes). |
| `SSH destination host does not match Bxtion SSH host; ...` | Use the Bxtion SSH hostname in the destination and in `BX_SSH_HOST`. |
| `invalid Bxtion service CA: set BX_CA_FILE ...` | Set `BX_CA_FILE` to the service CA PEM or `system`. |
