# Setting up `bx` on an agent host

This guide covers the agent side: installing `bx`, the environment it reads,
the wrapper symlinks, and enrolling a workspace. To deploy Baxter itself,
see [deploy.md](deploy.md). For the architecture, see [design.md](design.md).
Baxter serves per-topic reference docs through `bx docs <topic>`
(`bx docs` shows the overview and topic list); they are fetched from the
Baxter, so they work once the workspace is enrolled.

## 1. What you need

Ask the Baxter operator for the following.

| Item | Used as | Notes |
| --- | --- | --- |
| Agent origin | `BX_ORIGIN` | `https://host[:port]` of the agent QUIC listener. The host must be reachable over UDP (port `8443` in the example). |
| Pinned server leaf certificate (PEM) | `BX_SERVER_CERT` | `bx` pins this certificate's public key; it does not use the system trust store for Baxter. |
| Bootstrap token | `BX_CLIENT_TOKEN_FILE` or `BX_CLIENT_TOKEN` | 47 characters, `gwc_` prefix. One per client; used only to enroll (by `bx init`, or by the first command that needs Baxter). See [deploy.md §2](deploy.md#2-generate-keys-and-client-tokens). |

Install `bx` and its agent skill on Linux (`amd64` or `arm64`).
The native GitHub proxy requires procfs and memfd sealing.

```sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bx ./cmd/bx
install -m 0755 bx /usr/local/bin/bx
bx --version
bx skill install "$HOME/.claude/skills/bx-github-ssh-cloud-access"
```

`bx skill install <dir>` writes the default permission-by-permission skill
(`SKILL.md` and `references/`) that tells agents how to use `bx` as the
directory `<dir>`, wherever your agents read skills, replacing an earlier copy
completely; pass `--intent-first` (`bx skill install --intent-first <dir>`) to
install the alternative intent-first skill instead (switching replaces the
other copy so an agent never has both). `bx skill` (or `bx skill --intent-first`)
prints `SKILL.md`.
Linux releases ship `bx_<tag>_linux_<arch>.tar.gz` with the `bx` binary and both skill variants.
[deploy.md](deploy.md#install-the-bx-cli-and-wrapper-symlinks) shows how
to verify the download and install `bx` and the selected skill.

## 2. Environment variables

`bx` reads its configuration from the environment on every invocation; there
are no equivalent flags. Only the canonical Baxter origin is persisted in the
workspace enrollment record when `bx` enrolls (and checked against `BX_ORIGIN`
on later commands).

### Connection and enrollment

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `BX_ORIGIN` | yes | — | Baxter agent origin, `https://host[:port]`. |
| `BX_SERVER_CERT` | yes | — | Clean absolute path to the pinned server leaf certificate PEM. |
| `BX_CLIENT_TOKEN` | to enroll | — | Bootstrap token inline. Set exactly one of this or `BX_CLIENT_TOKEN_FILE`. With either set, `bx` enrolls on its own when a command needs Baxter. |
| `BX_CLIENT_TOKEN_FILE` | to enroll | — | Path to a regular file holding the bootstrap token (one trailing newline is stripped). |
| `BX_DIR` | no | upward `.bx` search | Clean absolute path of the state directory, used exactly (no search, no fallback to `.bx`). Set-but-empty is an error. |
| `BX_CEILING_DIRECTORIES` | no | — | Colon-separated clean absolute paths that stop the upward `.bx` search. As with `GIT_CEILING_DIRECTORIES`, an entry cannot contain `:`; use `BX_DIR` for a workspace below such a path. |

`bx` strips `BX_CLIENT_TOKEN`, `BX_CLIENT_TOKEN_FILE` and `GATEWAY_MCP_TOKEN`
from every child process it starts.

### Networking and TLS

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `HTTPS_PROXY` / `https_proxy` | no | — | HTTP or HTTPS CONNECT proxy for the AWS public IP lookup. Baxter connections use UDP directly. |
| `NO_PROXY` / `no_proxy` | no | — | Exclude destinations from that proxy. |
| `BX_PROXY_CA_FILE` | no | — | Additional trust roots for an HTTPS proxy used in the AWS public IP lookup. |
| `BX_CA_FILE` | no | — | Optional PEM bundle of extra roots for locally relayed tools. The loopback server's certificate is trusted automatically. |

### Tool-specific

| Variable | Default | Purpose |
| --- | --- | --- |
| `BX_SSH_HOST` | host of `BX_ORIGIN` | Alias for explicit Baxter SSH destinations. Box names and hostnames come from the catalog. |
| `BX_AWS_TARGET` | — | Select an AWS template or `template@arn` when several grants match. |
| `BX_AWS_SOURCE_IP` | — | Source IP of the AWS grant to use; for standing AWS access, the public IP to report instead of looking it up. |
| `BX_HCLOUD_PROJECT` | — | Select a Hetzner project when several are available. |
| `BX_CLOUDFLARE_GRANT` | — | Select a Cloudflare grant for `bx cf` (`<scope>@<zone>` or `<scope>@account`). |
| `BX_ALLOW_MISSING` | unset | `1`: `bx run` omits variables whose raw grants or stored secrets are unavailable. |
| `BX_WRAP_DEPTH` | internal, managed by `bx` | Internal wrapper nesting counter (max 16). Do not set it yourself; omitted from `bx --help`. |

`bx --help` prints the same list (excluding internal `BX_WRAP_DEPTH`).

Typical shell profile for an agent:

```sh
export BX_ORIGIN=https://baxter.internal:8443
export BX_SERVER_CERT=/etc/baxter/tls/baxter.crt
export BX_DIR=/var/lib/agents/$USER/bx      # private, outside the workspace
export PATH=/usr/local/lib/bx/bin:$PATH     # wrapper symlinks, see below
```

## 3. Wrapper symlinks

When `bx` is invoked through a symlink whose basename is `aws`, `cf`, `gh`,
`git`, `hcloud`, `scp` or `ssh`, it runs `bx <tool> <args...>`. Both `gh` and `bx gh` require native `gh` later on `PATH`, including for help. Use `bx help gh` for wrapper help. No other names are recognised. Put the links in a dedicated
directory that comes before the native tools in `PATH`, and use plain `ln -s`
(no `-f`) so native binaries are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/bx/bin
for tool in aws cf gh git hcloud scp ssh; do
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
bx init     # optional: the first command that needs Baxter enrolls too
bx caps     # capabilities, live grants and standing access (use --full for full catalog)
bx status   # grants and requests
```

- **Names.** Baxter names every agent; no one picks a name. It hands out
  an adjective-noun pair from word lists built into Baxter (for example
  `brisk-otter`), with a numeric suffix (`brisk-otter-2`) only when it cannot
  find an unused pair, and never hands out a name twice. The name identifies
  the agent in the audit log and on the approval and Agents pages, and gives
  it the branch namespace `agent/<name>/`.
- **Automatic enrollment.** With a bootstrap token set, any `bx` command that
  needs Baxter and finds no enrollment enrolls first, prints
  `bx: enrolled with Baxter as <name>` once on stderr, and continues.
  Without a token it fails with the usual "not enrolled" error.
- `bx init` generates an ML-DSA-65 key locally, enrolls, and stores the key,
  recorded origin, and a short-lived client certificate in the state directory.
  Certificates last six hours by default. After 15 minutes, the next command
  that uses the identity generates a new key and requests a certificate over
  mutual TLS. A running command also renews at that deadline. For example,
  `bx run make` keeps an existing identity alive during a long build. The timer
  stops when the command exits. It cannot enroll or switch identities.
  The first authenticated request with the replacement retires the previous
  key, including on existing connections. The agent keeps its identity,
  current grants and intent. An open SSH stream still ends by the expiry of
  the certificate it presented when it connected.
- **Idle workspaces.** Between commands there is no timer. Once the
  certificate expires, the workspace needs a new enrollment. The same applies
  at `enrollment_expires_at` (shown by `bx caps --full` and `bx status`).
  An old backup can still authenticate until its key is retired or expires.
  Keep bootstrap tokens out of backups because they allow fresh enrollments.
- **State location.** With `BX_DIR` set, `bx` uses that exact path and creates
  it `0700` when it enrolls; the parent directory of `BX_DIR` must already exist,
  pass ownership and permission checks, and be writable by the agent. With
  `BX_DIR` unset, `bx` searches upward from the working directory for `.bx`
  (stopping at `BX_CEILING_DIRECTORIES`) and uses the nearest `.bx` it finds.
  A new enrollment always goes to `.bx` in the current directory, never into
  an ancestor `.bx` that holds none.
- **Do not commit `.bx`.** `bx` does not write `.gitignore` files or check Git
  tracking. Prefer `BX_DIR` outside the workspace; otherwise add `.bx/` to
  your ignore file. Sandboxed or shared setups should always use `BX_DIR`
  (see [deploy.md](deploy.md#sandboxed-agents)).
- **Never replaced while valid.** `bx init` on an identity Baxter accepts
  reports it (`status: unchanged`) and changes nothing. An identity Baxter
  rejects (expired, client CA rotated, client cut off or removed) is replaced
  by `bx init`, or by the next command when its certificate expired or its
  renewal is refused. An enrollment for a different origin, or a rejected one
  found in a parent directory, is replaced only by `bx init --replace`.

## 5. Git

**Baxter signing and commit identity (opt-in, once).** To sign commits or
annotated tags with Baxter key, configure SSH signing and set `user.name`
and `user.email` to match the `commit_identity` printed by `bx caps --full`:

```sh
git config --global gpg.format ssh
git config --global user.signingKey bx:baxter
git config --global user.name "Baxter Bot"      # match commit_identity in bx caps --full
git config --global user.email "bot@example.com" # match commit_identity in bx caps --full
git config --global commit.gpgSign true          # optional: sign every commit
git config --global tag.gpgSign true             # optional: sign every annotated tag
```

Commit signing needs a `sign:commit` grant, tag signing needs a separate
`sign:tag` grant. Both use the enrolled identity and pinned QUIC endpoint.
With `user.signingKey bx:baxter`, native `git` outside `bx`'s environment
fails to sign.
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
contacts Baxter, `bx` may still renew the workspace certificate and update
its enrollment record in the state directory). For each invocation it adds
transient environment settings (`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/
`GIT_CONFIG_VALUE_n` and `GIT_SSH_COMMAND`): a `url.ssh://git@bx.invalid/.insteadOf`
rewrite for GitHub URLs, a QUIC transport helper, and `gpg.ssh.program` pointing
to `bx`. It never sets `gpg.format`, `user.signingKey`, `user.name`,
`user.email` or `*.gpgSign`. When `BX_ORIGIN` and a bootstrap token are set and the workspace has no usable
enrollment, `bx git` enrolls once before starting `git` (warning and continuing
on failure); once enrolled, local commands that neither sign nor contact a
remote never contact Baxter. Native `git` run outside `bx`'s environment
never uses Baxter credentials for GitHub or signing (with the wrapper symlink
on `PATH`, bare `git` invokes `bx git`, and a native `git` started inside a
wrapped `bx git` inherits its routing environment). With the `ssh` symlink on
`PATH`, any `git` that talks SSH to Baxter host, `/usr/bin/git` included,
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
and makes no Baxter calls for signing.

Details: `bx docs git`, `bx docs ssh`.

## 6. Requesting access

| Command | Purpose |
| --- | --- |
| `bx caps [--full] [--json]` | Capabilities, live grants and standing access (`--full` adds the permission catalog, `standing` and `instant` rules, and each pair of every capability and grant). |
| `bx add [--intent <text>\|--intent-file <file\|->] [<perm>[=<target>]...]` | Request human approval for the selected permissions and any intent together. Standing access, approval-free rules and sufficient existing manual grants still apply immediately. Explicit requests skip automatic decisions and their caches. For a decider-only rule, use the tool under an approved intent. A pending request exits with code 10. Options: `--intent`, `--intent-file`, `--lifetime`, `--refresh`, `--source-ip`, `--max-redemptions` (`--lifetime` and `--refresh` apply to every entry including any intent; use `--json` for per-entry terms). |
| `bx add --json <file\|->` | Submit a raw JSON request from a file or stdin (supports per-entry terms on pairs and any `intent` entry). Separate form: rejects positional pairs, intent flags, and term flags (`--intent`, `--intent-file`, `--lifetime`, `--refresh`, `--source-ip`, `--max-redemptions`). |
| `bx intent "<text>" \| list \| rm <id>` | Shorthand for an intent-only request (`bx add --intent`), reading the argument or UTF-8 stdin up to 16 KiB with optional `--lifetime <duration>` and `--refresh[=<bool>]` for rules whose `approvers:` include `decider`, or list/revoke intents. `bx add` still works without an intent. |
| `bx wait` | Wait for the most recent request to be decided. |
| `bx status [--full] \| <request_id>` | List live grants and requests (`--full` expands capability groups into their pairs), or inspect one request. |
| `bx clear` | Cancel the pending request without touching active grants. |
| `bx rm <perm>[=<target>]... \| --grant <id> [--grant <id> ...] \| --all` | Release active grants (repeat `--grant` for each grant ID). |

Exit codes: `0` approved/done (including pairs approved automatically under an intent), `1` refused, `10` pending approval, `11` declined, `12`
expired, `13` pending request gone, `4` no matching provider grant. Details: `bx docs requests`.

### Operator configuration for the automatic decider (`decider:`)

To enable intents and automatic permission decisions, add a top-level `decider:` section and opt specific `access:` entries in by adding `decider` to `approvers:`. Each `access:` key must name a credential group that exists under `credential-groups:` (built-in `gateway:*` permissions cannot use `decider`). Merge these entries into your existing `credential-groups:` and `access:` maps; do not add second copies of those keys.

A decider needs only an `api-key`. Baxter asks a model through the OpenAI [Decisions API](https://developers.openai.com/api/docs/guides/decisions); the default, `gpt-6-luna`, is the model the thresholds and prompts were tuned for and, at the time of writing, the only one the Decisions API serves. Each check has its own `model` and `endpoint`. When upgrading from named deciders: replace `deciders: {<name>: {...}}` with a single `decider: {...}` section and remove Jev deciders; move `model:` and `endpoint:` into `fast-check:` (or drop them to use the defaults); delete the `kind:` line and any old Chat Completions endpoint override; in `access:`, write `decider` instead of `auto` in `approvers:`, delete the `decider: <name>` key, and rename `auto-min-confidence` and `auto-fallback` to `decider-min-confidence` and `decider-fallback`.

```yaml
decider:
  api-key: "<secret>"           # cleartext or SOPS-encrypted
  # accept-models: []           # optional extra answering models/families to accept
  # timeout: 30s              # per call; default 30s, max 120s (effective cap ~22s on bx add: 25s budget minus 3s reserve)
  # max-calls-per-minute: 20  # optional per-intent rate limit; default 20, max 1000
  # approval-cache: intent    # optional; "intent" (default) or duration (e.g. 10m, max 365d)
  # denial-cache: intent      # optional; "intent" (default) or duration (e.g. 30s, max 365d)
  # fast-check:               # every key is optional; the values shown are the defaults
  #   model: gpt-6-luna
  #   endpoint: https://api.openai.com/v1/decisions
  #   approve-confidence:
  #     small: 0.0            # reads and small writes on targets the intent names
  #     other: 0.4            # every other operation on targets the intent names
  #     unverified: 0.8       # a request one of Baxter's checks raised a doubt about
  #   deny-confidence: 0.6    # only used when slow-check.when is unsure or always
  #   injection-threshold: 0.5
  #   instructions: |         # replaces the decision question
  #   injection-instructions: |  # replaces the injection question
  # slow-check:
  #   when: never             # never (default), unsure or always
  #   model: gpt-6-luna
  #   endpoint: https://api.openai.com/v1/responses
  #   effort: medium
  #   prompt: |               # replaces the rules; Baxter appends the request and the answer format

credential-groups:
  auto-read:                  # the pairs automatic decisions may grant; must exist
    - "github:issues:write acme/*"
    - "github:actions:write acme/*"
  auto-stored-secrets:        # optional: allow intents to auto-grant stored secrets
    - "token:redeem"

access:
  auto-read:
    approvers: ["user:alice", "decider"]
    # decider-min-confidence: 0.9  # optional floor in (0, 1] under the decider's thresholds
    decider-fallback: escalate     # escalate (default) or refuse
  auto-stored-secrets:
    approvers: ["user:alice", "decider"]
```

- **Audit logs.** Baxter logs the full intent text when submitted, including intents later declined or expired. Keep secrets out of intents. The server flag `-verbose` adds the request details and check results to the log. It omits workflow inputs and agent-supplied stored secret descriptions.
- **How a request is decided.** Baxter selects the narrowest supported permission for the operation within the approved rules. The model can only approve or deny that scope. Baxter compares the names in the request with the intent text and with the names you configured. It then asks the model one **fast check** with two questions: does the intent cover this request, and does the request try to steer the decision.
  - *Checks in code.* A doubt is raised when a repository, branch, tag, box, project, zone, bucket, object, workflow, ref or workflow input name in the request is not in the intent text; when a branch or tag pattern is not written out in it; when the requested role, login account or secret is not named in it (the model is then also told whether the intent names a different configured one); and when the name is configured in two systems (a box and a Hetzner project both called `staging`) and the intent does not make clear which is meant. The model is told about each doubt in a line it is instructed to rely on, and the request moves to the `unverified` tier. One case is refused without asking the model: a name configured in two systems, when the intent mentions only the other system (an `hcloud` request on `staging` under an intent that talks about SSH and never about Hetzner).
  - *Tiers.* The fast check approves when it answers approve and its confidence (probability of approve minus probability of deny) reaches the threshold of the request's tier. `small` covers GitHub reads, `hcloud:read`, issue and pull request comments, opening an issue or pull request, and rerunning CI. `other` covers everything else: pushes, tags, deletions, workflow dispatch, SSH, AWS, Cloudflare, other Hetzner access and secrets. `unverified` applies whenever a check raised a doubt. An access rule's `decider-min-confidence`, when set, is a floor under all three. It does not bind the slow check, so leave `slow-check.when` at `never` when rules rely on the floor.
  - *Injection.* A probability at or above `injection-threshold` refuses the request whatever else was answered, logs a warning and keeps the target out of that event.
  - *Slow check.* `slow-check.when: unsure` asks `slow-check.model` with reasoning (Responses API) about requests the fast check neither approved nor refused with `deny-confidence`; its one-character answer decides. `always` asks it about every request the fast check did not refuse, and the fast check no longer approves on its own. It is slower (about two seconds) and costs about twice the fast check per request it sees.
  - *What to expect.* On Baxter's data sets of agent-written intents, the defaults refuse about one valid request in eight; `unsure` brings that to about one in forty for one extra call on roughly a tenth of requests; `always` refuses about one in twenty and approves the fewest requests it should not. Raise `approve-confidence.other` to trade valid refusals for fewer unrequested writes.
  - *Turning it off.* `slow-check.when: never` is the default. Remove `decider` from a rule's `approvers:` to stop automatic decisions for that rule, or set top-level `intents: false` to disable intents and automatic decisions altogether.
  - Any failure (timeout, HTTP error, an answer that is not exactly as expected, a refusal by the model, another model answering) refuses the request and follows `decider-fallback`.
- **Answering model matching (`fast-check.model`, `slow-check.model` and `accept-models:`):** Baxter accepts an answering `model` only when it matches the check's `model:` (or an entry in `accept-models:`) by exact match, dated snapshot suffix (`-YYYY-MM-DD` or `-YYYYMMDD`, e.g., `gpt-5` matches `gpt-5-2025-08-07`), dotted version under a versioned family (`luna-1` matches `luna-1.14.0`, never `luna-10.0`), or a `-latest` family alias (`luna-latest` matches `luna-1.14.0` and `luna-2026-12-01`). Each check matches against its own `model` and the decider's `accept-models:` this way. Sibling models (such as `gpt-5-mini` when `gpt-5` is configured) are rejected with `model_mismatch`.
- Baxter enables intents per client when an applicable rule uses `decider` and a human can approve the intent. Set top-level `intents: false` to disable them globally. Removing the last applicable rule or disabling intents cancels affected intents, including pending requests.
- With `approvers: [user:alice, decider]`, Alice can approve a task intent or individual permissions. With `approvers: decider` alone, a `gateway:revoke` principal must approve the intent. Use the actual tool to request automatic access.
- On restart Baxter restores valid human approvals from the encrypted `approvals.v1` file in the namespace directory. A changed configuration at startup invalidates the snapshot. Automatic grants and decision caches start empty. A restored intent can support a new decision.
- **Intent lifetimes:** Intents use the same lifetime model as grants (fixed lifetime, or an idle lifetime extended on each use — automatic decisions, cache hits, or grants issued under the intent — up to a hard maximum; `never` is not allowed). Effective intent lifetime bounds come from the tightest `lifetimes:` among the `decider` access rules available to the client (smallest `max`, and shortest `idle` among equal maximums), falling back to Baxter-wide `lifetimes:`. Agents can override with `--lifetime` / `--refresh` on `bx intent` or `bx add` (or per-entry in `bx add --json`) within those bounds. An intent is submitted as part of the agent's single pending access request (alone or alongside concrete pairs), shown at the top of the approval page and approved or declined together with any requested pairs. Each agent holds at most one active intent at a time: submitting a new intent while one is active creates a replacement request showing the proposal above a collapsed **Current Intent** section. Approving ends the old intent (`intent_replaced`), starts the new intent with a fresh lifetime and empty decision cache, and lets already-issued grants finish within the old intent's hard maximum, while declining leaves the old intent unchanged.
- Auto-issued grants are clamped to the intent's current remaining lifetime (never `never`, never refreshing past the intent's current expiry or hard maximum). Config reloads can only narrow an already-approved intent's ceiling and never widen it. Deciders receive the approved intent text, the operation, the permission and what it reaches, the target named by its kind (`repository`, `host` and `login_account`, `project`, `zone`, `role`, `stored_secret` and `destination`; omitted for stored secrets), the requesting `agent_id`, the result of Baxter's own checks, resource qualifiers (including the workflow ID, ref and exact inputs for a dispatch), and any credential `description`; Baxter enforces the rule ceiling and all lifetime, refresh, redemption-budget, and AWS source-IP constraints itself.
- Stored secrets (`token:redeem` and `token:delete` on `bxref:stored/<id>`) can be auto-granted under an approved intent when a `decider` access rule covers them, through `bx run` or `bx tokenize --delete`. For any credential or resource with a description (operator-configured `description:` on secrets, SSH boxes, AWS templates, Hetzner projects, Cloudflare scopes, and named capabilities, or a stored secret's `--description`), Baxter sends the description in the decider request and includes it in the decision cache key (omitted when empty); operator-written descriptions are shown to the decider, so operators should describe what each resource is for. For stored secrets, the opaque `bxref:stored/<id>` reference is omitted from the decider input and kept internal. Every auto-shared stored secret emits `stored_secret_auto_shared` in the audit log (without the value or description).

## 7. Other tools

| Command | What it does | Docs |
| --- | --- | --- |
| `bx gh ...` | Run native `gh` through the Baxter proxy. | `bx docs github` |
| `bx aws ...` | Native AWS CLI with an isolated home and Baxter credentials. | `bx docs aws` |
| `bx hcloud ...` | Native `hcloud` with Baxter credentials. | `bx docs hcloud` |
| `bx cf ...` | Native Cloudflare `cf` with its API requests sent through Baxter. | `bx docs cloudflare` |
| `bx ssh <account>@<box> [cmd]` | Open a shell or run a command by box name or hostname. Other hosts use native `ssh`. | `bx docs ssh` |
| `bx scp file <account>@<box>:/path` | Copy files over SFTP. Legacy `-O` requires command access. | `bx docs ssh` |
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
| `... holds the enrollment <name> for <origin>, not for <BX_ORIGIN> ...` / `Baxter no longer accepts <name> (...), and its enrollment is in the parent directory ...` | `bx` does not replace these on its own. Run `bx init --replace` to replace that enrollment, or set `BX_DIR` to a different directory to keep it. |
| `the Baxter server is locked; an operator must unlock it before agents can use it` | Ask the operator to unlock Baxter. Offline `bx git` commands still work. |
| `bx <version> is too old. Upgrade bx to <min> or later.` | Install a newer `bx` (Baxter returned HTTP 426). |
| `missing sign:commit grant` | `bx add sign:commit` then `bx wait`, or commit with `--no-gpg-sign`. |
| `missing sign:tag grant` | `bx add sign:tag` then `bx wait`, or tag with `git tag --no-sign` (or `tag.gpgSign=false`). |
| `bx <tool>: <tool> not found in PATH` | Install the native tool; the wrapper directory alone is not enough. |
| `wrapper nesting limit exceeded (max 16); check PATH for duplicate bx binaries` | Remove duplicate `bx` installs or wrapper directories from `PATH`. |
| `SSH destination host does not match Baxter SSH host; ...` | Use the Baxter SSH hostname in the destination and in `BX_SSH_HOST`. |
| `invalid Baxter service CA: set BX_CA_FILE ...` | Set `BX_CA_FILE` to the service CA PEM or `system`. |
