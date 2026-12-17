# Deploying Baxter

Complete example configuration files live in [examples/baxter.yaml](../examples/baxter.yaml) and [examples/.sops.yaml](../examples/.sops.yaml).

## Upgrading from v0.5

Upgrade `baxter` and every `bx` together. The agent transport changed, so a
v0.5 client cannot contact a v0.6 server to receive an upgrade message.

1. Allow UDP from agent hosts to `listen.addr` (port 8443 in the example).
   Keep `BX_ORIGIN` and `BX_SERVER_CERT` unchanged. The operator HTTPS
   listener stays on TCP. Retire the old agent TCP and SSH listeners after
   the switch.
2. Remove the top-level `ssh` section and `agent.ssh-host`, `agent.ssh-port`
   and `agent.known-hosts-path` from the configuration. Keep the upstream
   keys and host pins in `boxes` and `github`, and the separate `signing` key.
3. Review SSH rules. `ssh:box1:agent` now covers shell and file access.
   Use `ssh:box1:agent:exec` for commands and shells or
   `ssh:box1:agent:sftp` for file transfers. Install OpenSSH on agents
   that use `bx ssh` or `bx scp`.
4. To use `bx tokenize`, set a unique high-entropy `tokenize.encryption-key`
   in SOPS before restarting. Existing v0.5 tokenized values live only in
   memory and disappear at shutdown. A configuration change also invalidates
   the saved approvals, so plan for fresh approvals.
5. Install the matching Linux binaries and refresh the agent skill. Unlock
   Baxter and check connectivity from an agent with `bx status`.

## 1. Install the binary

Build from source with Go 1.27.5 or newer, as required by `go.mod`.

```sh
git clone https://github.com/rot256/agent-oidc-gateway.git
cd agent-oidc-gateway
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o baxter ./cmd/baxter
install -m 0755 baxter /usr/local/bin/baxter
```

### Verify a release download

From v0.5.0, releases include a static Linux `amd64` or `arm64` Baxter
binary, SHA-256 checksum files, and a Sigstore bundle. Set `TAG` to the
published signed release you want. Use a recent GitHub CLI with
`gh attestation verify`, sign in with `gh auth login`, and install cosign v3
or newer.

The release workflow signs with a short-lived certificate from Sigstore's
certificate authority, Fulcio. The certificate identifies the GitHub Actions
workflow at the release tag. The signature is recorded in Sigstore's public
transparency log, Rekor. See [Releasing](releasing.md) for how the tag is created.

The following commands authenticate `SHA256SUMS` with GitHub's attestation
store and with the downloaded Sigstore bundle. They then verify the Baxter
binary against the checksum for the selected architecture and install it.

```sh
REPO_URL=https://github.com/rot256/agent-oidc-gateway
REPO=${REPO_URL#https://github.com/}
TAG=vX.Y.Z # replace with a published signed release
ARCH=amd64 # or arm64
(
  set -eu
  FILE="baxter_${TAG}_linux_${ARCH}"
  BUNDLE="baxter_${TAG}.sigstore.json"
  gh release download "$TAG" --repo "$REPO" -p "$FILE" -p SHA256SUMS -p "$BUNDLE"

  gh attestation verify SHA256SUMS \
    --repo "$REPO" \
    --signer-workflow "$REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/$TAG" \
    --deny-self-hosted-runners

  cosign verify-blob-attestation \
    --bundle "$BUNDLE" \
    --certificate-identity "$REPO_URL/.github/workflows/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --type slsaprovenance1 \
    SHA256SUMS

  awk -v file="$FILE" '$2 == file' SHA256SUMS | sha256sum -c --strict
  install -m 0755 "$FILE" /usr/local/bin/baxter
)
```

Check the installed build with `baxter -version`. It prints the version
without reading configuration.

To verify every asset, check a whole release with
[scripts/verify-release.sh](../scripts/verify-release.sh) from a checkout of
this repository. It needs every asset of the release: the two Linux Baxter
binaries, the two `bx` tarballs (Linux `amd64` and `arm64`), both
checksum files and the bundle, and fails if any is missing. It checks that each
checksum file lists exactly its assets and that every checksum matches, then
runs both attestation checks on all six subjects. The release workflow runs
the same script before it publishes a release.

```sh
gh release download "$TAG" --repo "$REPO" --dir "release-$TAG"
./scripts/verify-release.sh "$TAG" "release-$TAG"
```

### Install the `bx` CLI and wrapper symlinks

Releases ship both binaries for Linux on `amd64` and `arm64`.
`bx` carries its agent skill (`SKILL.md` and `references/`, the instructions an
agent reads to use `bx`): `bx skill` prints it and `bx skill install <dir>`
writes it as the directory `<dir>`. Install the skill where your agents read
skills, for example in `~/.claude/skills/bx-github-ssh-cloud-access`.

Each release from v0.5.0 on ships `bx` as `bx_<tag>_linux_<arch>.tar.gz`
(`amd64` or `arm64`), which holds the `bx` binary,
the default skill in `skill/` and the alternative intent-first skill in
`skill-intent-first/`. The commands below verify the download and install
`bx` and the selected skill. Set `REPO_URL`, `REPO` and `TAG` as above, choose
`ARCH` for the target host, and set `SKILL_DIR` to the skill directory.

```sh
ARCH=amd64 # or arm64
SKILL_DIR="$HOME/.claude/skills/bx-github-ssh-cloud-access"
BIN_DIR="/usr/local/bin"
(
  set -eu
  tgz="bx_${TAG}_linux_${ARCH}.tar.gz"
  sums="bx_${TAG}_SHA256SUMS"
  bundle="baxter_${TAG}.sigstore.json"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  gh release download "$TAG" --repo "$REPO" --dir "$tmp" \
    -p "$tgz" -p "$sums" -p "$bundle"
  cosign verify-blob-attestation --bundle "$tmp/$bundle" \
    --certificate-identity "$REPO_URL/.github/workflows/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --type slsaprovenance1 "$tmp/$sums"
  (cd "$tmp" && sha256sum -c --strict --ignore-missing "$sums")
  tar -xzf "$tmp/$tgz" -C "$tmp" bx
  install -m 0755 "$tmp/bx" "$BIN_DIR/bx"
  "$BIN_DIR/bx" skill install "$SKILL_DIR"
  # Or for the alternative intent-first skill:
  # "$BIN_DIR/bx" skill install --intent-first "$SKILL_DIR"
)
```

- `cosign` checks that `bx_<tag>_SHA256SUMS` was signed by this repository's
  release workflow for `$TAG` (see [Verify a release download](#verify-a-release-download)).
  The checksum check then verifies the tarball against that signed list, which
  also confirms it is the tarball for Linux on `$ARCH`.
- Nothing is installed unless both checks pass, and the commands exit non-zero
  on any failure, so they can run unattended.
- When upgrading from `gw`, update scripts and wrapper links to use `bx`.
  The installer leaves any existing `gw` executable untouched.
- `bx skill install` replaces `SKILL_DIR` in one step: the new skill is written
  next to it and swapped in, so no file of an older version remains. Pass
  `--intent-first` (`bx skill install --intent-first "$SKILL_DIR"`) to install
  the alternative intent-first skill instead of the default
  permission-by-permission skill; installing one replaces the other. It refuses
  a directory that is neither empty nor an earlier skill install (one with a
  `SKILL.md`). The tarball's `skill/` and `skill-intent-first/` hold the same
  two skill variants, for hosts that copy them with their own tooling.

Run the same commands with a newer `TAG` to update. Releases before v0.5.0
ship a bare `gw_<tag>_linux_<arch>` binary without the skill and are not signed.

From source, build `bx` and install its skill the same way:

```sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bx ./cmd/bx
install -m 0755 bx /usr/local/bin/bx
/usr/local/bin/bx skill install "$HOME/.claude/skills/bx-github-ssh-cloud-access"
```

Run `bx --version` to verify the installed version (for example `bx v0.6.0`).

When `bx` is invoked through a symlink whose basename is one of the wrapped tool subcommands (`aws`, `cf`, `gh`, `git`, `hcloud`, `scp`, or `ssh`), it behaves identically to `bx <tool> <args...>`. Create those links during global installation in a dedicated wrapper directory placed earlier in `PATH` than the native tool directories, using plain `ln -s` (without `-f`) so existing native binaries in `/usr/local/bin` or `/usr/bin` are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/bx/bin
for tool in aws cf gh git hcloud scp ssh; do
  ln -s /usr/local/bin/bx "/usr/local/lib/bx/bin/$tool"
done
export PATH="/usr/local/lib/bx/bin:$PATH"
```

`cf` here is Cloudflare's CLI. On machines where `cf` is Cloud Foundry's CLI, leave `cf` out of the loop: the link comes first in `PATH` and would hide Cloud Foundry's `cf`.

`bx` never creates these symlinks at runtime. When launching an underlying tool, `bx` skips any `PATH` entry that resolves to the running `bx` executable and caps wrapper handoff depth (`BX_WRAP_DEPTH`, max 16) so overlapping installations cannot loop. To run a native tool directly with your own credentials, invoke its native path (for example `/usr/bin/git`, `/usr/local/bin/aws`, or `/usr/bin/gh`) or omit `/usr/local/lib/bx/bin` from `PATH`; note that a native `git` started inside an already-wrapped `bx git` process still inherits transient `GIT_CONFIG_*` and `GIT_SSH_COMMAND` settings unless cleared.

#### Sandboxed agents

Set `BX_DIR` to an absolute path for a per-agent private directory outside the workspace so state cannot be seen by other agents or committed into a repository. When `BX_DIR` is set, `bx` uses that exact path—creating it with mode `0700` if its parent passes ownership and mode checks—never walks upward, and never falls back to a workspace `.bx`. State stored in a workspace `.bx` is not protected from being committed (and `bx` does not write `.gitignore` files or inspect Git repositories to choose a state path).

`bx` accepts files and directories on its trust paths (state ancestors, its own executable) only when root or the calling user owns them, and opens parent directories with `O_PATH` so sandboxes that hide a parent directory (for example a search-only `$HOME` with only allowed subpaths mounted beneath it) still pass ownership and writability checks. Inside sandboxes that run commands in a user namespace mapping only the caller, such as bubblewrap-based agent sandboxes, root-owned files appear owned by the overflow uid (usually 65534); `bx` treats that uid like root when it is not mapped in the namespace. Files of other host users look the same from inside such a sandbox, so run sandboxed agents on hosts without untrusted local users.

## 2. Generate keys and client tokens

Install OpenSSL, OpenSSH client tools, [age](https://github.com/FiloSottile/age) (for `age-keygen` and `age`), and [SOPS](https://github.com/getsops/sops/releases) (tested with 3.13.3).

Work in a private directory and run with `umask 077`. From the repository root, copy both examples before inserting keys or other settings.

```sh
umask 077
cp examples/baxter.yaml baxter.sops.yaml
cp examples/.sops.yaml .sops.yaml
```

**TLS certificates.** Use ECDSA certificates for both `listen` and `status-page` (for example `prime256v1` or `secp384r1`). Both listeners serve TLS 1.3 with `X25519MLKEM768`. The [TLS certificate instructions](design.md#tls-certificates) include Bash commands to issue both certificates with a private CA. Install that CA in the approvers' browser trust stores and provision the agent listener’s server leaf certificate as the agent pin. Sending `SIGHUP` reloads the certificate files from disk.

**Passphrase-protected age identity.** Generate a hybrid ML-KEM-768/X25519 age identity and armor it with passphrase encryption. The default `age-keygen` in age v1.4 produces this key type. Baxter also accepts classic X25519 keys generated with `age-keygen -pq=false`. The scrypt work-factor ceiling is 18, which matches the age CLI default. Run this in Bash so a failure in either command surfaces.

```bash
set -o pipefail
age-keygen | age -p -a > baxter.age.asc
```

Copy the public recipient (`age1pq1...` for a hybrid key or `age1...` for a classic key) printed by `age-keygen` into `.sops.yaml` and Baxter's `-allowed-recipients` flag. Paste the entire contents of `baxter.age.asc` into the `age-identity: |` block in your working YAML, indenting every line by two spaces. Store the passphrase in your password manager. The SOPS file contains this encrypted identity alongside the bootstrap settings.

**Client CA and namespace.** Generate the client CA offline and initialize one durable namespace per managed Git namespace. Run namespace initialization as the baxter service account so it owns the state directory and snapshot files.

```sh
baxter init-ca --cert-out client-ca.pem --key-out client-ca-key.pem
baxter init-namespace --dir /var/lib/baxter/names
```

Put the CA PEMs in `agent-identity.ca-cert` and `agent-identity.ca-key` inside the SOPS config, keeping `# baxter-bootstrap` directly above `agent-identity.ca-cert` so the public CA certificate stays readable while locked and SOPS encrypts `agent-identity.ca-key` (Baxter does not enforce that; see below). Set `agent-identity.name-state-dir` to the absolute path and copy the printed `namespace_id` into `agent-identity.namespace-id`. Keep that namespace on durable local storage. To verify a final checkpoint and check snapshot fill, stop Baxter and run `baxter verify-namespace --dir /var/lib/baxter/names`. Record the namespace ID, revision, and SHA-256 outside the state volume.

The namespace snapshot is capped at 16 MiB (with 1/8 reserved for emergency cutoffs and client removals, holding roughly 36,000 live enrollment records at ~380 bytes each) and caps each active client to an equal share of the live enrollment byte budget so one bootstrap token cannot exhaust capacity for others. Baxter chooses every agent name; the namespace holds at most 65,536 distinct name stems, after which new names reuse a known stem with the next numeric suffix. Per-client shares are admission caps rather than reservations: if a new client is added after an existing client has already consumed more than its new share, enrollment can be refused until old records expire or an operator advances an existing client's `identities-not-before` cutoff. During enrollment, records past `agent-identity.max-identity-age` or predating a client cutoff are automatically compacted into their name stem's sequence counter without ever reissuing historical names. Lowering `agent-identity.max-identity-age` permanently retires identities older than the new value once compaction runs; raising it later does not restore compacted identities. Because compaction evaluates expiry against the Baxter host clock, keep the host clock synchronized—a forward clock jump can prematurely compact and retire live records. Do not replace an existing namespace with a fresh one while `agent/<name>/` branches or pull requests remain in managed repositories: resetting counters reissues earlier names and passes ownership of those branches and PRs to new enrollments.

**Git relay and GitHub rulesets.** Git over SSH is a stateless relay with no local repository mirrors. Configure GitHub repository rulesets ("Block force pushes", "Restrict file paths", "Require signed commits") for object- and history-level push protection, and keep Baxter's SSH identity off every ruleset bypass list.

**Recover a namespace.** Stop Baxter. Confirm that your independent final checkpoint covers the last writer and that there were no writes after it. Use the checkpoint values from outside the recovered volume.

```sh
baxter recover-namespace --dir /var/lib/baxter/names \
  --expect-namespace-id "$EXPECTED_NAMESPACE_ID" \
  --expect-revision "$EXPECTED_REVISION" \
  --expect-sha256 "$EXPECTED_SHA256"
```

The recovery command verifies all three values while holding the namespace writer lock. It clears the fence only on an exact match. Start Baxter after recovery succeeds.

**Bootstrap bearer.** Generate a separate token for each client. The token is 47 characters long, with the `gwc_` prefix followed by 32 random bytes encoded in unpadded base64url.

```sh
if TOKEN_B64=$(openssl rand -base64 32); then
  TOKEN="gwc_$(printf '%s' "$TOKEN_B64" | tr '+/' '-_' | tr -d '=')"
  unset TOKEN_B64
  printf 'token: %s\nhash:  sha256:%s\n' \
    "$TOKEN" "$(printf %s "$TOKEN" | sha256sum | awk '{print $1}')"
fi
```

Put the `sha256:...` digest in `clients.<name>.token-hash` and give the bootstrap bearer to the client for enrollment. Replace any bootstrap token that differs from this format before using it again.

**OIDC client.** Register a public PKCE client at your IdP with the redirect URI formed by appending `/login/callback` to `status-page.base-url`. For example, use `https://ui.example.internal:8444/login/callback` for direct access to the UI on port 8444. Set `idp.issuer` and `idp.client-id` and omit `idp.client-secret`. See [identity provider requirements](identity-providers.md).

**Sign-in sessions.** A sign-in to the owner UI lasts until it goes unused for `status-page.session.idle` or until `status-page.session.max` after sign-in, whichever comes first; each page load or form submission restarts the idle timeout. Without `status-page.session` the defaults are `idle: 24h` and `max: 30d`. Values are Go durations or days (`7d`), positive and at most 365d, and `idle` must not exceed `max`; with only `max` below 24h, sessions last exactly `max`. The section stays in cleartext with the rest of `status-page`, so a locked Baxter instance uses it too, and a config reload applies new values to existing sessions at once: sessions older than a shorter `max`, or unused for longer than a shorter `idle`, end immediately. A longer `max` reaches existing sessions only partly: their cookies keep the lifetime they were issued with, so the browser still drops them at the old `max`, and the longer limit applies from the next sign-in. Longer sessions keep a stolen session cookie usable for longer and delay IdP group changes until the next sign-in, so shorten `max` where browsers are shared or group removals must take effect quickly.

```yaml
status-page:
  session:
    idle: 24h
    max: 30d
```

**Approval window.** A pending access request waits `requests.expiry` for a person to approve or decline it, measured from when the agent created it; later `bx add` calls that append pairs do not extend it. Without `requests` the window is 24h. The value is a Go duration or days (`7d`), positive and at most 365d. A config reload applies a new value to requests created afterwards; requests already pending keep their deadline. A shorter window means an agent waits less for a human who is away, while a longer one leaves an unanswered approval link usable for longer.

```yaml
requests:
  expiry: 24h
```

## 3. Encrypt the config with SOPS

Fill in the copied examples with your deployment settings. Remove integrations you do not use and their corresponding `credential-groups` rules and `access` entries. Remove any unused example client entries.

**GitHub permissions and push rules.** GitHub permissions mirror GitHub's repository categories (`github:contents:read|write`, `github:pull-requests:read|write`, `github:issues:read|write`, `github:actions:read|write`). Branch and tag write scope is controlled by `github:contents:write` rules using branch patterns, `{agent}` (expanding to the requesting agent's bare allocated name), tag patterns (`@tag:v*`), and optional `delete` / `update` flags:

```yaml
credential-groups:
  github-own-branches:
    - "github:contents:write acme/*@agent/{agent}/*"
  github-push-protected:
    - "github:contents:write acme/*"
    - "github:contents:write acme/*@tag:v*"
access:
  github-own-branches: none
  github-push-protected: ["user:alice"]
```

Repo names fold case (`acme/widgets`), while branch and tag patterns are case-sensitive and support at most a single trailing `*`. A bare `github:contents:write` target without `@<ref>` (`acme/*` in a rule or `OWNER/REPO` in a request) covers every branch (`@*`), never tags; write `@agent/{agent}/*` explicitly for scoped approval-free pushes. By default branch and tag deletions are refused and tags are immutable; add `delete` (branches/tags) or `update` (tags) to a rule to allow requesting those operations. There is no hard-coded refusal of another agent's `agent/<other>/...` branches: a rule covering them lets a human approver grant takeover access, and the approval page names the owning agent and flags patterns that can reach the default branch, `delete`/`update` options, and PR write approval capability. `github:contents:write` also allows modifying `.github/workflows/` over SSH Git; enforce force-push and protected-path controls with GitHub repository rulesets ("Block force pushes", "Restrict file paths").

**Named capabilities and per-client policy.** Define reusable permission sets under `capabilities:` (a lowercase hyphenated name without colons, a single-line `description`, `pairs:` with `{repo}` and `{agent}` placeholders, and optional `clients:`; no nesting). Agents request a capability with `bx add <name>[=OWNER/REPO]` and release it with `bx rm <name>[=OWNER/REPO]`; `bx caps` lists the capabilities available to the agent's client, and `bx caps --full` lists the full catalog. A rule in `credential-groups:` may name a capability (`<name> [repo-pattern]`) to cover requests for that capability as one unit. Any `access:` entry for a credential group may set `clients: [...]` or use a list of mappings with different `clients:` and `approvers` (`none` or principal list) so, for example, one client gets automatic approval while another needs human review. Identical client sets in the same entry are a config error; partial overlaps (such as a client-specific mapping alongside a catch-all mapping) follow the normal multi-path rules (approval-free beats approvable, any matching approver can approve, tightest lifetime applies). A client matched by no mapping cannot request or see the group; removing a client on reload revokes its affected grants and standing access.

**GitHub token scopes.** `github.token` serves every `bx gh` read and write. Git pushes and fetches use `github.ssh-key` instead. The token needs the following access. Without it, the listed reads degrade or fail as they do in `gh`:

| Classic token scope | Fine-grained token permission | Without it |
| --- | --- | --- |
| `repo` (required) | Repository: Metadata read; Contents, Pull requests, Issues and Actions read and write | GitHub shows Baxter no private repository, and every GitHub operation on one fails. |
| `read:org` (recommended; GitHub also accepts `write:org`, `admin:org`, `read:discussion` or `write:discussion` for team reviewers) | Organization: Members read (team reviewers in organization repositories) | `bx gh pr view` (text and `-c`), `pr view --json reviewRequests` and `pr list --json reviewRequests` fail with `403 upstream_forbidden`, naming `read:org`. `pr checks`, `pr merge` and `--json` reads without `reviewRequests` still work, as in `gh`. |
| `read:project` (optional; `project` implies it) | Organization or account: Projects read | Issue and pull request views degrade cleanly and show no projects, as `gh` does. Explicit list selections (`pr list --json projectItems`, `issue list --json projectItems`) fail with `403 upstream_forbidden`, as `gh` fails. |
| `workflow` (optional) | Repository: Workflows read and write | GitHub refuses to merge pull requests that change files under `.github/workflows/`. |
| (none) | Repository: Commit statuses read. Checks read cannot be granted to a fine-grained token. | Without Checks read, `bx gh pr view` (text and `-c`), `bx gh pr checks` and `--json statusCheckRollup` fail with `502 checks_forbidden`, matching `gh`. `--json` reads without `statusCheckRollup` and `pr merge` still work. |

A classic token with `repo` and `read:org`, the scopes `gh auth login` asks for, covers everything except projects and workflow-file merges. When Baxter starts, is unlocked or reloads its config, it reads a classic token's scopes from GitHub (`X-OAuth-Scopes` on `GET /rate_limit`). It logs `github_token_scope_missing` for each scope above that the token lacks, naming what degrades: a warning for `repo` and `read:org` (when none of the accepted team-reviewer scopes are present), a note for the optional ones. Only recognized classic scope names are recorded in the log; fine-grained and GitHub App tokens receive no `X-OAuth-Scopes` header and are not checked.

**AWS.** Set `aws.role-arn` to the IAM role that Baxter assumes for
permitted operations. Give the server an AWS identity through the SDK
credential chain or the encrypted `aws.access-key-id` and
`aws.secret-access-key` settings. Allow `sts:AssumeRole` and
`sts:SetSourceIdentity` for this relationship. Limit the role to the
actions and resources the deployment needs. `aws.region` selects the STS
region. Each tool request supplies its own service region.

Optionally set `aws.full-role-arn` to a separate role and include
`aws:full` in a credential group. Both roles must be in the same account
when configured together. Full access follows the group's normal standing,
intent or human approval rules. An approval covers the entire role, including
operations that Baxter cannot scope individually. Keep permission to issue
credentials, delegate access or change IAM policies out of this role unless
you intend to grant it. Ending a Baxter grant cannot recall credentials
created through AWS APIs.

For example, the `aws-read` group in [the example](../examples/baxter.yaml)
allows reads under one S3 prefix. Add each action as a separate rule,
then choose its approvers or automatic decision policy. Baxter uses
separate role sessions for different grants. Agents need network access
only to Baxter for these operations.

Queue and function rules use IAM actions and regional ARNs. For example,
to send messages and allow a specific Lambda function to consume them,
put these rules in a group and assign approvers for it.

```yaml
jobs:
  - "aws:sqs:SendMessage us-west-2@arn:aws:sqs:us-west-2:123456789012:jobs"
  - "aws:lambda:CreateEventSourceMapping us-west-2@arn:aws:sqs:us-west-2:123456789012:jobs@arn:aws:lambda:us-west-2:123456789012:function:worker"
```

Review the execution role before allowing function creation, code updates
or invocation. Code can exercise that role's permissions. Grant
`aws:iam:PassRole` only for individual execution roles. A deployment that
also supplies tags needs separate tag access. Queue policies can grant
other principals access, so restrict `CreateQueue`, `SetQueueAttributes`
and `AddPermission` accordingly.

**Cloudflare token lifetime.** Minted Cloudflare API tokens expire at the earlier of the grant end and `cloudflare.token-lifetime` (default `10m`, allowed `2m` to `12h`), extending on active use before expiry and minting a fresh token after expiry; a config reload applies a changed value to the next mint or extension. Shorter lifetimes make more Cloudflare API calls but leave a smaller window for an orphaned token.

Keep the standalone `# baxter-bootstrap` comment immediately above each top-level bootstrap section (`instance`, `listen`, `status-page`, `idp`, `unlock`, and `age-identity`) and directly above `agent-identity.ca-cert`. Put the marker directly above `ca-cert`, never above `agent-identity:` or any non-bootstrap section: SOPS applies a matching comment to everything beneath that key.

**What SOPS encrypts is your choice.** Baxter does not require any value to be encrypted: it loads a SOPS file whatever SOPS left in cleartext, on startup, unattended load, locked bootstrap, and reload. Secrets should be encrypted (`agent-identity.ca-key`, `secrets`, `github`, `clients`, `aws`, `hetzner`, `cloudflare`, `boxes`, `ssh`, `signing`, `idp.client-secret`, and inline PEM keys); the example rule encrypts everything except the bootstrap sections. Placing `# baxter-bootstrap` above a section (or custom SOPS rules such as `encrypted_regex`, `unencrypted_regex`, `unencrypted_suffix`, or `encrypted_comment_regex`) leaves that section readable by anyone who can read the file. What locked startup needs stays required: the bootstrap fields it reads must be cleartext (`status-page`, `listen`, `idp`, `unlock`, `instance`, `agent-identity.ca-cert` when `agent-identity` is set), and `age-identity`, if set, must be a readable armored age file (the passphrase-encrypted identity the unlock page decrypts). SOPS's MAC normally covers cleartext values too, so Baxter detects edits to them when it decrypts the file. SOPS's `mac_only_encrypted: true` is supported, but then the MAC covers only the encrypted values: anyone who can write the file can change its cleartext values (such as cleartext `access`, `lifetimes` or `credential-groups`) without Baxter noticing. YAML anchors, aliases, and merge keys (`<<`) are refused anywhere in the file: the locked bootstrap reads the YAML without resolving them, so with them the bootstrap values could differ from the decrypted config. Do not leave commented-out secrets (for example `# client-secret: ...`) inside `# baxter-bootstrap` sections: SOPS encrypts comments only outside unencrypted sections.

When `agent-identity` is configured, locked startup fails if `agent-identity.ca-cert` is missing or still encrypted. Gateways that omit `agent-identity` (no enrolled agents) start locked with an empty client CA pool.

```sh
sops --encrypt --in-place baxter.sops.yaml
```

Inspect the encrypted file for unexpected plaintext and verify that `age-identity` still holds the armored ciphertext. To verify decryption with stock SOPS, run this in Bash and enter the passphrase when age prompts.

```bash
SOPS_AGE_KEY_FILE=<(age --decrypt baxter.age.asc) sops --decrypt baxter.sops.yaml >/dev/null
```

Anyone with the public recipient and a new plaintext config can encrypt a replacement with stock SOPS. Editing an existing encrypted file with `sops edit` also requires a decryption identity. You can use `SOPS_AGE_KEY_FILE=<(age --decrypt baxter.age.asc) sops edit baxter.sops.yaml` in Bash or use a separately authorized maintenance identity if your key policy permits one.

Install the verified file at `/etc/baxter/baxter.sops.yaml` (mode `0640`, owned by `root:baxter`). Remove any temporary plaintext files containing private credentials. To deploy an update, stage the replacement next to the live file, then rename it over the live file. An unlocked Baxter server detects the change automatically. `systemctl reload baxter` forces an attempt and also reloads file-backed TLS certificates. The owner sessions page shows the time and result of the last attempt. A rejected reload keeps the previous configuration and retries the candidate with backoff capped at 15 seconds. A refused or uncertain namespace write locks enrollment and retires its live authority. If the namespace is fenced, recover it from an independent checkpoint before restarting. The candidate must preserve the bootstrap fields needed by its startup mode. Listener settings, TLS key and cert settings, instance name, OIDC settings, unlock principals, the `age-identity` blob, and the namespace path and ID require a restart. File-backed certificate contents can rotate at the configured paths.

For deployments using `age-plugin-sym`, keep the plugin on the operator's SOPS `PATH` and keep the `age1sym1...` recipient in your SOPS rule and allowlist. Omit `age-identity` if you only use that mode. With a file identity, pass its path via `-age-key-file`. To combine an embedded age identity with a TPM-sealed instance identity, use one SOPS key group for each public recipient, set `shamir_threshold: 2`, allow both recipients, and set both CLI minimums to 2.

## 4. Command-line flags

| Flag | Default | Description |
|---|---|---|
| `-version` | `false` | Print the build version and exit without reading configuration |
| `-config` | *(required)* | Path to the SOPS-encrypted YAML config file |
| `-allowed-recipients` | *(required)* | Comma-separated SOPS recipients allowed in the file (`age1pq1...`, `age1...`, `age1sym1...`) |
| `-allowed-key-types` | `age` | Comma-separated SOPS key backend types allowed in the file |
| `-age-key-file` | | Path to a plain age identity file (repeatable or comma-separated) |
| `-ui-age-recipients` | | Comma-separated natively supported age recipients accepted as a pasted secret key on `/unlock` |
| `-min-key-groups` | `0` | Minimum required SOPS key groups (`0` = no extra minimum) |
| `-min-shamir-threshold` | `0` | Minimum effective SOPS Shamir threshold (`0` = no extra minimum) |
| `-status-addr` | | Override `status-page.addr` at startup |
| `-status-cert` | | Override `status-page.cert` at startup |
| `-status-key` | | Override `status-page.key` at startup |
| `-ui-client-id` | | Override `status-page.ui-client-id` / `idp.client-id` at startup |
| `-idp-issuer` | | Override `idp.issuer` at startup |
| `-unlock` | | Comma-separated principals (`user:<name>,idp:<group>`) allowed to unlock while locked |
| `-status-page-fd`, `-listen-fd` | | Inherit the status page TCP listener and the agent UDP socket, respectively. Each socket must match its configured address and have a distinct file descriptor above 2. |

## 5. Run under systemd

Create a dedicated system user (`useradd --system --user-group --no-create-home --shell /usr/sbin/nologin baxter`) with read access to `/etc/baxter/baxter.sops.yaml` and the TLS certificate/key files under `/etc/baxter/tls/` (owned by `root:baxter`, mode `0640`).

Install [examples/systemd/baxter.service](../examples/systemd/baxter.service) as `/etc/systemd/system/baxter.service` and replace the `REPLACE_ME_*` recipients in `ExecStart=`. The unit:

- runs as `baxter` with no capabilities, keeps durable namespace state in `/var/lib/baxter` (`StateDirectory=baxter`), and prompts through the owner UI for the passphrase;
- makes system paths read-only, hides home directories, gives Baxter a private `/tmp` and minimal `/dev`, and sets `MemorySwapMax=0` and `LimitCORE=0`;
- limits socket address families to Unix, IPv4, and IPv6, filters system calls to `@system-service` without `@privileged` and `@resources`, and denies writable executable memory.

For a file-based age identity, use `LoadCredential=instance.age:/etc/baxter/instance.age` (mode `0400`, root-owned) or `LoadCredentialEncrypted=instance.age:/etc/baxter/instance.age.cred` after sealing the identity with `systemd-creds encrypt --with-key=host+tpm2 --name=instance.age`. Pass `-age-key-file %d/instance.age` in either case. To bind a port below 1024, set `CapabilityBoundingSet=` and `AmbientCapabilities=` to `CAP_NET_BIND_SERVICE`. Check the installed unit and start it:

```sh
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/baxter.service
systemd-analyze security baxter.service
systemctl enable --now baxter.service
journalctl -u baxter.service -f
```

## 6. Network reachability

| Source | Destination | Port / Protocol | Purpose |
|---|---|---|---|
| Agents | Baxter `listen.addr` | UDP `8443` (QUIC, TLS 1.3) | Enrollment, approvals, HTTP/3 APIs, SDK relays, SSH, Git and signing |
| Approvers / Operators | Baxter `status-page.addr` | TCP `8444` (example; HTTPS, TLS 1.3) | Web UI (`/`, `/unlock`, `/approve/<id>`, `/log`) |
| Approvers / Operators | IdP `idp.issuer` | TCP `443` (HTTPS) | Browser OIDC sign-in |
| Baxter | IdP `idp.issuer` | TCP `443` (HTTPS) | OIDC discovery, JWKS, and code exchange |
| Baxter | GitHub (`api.github.com`, `github.com`, `uploads.github.com`) | TCP `443` (HTTPS), TCP `22` (SSH) | GitHub API operations and upstream Git SSH fetch/push relay |
| Baxter | AWS STS and the selected regional service endpoints | TCP `443` (HTTPS) | Assume the role and forward authorized requests |
| Baxter | Cloudflare API | TCP `443` (HTTPS) | Per-grant token minting and cleanup |
| Baxter | Hetzner API | TCP `443` (HTTPS) | Proxied Hetzner Cloud/Storage operations |
| Baxter | Configured `deciders.*.endpoint` (defaults: `api.typesafe.ai`, `api.openai.com`) | TCP `443` (HTTPS) | Automatic decisions for rules whose `approvers` include `auto` |
| Baxter | Configured `secrets.*.destinations` | TCP `443` (HTTPS) | Forwarded secret requests (`/fwd/`) |
| Baxter | Configured `boxes.*.host` | TCP `22` (or configured `port`, SSH) | SSH commands, shells and SFTP |

Block agents from reaching `status-page.addr` and the IdP directly.

## 7. Unlock

When `age-identity`, an `age1sym1...` recipient, or `-ui-age-recipients` enables interactive unlock and the supplied file identities cannot decrypt the config, Baxter starts locked:

- When `agent-identity` is configured, the agent listener loads the cleartext `agent-identity.ca-cert` and completes mTLS handshakes for valid ML-DSA-65 client certificates (enforcing the same direct-chain and leaf profile checks; invalid or untrusted certificates are still rejected during the TLS handshake). When `agent-identity` is omitted, the agent listener uses an empty client CA pool.
- Without reading encrypted state, unknown routes return HTTP 404, wrong HTTP methods return HTTP 405, mTLS routes (control plane, GitHub operations, and `/gw/v1/renew`) return HTTP 401 without a client certificate and HTTP 503 with `{"error":{"code":"locked",...}}` when a valid client certificate is presented, and bootstrap enrollment (`/gw/v1/enroll`, `/gw/v1/enroll/check`) and bearer proxy routes (`/fwd/`, `/hcloud/`, `/hetzner/`) return HTTP 503 `locked` even without a client certificate, so `bx` commands report that Baxter is locked.
- Client revocation data (`clients` removal and `identities-not-before` cutoffs) lives in the encrypted config and is not consulted while locked; because nothing except HTTP 503 `locked` is served to authenticated agents, no access or state is exposed.
- If an unlocked Baxter instance re-locks enrollment after a namespace write failure, live authority and the client CA private key are retired immediately while the public client CA certificate stays in the listener's pool so enrolled agents still complete mTLS handshakes and receive HTTP 503 `locked` (or HTTP 503 `store_fenced` when the namespace store is fenced pending operator recovery). Terminal shutdown empties the client CA pool permanently and returns HTTP 503 `shutting_down` to in-flight requests.
- The UI serves `/login` and `/login/callback`. Signed-in principals listed in `unlock:` (or `-unlock`) can open the unlock form at `/` or `/unlock`.

To unlock:

1. Open `status-page.base-url` (for example `https://ui.example.internal:8444`) in a browser.
2. Sign in through your OIDC provider as a principal listed under `unlock:`.
3. Submit the unlock passphrase (and/or pasted age secret key if `-ui-age-recipients` is configured).

After unlock, Baxter validates the client CA, opens the namespace, and accepts enrollments. If no interactive unlock provider is configured, Baxter decrypts at startup and exits on failure.

## 8. Verify enrollment

On an agent host, point `bx` at Baxter origin, the pinned server leaf certificate, and the client bootstrap token (`BX_CLIENT_TOKEN_FILE` or `BX_CLIENT_TOKEN`), then enroll a workspace and verify the identity:

```sh
export BX_ORIGIN="https://baxter.internal:8443"
export BX_SERVER_CERT="/etc/baxter/tls/baxter.crt"
# Supply exactly one of BX_CLIENT_TOKEN_FILE or BX_CLIENT_TOKEN to enroll:
export BX_CLIENT_TOKEN_FILE=/run/secrets/bx_token
bx status   # enrolls first, printing the name Baxter chose
```

`bx` pins the agent listener's public key using `BX_SERVER_CERT`. Allow UDP from agent hosts to `listen.addr`. Clients and Baxter must both support QUIC. A TCP-only HTTPS reverse proxy cannot forward this traffic.

Enrolling (`bx init`, or the first command that needs Baxter) generates a local ML-DSA-65 workspace keypair, enrolls via `POST /gw/v1/enroll`, and stores the resulting short-lived client certificate in `BX_DIR` (or `.bx/` when `BX_DIR` is unset). Baxter chooses the agent's name. Subsequent commands authenticate over mTLS and renew automatically through `POST /gw/v1/renew`.

For the full agent-side setup (environment variables, wrapper symlinks, Git signing), see [setup.md](setup.md).

Rotating the bootstrap bearer affects new enrollment only. To retire existing enrollments for a client, advance `clients.<name>.identities-not-before` to at least its durable enrollment watermark. For a CA compromise, rotate to a fresh client CA key and keep the existing name store.

To enable `bx tokenize`, set `tokenize.encryption-key` in the SOPS-encrypted
config to a unique, high-entropy string. Baxter trims surrounding whitespace.
Keep internal spaces and line breaks unchanged. An omitted or blank key
disables new tokenization and leaves any existing file untouched. Restart
Baxter after adding the key.

Baxter stores encrypted values and metadata in `tokenized.v1` under
`agent-identity.name-state-dir`. Keep the key, instance name and namespace
stable while the file exists. A mismatched key or damaged file blocks unlock.
Restore the original key or recover the file from a trusted copy. Restoring
an older copy can bring back deleted secrets. To change the key, delete the
stored secrets with the old key active, restart with the new key and store
the values again. Ordinary policy changes leave the values intact.

Secrets agents store with `bx tokenize` are bounded to 64 MiB globally, with a per-client cap of `64 MiB / configured_clients` and a per-identity cap of 1 MiB and 64 secrets, counted over the secrets an identity stored that are not yet deleted. Like namespace enrollment shares, per-client shares are admission caps rather than reservations: if a new client is added while existing clients hold more than their new share, the new client may be refused until existing secrets are deleted. Stored secrets survive lock, restart and agent revocation. Delete unused ones on the Credentials page (`/secrets`).

Per-client active session limits (`clients.<name>.max-sessions`, default 128) reserve at least half of each client's slots for identities with approved grants (capping pending-only identities at `max-sessions / 2`) and give zero-grant SSH-only identities a separate bounded pool of `max-sessions`. Once a session enters `max-sessions`, it keeps counting against `max-sessions` until it ends rather than moving into the SSH-only pool.

## Upgrading from v0.3.x

Apply the earlier migration steps below together with the
[v0.6 changes](#upgrading-from-v05). The v0.4 tags did not produce a
published release.

1. Verify the Linux binaries and client archive as described above. Stop the
   old service and back up the encrypted configuration, TLS files, SSH keys,
   agent CA and namespace directory. Preserve the namespace ID and state.
2. Install `baxter` and [baxter.service](../examples/systemd/baxter.service).
   The example unit runs as `baxter:baxter`. Give it read access to
   `/etc/baxter/baxter.sops.yaml` and the TLS files, and write access to
   the existing namespace state under `/var/lib/baxter`. Adjust the unit
   and configuration together if keeping the previous paths. Keep existing
   listener origins and OIDC client IDs. If the ID used to be implicit, set
   `status-page.ui-client-id` to the registered ID before starting Baxter.
   The new default is `baxter-<instance>-ui`.
   Apply the [YAML field mapping](../release-notes/v0.4.0.md#migrate-yaml-keys)
   to decrypted configuration keys. Preserve external identifiers. When
   using [the example SOPS policy](../examples/.sops.yaml), update the
   filename rule and bootstrap comments to match `# baxter-bootstrap`,
   then re-encrypt and check that the required bootstrap fields remain
   readable. The older release notes use earlier service and file names.
3. Replace each `github:read` rule with contents, pull requests, issues and
   Actions read rules for the same target. See the [github-read capability](../examples/baxter.yaml)
   for requesting these together. If testing an earlier build, remove any
   `github:token` rules. Only use `github:full` for deliberate account-wide
   access. Scoped rules never imply it.
4. Switch launchers and tool links to `bx`. Rename `GW_*` settings to
   `BX_*`, forwarded bearer variables to `<VAR>_BX_URL` and `<VAR>_BX_CA_FILE`,
   secret references to `bxref:` and the signing sentinel to `bx:baxter`.
   Install native `gh` on the agent host. The local proxy uses procfs and
   sealed memory files on Linux.
5. Check `bx --version` and run `bx init` without `--name` in a fresh
   workspace per agent. Baxter assigns the name. Use a new absolute `BX_DIR`
   if overriding discovery. A renamed `.gw` directory cannot be reused.
   Use `bx caps` to check standing access and request fresh grants.
6. Install the selected skill as described above. Use `--intent-first` if
   agents should start with a task description. See [setting up intents](setup.md#operator-configuration-for-automatic-deciders-deciders)
   for the operator configuration.

Baxter stores human-approved intents and manual grants in an encrypted
`approvals.v1` file under `agent-identity.name-state-dir`. Changes to the
decrypted configuration between shutdown and startup, even formatting,
invalidate the approvals snapshot. Human grants on stored secrets also require
the reference to exist. Automatic grants, including the creator’s initial
grants, and decision caches start empty.
