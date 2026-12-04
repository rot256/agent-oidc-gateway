# Credential gateway for agents: design v2

Status: design, 2026-12-04. Nothing built.

This version replaces `gateway-design.md` (v1). It folds in the owner's decisions made during the first security review ([reviews/merged-review.md](reviews/merged-review.md)). Where v2 says "decided", the owner chose it, sometimes against a reviewer's recommendation. The risks that follow from those choices are stated in §13.

## 1. Purpose and threat model

Agents (T3 Code threads running Claude Code or Codex, and Hermes) act on GitHub and on a few SSH boxes for the owner. The gateway holds the owner's credentials, and agents use them only through it. Every use is:
- approved by the owner per request, with a passkey, through Pocket ID;
- limited to what was approved;
- logged.

Assumptions:
- **Agents are untrusted.** They run untrusted model output, can be prompt-injected through issue text, web pages and repo content, have internet egress, and run as one Unix user (`agent`) on a shared box, each shell command sandboxed with bubblewrap. Today threads can read each other's transcripts and workspaces, and tool directories on `PATH` are writable from every sandbox. Fixing that is a box and harness matter, outside the gateway. **The gateway must not be the weak link in separating agents.**
- **An agent may hold its own gateway session key in its context.** That is by design.
- **The owner** is one person with a passkey. They use Pocket ID at `auth.hall-andersen.dk` on finbox.
- **The gateway runs on finbox,** in its own container next to Pocket ID and Immich. It is never on the internet. Apart from the owner's status page (§10b, owner devices only), it only connects out (Pocket ID, GitHub, registered API destinations, configured boxes), and only agents connect in, over the tailnet.

Out of scope for the gateway: what CI does with code an agent pushes (§9), and isolating threads on the agent box.

## 2. Components

```
agent box (sandboxed threads)                  finbox: gateway container(s)                        outside
  MCP client ─── TLS 1.3 X25519MLKEM768 ──▶  front: MCP server, SSH-in-TLS server  ─┐
  gw-connect ─── TLS 1.3 X25519MLKEM768 ──▶  (session keys, grants, policy, log)   │
    (git over SSH, box SSH, gw-sign)          git worker (mirrors, pre-receive hook) │──▶ GitHub (owner's SSH key, owner's token)
                                              credential service (keys in memory) ──┘──▶ boxes (SSH, per-box keys)
                                                     │ authorization (PAR + prompt=consent), introspection, refresh
                                                     ▼
                                              Pocket ID (public URL, pinned to finbox's Caddy)
```

- **Front:** terminates TLS and authenticates session keys. It runs the MCP server and an SSH server inside the TLS tunnel, applies policy to requests, and writes the log. It does not hold grants or tokens (see the credential service).
- **Git worker:** a separate process (or container) with no credentials. It receives agent pushes into mirrors, runs the pre-receive hook, and serves fetches.
- **Credential service:** a separate process. It holds, in memory only:
  - the owner's GitHub access token;
  - the owner's GitHub SSH key;
  - the box SSH keys;
  - the commit-signing key;
  - the Pocket ID client secret.

  It is the authority for grants (review fix): it holds the grants, the Pocket ID tokens and the session-key hashes, and re-checks every operation against them itself. The front and the git worker only forward requests. A compromised front or worker can therefore use only what live grants already allow. For pushes, the credential service parses the receive-pack ref-update commands itself, rather than trusting the worker's report (§6.4).
- **`gw-connect`:** a small Go binary on the agent box, standard library only. It is the agent-side transport: TLS 1.3 with X25519MLKEM768 to the gateway, carrying the session key.

## 3. Transport

- **TLS:** every gateway endpoint is TLS 1.3 only, with `CurvePreferences` limited to X25519MLKEM768 (native in Go since 1.24). There is no plain-HTTP listener. The certificate is ECDSA. There is no mutual TLS.
- **Why a helper:** Debian's git uses libcurl-gnutls without ML-KEM, so git cannot speak to the gateway directly. All SSH and git traffic from agents goes through `gw-connect`:
  - it is installed root-owned in the agent image at a fixed path (`/usr/local/bin/gw-connect`) and always invoked by absolute path, never through the writable tool directories on `PATH` (review fix);
  - it reads the session key from `.gw/session` in the thread's workspace. That path is in a global git excludes file that T3 sets through `GIT_CONFIG_*`, so `git add -A` never commits it (review fix);
  - it opens TLS to the pinned gateway host, via `HTTPS_PROXY` CONNECT when the sandbox requires it;
  - it sends `Authorization: Bearer <key>`;
  - it refuses redirects and other hosts.
- **Agents pin the gateway's certificate:**
  - **`gw-connect`** pins the SHA-256 of the gateway certificate's public key (SPKI). The pin is in a root-owned file in the agent image, so agents cannot change it.
  - **MCP clients and SDKs** (Claude Code, Codex, OpenAI SDKs) cannot pin, but none of them accepts arbitrary certificates; each verifies against a root store. So the gateway uses **a small private CA** that signs only the gateway's certificate, for a private hostname. The CA key is held offline in sops. A bare self-signed certificate is avoided, because strict verifiers such as `rustls-webpki` reject some self-signed leaf shapes, while a CA plus a leaf (with SAN, server-auth usage, not marked CA) works everywhere. Each client is configured as follows (read from the binaries on the agent box):
    - **Claude Code** (Bun, BoringSSL) trusts Bun's bundled Mozilla roots by default and ignores the system store unless `NODE_USE_SYSTEM_CA=1`. T3 sets `NODE_EXTRA_CA_CERTS=<private CA>` when launching it.
    - **Codex** (rustls with `rustls-webpki`) trusts the system roots by default, or the PEM file in `CODEX_CA_CERTIFICATE` or `SSL_CERT_FILE` instead. T3 sets `CODEX_CA_CERTIFICATE` when launching it.
    - **SDKs in the sandbox** (OpenSSL 3.5, Python, node) use the agent image's root-owned trust store, which gets the private CA. Node-based SDKs also get `NODE_EXTRA_CA_CERTS`.
    - **This is our own small PKI:** one root CA for `.internal`, kept offline in sops. It issues the leaf certificate for the agent-facing listener (e.g. `gateway.internal`), and can later serve other internal services. The owner's status page uses a Tailscale certificate instead (§10b). Those names resolve to the gateway's tailnet address through tailnet split DNS, or a hosts entry in the agent image.
      - The CA carries X.509 **name constraints** limited to the private domain (`permitted DNS: .internal`, the top-level domain ICANN reserved for private use). The owner installs it on their own devices, and agents' clients trust it, so if its key ever leaked it still could not issue a certificate for any public site. Go's `crypto/x509` writes name constraints, and browsers and rustls enforce them.
      - If automatic, short-lived certificates are wanted later, `step-ca` (Smallstep) could run this CA with ACME. For two certificates, the play is enough.
    - **The effect:** only the private CA can produce a valid certificate for that hostname, and only the owner holds its key, so this works as a pin. A sandboxed command could turn off verification for its own requests (`NODE_TLS_REJECT_UNAUTHORIZED=0`), but that only weakens its own connection; it cannot change the harness's MCP client.
  - **To verify:** the sandbox's filtering proxy must tunnel with CONNECT rather than intercept TLS, or the pin breaks.
- **Allowlists:** the gateway's hostname is on the sandbox network allowlists. Agents' egress to `auth.hall-andersen.dk` is blocked; only the gateway talks to Pocket ID.
- **Towards Pocket ID, GitHub and boxes:** the gateway prefers hybrid post-quantum key exchange where the other side offers it, and does not require it.

## 4. Sessions and session keys

- **A session is one agent context,** normally one T3 thread or one Hermes job. Each session has a random 256-bit ID (review fix; 256 bits per the owner). Branch prefixes (`agent/<id>/…`), PR ownership and signing records use that ID, so a gateway restart cannot hand one session's branches or PRs to another.
- **Keys:** a session's key is 256 random bits, base64url with a `gws_` prefix. The gateway stores only its SHA-256 and looks sessions up by hash. Keys are never logged or echoed.
- **Lifetime:** the key never changes. It stays valid while any of its grants is live or still within its refresh window. Once it has none, it expires after an idle timeout of 1 hour since last use (owner's decision). When the key expires, the session ends.
- **Sessions are free** (owner's decision). Any agent may create one at any time. Unapproved requests are invisible to the owner and expire after 15 minutes, so ignoring a link is the same as it never having existed.
- **Getting a key:** the first `request_access` from an agent creates a session and returns its key in the tool result. The agent stores it in `.gw/session` in its workspace for `gw-connect`. MCP tools that act take the key as an argument, because the model cannot set MCP client headers and MCP sessions are not identities.
- **What grants authority:** only the key. The source address, the MCP session ID and any agent-supplied label never do.
- **What a session can see:** status and errors describe only the caller's own session. No tool takes a session or grant ID. Grants cannot be moved between sessions.
- **Sub-agents** (owner's decision): there is no separate mechanism. A main agent shares its session key with its sub-agents, which then act as the same session: the same grants and branch prefix, and the log attributes their actions to that session. The main agent is responsible for what its sub-agents do with it.

## 5. Grants and approval

### 5.1 Permissions

Pocket ID permissions are fixed strings of the `gateway` API, so they are classes. The concrete targets live in the gateway's request record.

**Targets** are repos, optionally narrowed to branches or PRs:
- `owner/name`
- `owner/name@branch`
- `owner/name#123`

They are never narrower than that. Commits and workflow runs are too small to approve one by one, and the owner wants no stream of approvals. Within a granted target, the gateway applies fixed rules (§6.5) rather than asking again.

| Permission | Allows |
|---|---|
| `github:read` | Fetch, and read tools (PRs, issues, CI runs and logs), on the repos named in the record |
| `github:write` | Push to the session's own branch prefix on the named repos |
| `github:pr` | Create a PR from the session's own branch, and edit or comment on the session's own PRs |
| `github:comment` | Comment on issues and PRs |
| `github:merge` | Merge PRs within the target (a repo, a base branch, or named PRs) |
| `github:ci-rerun` | Re-run workflow runs within the target (never dispatch, cancel or delete) |
| `github:issue` | Create issues and set issue state |
| `sign:commit` | Have commits signed as the owner (§7) |
| `token:use` | Use registered secrets through tokens, each bound to the destination named in the record (§6a) |
| `ssh:<box>:<account>` | Run commands (`exec`) and transfer files (`sftp`) on a configured box as that account; no interactive shell |
| `gateway:refresh` | Renew the grant after it expires, within the refresh window |
| `gateway:lifetime:3d`, `gateway:lifetime:7d` | A longer lease than the default |

### 5.1a What agents can see they may request

The tool `capabilities()` needs no grant, only a session key or none. It returns what this instance can grant:
- **Every permission class:** its plain description and the target format it takes, for example `github:write` → "push to your own branches", with target `owner/name` or `owner/name@branch`.
- **GitHub targets:** any repo the owner can reach. Repos with their own policy (protected paths, allowed bases) are listed with that policy.
- **Configured boxes and accounts** for `ssh:`.
- **Registered tokenized secrets** for `token:use` and `api:`: their names, destinations and profile, never their values.
- **Lifetimes:** the default 12 h and the refresh window, plus the longer lifetimes that exist.
- **The caller's own live grants,** when called with a session key (the same as `whoami`).

It shows inventory, never credentials or other sessions. The owner's UI is not mentioned. The served docs (§10a) point agents to `capabilities()` before `request_access`.

### 5.2 Flow

1. **The agent asks for everything up front.** The intended pattern is one request per task, listing all the access the task needs, which gives one approval. Asking again later stays possible for what the task did not foresee.
   - It calls `request_access(pairs, lifetime)`, where `pairs` is a list of (permission, target) pairs, for example `(github:write, rot256/infra@agent/…)`, `(github:pr, rot256/infra)`, `(api:openai, api.openai.com)`.
   - Targets are repos, optionally narrowed to branches or PRs (§5.1), or boxes or destinations.
   - The grant stores exactly these pairs, not every permission combined with every target.
   - The served docs (§10a) tell agents to plan the task and request its whole set at the start.
   - The gateway subtracts what the session already holds. If nothing is new, there is no approval.
   - It validates every string against its list. It never forwards `openid`, `profile`, `email`, `groups` or `offline_access`.
2. **The gateway records the request** and returns `{request_id, approve_url, status: pending, session_key (first time only)}`.
   - `approve_url` is `https://finbox.<tailnet>.ts.net/approve/<request_id>`, on the owner-only status listener (§10b). The request ID is 256 random bits (owner's decision).
   - **Agents never connect to that listener.** The tailnet ACL denies all agent hosts on its port. To an agent the URL is only text to pass on.
3. **The agent tells the owner and gives the link.** The `request_access` result says so in a fixed sentence, for example "Ask the owner to approve this request: <approve_url>". The served docs say the same: pass the link on verbatim, then wait with `access_status`. Nothing tells the agent what is behind the link or that a status page exists.
4. **The owner opens the gateway's approve page,** which the gateway renders itself, so an agent cannot forge it. The page shows:
   - each (permission, target) pair, one per line;
   - the lifetime, and whether refresh is included;
   - the session ID, what the session already holds, and its last few gateway calls;
   - a `PRIVATE READ` flag where relevant.

   The page checks the logged-in user against the approver list of every pair (§6a):
   - Rows the user may approve look normal.
   - Rows they may not approve are marked "not allowed". The page does not say who could approve them.
   - If any row is marked, **Approve** is disabled. Another approver must open the same link, or the agent splits its request.
   - The same check runs again server-side after the Pocket ID callback.
   The page offers **Continue** (a `POST` with the page's token and an Origin check) and **Decline**. Declining ends the request and `access_status` returns `declined`.
5. **Continue sends the owner to Pocket ID.** The gateway creates a pushed authorization request at that moment, so the push's short lifetime does not matter. It carries:
   - the confidential client `gateway-<instance>` and `resource=<gateway API>`;
   - the requested permission classes as scopes, never `openid`, `profile`, `email`, `groups` or `offline_access`;
   - `prompt=consent` and `max_age=0`;
   - PKCE, and a `state` tied to the request.

   The gateway then redirects the owner's browser to Pocket ID's authorize endpoint with that request URI.
   - Stock Pocket ID honours `prompt=consent` in this flow, so its consent screen lists the permissions on every approval, with no remembered-consent skip.
   - `max_age=0` and `RequiresReauthentication` require a fresh passkey assertion.
   - The device flow is not used at all. Pocket ID's `/device` page plays no part, so the `P`-code device-login trap no longer applies to approvals; Caddy still blocks that route.
6. **Pocket ID redirects back** to `https://finbox.<tailnet>.ts.net/callback` with a code. The gateway:
   - checks `state` against the open request;
   - exchanges the code with the client secret and the PKCE verifier;
   - gets an access token (12 h) and a refresh token (36 h).

   It introspects the token and requires: `active`, `client_id` = this instance, `aud` = gateway API, `sub` = the approver's user ID, `scope` exactly equal to the request, and `exp` in the future. Any difference drops the token, and the page and the agent are told.

   It then stores a grant: session, the (permission, target) pairs, approval time, lease end, tokens.
7. **The agent learns the outcome by asking.** The gateway cannot push to an agent: MCP has no server-initiated messages outside an active call. There are two ways:
   - **`access_status(request, wait_seconds)`:** a long poll that returns as soon as the request is approved, declined or expired, or when `wait_seconds` runs out. Result: `approved`, `declined`, `expired` or `pending`.
   - **`gw-connect wait <request>`:** the same as a command. It exits 0 on approval and 3 on decline or expiry. Started as a background command, it lets the harness wake the agent when it exits.

   Any operation the agent tries without the needed grant also returns a fixed error naming the missing pair. The served docs (§10a) describe this pattern.
8. **Unapproved requests expire** after 15 minutes. The gateway's own timer drops the request and `access_status` returns `expired`. The agent can ask again with a new request. The gateway never renews a request on its own.

### 5.3 Lifetime and refresh

- **Lifetimes:**
  - Default: operations stop 12 h after approval, which is the Pocket ID access-token lifetime set per client.
  - With `gateway:refresh` (requested by default), the agent can call `refresh_access` within 1 day after expiry. Pocket ID's refresh-token lifetime is 36 h. The gateway refreshes and the grant continues for another 12 h. This repeats **indefinitely** (owner's decision): a grant with refresh lives as long as the agent keeps refreshing within each window, until it is revoked or its session ends.
  - With `gateway:lifetime:*`, the gateway refreshes the Pocket ID token itself before each 12 h expiry, until the lease ends.
- **No absolute cap** (owner's decision). Revocation (§5.4) and the session's end are what stop a refreshing grant. Pocket ID's sliding refresh matches this.
- **Handling:** one refresh at a time per grant, with an atomic swap. Refresh tokens live only in the credential service's memory. No `oauth2.TokenSource`.
- **Every call is introspected** at Pocket ID; an answer may be cached for a few seconds. Failure closes.

### 5.4 Revocation

- **Per instance:** "revoke authorized app" in Pocket ID, done as the approver user. It deactivates the refresh tokens and deletes the access tokens, so introspection fails at once. It also resets the remembered consent.
- **Per grant, per session or everything:** the revoke buttons on the owner's status page (§10b).
- **By the agent itself:** `release_access` ends its own grants at once.
- **Automatic:** a grant also ends at its lease end, when its refresh window passes unused, or when its session ends.
- **On revoke or end, the gateway:**
  - drops the grant and its tokens;
  - closes the session's live SSH and git connections;
  - refuses pending operations.

### 5.5 Pocket ID configuration (by the play)

- **API `gateway`:** identifier `https://gateway.hall-andersen.dk`, the permission list of §5.1, `clientAccess=false` with no client permissions, and `allowCimdClients=false`.
- **Client `gateway-<instance>`:**
  - confidential, with the callback URL `https://finbox.<tailnet>.ts.net/callback`, PKCE required and `requiresPushedAuthorizationRequests=true` (so nobody can build an authorize URL without `prompt=consent`);
  - `IsGroupRestricted=true` with group `gateway`, which contains only the approver user;
  - `RequiresReauthentication=true` and `SkipConsent=false`;
  - `AccessTokenDurationMinutes=720` and `RefreshTokenDurationMinutes=2160`.
- **Approver:** a dedicated non-admin Pocket ID user with its own passkey.
- **Caddy:** denies `/api/device-login/*` (Pocket ID's device-login feature would hand a session to whoever started it). Approvals never use the `/device` page.
- **Alerts:** Pocket ID's audit events for remote sign-in and passkey enrolment.
- **The play asserts all of this,** including a check that approves the same permission twice.

## 6. GitHub

### 6.1 Credentials

There is no GitHub App. The credential service holds:
- **the owner's access token,** for typed REST tools;
- **the owner's SSH key,** for git with GitHub.

Both act as the owner, on any repo the owner can reach. GitHub enforces nothing beyond the owner's own rights: the gateway's checks are the boundary.

### 6.2 Git from agents

- **Rewriting remotes:** T3 sets the environment at thread start (agents cannot write `.git/config`): `GIT_CONFIG_COUNT`, rewriting `https://github.com/`, `git@github.com:` and `ssh://git@github.com/` to the gateway, plus `GIT_SSH_COMMAND="ssh -F <cfg>"` with `ProxyCommand gw-connect ssh`.
- **The gateway's SSH server** runs inside the tunnel. It needs no SSH client authentication, because the TLS layer carries the session key. It accepts only `git-upload-pack '<owner>/<repo>.git'` and `git-receive-pack '…'`, validated, and runs git without a shell. It passes only `GIT_PROTOCOL`.
- **Public repos without a grant:** the gateway fetches them anonymously, with no credential.
- **Private repos** need `github:read`. Pushes need `github:write`.

### 6.3 Push policy (pre-receive hook in the git worker)

- **Allowed refs:**
  - only `refs/heads/agent/<session>/…`;
  - no tags or notes, and no deletes;
  - creation must descend from the current default branch;
  - updates fast-forward (force within the session's own prefix: to be decided);
  - no `.github/` changes compared with the default branch (optional: to be decided);
  - protected paths per repo (for example the gateway's own role in `infra`).
- **Mirror configuration, read-only and owned by the image:**
  - `receive.denyDeletes`, `receive.denyNonFastForwards`;
  - `receive.advertisePushOptions=false`;
  - `core.hooksPath` into the image;
  - `transfer.fsckObjects`, `receive.maxInputSize`.
- **Git child processes** get a fixed environment and config: no credential helpers, no `file://` or `ext::`.
- **On acceptance, the hook asks the front for a push operation** (§6.4) carrying the exact ref updates and object IDs. The credential service then pushes to GitHub over SSH:
  - one ref per push, or `--atomic`;
  - an explicit refspec and never `+`;
  - an expected old value;
  - serialized per repo.

  The mirror updates only if GitHub accepted. If the outcome is unclear, read GitHub's ref and reconcile.
- **Mirrors:** per-repo object stores, created on demand, with a disk cap and LRU eviction. They refresh from GitHub on fetch. They are private data on an unencrypted disk.

### 6.4 Controlled use of the SSH key and token

- **No general-purpose SSH agent exists.** The credential service uses the key only for one-time operations:
  - **Recording an operation:** after the grant check (fetch) or the hook's policy (push), the front records an operation: session, repo, direction, the exact ref updates for a push, a short expiry, single use.
  - **Opening the connection:** the git worker's `GIT_SSH_COMMAND` is the gateway binary in shim mode. It asks the credential service, over a private socket, to open a connection for one operation ID.
  - **Checking the operation:** the service checks the operation is live and unused, and that git's requested command is exactly `git-upload-pack '<repo>'` or `git-receive-pack '<repo>'` for it.
  - **Dialling GitHub:** the service dials GitHub (host keys pinned) with the key in its own memory. For a push, it checks the ref updates it forwards against the operation.
- **The access token is reached only through typed tools,** each a fixed request built by the credential service after the grant check. There is no generic API pass-through.
- **Every upstream connection and API call is logged** with operation, session and grant, and rate-limited per session. Unknown or reused operation IDs are refused and alerted on.

### 6.5 Typed tools

| Tool | Permission | Notes |
|---|---|---|
| `pr_create` | `github:pr` | Head must be the session's own branch, and the base on the repo's allowed list (default branch). For an upstream repo, the head is the owner's fork. |
| `pr_edit`, `pr_comment`, `pr_review_reply` | `github:pr` | Only PRs the session created. Head and base revalidated. |
| `issue_view`, `pr_view`, `ci_runs`, `ci_log` | `github:read` | |
| `issue_comment` | `github:comment` | |
| `issue_create`, `issue_set_state` | `github:issue` | |
| `pr_merge(number, method, expected_head_sha)` | `github:merge` | The PR must be within the target: its base branch for `@branch`, its number for `#123`. `expected_head_sha` is a race guard, not an approval. It makes the merge fail if the PR changed since the agent looked. |
| `ci_rerun` | `github:ci-rerun` | Only runs whose head branch or PR is within the target. Runs triggered by `workflow_dispatch`, `schedule`, `release` or a tag are never re-run. |
| `fork_create` | `github:write` | The owner's fork of an upstream repo. |

Rules for every tool:
- **Parameters:** `owner/repo` is validated by regex and checked against the grant's targets. Every path segment goes through `url.PathEscape`. Numbers are integers.
- **Read results** carry the author and `author_association` per item. Text from non-collaborators is left out unless the agent asks.
- **`ci_log`:** fetched server-side, with no credential sent to the redirect target. Compressed and expanded sizes are bounded, and the result is a failed-job excerpt.

T3's own GitHub tools (PR linking, checks, `t3_project_clone`) run on the gateway's typed tools under the calling thread's grants. Their current use of the shared `gh` login ends.

## 6a. Tokenized secrets (API keys): generic substitution (added after the v2 review started)

One generic mechanism replaces per-provider proxies. The owner registers secrets: the OpenAI, OpenRouter and Boundless keys, and any later one. Agents get **tokens** standing in for them. The gateway substitutes the real secret only in a request to the **destination that was approved together with that token**.

Prior art: Fly.io's `tokenizer` (secrets sealed to allowed hosts, injected by a proxy).

### Registered secrets

Only the owner registers them, through sops and the play, never through an agent. Each entry has:

| Field | Meaning |
|---|---|
| `name` | For example `openai`, `openrouter` or `boundless`. |
| `destinations` | The origins it may be sent to: exact `https://host[:port]`, for example `https://api.openai.com`. |
| `inject` | Where it goes: one header and format, for example `Authorization: Bearer {}`, `x-api-key: {}` or a named query parameter. Never the body, path or host. |
| `paths` (optional) | A method and path allowlist or denylist for that destination, for example deny OpenAI's files, vector stores, stored-completion listing, conversations, batches and fine-tuning. |

### Per-credential policy

Each registered credential has its own settings (owner's requirement):

| Field | Meaning |
|---|---|
| `approval` | Who can approve this credential (owner's requirement):<br>- `none`: granted at once, with no link and no Pocket ID step. The point is only to keep the raw secret out of agent context; the owner accepts that any session may use it.<br>- a list of approvers, as Pocket ID user IDs (or a Pocket ID group). The default is the owner alone.<br><br>The same field applies to every permission class, not only tokenized secrets, for example a box's `ssh:` or a repo's `github:write`. |
| `lifetime`, `refresh` | Per-credential defaults that override the instance defaults. |
| `destinations` | Exact origins. Owner-listed private or tailnet addresses are allowed for this credential, with a pinned upstream CA. Example: hexa's k3s API, `https://100.75.248.84:6443`, with its cluster CA. The public-address rule in the checks below applies only to destinations not explicitly listed. |
| `upgrade` | Whether HTTP `Upgrade` connections (WebSocket or SPDY) are proxied. The Kubernetes API needs this for `exec`, `logs -f` and `cp`. |

Approval-free grants are logged and revocable like any other, and shown on the sessions page.

**Several approvers:**
- **The check:** after the Pocket ID round trip, the gateway requires the token's `sub` to be on the approver list of *every* pair in the request. A request mixing credentials with different approver lists is split into one approval per approver set.
- **Pocket ID:** the `gateway` group on the client contains every possible approver. The per-credential lists are enforced by the gateway, because Pocket ID restricts by client, not by permission.
- **UI roles:** the owner sees everything. Any other approver who logs in sees only the approve pages for requests they may approve: no sessions page, no log, no unlock, no revoke-all.
- **Tailnet ACL:** the approvers' devices are allowed to the owner-UI port.
- **Note:** a `sign:commit` approver other than the owner would be approving signatures in the owner's name. Keep it owner-only unless that is intended.

**Example: devbox.** The `devbox` CLI drives hexa's k3s API through `kubectl`, with a bearer token in `~/.kube/config`.
- Register that token with `approval: none`, the k3s destination with its CA, and `upgrade: true`.
- The agent's kubeconfig points to `https://gateway.internal/fwd/https/100.75.248.84:6443` with a `gwt_…` token. Kubernetes clients accept a server URL with a path prefix.
- The real token never enters the sandbox. A leaked `gwt_` token works only through the gateway, on the tailnet, while its session lives.

**Example: Boat.** The `boat` CLI reads `BOAT_API_KEY` and `BOAT_API_URL` and sends `Authorization: Bearer` (read from the binary on the agent box). Today T3 puts the real `BOAT_API_KEY` into every agent's environment.
- Register the key with `approval: none` and Boat's API origin as the destination.
- Agents run `boat` with `BOAT_API_URL=https://gateway.internal/fwd/https/<boat api host>` and `BOAT_API_KEY=gwt_…` from their session's grant. T3 stops injecting the real key.
- The exact API origin is still to be confirmed from Boat's docs or traffic.
- **Caveat:** the API is covered, but whatever the API hands out goes to the agent: SSH access to a sandbox, or the `ai` credentials-proxy settings. The same is true for devbox boxes.

`devbox registry-login` gives a box the registry password *inside the box*. Tokenization cannot cover a secret that must sit inside a VM. That needs a separate design, for example the gateway minting a per-box registry credential.

### Permission and approval

- **Permission:** `token:use`. The request record (the `request_access` tool result) names the exact pair or pairs: secret `openai` → `https://api.openai.com`. The grant binds to those pairs only.
- **The token:** on approval, the agent gets one ephemeral token per pair: `gwt_…`, 256 bits, stored hashed. It is bound to session, grant, secret and destination, and ends with the grant.

### Use

The agent points its SDK's base URL at the gateway's forwarding path and uses the token as the API key:

```
OPENAI_BASE_URL=https://gateway.<tailnet>/fwd/https/api.openai.com/v1
OPENAI_API_KEY=gwt_…
```

This is an explicit reverse-proxy URL, not an HTTPS forward proxy, so there is no TLS interception and no gateway CA on the agent box.

### Gateway checks, per request

1. **The destination** in the path must be exactly one of the token's approved destinations. A token presented for any other destination is refused and alerted on: that is an exfiltration attempt.
2. **Substitution:**
   - The gateway replaces the token only in the secret's declared `inject` position, and requires it to be there.
   - A token anywhere else in the request (another header, the query, the body) is refused. This stops a token from being reflected through a field the API stores and echoes back.
   - All other credential-like headers are removed.
3. **Destination safety:**
   - https only, with normal certificate verification.
   - Redirects are never followed with the secret.
   - The destination's resolved addresses must be public: no loopback, RFC 1918, tailnet or link-local addresses. That keeps the gateway from becoming a path into finbox's network, including Pocket ID.
4. **Response redaction:** if the real secret appears in a response (header or body, raw or base64), the gateway replaces it and alerts. This is a fallback, not a guarantee.
5. **Rate limits** per token.
6. **Log:** session, grant, secret name, destination, method, path and status. No bodies.

### What the owner must accept per secret

The token carries the secret's full power at that destination, apart from the optional path rules. So register only secrets that cannot create other secrets or reveal themselves: OpenAI project keys and ordinary OpenRouter keys, never admin or provisioning keys. Set budgets at the provider.

All sessions using the same secret share the provider-side account. Deny listing endpoints where shared objects would cross sessions.

### Inference profile, on top of tokenization

Secrets for OpenAI-compatible inference APIs (OpenAI, OpenRouter, and others speaking the same API) can carry `profile: inference`. That adds provider-aware controls where generic substitution is blind, mainly cost:

- **Short base URL:** `https://gateway.<tailnet>/p/<name>/v1`.
- **A preset path allowlist:** responses, chat completions, embeddings and models, plus `GET`/`DELETE` on response IDs the session created. Everything that stores or lists shared objects is denied.
- **Body checks:**
  - the `model` must be on the grant's list;
  - output-token fields are capped;
  - `store` is forced off unless the grant allows it;
  - streams get `stream_options.include_usage`.
- **A budget per grant,** in tokens or currency, named in the request record. The gateway counts `usage` from each response or final stream event, using OpenRouter's reported `usage.cost` where present or a price table otherwise. It refuses with a fixed error once the budget is spent.
- **Log additions:** model and usage.

Secrets without a profile (for example Boundless, until its API is known) use plain tokenization.

### Not for GitHub

The owner's GitHub token stays behind typed tools (§6.4). At `api.github.com` its full power is the owner's whole account, so a destination binding limits nothing.

## 7. Commit signing (as the owner)

- **Setup:** T3 sets `gpg.format=ssh`, `gpg.ssh.program=gw-sign` (a mode of `gw-connect`), `user.signingKey=key::<public key>` and `commit.gpgSign=true`. Name and email stay the owner's.
- **Signing:** the gateway signs with a dedicated key registered on the owner's GitHub account, so commits show as Verified by the owner. It builds the SSHSIG signature itself (Ed25519).
- **Signing is its own capability** (owner's decision), independent of repo access. A live `sign:commit` grant is the only authority. Checks:
  - namespace `git`;
  - the payload parses as a commit;
  - no tags;
  - author and committer exactly the owner's identity.

  There is no parent or repo rule. The signed commit object goes back to the agent, which has egress. It shows as Verified by the owner wherever it is later pushed, even into repos the gateway never touched.
- **Log:** the computed commit hash, with session and grant. This is the only record telling agent commits from the owner's own.

## 8. SSH to boxes

- **Agent side:** `ssh -F <cfg> <box>` with `ProxyCommand gw-connect ssh/<box>`.
- **Gateway:** checks `ssh:<box>:<account>`, terminates SSH inside the tunnel, and connects to the box with a per-box key from the credential service.
  - Key exchange `mlkem768x25519-sha256`, with the box host key pinned.
  - On the box, `authorized_keys` uses `from="<gateway>"` and `restrict`.
- **Channels** (owner's decision): `exec` (one command per call, each command line logged) and the `sftp` subsystem only. No interactive shell, no PTY requests. Also refused: port forwarding, agent and X11 forwarding, and any environment variable outside a short list.
- **Connections end** when the grant ends or is revoked.
- **The box account defines what is possible:** no sudo, no secrets, limited egress.
- **Logged:** connect, disconnect, exec lines, byte counts.

## 9. CI (not enforced)

- **Not checked:** the gateway does not check repos' CI settings.
- **What this means:** a `github:write` grant means the agent's code may run in that repo's CI, with that CI's secrets, triggered as the owner.
- **The owner's guidance for their own repos:**
  - `GITHUB_TOKEN` read-only;
  - no self-hosted runners reachable from agent branches;
  - no cloud OIDC trust for agent refs;
  - Actions may not approve PRs.

## 10. Secrets on the host

- **At rest:** the SOPS-encrypted config (§12a). Its age identity is encrypted to finbox's TPM with `systemd-creds`, with the PCR set chosen deliberately.
- **At start:** the age identity is loaded with `LoadCredentialEncrypted=` into the credential service only, read as root before dropping privileges. Never in environment variables or volumes. The config is decrypted in memory.
- **In memory:** `MemorySwapMax=0`, `LimitCORE=0`, `Ulimit=core=0`, and `PR_SET_DUMPABLE=0` in every gateway process (git children stay dumpable but hold no secrets). Disable hibernation.
- **Container:**
  - `UserNS=auto`, `DropCapability=all`, `NoNewPrivileges`, `ReadOnly`, seccomp;
  - a pinned minimal image with git;
  - a dedicated network with an egress allowlist (GitHub, the destinations of registered secrets, the Pocket ID vhost, configured boxes);
  - the published port bound to finbox's tailnet address only.
- **Instances:** one instance, never on a host where agent code runs. A second instance requires a shared policy version, an emergency stop and a central log first.

## 10a. Documentation served to agents

The gateway serves its own documentation, so agents can learn how to use it without the owner explaining:
- **Format:** MCP server instructions, plus a `docs(topic)` tool and MCP resources.
- **Contents:**
  - setup (`gw-connect`, git and SSH configuration, signing);
  - every tool and permission;
  - the approval and refresh flow;
  - the error codes and what to do about each;
  - this instance's limits.
- **Rules:**
  - The documentation is static text built into the image, versioned with the binary. It includes no agent-supplied or upstream data and no information about other sessions.
  - It is readable without a grant, but still requires the TLS endpoint.

## 10b. Owner status page (not documented to agents)

A small read-only web page for the owner.

**While the config is locked** (a key must be entered, §12a), the page shows only an unlock form, served by the credential service.

**Look:** a clean, light, Tailscale-admin-like style with a terminal touch: monospace for identifiers and a status bar. See [mockups/approval-ui.html](mockups/approval-ui.html). It uses only embedded CSS (no web fonts, no scripts), served from the binary under the CSP.

**Once unlocked, it shows** (pending requests are never listed; a request is seen only through its approve link):
- live sessions as a tree: each session, its grants beneath it, and each grant's permissions beneath that. Every grant shows when it was approved, when it was last used, and when it expires.
  ```
  Session 7f3a…  (created 09:12, key idle 4 min)           [revoke session]
  | - Grant 1  approved 09:14 · last used 11:02 · expires 21:14   [revoke grant]
  | .--- github:write  rot256/infra@agent/7f3a/fix-backup
  | .--- github:pr     rot256/infra
  | - Grant 2  approved 10:40 · last used never · expires 22:40                       [revoke grant]
  | .--- api:openai    api.openai.com
  ```
- credentials configured: name, type, when loaded and the public-key fingerprint where there is one. Never values, prefixes or hashes of secrets;
- registered tokenized secrets and boxes;
- a rolling tail of the log.

**Access:**
- **Its own listener,** separate from the agent endpoints, on its own port. HTTPS only, with the same TLS 1.3 and X25519MLKEM768. Current Chrome and Firefox support that key exchange; check Safari on the owner's devices. There is no plain-HTTP port, not even a redirect.
- **Certificate: a Tailscale certificate** (owner's decision). It is a Let's Encrypt certificate for finbox's tailnet name (`finbox.<tailnet>.ts.net`), obtained with `tailscale cert` and renewed by a timer before it expires. Browsers trust it with no setup.
  - **The gateway loads it from tailscaled's certificate directory at start and on each renewal,** independently of the SOPS config, so it works while the config is locked.
  - **The trade-off, accepted for this page only:** the name appears in Certificate Transparency logs, and a public CA or Tailscale could issue for it. The agent port keeps the private `.internal` CA, which only the owner's key can issue for.
- **Tailnet only:** it listens only on finbox's tailnet address, never on the LAN or public interfaces, and the tailnet ACL allows only the owner's devices to that port. Pocket ID never connects to it: the login and approval redirects travel through the owner's browser, which is on the tailnet. The Pocket ID login (below) is the access control on top.
- **Login with Pocket ID** (owner's decision, replacing "no login"). Every page on this listener, including the approve page and the unlock form, requires a login session.
  - **Client:** a separate Pocket ID client, `gateway-<instance>-ui`. It is public, with PKCE, so its settings can live in the unencrypted part of the config and login works while the config is still locked.
  - **Flow:** authorization code with PKCE (S256), `state` and `nonce`, scopes `openid` only, and the redirect URI `https://finbox.<tailnet>.ts.net/login/callback`. Group-restricted to `gateway`.
  - **What the gateway accepts:** only tokens from its own callback, carrying its own PKCE verifier. The ID token's issuer, audience, nonce and expiry must check out, and `sub` must be the approver.
  - **Who can sign in:** three layers, each enough to refuse a stranger.
    1. **Pocket ID:** the UI client is group-restricted (`IsGroupRestricted`) to a group, for example `gateway-ui`, containing the owner and the approvers. Anyone else is refused at Pocket ID and never gets a token. The play manages the group.
    2. **Gateway:** after the callback, the ID token's `sub` must appear in the gateway's own config, either as an owner (`ui.owners`) or as an approver on some credential (§6a). That sets the role: owner (everything) or approver (only approve pages they may act on). Anyone else gets "not authorized" and no session, even if the Pocket ID group is misconfigured.
    3. **Network:** the tailnet ACL admits only those people's devices to the port.
    
    Approving a request is checked separately: the approver must be on every pair's list, and must sign in with a fresh passkey.
  - **Session:** a random session cookie (`__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Strict`), held in memory, lasting for example 12 h. "Log out" drops it.
  - **Approving still needs its own Pocket ID round trip,** with `prompt=consent` and a fresh passkey (§5.2). The login only lets the owner see pages and revoke; it never grants anything.
  - **The tailnet ACL still keeps agents off this port.** The login is a second layer.
- **Agents are not told** about it: it is left out of the served docs, MCP instructions and error messages, so they do not mistake it for something they should use. It is not a security control.

**Rules:**
- **One kind of action: revoke.** A button on each grant ends that grant, one on each session ends the session (its key, grants, any open request and live connections), and one ends all sessions. **The page never grants anything:** there is no approve, extend or add button, Approval happens only in Pocket ID (§5.2). Nothing on the page can add access.
  - **Protection against cross-site requests:** any page open in the owner's browser could otherwise make it submit a revoke to this port. Revokes are therefore `POST` requests carrying a random per-page token, and the gateway also requires an `Origin` header equal to the page's own origin.
  - **Logging:** every revoke is logged.
- **Agent-controlled strings are always HTML-escaped and never rendered as links.** That covers repo and branch names, exec command lines and PR titles. Without this, the page would let an agent inject content in front of the owner.
- **A strict Content Security Policy:** `default-src 'self'`, no inline script.
- **Live updates** by polling or server-sent events from the same origin.
- **It runs in the front process** and reads only non-secret state. It has no path to the credential service. A revoke goes through the same internal call as an expiry.

## 11. Logging

Every request, grant, approval, operation, upstream call, signature and SSH session is logged, with session, grant, approver, repo, refs, object IDs and outcome. No secrets. The log is shipped off finbox.

## 12. Implementation

- **Language:** Go, using the standard library plus `golang.org/x/crypto` (ssh), `golang.org/x/sys` and the official MCP go-sdk. GitHub REST is called with `net/http`, not go-github, because go-github does not escape path segments.
- **Repo `rot256/agent-oidc-gateway`:** CI runs `gofmt` check, `go vet`, `govulncheck` and tests, with actions pinned by SHA and Dependabot for modules and actions. Only well-trusted, maintained components.

## 12a. Configuration: one SOPS-encrypted YAML file per instance

All configuration and credentials for an instance live in one YAML file, `gateway.sops.yaml`, encrypted with sops in the infra repo. Secret values are encrypted; non-secret keys may be left in the clear with sops' `encrypted_regex`.

**The gateway decrypts it itself, in memory:**
- **Recipients:** the file is encrypted to the owner's age key and to one age key per instance, set in `.sops.yaml` creation rules for that file only. An instance can decrypt its own config and nothing else in the infra repo.
- **Two keys for the instance, both required** (owner's decision). sops encrypts the file with two key groups and `shamir_threshold: 2`. Decrypting needs a key from each group:

  | Key group | The instance's key | The owner's key |
  |---|---|---|
  | A | age identity sealed to finbox's TPM (`systemd-creds encrypt --with-key=tpm2`, loaded with `LoadCredentialEncrypted=`) | the owner's age key |
  | B | a key file kept in the gateway container's own volume, never in the image (root-only, mounted read-only into the credential service) | the owner's age key |

  The owner's key is in both groups, so the owner alone can still decrypt and edit. The instance needs both its TPM-sealed key and its container key. This is a native sops feature, so there is no custom cryptography.

  The container key is an age identity, which is a secret file just like a symmetric key would be. sops supports age, PGP and KMS recipients, not raw symmetric keys.

  **Any combination is possible.** sops key groups combine like this:
  - **Within a group, keys are alternatives (OR).** Any one key in the group unlocks that group's share.
  - **Across groups, a threshold** (`shamir_threshold: k`) says how many groups must be unlocked.
  - **Key types can be mixed in a group:** age, PGP, AWS, GCP or Azure KMS, HashiCorp Vault transit, HuaweiCloud KMS.

  With one group per clause and the threshold set to the number of groups, any AND/OR policy can be expressed (no NOT). A key that should work alone, like the owner's, goes in every group. A k-of-n policy uses the threshold directly. Examples:
  - "TPM and container key": two groups, threshold 2 (the table above);
  - "TPM and (container key or KMS)": group A holds the TPM key, group B holds the container key and the KMS key, threshold 2;
  - "any 2 of TPM, container key, KMS": three groups, threshold 2.

  **A passphrase entered by the owner** can be one of these keys (owner's requirement). **The passphrase key is an [age-plugin-sym](https://github.com/rot256/age-plugin-sym) recipient** (owner's decision). It is a symmetric age recipient: Argon2i (the data-independent variant) derives a key-encryption key from the passphrase and a fresh 32-byte salt per stanza, and ChaCha20-Poly1305 wraps the age file key under it. The operator supplies only a passphrase; there is no age key and no key file, and no public-key assumption is involved.
  - **SOPS:** the sops file lists the `age1sym1…` recipient in a key group like any other recipient.
  - **In the gateway:** the passphrase entered in the UI becomes an in-process identity through the plugin's importable `sym` package (`sym.NewIdentity(passphrase)`, an `age.Identity`). The plugin binary is not run as a subprocess, and the passphrase is never written to a file.
  - **Changing the passphrase** is a normal sops recipient update. The salt is per stanza, so no salt lives in the config.
  - **Handing identities to sops:** they are passed through sops' age key source API as parsed identities, not through the `SOPS_AGE_KEY` environment variable. A child process started during decryption therefore cannot inherit them.
  - **How it works:** sops has no passphrase recipient, so the "passphrase key" is the age-plugin-sym recipient described above.
  - **Starting locked:** if the policy needs it, the gateway starts locked. The status page's listener (§10b) then shows only an unlock form, and agents get a fixed `locked` error.
  - **Unlocking:** the owner enters the passphrase. The credential service builds the sym identity from the passphrase, adds the identity to the others it holds, decrypts the config, and becomes ready. It then discards the passphrase and the identity.
  - **Who handles the form:** the credential service serves the unlock form itself, through a socket the front proxies without reading the body, so the front never sees the passphrase.
  - **While locked, the page still requires the Pocket ID login** (the UI client needs no secret). In addition:
    - the tailnet rule that admits only the owner's devices is the access control;
    - the passphrase itself is the credential;
    - Argon2i's cost limits guessing. No extra rate limit.
  - **Examples of policies it allows:**
    - "TPM and passphrase": a restart always needs the owner;
    - "(TPM and container key) or passphrase": unattended restarts work, and the passphrase is a fallback when the TPM binding breaks, for example after a firmware update changes PCR 7.
  - **Every restart under a policy that needs the passphrase waits for the owner.** That is an availability cost to choose knowingly.

  **Keys entered in the UI.** The status page's TLS certificate is managed outside the gateway (Tailscale, §10b), so the page works while the config is locked. The unlock form can therefore accept any key the policy allows to be entered by hand:
  - a passphrase for the age-plugin-sym recipient;
  - a pasted age secret key (`AGE-SECRET-KEY-1…`), if the config names that recipient as UI-supplied.

  The form shows which keys are already loaded (for example "TPM key loaded") and which group still needs one. Entered keys are used for the one decryption and then discarded.

  **What the gateway needs:**
  - every key a policy uses must be reachable at start. A KMS needs its own credential, which is itself TPM-sealed on finbox;
  - the instance's allowlist of key types and recipients (the restriction above) must match the file's policy.

  Decryption happens only at start, so a KMS outage stops a restart, not a running gateway.

  **What the second key adds:** someone who can use the TPM but cannot read the container's files gets nothing, for example a process or container on finbox given TPM access, or a boot of another OS that unseals PCR 7 but does not know where the volume is. It adds nothing against root on the running host, or against someone holding the whole unencrypted disk and the machine, who has both.
- **Deploy:** the play copies the still-encrypted file. Plaintext never exists on disk, in the play's logs or in temporary files, and the previous per-secret split is unnecessary.
- **At start,** the credential service decrypts the file in memory and hands the front and the git worker their non-secret parts. The git worker gets none of the secrets.

**Strict loading:** unknown keys, duplicate keys and missing values are errors, and the gateway refuses to start. The sops MAC must verify.

**Decrypting SOPS in Go: the official package** `github.com/getsops/sops/v3/decrypt` (owner's decision), maintained by the SOPS project.
- **Why:** its decrypt path supports every SOPS key backend (age, PGP, AWS, GCP and Azure KMS, HashiCorp Vault), so the instance key can later move from a TPM-sealed age key to a KMS without code changes.
- **Cost:** a broad dependency tree, about 73 direct requirements including the cloud SDKs. Keep it pinned, under Dependabot and `govulncheck`, and review updates.
- **Restriction:** before decrypting, the gateway checks the file's `sops:` metadata against the key types its unit is configured for. A file naming unexpected recipients or key services is refused, never contacted.
- **Environment hygiene:** sops' age backend finds identities through environment variables and default paths: `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_KEY_CMD` (runs a command), `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_CMD`, `~/.config/sops/age/keys.txt`, and `~/.ssh/id_ed25519` or `id_rsa`. Verified in sops' `age/keysource.go`. Before decrypting, the credential service clears every `SOPS_*` variable, reads both identity files (from `$CREDENTIALS_DIRECTORY` and the container volume), sets them only in-process as `SOPS_AGE_KEY` for the decrypt call, then unsets it. Go's `os.Setenv` without cgo changes only the process's own copy, never what `/proc/<pid>/environ` shows., and runs with a `HOME` that has no `.ssh` or `.config/sops`.

**YAML parser:** the Go standard library has none. `gopkg.in/yaml.v3` was archived in 2025; its maintained successor is `go.yaml.in/yaml/v3` (the YAML organisation). Not yet verified.

Example, decrypted view (values marked `!secret` are the ones sops encrypts):

```yaml
instance: finbox
listen: { addr: 100.x.y.z:8443, cert: /etc/gateway/tls/cert.pem, key: !secret tls_key }
status_page: { addr: 100.x.y.z:8444, cert: /var/lib/tailscale/certs/finbox.<tailnet>.ts.net.crt, key: /var/lib/tailscale/certs/finbox.<tailnet>.ts.net.key }   # tailnet ACL: owner devices only
ui: { owners: [6f1c…], group: gateway-ui }   # Pocket ID sub(s) with the owner role; approvers come from credentials' approval lists

pocketid:
  issuer: https://auth.hall-andersen.dk
  api: https://gateway.hall-andersen.dk
  client_id: gateway-finbox
  client_secret: !secret pocketid_client_secret
  approver_sub: 6f1c…              # the approver user's ID; tokens for anyone else are refused


lifetimes: { access: 12h, refresh_window: 24h, session_idle: 60m }

github:
  token: !secret github_token
  ssh_key: !secret github_ssh_key
  host_keys: [ "ssh-ed25519 AAAAC3…", "ecdsa-sha2-nistp256 …" ]
  identity: { name: Mathias Hall-Andersen, email: mathias@hall-andersen.dk }
  repos:                            # optional per-repo policy; any repo is grantable
    rot256/infra: { protected_paths: [roles/gateway/, roles/pocketid/, .sops.yaml, secrets/], allowed_bases: [main] }
  push: { force_own_prefix: false, deny_github_dir: true }

signing: { key: !secret signing_key }

boxes:
  buildbox:
    host: buildbox.tailnet:22
    host_key: "ssh-ed25519 AAAA…"
    accounts: { agent: { key: !secret box_buildbox_agent } }

secrets:                            # tokenized secrets (§6a)
  openai:
    value: !secret openai_key
    destinations: [ https://api.openai.com ]
    inject: { header: Authorization, format: "Bearer {}" }
    profile: inference
    models: [ gpt-6.2-sol, gpt-6-luna ]
  devbox-k3s:
    value: !secret devbox_k3s_token
    destinations: [ https://100.75.248.84:6443 ]
    upstream_ca: !secret devbox_k3s_ca      # pinned cluster CA
    inject: { header: Authorization, format: "Bearer {}" }
    approval: none
    upgrade: true
  boat:
    value: !secret boat_api_key
    destinations: [ https://<boat api host> ]     # to confirm
    inject: { header: Authorization, format: "Bearer {}" }
    approval: none
  openrouter:
    value: !secret openrouter_key
    destinations: [ https://openrouter.ai ]
    inject: { header: Authorization, format: "Bearer {}" }
    profile: inference

limits: { mirror_disk: 50GiB }
```

## 12b. Round-2 review fixes

These come from three reviews of v2: [v2-mythos.md](reviews/v2-mythos.md), [v2-astra.md](reviews/v2-astra.md) and [v2-workflow.json](reviews/v2-workflow.json). They apply to the sections named, and take precedence where they are more specific.

1. **Repo identity (§5.1, §6):** every target resolves to GitHub's numeric repository ID at request time. The record shows the canonical `owner/name`. Grants, per-repo policy, mirrors and PR ownership are keyed by ID. A request spelled differently from the canonical name (case, an old name that redirects) is refused, so `rot256/Infra` cannot bypass `rot256/infra`'s protected paths.
2. **Push policy runs in the credential service (§2, §6.3–6.4):**
   - The front opens the receive transaction from the authenticated session.
   - The credential service parses the receive-pack ref-update commands itself, and runs the ref and path policy itself against a read-only view of the quarantined objects and GitHub's current refs.
   - The git worker can only consume an operation the credential service issued. It cannot propose one.
3. **Separate stores (§6.2–6.3):**
   - Anonymous public fetches use their own store, filled only from an anonymous upstream fetch, and are never served from a mirror filled with the owner's credentials.
   - Mirrors are keyed by repo ID.
   - When a repo's visibility changes, its store is dropped.
4. **Push transactions (§6.3):** one ref per push. The operation is journalled in memory before GitHub is called. If the outcome is ambiguous, GitHub's ref is read and the mirror reconciled before the agent gets an answer.
5. **Revocation of live work (§5.4, §8):**
   - Every grant and session carries a cancellation context covering open SSH channels, git transfers, pollers and queued operations. Revoking or expiring one cancels them.
   - Grants with live connections are re-introspected at a fixed interval (for example 60 s), so a Pocket ID-side revoke ends quiet shells within that interval.
   - "Revoke all" also cancels pending requests and in-flight authorization callbacks.
6. **What a narrowed target restricts (§5.1):** `@branch` and `#123` narrow the write-side permissions (`github:write`, `github:pr`, `github:merge`, `github:ci-rerun`). `github:read` is always repo-wide.
7. **Gateway-written content (§6.5):**
   - The credential service records the IDs of every comment, PR and issue created through the gateway, with the session.
   - Read tools label those items "written via the gateway by session X" instead of trusting `author_association: OWNER`.
   - Issue tools check the object type, so they never act on PRs, and send minimal endpoint-specific bodies.
   - Read tools do not follow redirects, and they drop cross-references to repos outside the grant.
8. **Signing log (§7):** log the SHA-256 of the exact signed payload bytes and of the signature, with session and grant, not only the commit ID. The commit's signature header can be re-serialized without breaking the signature, which changes the commit ID. Reproduced with git 2.47.3.
9. **Tokenized secrets (§6a):** a separate forwarder process holds the registered API secrets and does the substitution and forwarding. Neither the front nor the GitHub credential service holds them.
10. **Unlock passphrase (§12a, §10b):** the unlock listener is terminated by the credential service itself, on its own port, with its own TLS key. The front never sees the passphrase.
11. **Approver account (§5.5):**
    - Turn off Pocket ID's emailed one-time-code login for the approver user.
    - The approver is not an admin, and has no admin-minted API keys.
    - The play installs the gateway API's permissions as *user-delegated* permissions on the client, and leaves client-subject permissions empty.
    - Pocket ID pushes no alerts, so the "alerts" in §5.5 are dropped.
12. **SSH boxes (§8):**
    - `AuthorizedKeysFile` points to a root-owned path outside the account's home, so the account cannot add its own login keys.
    - Password login is off, and the box accepts SSH only from the gateway.
    - At session end, all processes of the session's box account are killed.
    - Channel and request types are checked on every channel, and unknown global and channel requests are refused.
13. **Startup (§10):** the credential service runs as a native systemd unit, as its own user from the start, with `LoadCredentialEncrypted=`. It is not inside the user-namespaced container. The front, the git worker and the forwarder run in containers and reach it over a Unix socket.

## 13. Accepted risks (owner decisions)

- The session key is in the agent's context and transcript. Agent separation therefore depends on the box hiding transcripts.
- GitHub sees the owner with full rights, so there is no GitHub-side backstop for the repo limit, the ref policy or workflow-file changes.
- CI behaviour is not enforced (§9).
- Commits are signed as the owner, and signing is independent of repo access. A `sign:commit` grant yields owner-Verified commits that can end up anywhere, and attribution rests on the gateway's log.
- The gateway enforces nothing about which parts of the sops file are encrypted. sops' MAC does not bind the key names of plaintext entries, and the bootstrap fields are read before decryption. Someone who can write the deployed file can therefore move plaintext approval rules or change plaintext bootstrap fields undetected. Encrypting those sections (sops' default) binds them.
- A grant with `gateway:refresh` (the default) can be refreshed indefinitely without the owner; only revocation or the session's end stops it.
- Pocket ID's consent screen shows permission classes; the exact repos, branches and PRs are shown only on the gateway's approve page.

## 14. Open decisions

- Later (owner, deferred): keep the commit-signing key and SSH keys on a YubiKey (the owner's YubiKey Nano) instead of in the credential service's memory.

- Force-push within the session's own prefix.
- The `.github/` hook rule.
