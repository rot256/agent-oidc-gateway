# Credential gateway for agents: design

This document describes the architecture, threat model, protocol flows, and configuration of `agent-oidc-gateway`.

## 1. Purpose and threat model

Autonomous agents act on GitHub repositories, APIs, and SSH hosts on behalf of an operator. The gateway holds the operator's credentials on a host separate from the agents, and agents use them only through the gateway. The gateway restricts credential use to approved permissions and targets and records audit events. Requests require approval from an authorized user signed in through the OIDC provider unless covered by an approval-free rule. The provider controls passkey and MFA requirements.

Assumptions:

- **Agents are untrusted.** They run untrusted model output, can be prompt-injected through issue text, web pages, and repository content, and may have general internet egress. Isolating agent workspaces and transcripts from one another is the responsibility of the agent host and harness, outside the gateway; the gateway must not be the weak link between agent sessions.
- **An agent may hold its own gateway session key in its context.** That is by design.
- **Approvers** are humans authenticating at an OIDC identity provider (such as Pocket ID at `idp.example.com`). A top-level access list maps credential groups and built-in UI permissions (`gateway:sessions`, `gateway:revoke`) to `user:` and `idp:` principals (§5.6).
- **The gateway runs on a host separate from the agents.** It is never exposed to the public internet. Apart from the owner/approver web UI (§10b, reachable only from operator devices), it only connects out (to the OIDC provider, GitHub, registered API destinations, and configured SSH hosts), and only agents connect in over a private network or overlay.

Out of scope for the gateway: what CI workflows do with code an agent pushes (§9), and isolating agent processes on the agent host.

## 2. Components

```
agent host (sandboxed agents)                  gateway host                                        outside
  MCP client ─── TLS 1.3 X25519MLKEM768 ──▶  listeners (MCP and direct SSH) ─┐
  ssh / git  ─── SSH mlkem768x25519 ──────▶  (session keys, policy, log)           │
    (git, box SSH, commit signing)            Git handler (mirrors, pre-receive)     │──▶ GitHub (SSH key, token)
                                              credential service (keys in memory) ──┘──▶ SSH hosts (per-account keys)
                                              API proxies (scoped tokens)        ────▶ registered API destinations
                                                     │ OIDC login (discovery, PKCE S256, ID token)
                                                     ▼
                                              OIDC provider (e.g. Pocket ID)
```

The MCP and UI HTTPS listeners, the direct SSH listener, the Git handler, the API proxies, and the credential service run in one gateway process.

- **Listeners:** authenticate MCP clients and SSH user certificates, serve the approval UI, and route requests to the appropriate handler.
- **Credential service:** an in-process Go interface manages SOPS unlock, decrypted configuration, sessions, grants, renewal, and revocation. Handlers consult it when authorizing credential use.
- **Git handler:** manages mirrors and runs Git subprocesses. Private, single-use Unix sockets connect the pre-receive hook and upstream SSH helper back to the gateway. The GitHub SSH key stays in the gateway process.
- **API handlers:** substitute registered secrets, enforce Hetzner policy, broker Cloudflare tokens, and serve temporary AWS credentials.

The listeners and handlers share an address space with decrypted credentials, including upstream keys and tokens. A compromise of the gateway process can expose those credentials, and grant checks do not isolate them from code running in that process. Moving credential handling and Git work into separately isolated processes, with credential operations exposed over a Unix socket, is future work.

## 3. Transport

- **TLS:** every gateway HTTPS endpoint requires TLS 1.3 only, with `CurvePreferences` limited to `X25519MLKEM768`. There is no plain-HTTP listener. Use ECDSA certificates. Clients authenticate with bearer tokens on MCP and OIDC sessions in the UI.
- **Network allowlists:** the gateway hostname is allowlisted for agent egress, while direct agent egress to the OIDC provider (`idp.example.com`) is blocked; approvers' browsers and the gateway reach the OIDC provider. Any filtering proxy on the agent host must tunnel with CONNECT rather than intercepting TLS.
- **Upstream connections:** the gateway requires hybrid key exchange for box SSH. The default outbound HTTPS configuration, including the proxy transport, allows TLS 1.2 and later and prefers hybrid key exchange when offered.

### TLS certificates

Configure an ECDSA certificate and key for each HTTPS listener. The UI always uses file paths. With non-interactive startup the agent listener also supports an encrypted inline PEM key in `listen.key`. Locked startup uses a file path for that key. File-backed certificates reload on SIGHUP or file changes. You can use Tailscale, ACME, or a private CA. This example creates a CA with a DNS name constraint for `.internal` and issues both leaf certificates. Run it in Bash for process substitution. Keep private keys at mode `0600`.

```bash
umask 077

# 1. Create a private ECDSA P-256 root CA restricted to .internal
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
  -subj "/CN=Gateway Private CA" \
  -addext "basicConstraints = critical, CA:TRUE, pathlen:0" \
  -addext "keyUsage = critical, keyCertSign" \
  -addext "nameConstraints = critical, permitted;DNS:.internal" \
  -out ca.crt

# 2. Issue the agent and UI certificates.
issue_cert() {
  local name="$1" file="$2"
  openssl ecparam -name prime256v1 -genkey -noout -out "$file.key"
  openssl req -new -key "$file.key" -subj "/CN=$name" -out "$file.csr"
  openssl x509 -req -in "$file.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 \
    -extfile <(printf 'basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:%s\n' "$name") \
    -out "$file.crt"
}
issue_cert gateway.internal gateway
issue_cert ui.example.internal ui
rm -f gateway.csr ui.csr
```

Install `gateway.crt` and `gateway.key` for `listen`, and `ui.crt` and `ui.key` for `status_page`. For direct UI access on port 8444, set `status_page.base_url` to `https://ui.example.internal:8444` and register `https://ui.example.internal:8444/login/callback` for the public PKCE client. Omit `idp.client_secret`.

Install `ca.crt` in the approvers' browser trust stores and in each agent's system trust store. Agent runtimes can also load the CA using their environment variable.

- `NODE_EXTRA_CA_CERTS=/path/to/ca.crt` (Node.js / Bun / Claude Code)
- `SSL_CERT_FILE=/path/to/ca.crt` (OpenSSL / Go / Python / rustls)
- `CODEX_CA_CERTIFICATE=/path/to/ca.crt` (Codex)

## 3a. Direct SSH

The gateway accepts SSH directly so agents use plain `ssh` and `git` without a helper binary.

- **Key exchange:** the SSH listener allows only `mlkem768x25519-sha256`. Its host key is pinned in the agents' `known_hosts`. Served protocols are therefore TLS 1.3 with `X25519MLKEM768` and SSH with `mlkem768x25519-sha256`.
- **Authentication:** short-lived SSH user certificates tied to the session.
  - The agent generates an ephemeral Ed25519 key pair in its workspace and calls the MCP tool `ssh_certificate(public_key)` with its session key.
  - The gateway's SSH CA signs a user certificate whose key ID and principal identify the session, with a validity period based on `lifetimes.session_idle` from issuance (60 minutes by default).
  - The gateway accepts only certificates from its own CA whose session is live, re-checks the session on every channel, and closes open connections and their channels when the certificate expires or the session ends. No passwords are accepted, and the session key never crosses SSH.
- **Username routing:**
  - `git@gateway.internal:acme/infra.git` for git (`git-upload-pack` / `git-receive-pack` only, §6.2);
  - `<box>+<account>@gateway.internal` for bastion access to a configured box (`exec` and `sftp` only, §8);
  - `sign@gateway.internal` for commit signing (§7), where `gpg.ssh.program` is a small wrapper running `ssh sign@gateway.internal sign < payload > payload.sig`.
- **Agent configuration:** an SSH config file and `GIT_SSH_COMMAND` set by the harness with `IdentityFile`, `CertificateFile`, `UserKnownHostsFile` for the pinned host key, and `ProxyCommand` through the sandbox HTTP proxy where direct connections are blocked.

## 3b. MCP client authentication

MCP clients use Streamable HTTP at `https://gateway.internal:8443/mcp`. Every request carries a static client bearer token (`Authorization: Bearer gwc_…`). Set `GATEWAY_MCP_TOKEN` in the client's environment for the examples below, then call `capabilities` after unlock to confirm the connection.

Use a private non-loopback listener address for the gateway hostname and a certificate that covers that name. For connections whose local address is loopback, the MCP SDK's DNS-rebinding protection accepts only `localhost` or a loopback IP as the HTTP `Host`. For loopback testing, use `https://localhost:8443/mcp` and a trusted certificate with `DNS:localhost` in its SAN.

- **Configuration:** `clients: { <name>: { token_hash: "sha256:<64 lowercase hex>" } }`, an OCI-style algorithm-prefixed SHA-256 digest of the full token string (including `gwc_`). Any other prefix or malformed digest is refused at startup; verification uses constant-time comparison. If `clients` is empty or omitted, every `/mcp` request receives `401`. Only the decrypted SOPS config defines clients: while the gateway is locked, `/mcp` returns `401` for a missing or non-`gwc_` `Authorization` header and `503` (`locked`) otherwise.
- **Generating a token and hash:**

```sh
TOKEN="gwc_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
printf 'sha256:%s\n' "$(printf %s "$TOKEN" | sha256sum | awk '{print $1}')"
```

- **Claude Code (`.mcp.json`):** pass the token via `headers` with `${ENV}` expansion:

```json
{
  "mcpServers": {
    "gateway": {
      "type": "http",
      "url": "https://gateway.internal:8443/mcp",
      "headers": {
        "Authorization": "Bearer ${GATEWAY_MCP_TOKEN}"
      }
    }
  }
}
```

- **Codex (`~/.codex/config.toml`):** point `bearer_token_env_var` at the environment variable holding the token (or run `codex mcp add gateway --url https://gateway.internal:8443/mcp --bearer-token-env-var GATEWAY_MCP_TOKEN`):

```toml
[mcp_servers.gateway]
url = "https://gateway.internal:8443/mcp"
bearer_token_env_var = "GATEWAY_MCP_TOKEN"
```

- **Enforcement and binding:** after unlock, missing or unknown tokens fail with HTTP `401 Unauthorized` before any MCP method or tool runs. Each session records the client that created it; its session key is accepted only from that client and refused from any other client.

## 4. Sessions and session keys

- **A session represents one agent context** (such as one agent thread or batch job). Each session has a random 256-bit ID used in branch prefixes (`agent/<id>/…`), PR ownership, and signing records, so restarts cannot hand one session's branches or PRs to another.
- **Keys:** a session key is 256 random bits, base64url-encoded with a `gws_` prefix. The gateway stores only its SHA-256 hash and looks sessions up by hash. Keys are never logged or echoed after creation.
- **Lifetime:** a session key never changes. It remains valid while any of its grants is live, including an idle-based grant before its current deadline or a grant with lifetime `never`. Once it has no live grants, the gateway applies `lifetimes.session_idle` (60 minutes by default, measured from the session’s last use).
- **Session cap:** each MCP client can have up to 128 valid sessions by default. Override its limit with `clients.<name>.max_sessions`. The cap includes pending-only sessions and sessions holding approval-free `never` grants. At the limit, use a session key already issued to that client or end an existing session. Lowering a configured cap applies to new sessions.
- **Getting a key:** the first `request_access` call creates a session and returns `session_key` once in the tool result. The agent stores it in `.gw/session` and passes it as an argument to MCP tools that act on the session.
- **Authority:** session tools require both the session key and the MCP client token bound to it. SSH uses session certificates, and API proxies use session resource tokens backed by live grants. Source IP addresses, MCP session IDs, and agent-supplied labels never grant authority.
- **Isolation:** status responses and errors describe only the caller's own session. No tool takes a session ID or grant ID, and grants cannot move between sessions.
- **Sub-agents:** there is no separate delegation mechanism. A parent agent shares its session key with its sub-agents, which then act under the same session, grants, branch prefix, and audit identity.

## 5. Grants and approval

### 5.1 Permissions

Permissions represent fixed gateway capabilities. Concrete targets live in the gateway's request and grant records.

**GitHub targets** are repositories, optionally narrowed to a branch or pull request:
- `owner/name`
- `owner/name@branch`
- `owner/name#123`

Use repository-wide targets for Git fetch and GitHub read tools. Git push accepts repository-wide or exact branch targets for `github:write`. Target formats for typed write tools depend on the operation, such as a PR number or base branch for `github:merge`. Targets reject invalid UTF-8, whitespace, and Unicode control or format characters (including bidirectional overrides and zero-width characters) so approval rows cannot be spoofed.

| Permission | Allows |
|---|---|
| `github:read` | Fetch and read tools (PRs, issues, CI runs, CI logs) on the named repositories |
| `github:write` | Push to the session's own branch prefix on the named repositories |
| `github:pr` | Create a PR from the session's own branch, and edit or comment on the session's own PRs |
| `github:comment` | Comment on issues |
| `github:merge` | Merge PRs within the target (repo, base branch, or PR number) |
| `github:ci-rerun` | Re-run workflow runs within the target (never dispatch, cancel, or delete) |
| `github:issue` | Create issues and update issue state |
| `sign:commit` | Sign git commits with the configured signing key (§7) |
| `token:use` | Use registered secrets through tokens bound to exact destinations (§6a) |
| `hcloud:read`, `hcloud:write`, `hcloud:dangerous`, `hcloud:dns`, `hetzner:storage:*` | Policy-enforced Hetzner Cloud, DNS, and Storage Box API access per project, label, zone, or record name (§6b) |
| `ssh:<box>:<account>` | Run commands (`exec`) and transfer files (`sftp`) on a configured box as that account; no interactive shell (`:exec` or `:sftp` narrows to one mode) |
| `cloudflare:<scope>` | Use a per-grant Cloudflare API token for the approved zone or account |
| `aws:assume` | Obtain temporary AWS credentials for an approved role template, optionally narrowed to a resource ARN |

### 5.1a Discovery (`capabilities`)

The `capabilities()` tool requires no grant (and accepts an optional `session_key`). It returns the instance's grantable inventory:
- every permission class, plain description, and target format;
- GitHub scope and any per-repository policies (protected paths, allowed bases);
- configured SSH boxes and accounts;
- registered tokenized secrets (names, destinations, and upgrade support);
- approval-free rules (`access: none`), without naming approvers or groups;
- when commit signing is configured: `signing_public_key` (the authorized-key line of the signing key, for git's `user.signingKey`), present whenever a valid `signing.key` is configured, and `commit_identity` (`{name, email}`, `github.identity` verbatim), present when a signing key is configured and the identity is one the signer can accept (with a signing key configured, `github.identity` is validated at load against the same rules the commit check uses, so a configured identity is always advertised). It is the identity both the author and the committer of every commit must carry for `sign:commit` (§7). Both are shown without a session key, to every authenticated MCP client (the client bearer token is still required), because an agent needs them to set up git before it calls `request_access` for `sign:commit`, and the session key only exists after that call. The name and email may be private to the operator: every client that can call `capabilities` learns them, including clients with no repository access, so configure `github.identity` with an address you are willing to disclose to them (for example a noreply address);
- default and maximum finite access lifetime, plus the `never` option;
- the caller's own live grants and `branch_prefix` (`agent/<session-id>/`) when `session_key` is supplied (`request_access` returns the same `branch_prefix`);
- the operator-configured agent connection facts in the `agent` object (see below);
- `ssh_certificate_lifetime`, the validity of certificates from `ssh_certificate`, which is the session idle timeout (60 minutes by default). Each session keeps the idle timeout it was created with, so `capabilities(session_key)` reports that session's value, which can differ from the current `lifetimes.session_idle` after a reload; without a session key it reports the value new sessions get. It is present when the `ssh` section is configured.

The `agent` object comes from the optional `agent` section of the configuration and holds `https_origin` (the exact `https://host[:port]` origin of the agent listener), `ssh_host` and `ssh_port` (the direct SSH listener), `known_hosts_path` (the known_hosts file that pins the SSH host key) and `ca_cert_path` (the CA certificate for the listener's TLS certificate). The last two are absolute paths on the agent machine, set by the operator because they describe that machine rather than the gateway host. These fields are validated strictly (see §12a), are never secrets, are omitted when unset, and apply on reload. When `https_origin` is set, each entry of `aws_templates` also carries `credentials_uri`, the full `AWS_CONTAINER_CREDENTIALS_FULL_URI` (`<https_origin>/aws/creds/<template>`). The AWS token `destination` stays the path `/aws/creds/<template>`, so existing clients keep working.

It never exposes credentials, other sessions, or owner UI details. Optional `description` fields on registered secrets and configured boxes are shown to agents in `capabilities()` and `docs(topic)`, so they must not contain secrets.

### 5.2 Approval flow

1. **Request everything up front:** the agent calls `request_access(pairs, lifetime, refresh, session_key?)` with all `(permission, target)` pairs needed for the task (capped at 128 pairs per request and bounded request/target sizes).
   - Grants store exact pairs rather than a Cartesian product.
   - Pairs already covered by the session’s live grants are subtracted automatically. Pass the same session key to expand its permissions or request a new lifetime for a pair.
   - Pairs covered by a credential group with `access: none` are granted immediately without a browser step.
   - OIDC identity scopes (`openid`, `profile`, `email`, `groups`, `offline_access`) are always rejected.
2. **Record the request:** the gateway stores a pending request with a 256-bit random request ID and returns `{request_id, approve_url, status: "pending", session_key (first call only)}`.
   - `approve_url` points to `https://<ui-host>/approve/<request_id>` on the separate owner/approver listener (§10b). Agents never have network access to that listener; to an agent the URL is opaque text to pass to a human.
3. **Pass the link on:** the tool response instructs the agent to pass `approve_url` verbatim to the owner and wait via `access_status`.
4. **Review and approve on the approve page:** an authenticated user opens `/approve/<request_id>` rendered by the gateway itself:
   - displays each `(permission, target)` pair with duration and refresh pills, a distinct red `never` pill, a `private` pill for `github:read`, and `ip-locked` / `ip <addr> (agent-reported)` pills for source-IP locked `aws:assume` templates;
   - checks the signed-in user's identity and groups against the approval policy of every pair;
   - marks any disallowed pair as `not allowed` without revealing who could approve it, and disables both **Approve** and **Decline** when any row is disallowed (enforced server-side as well);
   - **Approve** and **Decline** are `POST` requests protected by `Origin` verification and single-use session-bound CSRF tokens;
   - clicking **Approve** creates one independently expiring grant per approved pair directly in gateway memory with no second redirect to the identity provider.
5. **Polling for the outcome:** agents learn the outcome via `access_status(session_key, request_id, wait_seconds)` (`request` remains accepted as an alias of `request_id`) (long-polling up to 900 s, with at most two concurrent long polls per session).
6. **Expiry:** unapproved requests expire after 15 minutes and are never renewed automatically.

### 5.3 Lifetime and refresh

Each pair accepts `lifetime` and `refresh`. Request-level values supply defaults for pairs that omit the corresponding field. The gateway rejects conflicting settings for duplicate pairs.

| Pair options | Effect |
|---|---|
| `lifetime: 1h, refresh: false` | Ends one hour after approval. |
| `lifetime: 1h, refresh: true` | Ends after one hour without authorized use. Each authorized use moves that pair’s deadline to one hour from the use. |
| `lifetime: never, refresh: false` | Has no time-based expiry. |
| `lifetime: never, refresh: true` | Equivalent to `never` with refresh disabled. |

- A finite lifetime accepts positive Go durations or a numeric day suffix. For example, `1h30m`, `3d`, and `1.5d` are valid. The maximum finite lifetime is 365 days. Omitted or explicit `default` uses `lifetimes.access`. Refresh defaults to true.
- Remove `lifetimes.refresh_window` and any secret-level `lifetime` or `refresh` fields from old configs.
- A live `never` grant covers any lifetime or refresh setting for the same permission and target. A finite hard-deadline request requires at least that much time remaining. An idle-based request requires a live idle-based grant with at least the requested idle duration. A fully covered request leaves the deadline unchanged. A finite grant cannot cover `never`.
- Approval-free groups (`access: none`) accept the same lifetime and refresh options, including `never`.
- The gateway rechecks the approval policy for every live grant once per minute. For a human approval it uses the latest recorded login for the original approver’s `(issuer, sub)`. Re-login also rechecks that approver’s grants before the login callback returns. For approval-free grants the rule must still allow automatic approval. Policy failures revoke the affected grant.
- SSH certificates retain their session-certificate limit. Certificate issuance, SSH handshakes, channel opens, and connection liveness checks leave grant deadlines unchanged. Admitted SSH exec, SFTP, and signing operations count as use of the pair they authorize. An open connection alone does not extend an idle deadline. AWS STS credentials retain their template and STS limits. Cloudflare upstream tokens expire within 12 hours and the gateway renews or reissues them on use as needed. Gateway proxy handles authorize only through live backing grants.

### 5.4 Revocation

- **In the owner UI:** revoking a single grant, a session, or all sessions ends the grants immediately and cancels live work. "Revoke all" also cancels pending requests.
- **By policy or group change:** because the gateway uses login-only OIDC (no provider polling or refresh tokens), removing an approver from a provider group takes effect at that user’s next login. A gateway restart ends all in-memory grants and sessions. For immediate effect before their next login, revoke their grants or session in the owner UI.
- **By the agent:** `release_access` immediately ends all grants and pending requests for its session.
- **Automatic:** finite grants end at their approval-based or idle deadline. Session termination and gateway restart end every grant, including `never`.
- **Live connections:** grants and sessions carry cancellation contexts covering open SSH channels, git transfers, and pollers.

### 5.5 Identity provider: login only

The gateway uses its OpenID Connect provider only to sign people into the owner UI. Pocket ID is the reference provider; any OIDC provider meeting [docs/identity-providers.md](identity-providers.md) works (including Keycloak, Okta, and Google).

- **Startup checks:** the gateway fetches `/.well-known/openid-configuration` at startup and refuses to start unless `issuer` matches, `authorization_endpoint`, `token_endpoint`, and `jwks_uri` are HTTPS URLs, and `code_challenge_methods_supported` includes `S256`.
- **UI login:** authorization code flow with PKCE `S256`, `state`, and `nonce`. The gateway verifies every ID token signature itself against `jwks_uri` using asymmetric algorithms only (`RS256`, `ES256`, `ES384`, `EdDSA`), checking `iss`, `aud`, `exp`, `iat`, and `nonce`.
- **Approval:** a logged-in person allowed by the policy presses **Approve** (`POST` with session-bound CSRF token and `Origin` check). There is no approval-time OIDC redirect, no PAR, no token introspection, and no provider-held grant tokens.
- **Provider setup:** register one standard OIDC login client (public with PKCE, or confidential with `client_secret`) with redirect URI `https://<ui-host>/login/callback`. Configure the provider to require passkeys (or your preferred MFA) and optionally emit a groups claim. Block unused provider endpoints such as `/api/device-login/*` at your reverse proxy.

### 5.6 Access control list

Credential groups and a top-level access list replace per-credential `approval` fields and any special owner role:

```yaml
credential_groups:
  github-write: ["github:write acme/*", "github:pr acme/*"]
  boxes:        ["ssh:box1:agent"]
  inference:    ["token:use openai"]
  github-read:  ["github:read acme/*"]

access:
  "gateway:sessions": ["user:alice", "idp:gateway-ops"]
  "gateway:revoke":   ["user:alice"]
  github-write:       ["user:alice", "idp:gateway-github"]
  boxes:              ["idp:gateway-ops"]
  inference:          ["user:alice", "user:bob"]
  github-read:        none # granted without approval
```

- **Principals and prefix separation:** each logged-in person matches `user:<name>` (from `idp.username_claim`, defaulting to `sub`) plus `idp:<group>` for every group reported in `idp.groups_claim`. The `user:` and `idp:` prefixes keep a username and a provider group of the same name apart; bare names are refused at startup (reserved for future gateway-defined groups).
- **Username claim safety:** `idp.username_claim` defaults to `sub`. Any other claim (such as `preferred_username`) is refused at startup unless the operator explicitly sets `idp.username_claim_unique: true` for a provider that guarantees usernames are unique and never reassigned.
- **Approval:** a person may approve or decline a request only if every `(permission, target)` pair in it falls inside a credential group whose `access:` list includes one of their principals. Pairs in a group with `access: none` are granted immediately without a browser step.
- **Target rule semantics:** GitHub rules fold case only for `owner/repo` and match branch names byte-exactly (wildcards `*` never cross `@` or `#`). A `token:use` rule naming a secret (`token:use openai` or `token:use openai@https://api.openai.com`) matches only that secret; an origin-only rule (`token:use https://api.example.com`) covers every secret registered for that origin.
- **No special owner role:** the gateway's own UI actions are built-in permissions in the same `access:` map:
  - `gateway:sessions`: view the sessions page (`/`) and audit log (`/log`);
  - `gateway:revoke`: revoke any grant or session and revoke all.
  Without `gateway:revoke`, a logged-in person can still revoke human-approved grants they approved themselves.
- **Unlock:** while the SOPS config is locked, the encrypted `access:` list is not readable yet. The cleartext `unlock: ["user:…", "idp:…"]` list (or `-unlock` flag) names who may open the unlock page; the SOPS passphrase or age key remains the real unlock credential.

### 5.7 Credential rule grammar

Each entry in `credential_groups:` has the form `<permission>` or `<permission> <target>`. Wildcards (`*`) are supported only in admin-side credential group rules; agent `request_access` calls always use exact targets without wildcards.

- **GitHub rules (`github:*`, `github:read`, `github:write`, `github:pr`, `github:comment`, `github:merge`, `github:ci-rerun`, `github:issue`):**
  Repo and branch/PR parts are parsed and matched separately. Case is folded only for `owner/repo`. Branch names compare byte-exactly (case-sensitive) unless a `*` wildcard is written in the branch part. A `*` in the repo part never crosses `@` or `#`.
- **SSH rules (`ssh:*`, `ssh:<box>:<account>`, `ssh:<box>:<account>:exec`, `ssh:<box>:<account>:sftp`):**
  A 3-part rule `ssh:<box>:<account>` covers both `:exec` and `:sftp` modes. Wildcards `*` may appear in box, account, or mode segments.
- **Tokenized secret rules (`token:use`):**
  Matches by secret name (`token:use <secret>`), secret and origin (`token:use <secret>@https://<host[:port]>`), origin only (`token:use https://<host[:port]>`), or all secrets (`token:use *`).
- **Commit signing (`sign:commit`):** takes no target.

| Rule | Covers | Does not cover |
|---|---|---|
| `github:write *` | Every repo, branch, and PR | Other permissions (e.g. `github:merge`) |
| `github:write acme/*` | Every `acme` repo with all its branches and PRs | `other/app`, `acme-evil/app` |
| `github:write acme/app` | `acme/app` and every branch and PR of `acme/app` (repo case-insensitive) | `acme/other` |
| `github:write acme/*@main` | Branch `main` of every `acme` repo | `acme/app` (repo-wide), `acme/app@MAIN`, `acme/app@evil@main`, `acme/app#12` |
| `github:write acme/app@agent/*` | Every branch of `acme/app` starting with `agent/` (case-sensitive) | `acme/app@Agent/work`, `acme/app@agentx/work`, `acme/app` |
| `github:write acme/app@*` | Every branch of `acme/app` | `acme/app` (repo-wide), `acme/app#12` |
| `github:comment acme/app#123` | PR `#123` of `acme/app` only | `acme/app#124`, `acme/app@123`, `acme/app` |
| `ssh:box1:agent` | `ssh:box1:agent:exec` and `ssh:box1:agent:sftp` on `box1` | `ssh:box2:agent:exec`, `ssh:box1:root:exec` |
| `token:use openai` | Secret `openai` at any of its configured destinations | Other secrets |
| `token:use openai@https://api.openai.com` | Secret `openai` at `https://api.openai.com` only | Other secrets or other origins |
| `token:use https://api.openai.com` | Every secret registered for `https://api.openai.com` | Other origins |

## 6. GitHub

### 6.1 Credentials

The credential service holds a GitHub access token (for typed REST tools) and a GitHub SSH key (for git transport). Because GitHub grants those credentials full account rights, the gateway's own policy checks are the enforcement boundary.

### 6.2 Git transport

- The agent harness configures `GIT_CONFIG_*` to rewrite GitHub remotes to `git@gateway.internal:<owner>/<repo>.git` and sets `GIT_SSH_COMMAND` to use the session's SSH certificate (§3a).
- The gateway's direct SSH server accepts only validated `git-upload-pack '<owner>/<repo>.git'` and `git-receive-pack '…'`, running git without a shell.
- Fetches require a repository-wide `github:read` grant, including for public repositories. Pushes require a repository-wide `github:write` grant.
- GitHub requests pin the repository's numeric ID at request time. Requests needing human approval recheck the ID before grant issuance. Failed lookups block approval-free requests and leave human approval requests pending and unapprovable. The approval page displays the verified name and ID only to viewers authorized to approve the pair. The authorization check resolves the exact `owner/name` again on Git operations and typed tool calls. GitHub redirects, mis-cased names, and an ID different from the one granted are refused. A repository that reuses a name needs a fresh grant. Mirrors (in `mirrors-id/`) and mirror locks are keyed by ID, and PR ownership is scoped to the ID as well as the session. Configuration still selects repository policies by normalized name.
- A non-default `github.api_base_url` requires an explicit `github.ssh_upstream_addr` (host:port) when git SSH is enabled. Both addresses must refer to the same GitHub installation.
- The identity check is a preflight: GitHub's SSH transport and the typed REST endpoints used here dispatch by name, so a change at GitHub between the check and dispatch is not atomic. Fetches recheck identity under the repo lock before refreshing and again before serving. Pushes recheck before refreshing, before starting receive-pack, and after policy validation immediately before forwarding. Typed tool calls pin the checked ID across authorization steps.

Place the gateway's `-data-dir` on a quota-enforced volume to bound mirror disk use. Strict configuration parsing rejects the obsolete `limits.mirror_disk` setting and its top-level `limits` mapping.

### 6.3 Push policy

- Allowed refs: only `refs/heads/agent/<session>/…`, no tags, notes, or deletes; new branches must descend from a default branch verified during the current refresh; updates must fast-forward unless `force_own_prefix` permits rewrites within the same session prefix.
- Path policy checks every commit introduced to the branch (relative to its old tip or, for a new branch, the current default branch). Each merge is compared with every parent. This checks intermediate commits even if a later commit reverts them. Rewrites also compare the old and new tip trees. Protected paths match complete path components, case-sensitively. `deny_github_dir` additionally blocks any case variant of the root `.github` entry or its descendants. Renames check both names, and symlinks and gitlinks are checked at their own paths without following their targets.
- The gateway writes mirror configuration and enforces Git settings when invoking Git. It disables deletions and push options, enables object checks, and sets `core.hooksPath`. Non-fast-forward updates are disabled unless `github.push.force_own_prefix` is enabled. `force_own_prefix` and `deny_github_dir` both default to false.
- Child git processes receive a fixed environment with no credential helpers and no `file://` or `ext::` transports.
- Pushes execute one ref at a time with explicit refspecs (never `+`) and expected old OIDs, serialized per repo and reconciled against GitHub if an outcome is ambiguous. The push keeps the repo lock through the upstream push and local receive-pack transaction, then releases it without waiting for final output to reach the client. A timeout, grant revocation, or session end closes the SSH connection to unblock stalled Git I/O.

### 6.4 Controlled use of keys and tokens

No general-purpose SSH agent is exposed. The Git handler issues single-use helper tokens for an expected upstream SSH command and dials GitHub with pinned host keys using the in-memory SSH key. The pre-receive hook passes ref updates to the gateway for validation before forwarding a push. The GitHub REST token is reachable only through typed tools with no generic API pass-through.

### 6.5 Typed tools

| Tool | Permission | Notes |
|---|---|---|
| `pr_create` | `github:pr` | Head must be the session's branch; base must be the default branch and, if `allowed_bases` is set and nonempty, appear in that list |
| `pr_edit`, `pr_comment` | `github:pr` | Only PRs created by the session; head and base revalidated |
| `issue_view`, `pr_view`, `ci_runs`, `ci_log` | `github:read` | Read issues, PRs, CI runs, and bounded CI log excerpts |
| `issue_comment` | `github:comment` | Verifies target is an issue, not a PR |
| `issue_create`, `issue_set_state` | `github:issue` | Minimal endpoint-specific payloads; `issue_set_state` verifies target is an issue, not a PR |
| `pr_merge(number, method, expected_head_sha)` | `github:merge` | Within granted target; re-fetches PR before PUT on branch grants; `expected_head_sha` guards against head races |
| `ci_rerun` | `github:ci-rerun` | Allows `pull_request`, `pull_request_target`, and `push` runs only. Push runs must name a branch under the calling session’s `agent/<session>/` prefix and have no same-named tag. |

GitHub reports only a bare ref name on push runs. The Git gateway permits only branch pushes under the session prefix and refuses tags. Operators should reserve that namespace for gateway-managed branches. If someone outside the gateway creates and later deletes a same-named tag, GitHub's run metadata cannot distinguish that historical tag push from a branch push.

GitHub REST calls escape path segments and refuse redirects. The `ci_log` tool can retrieve a log from a temporary download URL without forwarding GitHub credentials and bounds compressed and expanded sizes.

## 6a. Tokenized secrets (API keys)

Operators register API secrets in the SOPS config. Agents receive ephemeral tokens (`gwt_…`, 256 random bits, stored hashed) bound to `(session, secret, destination)` and send requests through an explicit reverse-proxy URL (no TLS interception):

```
EXAMPLE_API_BASE_URL=https://gateway.internal/fwd/https/api.example.com/v1
EXAMPLE_API_KEY=gwt_…
```

### Agent token usage

1. Call `capabilities()` to discover registered secret names and their allowed `https://host[:port]` destinations.
2. Request `token:use` with target `<secret>@https://host[:port]` via `request_access`.
3. Once approved, `access_status` (or `request_access` for immediate grants) returns a `gwt_…` token the first time that session obtains the secret and destination. The gateway stores only its SHA-256 hash.
4. Send requests to `/fwd/https/<host[:port]>/<path>` on the agent listener with the `gwt_…` token placed solely in the secret's declared `inject.header`. Any request carrying the token for another destination, in another header, in the URL, or in the request body is refused. The token works only while a live grant backs it. A later approval for the same resource in the same session reuses the handle, including after natural expiry. Revoking the last backing grant or ending the session invalidates the handle. Use `rotate_token(session_key, permission, target)` to replace a lost token for a live pair. Rotation invalidates the previous handle, cancels in-flight work using it, and preserves the grant deadlines.

### Registered secrets

| Field | Meaning |
|---|---|
| `destinations` | Exact `https://host[:port]` origins allowed for the secret. Explicitly configured private origins may carry a per-origin CA via `{origin, ca}` or `destination_cas`, with `upstream_ca` as a fallback (for example an internal Kubernetes API `https://k8s.example.internal:6443`). |
| `inject` | Mapping specifying secret injection. Currently accepts only `header`: a single HTTP header line (e.g. `"Authorization: Bearer {}"` or `"X-Api-Key: {}"`). Never query, body, path, or host. |
| `upgrade` | Optional flag permitting WebSocket upgrades only. |

The in-process proxy applies these checks:
1. Destination must exactly match the token's approved origin; mismatches are refused and alerted.
2. Token must appear only at the declared `inject.header` position (refused if echoed elsewhere); other credential headers are stripped.
3. HTTPS only, redirects never followed with secrets, and non-explicit destinations must resolve to public IP addresses (blocking loopback, RFC 1918, link-local, and overlay addresses).
4. Best-effort response redaction if raw or base64 secret bytes appear in a response. The generic and Hetzner proxies strip `Range` and `If-Range` on outbound requests and refuse partial upstream responses (206, `Content-Range`, or `multipart/byteranges`) before forwarding any headers or body.
5. Audit logging records metadata and decisions without request or response bodies.

GitHub tokens are not eligible for generic tokenization and stay behind typed tools (§6.5).

Upgrade forwarding is off unless the registered secret opts in with `upgrade: true`. The gateway strips WebSocket extension offers and refuses upstream WebSocket extension negotiation or masked server frames. It scrubs raw and known base64 forms in each WebSocket data message, including across continuation frames. Matches in control frames close the connection. Other upgrade protocols are refused before contacting the upstream.

This is best-effort redaction, not isolation from the upstream. It cannot catch secrets transformed by an application or subprotocol, or split across independent WebSocket messages. Enable upgrades only for trusted destinations that do not expose the injected credential through the protocol.

## 6b. Hetzner policy-aware API proxy

Hetzner Console projects have no IAM: a project API token is either Read (all `GET` requests) or Read & Write (every action on every resource in the project, including `reset_password`, `request_console`, `enable_rescue`, `attach_iso`, `rebuild`, `disable_backup`, and `change_protection`, as well as Storage Boxes and Inference tokens on `api.hetzner.com`). **The gateway is the security boundary here.** Hetzner itself does not enforce label ownership, dangerous-action separation, or cross-resource scope; the gateway holds the project's Read & Write token under `hetzner.projects.<name>.token` and enforces policy on every request sent to `/hcloud/<project>/v1/...` and `/hetzner/<project>/v1/...`.

- **Authentication and isolation:** the gateway issues one `gwt_…` token per `(session, project)`. It authorizes against that project’s live backing pairs and picks up approved expansions without changing the token. A token for project A is rejected on project B (with an audit alert) and cannot be used on `/fwd/https/...`. Expiring or revoking a grant ends work authorized by it. A dangerous grant retains any narrower write scope approved alongside it, even if the accompanying write grant ends first.
- **Deny-by-default route and body-field tables:** every operation in the vendored Hetzner Cloud and `api.hetzner.com` OpenAPI specifications is classified into `read`, `create`, `modify`, `delete`, `action:<name>`, `dangerous`, or `refused`, and every non-GET operation enforces a case-sensitive per-route request-body allowlist derived from the vendored specs. Unknown paths, methods, path-traversal segments, duplicate JSON keys, and unknown or case-variant body fields are refused before reaching Hetzner. Query strings are dropped on non-GET routes and only a minimal request header allowlist is forwarded.
- **Label ownership (`<project>[<label>=<value>]`):** creates inject the required ownership label (or verify it matches), and under a label-scoped grant the agent may set only the ownership label plus keys explicitly listed in `hetzner.projects.<name>.agent_label_keys` (default empty), so an agent cannot add labels that enroll its servers into foreign load-balancer or firewall label selectors. Modifies, deletes, and actions pre-fetch targets via deduplicated, paginated list/GET resolution to verify ownership, attached consumers, disk images, SSH keys, and label selectors. Deleting a server requires every attached volume, Primary IP, Floating IP, network, and placement group to be in scope, because the provider detaches or auto-deletes them; a firewall or load balancer outside the scope that lists the server is accepted only when one of its label selectors matches the server and it has no direct entry for it. Leaving a placement group needs the group in scope. Pre-flight evidence is bound to the request: a single-resource response must carry the requested ID and nothing after the JSON document, and every list page must identify itself as the requested page, link only to its immediate successor, and agree with any `last_page` it reports. Missing or malformed evidence fails the request rather than counting as "nothing attached". The gateway also requires some response fields the vendored spec lists as optional (`server.volumes`, `server.load_balancers`, `server.placement_group`, `server.public_net.firewalls`, the Primary IP `id` in `server.public_net`, and `network.load_balancers`); if Hetzner omits one, scoped server deletes and network actions return 502. This is pending a check against the live API. `hcloud:dangerous` is always intersected with any accompanying label-scoped write grant.
- **Disk contents are dangerous:** `create_image`, `enable_backup`, and creating or rebuilding a server from a snapshot or backup image require `hcloud:dangerous` (with label scope, the image must be in that scope). Deleting a server that has backups enabled or backup images bound to it, and deleting a backup image, also require `hcloud:dangerous`, because they destroy backups. Public system and app images need only `hcloud:write`. Moving an in-scope volume to another in-scope server remains a plain write, so `hcloud:write` gives access to volume contents.
- **Scope labels:** `hetzner.projects.<name>.scope_label_keys` declares the project's reserved ownership label keys for both Cloud and Storage Boxes. It defaults to empty. Label-scoped grants require a declared key, and label writes protect these keys even before any scoped grant exists. A scoped create can set an exact `key=value` allowed by the operation's effective scope, including the label the gateway injects. Label replacements on existing resources must preserve every reserved key and its value. This also applies to project-wide grants and overrides `agent_label_keys`. The proxy checks each label map in the forwarded JSON, including nested RRSets. Reservation covers case variants of the full key, including its namespace prefix. A grant must use the exact configured key.
- **Scope label rollout:** Declare the keys before enabling project writes. When adding a key to an existing project, review and correct all existing values for it with a trusted operator before routing scoped grants through the proxy. Use the same reservations on every gateway serving the physical project. The proxy trusts labels set through the Hetzner Console and other project tokens.
- **DNS scoping (`hcloud:dns <project>/<zone>[/<record-name>]`):** DNS zone and RRSet writes require `hcloud:dns` rather than `hcloud:write`. Path `{id_or_name}` parameters (including numeric zone IDs) are resolved to canonical zone names via pre-flight fetch before forwarding, and record names are checked from both path `{rr_name}` and `POST /zones/{id_or_name}/rrsets` body `name`. Record-level grants cannot modify or delete zones or create/modify/delete `NS`, `SOA`, or `DS` records, cannot read project-wide `/actions/{id}`, and receive a minimal zone metadata projection. Zone create/delete, `change_protection`, and `import_zonefile` require both a covering `hcloud:dns` grant and `hcloud:dangerous`; with a label-scoped `hcloud:dangerous` grant the zone must carry the label before the request. Zone labels are therefore policy-bearing: no `hcloud:dns` grant can change them, and `PUT /zones/{id_or_name}` follows the ordinary label rules under `hcloud:write` (ownership label immutable, other keys only from `agent_label_keys`). Zone mutations are forwarded by numeric zone ID. Every zone response, for every method and status, is parsed and has secondary-zone TSIG keys redacted before any byte reaches the agent; an unparseable zone response is refused. Managed certificates require `hcloud:dns` covering every domain name in the most specific zone hosted in the project, so a grant on `example.com` does not cover names in a separate child zone `prod.example.com`. A wildcard `*.<d>` also needs coverage of the apex of every separately hosted zone directly below `<d>`, because it matches that apex. Callers whose only authority on a zone is a record-scoped grant receive a freshly built response on every read: minimal zone metadata (`id`, `name`, `mode`, `status`, `ttl`) or the approved RRSet's name, type, TTL and records, and nothing else from the upstream envelope; an unexpected shape is refused.
- **Storage Boxes (`hetzner:storage:read`, `hetzner:storage:write`, `hetzner:storage:dangerous`):** proxied at `/hetzner/<project>/v1/...` against `https://api.hetzner.com/v1` with separate permissions from `hcloud:*` so a Cloud grant cannot touch Storage Boxes and vice versa. Snapshots and subaccounts inherit label scoping from their parent Storage Box; a label update on a snapshot or subaccount must also keep that child's own existing labels under the usual label rules; every snapshot or subaccount mutation, and the snapshot named in `rollback_snapshot` (by numeric ID only), is first fetched through the box in the path and must report that box in its `storage_box` field; Storage Box creation, subaccount creation, password resets, access-settings changes, home-directory changes, snapshot rollbacks, and protection changes require `hetzner:storage:dangerous` (intersected with any accompanying label-scoped write grant). All `/inference_*` endpoints on `api.hetzner.com` are refused outright so a project token cannot mint unexpiring inference credentials.
- **Transport and scrubbing:** upstream connections reuse the token proxy's HTTPS transport, public-IP dial guard, no-redirect policy, strict header allowlisting, and response redaction. Responses must be empty or valid JSON within a 16 MiB decoded limit before any upstream headers or body are forwarded. The proxy scrubs credentials from decoded JSON keys and strings, including JSON-escaped forms, and validates the serialized result.
- **Check-to-dispatch window:** Hetzner APIs provide no atomic precondition headers (`If-Match`) on mutations. The gateway narrows the window in three ways. Every mutation holds a per-project lock from its first pre-flight read until the upstream call returns, so requests through one gateway process never interleave. The wait for upstream response headers under the lock has its own timeout (`hetzner.dispatch_timeout`, default 2 minutes), so a hung upstream call cannot block the project indefinitely. Every reference the policy resolved is forwarded as its immutable numeric ID (images, SSH keys), so a rename cannot redirect it; the one exception is a public image name that matches one image per architecture, which only selects public catalog images. After a successful label-scoped mutation, the gateway re-reads the target and every referenced resource and logs an `hcloud_post_dispatch_scope_mismatch` alert if any is now outside the scope (detection only; the mutation is not undone). A deleted target that still exists is checked the same way. The check describes the state at the time of the re-read; the absence of an alert does not prove a completed mutation was safe. What remains is a writer outside the gateway (the Hetzner Console, another token, or provider automation) changing labels or attachments between the last pre-flight read and dispatch, and asynchronous provider actions that continue after dispatch. Use separate Hetzner projects for strict multi-tenant isolation, and quiesce other writers before moving resources between label scopes.
- **Caveats:** provider-side artifacts (SSH keys, disk snapshots, root passwords, Storage Box passwords and subaccounts) outlive the gateway grant and are not revoked when the grant expires or is revoked.

## 7. Commit signing

- Agents configure `gpg.format=ssh`, a `gpg.ssh.program` wrapper that invokes `ssh sign@gateway.internal sign < payload > payload.sig` (§3a), and `commit.gpgSign=true`.
- Signing requires a live `sign:commit` grant and a dedicated signing key (`signing.key`). The key may be Ed25519, ECDSA on NIST P-256, P-384, or P-521, or RSA from 3072 to 8192 bits. DSA, security keys (`sk-*`), and passphrase-protected keys are not supported.
- The credential service signs the exact unsigned commit bytes in the SSHSIG `git` namespace. RSA signatures use `rsa-sha2-512`, never `ssh-rsa` (SHA-1).
- The payload is at most 1 MiB. It starts with one `tree` header, followed by zero or more `parent` headers, exactly one `author`, and exactly one `committer`, in that order. Object IDs are lowercase hex and must all be 40 characters (SHA-1) or all be 64 (SHA-256). The service checks syntax, not the existence or contents of the referenced objects.
- Both identities must exactly match `github.identity.name` and `github.identity.email`. When a signing key is configured, config loading rejects an identity no commit could carry (with a field-specific diagnostic, `github.identity.name` or `.email`, that never echoes the value), using the same rules as the commit check: a name that is empty or has leading or trailing whitespace, an email that is empty or contains whitespace, and any `<`, `>` or control character in either. Without a signing key the identity is never used, so only the non-blank requirement applies and `commit_identity` is omitted. Each identity line ends with a nonnegative decimal Unix timestamp that fits a signed 64-bit integer without leading zeroes, and a signed four-digit UTC offset within 00:00–23:59. One literal `encoding UTF-8` header is optional after `committer`. All other headers and header continuations are rejected, including `mergetag`, `gpgsig`, and `gpgsig-sha256`. Tag objects are not accepted.
- A blank line separates the headers from an empty or LF-terminated message. The entire payload must be valid UTF-8 without CR or NUL bytes.
- The service rechecks the exact grant after signing and immediately before SSH delivery. A signing connection stays registered with the grant until the transport closes, because SSH can queue signature data during rekey. Revocation closes registered transports before returning. Bytes already sent cannot be recalled.
- Audit logs record the SHA-256 digest and size of the exact signed payload, tree ID, parent count and first 16 parent IDs, session, and grant. They do not record the payload or signature.

## 8. SSH to boxes

- Agents connect directly via `ssh <box>+<account>@gateway.internal` using their session SSH certificate (§3a).
- The gateway checks `ssh:<box>:<account>` (or `:exec` / `:sftp`), terminates SSH, and dials the target box using the configured account key for that box from the in-process credential service with `mlkem768x25519-sha256` and pinned host keys.
- Only one `exec` command or one `sftp` subsystem request per channel is permitted; interactive shells, PTYs, port/agent/X11 forwarding, and arbitrary environment variables are refused.
- On the target box, use a root-owned `AuthorizedKeysFile` outside the account's home, disable password login, and restrict SSH ingress to the gateway. The gateway closes the SSH transport on expiry or revocation. Target-side process cleanup depends on the target's SSH and process policy.

## 9. CI (not enforced)

The gateway does not inspect repository CI configuration. A `github:write` grant allows an agent's pushed branch to trigger repository CI workflows. Operators should keep `GITHUB_TOKEN` read-only, isolate self-hosted runners from agent branches, avoid cloud OIDC trust on agent refs, and prevent workflows from approving PRs.

## 10. Host and container hardening

- **At rest:** configuration and secrets live in a SOPS-encrypted YAML file (§12a). Instance age keys can be sealed to the host TPM via `systemd-creds` and loaded with `LoadCredentialEncrypted=` into the gateway process. The unit passes the credential's file path with `-age-key-file`.
- **Systemd:** the [example unit](../examples/systemd/gateway.service) sets `MemorySwapMax=0` and `LimitCORE=0`, runs as a dedicated user with no capabilities, limits filesystem writes and system calls, and applies the same sandbox to Git children. Setting `PR_SET_DUMPABLE=0` in the gateway is future work. Disable hibernation on the host if decrypted credentials must stay off disk.
- **Containers:** unprivileged user namespaces, `DropCapability=all`, `NoNewPrivileges`, read-only root filesystem, seccomp, dedicated egress-allowlisted network, and listeners bound only to private/overlay addresses.
- **Single instance:** run on a host separate from agent workloads.

## 10a. Documentation served to agents

Static documentation is embedded in the binary and exposed via MCP server instructions, the `docs(topic)` tool, and `gateway://docs/<topic>` resources (`index`, `setup`, `tools`, `permissions`, `flow`, `errors`, `limits`). It is readable over TLS without a grant after MCP client authentication.

## 10b. Owner and approver web UI

A separate HTTPS listener (TLS 1.3 + `X25519MLKEM768`, external TLS certificate reloaded on SIGHUP and file changes, reachable only from operator devices).

- **Authentication:** every page and `POST` action (except `/login` and `/login/callback`) requires an OIDC login session (`idp.client_id`, PKCE `S256`, `state`, `nonce`, scope `openid` plus any configured `idp.groups_scope`).
  - Pending login state (`state`, PKCE verifier, `nonce`, `redirect_uri`, `next`, expiry) is stored in an AES-256-GCM sealed `__Host-` cookie, so unauthenticated `POST /login` requests cannot fill a server-side table and `/login/callback` is cryptographically bound to the initiating browser.
  - Session cookies use `__Host-`, `Secure`, `HttpOnly`, and `SameSite=Lax`.
  - Three authorization layers: provider group restriction, gateway access-list checks (`unlock:` while locked; `access:` once unlocked; all others → 403), and network ACL.
- **Locked state:** present only when the SOPS config has an interactive unlock key (a passphrase-encrypted `age_identity`, an `age-plugin-sym` recipient, or a UI-supplied age key). While locked, the UI serves login and callback endpoints. Only principals in the cleartext `unlock:` list may sign in and access the unlock form at `/` or `/unlock`. Without an interactive key, startup fails if decryption fails.
- **Unlocked views:**
  - **Sessions (`/`):** requires `gateway:sessions`; shows the tree of live sessions, grants, pairs, and non-secret inventory. "Revoke all" and "Revoke session" appear with `gateway:revoke`; per-grant "Revoke" appears with `gateway:revoke` or on grants the signed-in user approved themselves. Pending requests are never listed.
  - **Log (`/log`):** requires `gateway:sessions`; shows a rolling tail of gateway audit events (excluding MCP SDK lifecycle logs and filtering out pending-request details while keeping full off-host audit logs).
  - **Approve (`/approve/<id>`):** accessible to any signed-in user on the `access:` list; renders exact pairs and enforces per-pair credential-group authorization on both **Approve** and **Decline**.
- **Security controls:** embedded CSS only (no external fonts, no JavaScript), strict CSP (`default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`), `Referrer-Policy: same-origin`, `Cache-Control: no-store`, exact `Origin` checks, single-use session-bound CSRF tokens, and `html/template` escaping on all agent-supplied text. See [ui-mockup.html](ui-mockup.html) and [ui-login-mockup.html](ui-login-mockup.html).

## 11. Logging

The gateway records structured JSON audit events for session and grant changes, approvals, GitHub operations, API proxy decisions, signing, and SSH. The audit logger scrubs registered secrets. Logs should be shipped off the gateway host. SSH bastion events log the operation, session, box, account, grant when available, and exit status for completed channels. For exec, the only command detail is the byte count of the original command, including any leading and trailing whitespace. The gateway omits the program name, arguments, and output from exec audit events.

## 12. Implementation

- Written in Go using the standard library, `golang.org/x/crypto`, `golang.org/x/sys`, `go.yaml.in/yaml/v3`, `github.com/getsops/sops/v3`, `github.com/rot256/age-plugin-sym`, and the official MCP Go SDK (`github.com/modelcontextprotocol/go-sdk`).
- GitHub Actions CI runs automatically on pushes to `land/**` and supports manual dispatch. The workflow runs `gofmt`, `go vet`, Staticcheck, `govulncheck`, race-enabled tests, end-to-end tests, and neutral-naming checks.
- `gateway -version` prints the build version and exits before reading configuration. MCP also advertises it in the handshake.

## 12a. Configuration: SOPS-encrypted YAML

The gateway loads one SOPS-encrypted YAML config (`gateway.sops.yaml`) and decrypts it in memory. The example uses `unencrypted_comment_regex` in [examples/.sops.yaml](../examples/.sops.yaml) and standalone `# gateway-bootstrap` comments to keep `instance`, `listen`, `status_page`, `idp`, `unlock`, and `age_identity` readable during locked startup. TLS key paths and a public PKCE client keep private key material and client secrets out of those sections.

- **Key policy:** the gateway enforces no fixed key-group count, threshold, or encryption coverage rule beyond whatever the SOPS file declares (optional CLI minimums remain available via `-min-key-groups` and `-min-shamir-threshold`).
- **Recipient and backend allowlist:** before decrypting, the gateway inspects the parsed SOPS metadata and refuses any key type or recipient not explicitly permitted by CLI flags (`-allowed-key-types`, `-allowed-recipients`), so unexpected KMS or key services are never contacted.
- **Key groups and thresholds:** standard SOPS key groups (`shamir_threshold`) support arbitrary AND/OR policies across file-based age keys (such as TPM-sealed credentials and container volume keys), KMS/Vault backends, UI-pasted age keys, and passphrase keys.
- **Embedded passphrase-protected identity:** the unencrypted bootstrap field `age_identity` holds an armored `age -p -a` ciphertext. The unlock handler uses age's bounded scrypt identity to open it and checks the hybrid or X25519 key against the file's allowed SOPS recipients. The SOPS document itself uses a standard `age1pq1...` or `age1...` recipient. The scrypt work factor is capped at 18.
- **Symmetric passphrase key:** the existing [age-plugin-sym](https://github.com/rot256/age-plugin-sym) mode still supports `age1sym1...` recipients and constructs the plugin identity in-process.
- **In-process identities and environment hygiene:** the gateway injects parsed age identities directly into SOPS's key service. It clears `SOPS_*` before decryption and skips SOPS age identity discovery, including command execution and home-directory lookups. The process leaves `HOME` and `XDG_CONFIG_HOME` alone while serving requests. Explicitly allowed non-age backends use their normal home-based configuration.
- **Agent connection facts (`agent`):** optional section reported by `capabilities()`: `https_origin` must equal `"https://" + host[:port]` exactly: lowercase scheme, a valid DNS name, IPv4 address or bracketed IPv6 address, an optional port of 1-65535, and no user information, path, query, fragment, empty delimiter (`?`, `#`, a trailing `:`) or trailing slash, because `capabilities()` appends paths to it; `ssh_host` must be a DNS name or IP address without scheme, port or whitespace and requires the `ssh` section; `ssh_port` must be a plain decimal integer from 1 to 65535 (`0`, fractions, exponents and hex are errors), requires `ssh_host` and defaults to the port of `ssh.addr`; `known_hosts_path` (requires `ssh`) and `ca_cert_path` must be clean absolute paths made only of letters, digits and `. _ / + @ -`, so agents can paste them into shells and `ssh_config` (no whitespace, quotes, shell metacharacters or OpenSSH `%` tokens). They are not secrets and can change on reload.
- **Strict loading:** unknown YAML keys, duplicate keys, case-equivalent duplicate `github.repos` entries, and invalid values fail startup.

### Live reload

After unlock the gateway polls the configured file path and waits for two consecutive matching observations before loading a change. Reading by path handles atomic replacements and symlink changes without a platform-specific dependency. SIGHUP also requests a reload and refreshes file-backed TLS certificates. A reload checks SOPS policy, integrity, and strict config validation before publishing any changes. The raw bootstrap fields must also pass the same checks as startup, with the same overrides. Failed observations retry with backoff capped at 15 seconds. Unchanged decrypted settings keep the existing config snapshot.

The config's plaintext secrets already live in memory. Keeping the parsed interactive identities (including the symmetric passphrase buffer in the legacy mode) is the trade-off that makes reload possible. The new mode keeps the age identity and discards the entered passphrase. File identities are re-read when needed. Shutdown wipes buffers that support clearing and discards identity references. The age library provides no native identity zeroization API.

The credential service prunes expired sessions under the old policy before publishing the replacement and reconciling active state under its lock. Sessions keep their keys and last activity time. Removing a client or rotating its `token_hash` ends its sessions, grants, forwarding tokens, and associated SSH connections. The gateway rechecks the original approver or approval-free rule on every retained pair. Revoking a pair cancels in-flight uses of its grant context. Surviving grants keep their IDs, deadlines, and gateway tokens. Pending pairs that request the default lifetime use the current configured duration at approval. The approval submission binds the displayed lifetime and refresh pills to each pair. A reload that changes those terms requires review of the updated page before approval. Pending requests with no possible approver or a changed backing policy become terminal.

Reload compares the settings used by each pair. A forwarding origin change, injection rule, CA, or upgrade change revokes its pair. The existing gateway token follows a secret value rotation. A GitHub API token change revokes GitHub pairs because repository identity resolution uses it. Git SSH key or pin changes revoke Git read and write pairs. Push policy and protected path changes affect writes, and allowed-base changes affect pull requests for that repository. Signing identity or key changes affect signing. SSH box grants depend on the selected account key, dial address, and pinned host key. AWS grants depend on the template (including `source_ips` and `source_ip_from_agent`) and shared STS region and credentials. Hetzner grants depend on their project token and label policy. Cloudflare grants depend on their scope's permission groups and shared account, minting key, and egress policy. The replacement Cloudflare manager can remint upstream tokens for surviving gateway tokens. Metadata descriptions and unrelated targets leave existing grants intact.

The gateway removes withdrawn forwarding tokens. SSH certificates authenticate a live session and still require an active grant for each scoped operation. Credentials already delivered to an external system, such as an issued STS credential, remain subject to that system's expiry and revocation rules.

Listener settings, instance name, OIDC settings, unlock principals, and SSH listener keys require restart. Replacing the `age_identity` ciphertext also requires restart so the operator can verify the new passphrase and key. Changing the GitHub API origin also requires restart, as does changing the SSH upstream address when Git over SSH is enabled. Backend policy and key updates apply to new requests. In-flight operations can finish with the snapshot they started with where their grants remain valid. The owner sessions page and audit log record the latest outcome. Reload failure messages describe the failing stage without logging decrypted data.

For a complete configuration with bootstrap markers, see [examples/gateway.yaml](../examples/gateway.yaml). This excerpt shows decrypted settings.

```yaml
instance: main
listen:
  addr: 10.0.0.10:8443
  cert: /etc/gateway/tls/gateway.crt
  key: /etc/gateway/tls/gateway.key
ssh:
  addr: 10.0.0.10:2222
  host_key: REPLACE_ME_SSH_HOST_ED25519_PRIVATE_KEY
  ca_key: REPLACE_ME_SSH_CA_ED25519_PRIVATE_KEY
agent:
  https_origin: https://gateway.internal:8443
  ssh_host: gateway.internal
  ssh_port: 2222
  known_hosts_path: /etc/gateway/known_hosts
  ca_cert_path: /etc/gateway/ca.crt
status_page:
  addr: 10.0.0.10:8444
  cert: /etc/gateway/certs/ui.example.internal.crt
  key: /etc/gateway/certs/ui.example.internal.key
  base_url: https://ui.example.internal:8444

idp:
  issuer: https://idp.example.com
  client_id: gateway-main
  # Omit client_secret for this public PKCE client.
  groups_claim: groups
  groups_scope: groups
  username_claim: sub

clients:
  claude:
    token_hash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  codex:
    token_hash: "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

unlock:
  - "user:alice"
  - "idp:gateway-ops"

credential_groups:
  github-write: ["github:write acme/*", "github:pr acme/*"]
  boxes:        ["ssh:box1:agent"]
  inference:    ["token:use example-api"]
  automation:   ["token:use internal-k8s"]

access:
  "gateway:sessions": ["user:alice", "idp:gateway-ops"]
  "gateway:revoke":   ["user:alice"]
  github-write:       ["user:alice", "idp:gateway-github"]
  boxes:              ["idp:gateway-ops"]
  inference:          ["user:alice", "user:bob"]
  automation:         ["user:alice"]

lifetimes:
  access: 12h
  session_idle: 60m

github:
  token: REPLACE_ME_GITHUB_TOKEN
  ssh_key: REPLACE_ME_GITHUB_SSH_PRIVATE_KEY
  host_keys: ["ssh-ed25519 AAAAC3...", "ecdsa-sha2-nistp256 ..."]
  identity: { name: Alice Example, email: alice@example.com }
  repos:
    acme/infra:
      protected_paths: [deploy/gateway/, .sops.yaml, secrets/]
      allowed_bases: [main]
  push: { force_own_prefix: false, deny_github_dir: true }

signing:
  key: REPLACE_ME_SIGNING_PRIVATE_KEY

boxes:
  box1:
    host: box1.example.internal:22
    host_key: "ssh-ed25519 AAAA..."
    accounts:
      agent: { key: REPLACE_ME_BOX1_AGENT_PRIVATE_KEY }

secrets:
  example-api:
    value: REPLACE_ME_EXAMPLE_API_KEY
    destinations: [https://api.example.com]
    inject:
      header: "Authorization: Bearer {}"
  internal-k8s:
    value: REPLACE_ME_K8S_TOKEN
    destinations:
      - origin: https://k8s.example.internal:6443
        ca: REPLACE_ME_K8S_CA
    inject:
      header: "Authorization: Bearer {}"
    upgrade: true
```

## 13. Accepted risks

- The session key lives in the agent's context and transcript; separating agents therefore depends on the agent host isolating workspaces and transcripts.
- GitHub sees the configured account's full rights, so there is no GitHub-side backstop for repository limits, ref policy, or workflow-file rules.
- Repository CI behaviour is not enforced by the gateway (§9).
- Commit signing (`sign:commit`) is independent of repository access; signed commits can be pushed anywhere, and attribution rests on the gateway's audit log.
- The gateway enforces nothing about which parts of the SOPS file are encrypted. SOPS's MAC does not bind the key names of plaintext entries, and bootstrap fields are read before decryption. Someone who can write the deployed file can therefore move plaintext approval rules or change plaintext bootstrap fields undetected. Encrypting those sections (SOPS's default) binds them.
- An actively used idle-based grant can remain live indefinitely. A `never` grant remains live without use. Revocation, policy removal, session termination, and restart end either grant.
- For branch-scoped `pr_merge` grants, GitHub's merge API binds only `expected_head_sha` and not the base branch, so a collaborator with write access who retargets the PR in the instant between the gateway's final re-fetch and the merge PUT is an accepted race (`pr_edit` cannot retarget bases).

## 14. Open decisions

- Hardware-backed commit-signing and SSH keys (e.g., on a hardware security key instead of in credential-service memory).
