# Gateway architecture

The gateway runs up to three listeners with separate trust settings:

- **Agent HTTPS listener (`listen.addr`, example port `8443`).** Serves TLS 1.3 (`X25519MLKEM768`) with a pinned server certificate and the configured ML-DSA-65 client CA. Handles bootstrap enrollment, issuer check, certificate renewal, grant requests and capabilities, GitHub REST operations, AWS STS credential vending, Cloudflare token minting, Hetzner Cloud/Storage proxying, and forwarded or raw secret access. While locked, it trusts the cleartext `agent_identity.ca_cert` (or an empty pool when `agent_identity` is omitted) with the same leaf profile checks and answers without reading encrypted state: unknown routes return HTTP 404, wrong methods return HTTP 405, mTLS control and `/gw/v1/renew` routes return HTTP 401 without a client certificate and HTTP 503 `locked` with a valid one, and `/gw/v1/enroll`, `/gw/v1/enroll/check`, and proxy routes (`/fwd/`, `/hcloud/`, `/hetzner/`) return HTTP 503 `locked` even without a client certificate.
- **Direct SSH listener (`ssh.addr`, example port `2222`; disabled when `ssh.addr` is empty).** Serves `mlkem768x25519-sha256` with short-lived OpenSSH user certificates signed by the gateway SSH CA for Git transport (`git@`), SSH bastion `exec` (`<box>+<account>@`), and commit signing (`sign@`).
- **Owner UI HTTPS listener (`status_page.addr`, example port `8444`).** Uses a server certificate trusted by the operator's browser and signs users in through the configured OIDC provider for unlock, request approval, active sessions/grants, and the audit log.

Enrollment allocates a unique durable agent name from the requested slug (lowercase ASCII letters and digits in nonempty segments separated by single hyphens, max 40 chars, not ending in `-<digits>`), binds it to the client and its public key, and returns a short-lived ML-DSA-65 certificate. The first enrollment of a slug gets the bare slug; subsequent enrollments of the same slug get `<slug>-2`, `<slug>-3`, and so on, and numbers are never reused even after earlier enrollments expire or the gateway restarts. Each enrollment owns the Git branch prefix `agent/<name>/`. Renewal uses the same key and enrollment. The namespace store persists per-slug counters, allocations, and client cutoffs. The gateway holds the namespace writer lock while it serves enrollment.

Decrypted provider credentials and the client CA private key are held by the gateway process (with `PR_SET_DUMPABLE=0` on Linux). Keep the agent HTTPS and SSH listeners on the private agent network and limit the owner UI and OIDC provider to operator devices. Follow the [deployment guide](deploy.md) for SOPS, client CA provisioning, and namespace recovery.

## TLS certificates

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

Install `ca.crt` in the approvers' browser trust stores for the owner UI.

Agents do not modify their system trust store. Configure `gw` with `GW_ORIGIN` (matching `agent.https_origin`) and `GW_SERVER_CERT` pointing to the pinned agent listener leaf certificate PEM (verified by leaf SPKI pin; set `GW_PROXY_CA_FILE` only if an outer HTTPS proxy sits between `gw` and the gateway). For bearer-using tools launched through `gw hcloud` or `gw run`, set `GW_CA_FILE` to the gateway service CA PEM path (or `system` if those tools already trust the gateway certificate) so `gw` can supply a generated CA bundle via `<NAME>_GW_CA_FILE`. For direct SSH (example port `2222`), provision the gateway's SSH host public key at `agent.known_hosts_path`.

## Access control

Credential groups define which permissions and targets the gateway can approve. The top-level `access` map maps each group to its approvers or to automatic approval.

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

- **Principals.** each logged-in person matches `user:<name>` (from `idp.username_claim`, defaulting to `sub`) plus `idp:<group>` for every group reported in `idp.groups_claim`. The `user:` and `idp:` prefixes keep a username and a provider group of the same name apart and bare names are refused at startup.
- **Username claims.** `idp.username_claim` defaults to `sub`. Any other claim (such as `preferred_username`) is refused at startup unless the operator explicitly sets `idp.username_claim_unique: true` for a provider that guarantees usernames are unique and never reassigned.
- **Approval.** a person may approve or decline a request only if every `(permission, target)` pair in it falls inside a credential group whose `access:` list includes one of their principals. Pending requests use 8-character lowercase base32 IDs (`/approve/<id>`) drawn randomly to avoid reuse across restarts; access control is enforced by OIDC authentication and `access:` rules rather than ID secrecy. Pairs in a group with `access: none` are granted immediately without a browser step.
- **Target matching.** GitHub rules fold case only for `owner/repo` and match branch names byte-exactly (wildcards `*` never cross `@` or `#`). A `token:use` rule naming a secret (`token:use openai` or `token:use openai@https://api.openai.com`) matches only that secret and an origin-only rule (`token:use https://api.example.com`) covers every secret registered for that origin.
- **Owner UI permissions** appear in the same `access:` map.
  - `gateway:sessions`: view the sessions page (`/`) and audit log (`/log`).
  - `gateway:revoke`: revoke any grant or session and revoke all.
  Without `gateway:revoke`, a logged-in person can still revoke human-approved grants they approved themselves.
- **Unlock.** while the SOPS config is locked, the encrypted `access:` list, client cutoffs, and CA private key are not readable yet. The cleartext `unlock: ["user:…", "idp:…"]` list (or `-unlock` flag) names who may open the unlock page, and the cleartext `agent_identity.ca_cert` lets enrolled agents complete mTLS handshakes and receive HTTP 503 `locked` on control and renewal routes (unknown routes still return 404, wrong methods 405, control and renewal without a certificate 401, and enrollment/proxy routes 503 `locked` even without a certificate; revocation state is not consulted while locked because no access or state is served). The gateway requires the SOPS passphrase or age key to unlock.

### Credential rules

Each entry in `credential_groups:` has the form `<permission>` or `<permission> <target>`. Wildcards (`*`) are supported only in admin-side credential group rules. Requests always use exact targets.

- **GitHub rules** cover `github:*`, `github:read`, `github:write`, `github:pr`, `github:comment`, `github:merge`, `github:ci-rerun`, and `github:issue`.
  Repo and branch/PR parts are parsed and matched separately. Case is folded only for `owner/repo`. Branch names compare byte-exactly (case-sensitive) unless a `*` wildcard is written in the branch part. A `*` in the repo part never crosses `@` or `#`.
  A repo-wide `github:write` rule without `@<branch>` (including `github:write *`, `github:write acme/*`, `github:write acme/app`, and `github:*` without `@<branch>`) covers only the repo target and branches inside the requesting agent's own `agent/<name>/` prefix; it never approves or auto-approves `github:write` for a branch outside that prefix. Requests to push to a non-agent branch require a rule that names branches explicitly (for example `github:write acme/app@main`, `github:write acme/*@release/*`, or `github:write acme/app@*`). Branches under `agent/` outside the requesting agent's own `agent/<name>/` prefix (including `agent` and other agents' prefixes) are always rejected for `github:write`, regardless of branch rules.
  At push time, the gateway operates as a stateless SSH relay and keeps no local repository mirrors. Fetch/clone streams `git-upload-pack` directly to GitHub (forwarding `GIT_PROTOCOL`). Push relays GitHub's ref advertisement, parses only the agent's receive-pack command list (and push options) before forwarding anything upstream, and enforces only checks visible in the stream: refs must be valid names under `refs/heads/` or `refs/tags/`, every branch must match a live `github:write` grant (repo-wide `github:write` covers only the agent's own `agent/<name>/` prefix; non-agent branches require an exact `github:write=owner/repo@branch` grant; other agents' `agent/` prefixes are always refused), and deletions and tags are always refused. If any ref fails, nothing is forwarded to GitHub and the gateway answers with native `report-status` `ng <ref> gateway: <reason>` lines. The buffered receive-pack command list and push options are capped at 64 MiB before forwarding, while pack data and fetch streams remain unbounded.
- **SSH rules** include `ssh:*`, `ssh:<box>:<account>`, and `ssh:<box>:<account>:exec`.
  Only `exec` channels are permitted on the bastion (subsystems including SFTP, interactive shells, PTYs, and port forwarding are refused; `exec` already implies file transfer). Wildcards `*` may appear in box, account, or mode segments.
- **Commit signing** uses `sign:commit` with no target.
- **AWS rules** use `aws:assume <template>` (or `aws:assume <template>@<resource-arn>`). The gateway vends short-lived STS credentials scoped with dual-layer IAM policies, optional region restrictions, an `aws:CurrentTime` deadline, and source-IP binding enabled by default (`source_ip_from_agent: true` unless explicitly set to `false`, optionally bounded by operator `source_ips`). Source-IP binding uses the public address AWS sees — reported by the agent (automatically via `checkip.amazonaws.com` in `gw request`, or explicitly with `--source-ip <ip>`) — rather than the peer address the gateway observes on the agent's connection, because NAT, VPNs, egress proxies, and split routing commonly cause the address AWS evaluates in `aws:SourceIp` to differ from the address seen by the gateway. The HTTP API requires `source_ip` explicitly and rejects bound requests without it (`source_ip_required`) rather than guessing from the gateway connection.
- **Cloudflare rules** use `cloudflare:<scope> <zone|account>` (`*` covers zones only; `"account"` must be written explicitly). The gateway mints a per-grant API token pinned to `cloudflare.egress_ips` and deletes it when the grant ends.
- **Hetzner rules** cover `hcloud:*`, `hcloud:read`, `hcloud:write`, `hcloud:dangerous`, `hcloud:dns`, and `hetzner:storage:read|write|dangerous` targeting a configured project (with optional label-scoped filters). Request bodies buffered for policy inspection before dispatch are capped at 64 MiB (returning HTTP 413 when exceeded). Upstream responses buffered in memory — pre-flight policy lookups (resource and collection fetches) and record-scoped DNS zone reads buffered for response projection — are also capped at 64 MiB (returning HTTP 502 when exceeded), while all other upstream responses stream unbounded.
- **Secret forwarding rules** use `token:use`.
  Matches by secret name (`token:use <secret>`), secret and origin (`token:use <secret>@https://<host[:port]>`), origin only (`token:use https://<host[:port]>`), or all secrets (`token:use *`). Upstream responses pass through unchanged, preserving content encodings, range responses, and framing. Both HTTP/1.x and HTTP/2 stream uploads and responses concurrently. If the response finishes first, the proxy stops the unfinished upload. HTTP/1.x responses sent before the upload ends advertise `Connection: close` so any remaining upload bytes cannot be mistaken for another request.

  On an HTTP/1.x front, Go cannot flush final headers for an `Expect: 100-continue` request while a body read is pending. If upstream responds early, the proxy stops reading the upload before forwarding the response. An origin that sends early headers and still needs the rest of the upload will not receive it. Omit `Expect` or use HTTP/2 for those requests. After the proxy stops reading, a client disconnect can go unnoticed until the next response write.

  Derived bearers are indexed by hash and bound to the mTLS identity, audience, and peer IP, while retaining the bearer value in gateway memory so clients keep only bearer IDs on disk.
- **Raw secret rules** use `token:raw <secret>` (for secrets with `raw: true`). Automatic approval (`access: none`) requires a positive `max_redemptions` cap.

| Rule | Covers | Does not cover |
|---|---|---|
| `github:write *` | Every repo and branches inside the requesting agent's own `agent/<name>/` prefix | Non-agent branches (e.g. `acme/app@main`), other permissions (e.g. `github:merge`) |
| `github:write acme/*` | Every `acme` repo and branches inside the requesting agent's own `agent/<name>/` prefix | `acme/app@main`, `other/app`, `acme-evil/app` |
| `github:write acme/app` | `acme/app` and branches of `acme/app` inside the requesting agent's own `agent/<name>/` prefix (repo case-insensitive) | `acme/app@main`, `acme/other` |
| `github:write acme/*@main` | Branch `main` of every `acme` repo | `acme/app` (repo-wide), `acme/app@MAIN`, `acme/app@evil@main`, `acme/app#12` |
| `github:write acme/app@release/*` | Every branch of `acme/app` starting with `release/` (case-sensitive) | `acme/app@Release/v1`, `acme/app@releasex/v1`, `acme/app` |
| `github:write acme/app@*` | Every non-agent branch and the requesting agent's own `agent/<name>/` branches of `acme/app` | `acme/app` (repo-wide), `acme/app#12`, other agents' `agent/` branches |
| `github:comment acme/app#123` | PR `#123` of `acme/app` only | `acme/app#124`, `acme/app@123`, `acme/app` |
| `ssh:box1:agent` | `ssh:box1:agent` and `ssh:box1:agent:exec` on `box1` | `ssh:box2:agent:exec`, `ssh:box1:root:exec` |
| `aws:assume example-role` | `aws:assume example-role` and resource-scoped `example-role@<arn>` | Other templates |
| `cloudflare:dns-edit example.com` | `cloudflare:dns-edit` on zone `example.com` | Other zones or `account` |
| `hcloud:read staging` | Read-only Hetzner Cloud API calls on project `staging` | `hcloud:write staging`, other projects |
| `token:use openai` | Secret `openai` at any of its configured destinations | Other secrets |
| `token:use openai@https://api.openai.com` | Secret `openai` at `https://api.openai.com` only | Other secrets or other origins |
| `token:use https://api.openai.com` | Every secret registered for `https://api.openai.com` | Other origins |
| `token:raw signing-key` | Direct redemption of raw secret `signing-key` | Other secrets or forwarded `token:use` |

## Grant lifetime and revocation

A finite lifetime can be fixed from approval or refreshed by authorized use. An omitted or explicit `default` lifetime uses `lifetimes.access`. Refresh defaults to true. A `never` grant has no independent expiry and ends when its enrollment authority ends.

The gateway rechecks the approval policy for live grants every minute and on a human approver's next login. The owner UI can revoke a grant or an enrollment's active authority. Revoking active authority cancels pending requests and in-flight work. An agent can authenticate again with a still-valid enrollment. A client cutoff, client removal, or retirement of the client CA also ends authority for the affected enrollments.

## Git transport and GitHub rulesets

Because the Git gateway relays packs without unpacking objects or keeping repository mirrors, object- and history-level protections are delegated to GitHub:

| Protection | Gateway check | GitHub setting to configure |
|---|---|---|
| Branch grants, own `agent/<name>/` prefix, namespace, deletes, tags | Enforced from the receive-pack command list before forwarding | — |
| Non-fast-forward / force pushes | None | Repository ruleset: **Block force pushes** on protected branch patterns (for example everything except `agent/**`) |
| Protected files and `.github/` edits | None (pushes use the configured SSH key) | Push ruleset: **Restrict file paths** (private/internal repos and their fork network) |
| Stale-ref race safety, `--atomic`, commit-only branches, connectivity, pack size limits | None | Enforced natively by GitHub `git-receive-pack` |
| Signed commits | None on push (`sign:commit` only governs commit signing through `sign@`) | Repository ruleset: **Require signed commits** |

Keep the gateway's SSH identity off every ruleset bypass list; an admin key or deploy key on a bypass list skips GitHub's rulesets. Workflows triggered on `push` will still execute agent-modified code on pushed branches.
