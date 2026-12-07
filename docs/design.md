# Gateway architecture

The gateway runs two HTTPS listeners with separate trust settings. The agent listener uses a pinned server certificate and the configured client CA. It serves bootstrap enrollment, issuer check, and client certificate renewal. The owner UI uses a server certificate trusted by the operator's browser and signs users in through the configured OIDC provider.

Enrollment allocates a durable name, binds it to the client and its public key, and returns a short-lived ML-DSA-65 certificate. Renewal uses the same key and enrollment. The namespace store persists allocations and client cutoffs. The gateway holds the namespace writer lock while it serves enrollment.

Decrypted provider credentials and the client CA private key are held by the gateway process. Keep the agent listener on the private agent network and limit the owner UI and OIDC provider to operator devices. Follow the [deployment guide](deploy.md) for SOPS, client CA provisioning, and namespace recovery.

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

Install `ca.crt` in the approvers' browser trust stores and in each agent's system trust store. Agent runtimes can also load the CA using their environment variable.

- `NODE_EXTRA_CA_CERTS=/path/to/ca.crt` (Node.js / Bun)
- `SSL_CERT_FILE=/path/to/ca.crt` (OpenSSL / Go / Python / rustls)
- `CODEX_CA_CERTIFICATE=/path/to/ca.crt` (Codex)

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
- **Approval.** a person may approve or decline a request only if every `(permission, target)` pair in it falls inside a credential group whose `access:` list includes one of their principals. Pairs in a group with `access: none` are granted immediately without a browser step.
- **Target matching.** GitHub rules fold case only for `owner/repo` and match branch names byte-exactly (wildcards `*` never cross `@` or `#`). A `token:use` rule naming a secret (`token:use openai` or `token:use openai@https://api.openai.com`) matches only that secret and an origin-only rule (`token:use https://api.example.com`) covers every secret registered for that origin.
- **Owner UI permissions** appear in the same `access:` map.
  - `gateway:sessions`: view the sessions page (`/`) and audit log (`/log`).
  - `gateway:revoke`: revoke any grant or session and revoke all.
  Without `gateway:revoke`, a logged-in person can still revoke human-approved grants they approved themselves.
- **Unlock.** while the SOPS config is locked, the encrypted `access:` list is not readable yet. The cleartext `unlock: ["user:…", "idp:…"]` list (or `-unlock` flag) names who may open the unlock page. The gateway requires the SOPS passphrase or age key to unlock.

### Credential rules

Each entry in `credential_groups:` has the form `<permission>` or `<permission> <target>`. Wildcards (`*`) are supported only in admin-side credential group rules. Requests always use exact targets.

- **GitHub rules** cover `github:*`, `github:read`, `github:write`, `github:pr`, `github:comment`, `github:merge`, `github:ci-rerun`, and `github:issue`.
  Repo and branch/PR parts are parsed and matched separately. Case is folded only for `owner/repo`. Branch names compare byte-exactly (case-sensitive) unless a `*` wildcard is written in the branch part. A `*` in the repo part never crosses `@` or `#`.
- **SSH rules** include `ssh:*` and `ssh:<box>:<account>`.
  A 3-part rule `ssh:<box>:<account>` covers both `:exec` and `:sftp` modes. Wildcards `*` may appear in box, account, or mode segments.
- **Secret forwarding rules** use `token:use`.
  Matches by secret name (`token:use <secret>`), secret and origin (`token:use <secret>@https://<host[:port]>`), origin only (`token:use https://<host[:port]>`), or all secrets (`token:use *`).
- **Commit signing** uses `sign:commit` with no target.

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

## Grant lifetime and revocation

A finite lifetime can be fixed from approval or refreshed by authorized use. An omitted or explicit `default` lifetime uses `lifetimes.access`. Refresh defaults to true. A `never` grant has no independent expiry and ends when its enrollment authority ends.

The gateway rechecks the approval policy for live grants every minute and on a human approver's next login. The owner UI can revoke a grant or an enrollment's active authority. Revoking active authority cancels pending requests and in-flight work. An agent can authenticate again with a still-valid enrollment. A client cutoff, client removal, or retirement of the client CA also ends authority for the affected enrollments.
