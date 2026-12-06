# Deploying agent-oidc-gateway

Complete example configuration files live in [examples/gateway.yaml](../examples/gateway.yaml) and [examples/.sops.yaml](../examples/.sops.yaml).

## 1. Install the binary

Build from source with Go 1.27.4 or newer, as required by `go.mod`.

```sh
git clone https://github.com/rot256/agent-oidc-gateway.git
cd agent-oidc-gateway
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gateway ./cmd/gateway
install -m 0755 gateway /usr/local/bin/gateway
```

When a release is available, you can instead install its static Linux `amd64` or `arm64` binary with the GitHub CLI. Set `TAG` to the published tag.

```sh
REPO_URL=https://github.com/rot256/agent-oidc-gateway
REPO=${REPO_URL#https://github.com/}
TAG=v0.1.0
ARCH=amd64 # or arm64
gh release download "$TAG" \
  --repo "$REPO" \
  -p "agent-oidc-gateway_${TAG}_linux_${ARCH}"
install -m 0755 "agent-oidc-gateway_${TAG}_linux_${ARCH}" /usr/local/bin/gateway
```

Check the installed build with `gateway -version`. It prints the version without reading configuration. Install a Git executable on the gateway host if you enable Git-over-SSH.

## 2. Generate keys and client tokens

Install OpenSSL, OpenSSH client tools, [age](https://github.com/FiloSottile/age) (for `age-keygen` and `age`), and [SOPS](https://github.com/getsops/sops/releases) (tested with 3.13.3).

Work in a private directory and run with `umask 077`. From the repository root, copy both examples before inserting keys or other settings.

```sh
umask 077
cp examples/gateway.yaml gateway.sops.yaml
cp examples/.sops.yaml .sops.yaml
```

**TLS certificates.** Use ECDSA certificates for both `listen` and `status_page` (for example `prime256v1` or `secp384r1`). Both listeners serve TLS 1.3 with `X25519MLKEM768`. The [TLS certificate instructions](design.md#tls-certificates) include Bash commands to issue both certificates with a private CA. Install that CA in the approvers' browser trust stores and the agents' TLS trust stores. Sending `SIGHUP` reloads the certificate files from disk.

**Passphrase-protected age identity.** Generate a hybrid ML-KEM-768/X25519 age identity and armor it with passphrase encryption. The default `age-keygen` in age v1.4 produces this key type. The gateway also accepts classic X25519 keys generated with `age-keygen -pq=false`. The scrypt work-factor ceiling is 18, which matches the age CLI default. Run this in Bash so a failure in either command surfaces.

```bash
set -o pipefail
age-keygen | age -p -a > gateway.age.asc
```

Copy the public recipient (`age1pq1...` for a hybrid key or `age1...` for a classic key) printed by `age-keygen` into `.sops.yaml` and the gateway's `-allowed-recipients` flag. Paste the entire contents of `gateway.age.asc` into the `age_identity: |` block in your working YAML, indenting every line by two spaces. Store the passphrase in your password manager. The SOPS file contains this encrypted identity alongside the bootstrap settings.

**SSH host key, SSH CA key, and optional commit-signing key (Ed25519 examples).**

```sh
ssh-keygen -t ed25519 -N "" -C "gateway-host"    -f ssh_host_ed25519_key
ssh-keygen -t ed25519 -N "" -C "gateway-ca"      -f ssh_ca_ed25519_key
ssh-keygen -t ed25519 -N "" -C "gateway-signing" -f signing_ed25519_key
```

- Paste the private keys into `ssh.host_key`, `ssh.ca_key`, and `signing.key` in the working copy of `gateway.sops.yaml`.
- Pin the host public key in each agent's `known_hosts` using the host and non-default port. For example, copy the key type and key data from `ssh_host_ed25519_key.pub` to a line like `[gateway.internal]:2222 ssh-ed25519 AAAA...`.
- For `signing.key` only, you can also generate a key with `ssh-keygen -t ecdsa -b 256` (or `-b 384` or `-b 521`) or `ssh-keygen -t rsa -b 3072` (up to 8192 bits). Use `-N ""` because the gateway cannot unlock passphrase-protected keys, and choose a dedicated output file with `-f`. DSA and security keys (`sk-*`) are not supported.
- Register the public half of the commit-signing key on GitHub as a Signing Key if you use GitHub commit signing.
- If you use GitHub git transport or the SSH bastion, generate separate Ed25519 keys for `github.ssh_key` and each `boxes.<name>.accounts.<acct>.key`. Collect target host keys with `ssh-keyscan -t ed25519 -p PORT HOST` and verify their fingerprints before pinning them.

**MCP client bearer tokens (`gwc_`) and hashes (`sha256:`).** Generate a separate token for each client.

```sh
TOKEN="gwc_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
printf 'token: %s\nhash:  sha256:%s\n' \
  "$TOKEN" "$(printf %s "$TOKEN" | sha256sum | awk '{print $1}')"
```

Put the `sha256:...` digest in `clients.<name>.token_hash` and make the `gwc_...` token available to that agent's MCP client.

**OIDC client.** Register a public PKCE client at your IdP with the redirect URI formed by appending `/login/callback` to `status_page.base_url`. For example, use `https://ui.example.internal:8444/login/callback` for direct access to the UI on port 8444. Set `idp.issuer` and `idp.client_id` and omit `idp.client_secret`. See [identity provider requirements](identity-providers.md).

## 3. Encrypt the config with SOPS

Fill in the copied examples with your deployment settings. Remove integrations you do not use and their corresponding `credential_groups` rules and `access` entries. Remove any unused example client entries. For Git-over-SSH, authorize repo-wide `github:read` requests for fetch. For push, authorize repo-wide `github:write` requests or use a branch-scoped rule like the one in `github-agent` in the example.

Keep the standalone `# gateway-bootstrap` comment immediately above each top-level bootstrap section (`instance`, `listen`, `status_page`, `idp`, `unlock`, and `age_identity`). The example SOPS rule leaves those fields readable while locked and encrypts the other settings.

```sh
sops --encrypt --in-place gateway.sops.yaml
```

Inspect the encrypted file for unexpected plaintext and verify that `age_identity` still holds the armored ciphertext. To verify decryption with stock SOPS, run this in Bash and enter the passphrase when age prompts.

```bash
SOPS_AGE_KEY_FILE=<(age --decrypt gateway.age.asc) sops --decrypt gateway.sops.yaml >/dev/null
```

Anyone with the public recipient and a new plaintext config can encrypt a replacement with stock SOPS. Editing an existing encrypted file with `sops edit` also requires a decryption identity. You can use `SOPS_AGE_KEY_FILE=<(age --decrypt gateway.age.asc) sops edit gateway.sops.yaml` in Bash or use a separately authorized maintenance identity if your key policy permits one.

Install the verified file at `/etc/gateway/gateway.sops.yaml` (mode `0640`, owned by `root:gateway`). Remove any temporary plaintext files containing private credentials. To deploy an update, stage the replacement next to the live file, then rename it over the live file. The unlocked gateway detects the change automatically. `systemctl reload gateway` forces an attempt and also reloads file-backed TLS certificates. The owner sessions page shows the time and result of the last attempt. A failed reload keeps the previous configuration and retries the candidate with backoff capped at 15 seconds. The candidate must preserve the bootstrap fields needed by its startup mode. Listener settings, TLS key and cert settings, instance name, OIDC settings, unlock principals, the `age_identity` blob, and the SSH listener's host and CA keys require a restart. The GitHub API origin also requires a restart, as does the SSH upstream address when Git over SSH is enabled. File-backed certificate contents can rotate at the configured paths.

For deployments using `age-plugin-sym`, keep the plugin on the operator's SOPS `PATH` and keep the `age1sym1...` recipient in your SOPS rule and allowlist. Omit `age_identity` if you only use that mode. With a file identity, pass its path via `-age-key-file`. To combine an embedded age identity with a TPM-sealed instance identity, use one SOPS key group for each public recipient, set `shamir_threshold: 2`, allow both recipients, and set both CLI minimums to 2.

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
| `-status-addr` | | Override `status_page.addr` at startup |
| `-status-cert` | | Override `status_page.cert` at startup |
| `-status-key` | | Override `status_page.key` at startup |
| `-ui-client-id` | | Override `status_page.ui_client_id` / `idp.client_id` at startup |
| `-idp-issuer` | | Override `idp.issuer` at startup |
| `-unlock` | | Comma-separated principals (`user:<name>,idp:<group>`) allowed to unlock while locked |
| `-data-dir` | *(temporary directory when Git is enabled)* | Directory for Git mirrors and hooks. The gateway removes its temporary directory on normal shutdown |

The gateway has no mirror disk limit. Remove `limits.mirror_disk` and the obsolete top-level `limits` mapping from older configs. Put the `-data-dir` directory on a quota-enforced volume to bound disk use. The example unit uses `/var/lib/gateway`.

## 5. Run under systemd

Create a dedicated system user (`useradd --system --no-create-home --shell /usr/sbin/nologin gateway`) with read access to `/etc/gateway/gateway.sops.yaml` and the TLS certificate/key files under `/etc/gateway/tls/` (owned by `root:gateway`, mode `0640`).

Install [examples/systemd/gateway.service](../examples/systemd/gateway.service) as `/etc/systemd/system/gateway.service` and replace the `REPLACE_ME_*` recipients in `ExecStart=`. The unit:

- runs as `gateway` with no capabilities, keeps mirrors in `/var/lib/gateway` (`StateDirectory=`), and prompts through the owner UI for the passphrase;
- makes system paths read-only, hides home directories, gives the gateway a private `/tmp` and minimal `/dev`, and sets `MemorySwapMax=0` and `LimitCORE=0`;
- limits socket address families to Unix, IPv4, and IPv6, filters system calls to `@system-service` without `@privileged` and `@resources`, and denies writable executable memory. These limits also apply to the `git` processes the gateway runs.

For a file-based age identity, use `LoadCredential=instance.age:/etc/gateway/instance.age` (mode `0400`, root-owned) or `LoadCredentialEncrypted=instance.age:/etc/gateway/instance.age.cred` after sealing the identity with `systemd-creds encrypt --with-key=host+tpm2 --name=instance.age`. Pass `-age-key-file %d/instance.age` in either case. To bind a port below 1024, set `CapabilityBoundingSet=` and `AmbientCapabilities=` to `CAP_NET_BIND_SERVICE`. Check the installed unit and start it:

```sh
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/gateway.service
systemd-analyze security gateway.service
systemctl enable --now gateway.service
journalctl -u gateway.service -f
```

## 6. Network reachability

| Source | Destination | Port / Protocol | Purpose |
|---|---|---|---|
| Agents | Gateway `listen.addr` | TCP `8443` (HTTPS, TLS 1.3) | MCP, tokenized forwarding, Hetzner API proxies (`/hcloud/<project>/v1/...`, `/hetzner/<project>/v1/...`) |
| Agents | Gateway `ssh.addr` | TCP `2222` (SSH) | Git transport (`git@`), box bastion (`<box>+<acct>@`), and commit signing (`sign@`) |
| Approvers / Operators | Gateway `status_page.addr` | TCP `8444` (HTTPS, TLS 1.3) | Web UI (`/`, `/unlock`, `/approve/<id>`, `/log`) |
| Approvers / Operators | IdP `idp.issuer` | TCP `443` (HTTPS) | Browser OIDC sign-in |
| Gateway | IdP `idp.issuer` | TCP `443` (HTTPS) | OIDC discovery, JWKS, and code exchange |
| Gateway | GitHub | TCP `443` (HTTPS), TCP `22` (SSH) | Typed GitHub REST tools and git transport |
| Gateway | Target boxes | `boxes.<name>.host:port` (SSH) | Bastion upstream connections |
| Gateway | Hetzner APIs | TCP `443` (HTTPS) | Policy-enforced Cloud and Storage Box API access |
| Gateway | AWS STS and Cloudflare API | TCP `443` (HTTPS) | Temporary AWS credentials and Cloudflare token minting, if enabled |
| Gateway | Secret destinations | `secrets.<name>.destinations` (HTTPS) | Tokenized API forwarding |

Block agents from reaching `status_page.addr` and the IdP directly.

## 7. Unlock

When `age_identity`, an `age1sym1...` recipient, or `-ui-age-recipients` enables interactive unlock and the supplied file identities cannot decrypt the config, the gateway starts locked:

- `/mcp` returns HTTP `401` without a `gwc_` bearer and HTTP `503` (`locked`) with one. The client token hashes are available after decryption.
- `ssh.addr` does not bind until unlock succeeds.
- The UI serves `/login` and `/login/callback`. Signed-in principals listed in `unlock:` (or `-unlock`) can open the unlock form at `/` or `/unlock`.

To unlock:

1. Open `status_page.base_url` (for example `https://ui.example.internal:8444`) in a browser.
2. Sign in through your OIDC provider as a principal listed under `unlock:`.
3. Submit the unlock passphrase (and/or pasted age secret key if `-ui-age-recipients` is configured).

Once decrypted, credentials load into memory, the SSH listener starts if configured, and `/mcp`, `/fwd/https/...`, and the full web UI become active. If no interactive unlock provider is configured, the gateway decrypts at startup and exits on failure.

## 8. Connect an MCP client

Configure Streamable HTTP at `https://gateway.internal:8443/mcp` and send `Authorization: Bearer gwc_...` using the token assigned to the client. For Codex, make the token available in its environment and register the URL.

```sh
export GATEWAY_MCP_TOKEN='gwc_...'
codex mcp add gateway --url https://gateway.internal:8443/mcp --bearer-token-env-var GATEWAY_MCP_TOKEN
```

Use a private non-loopback bind address for connections to `gateway.internal` and a certificate with a matching DNS SAN. When the connection's local address is loopback, the MCP SDK's DNS-rebinding protection rejects non-loopback HTTP `Host` values with `403 Forbidden` (`invalid Host header`). For loopback testing, use `https://localhost:8443/mcp` with a trusted certificate whose SAN includes `DNS:localhost`.

After unlocking, call the MCP `capabilities` tool to confirm the client can authenticate and see the expected permissions and targets.

## 9. Agent usage: Hetzner Cloud and Cloudflare

**Hetzner Cloud (`hcloud`).** Configure the staging project token under `hetzner.projects.staging.token`. Add `hcloud:read staging` to a credential group and give that group an `access` rule.

```yaml
hetzner:
  projects:
    staging:
      token: REPLACE_ME_HCLOUD_STAGING_TOKEN
credential_groups:
  hcloud-staging:
    - "hcloud:read staging"
access:
  hcloud-staging: ["user:alice"]
```

For label-scoped writes, declare the reserved ownership keys in `hetzner.projects.<name>.scope_label_keys` before issuing scoped grants. Existing resources must already have trusted ownership labels.

In MCP `request_access`, request permission `hcloud:read` with target `staging`. After approval, use the returned `gwt_` token with the policy-aware proxy.

```sh
export HCLOUD_ENDPOINT="https://gateway.internal:8443/hcloud/staging/v1"
export HCLOUD_TOKEN="gwt_..."
hcloud server list
```

**Cloudflare (`wrangler` and `curl`):** Configure the `cloudflare:` section instead of registering static Cloudflare secrets. The gateway then mints a short-lived token for each granted `cloudflare:<scope> <zone|account>` pair. That token is limited to the scope's permission groups, that one zone or the account, and the gateway's egress IPs, and it is deleted when the grant ends. [`internal/cloudflare/README.md`](../internal/cloudflare/README.md) explains how to create the minting token, the configuration, and the caveats. Never put permission groups that manage API tokens, members, SCIM, roles, users, billing or account settings into a scope; the gateway refuses them. For Workers deployments, request `cloudflare:workers` with target `account` and use the returned token with Wrangler.

```sh
export CLOUDFLARE_API_BASE_URL="https://gateway.internal:8443/fwd/https/api.cloudflare.com/client/v4"
export CLOUDFLARE_API_TOKEN="gwt_..."
export CLOUDFLARE_ACCOUNT_ID="<account-id>"
wrangler deploy
```

For DNS edits, request `cloudflare:dns-edit` with target `example.com` and use that grant's token.

```sh
curl -H "Authorization: Bearer gwt_..." \
  "https://gateway.internal:8443/fwd/https/api.cloudflare.com/client/v4/zones?name=example.com"
```
