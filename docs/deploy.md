# Deploying agent-oidc-gateway

Complete example configuration files live in [examples/gateway.yaml](../examples/gateway.yaml) and [examples/.sops.yaml](../examples/.sops.yaml).

## 1. Install the binary

Download a release binary (the release workflow publishes static Linux `amd64` and `arm64` binaries):

```sh
REPO=<owner>/agent-oidc-gateway
TAG=v0.1.0
ARCH=amd64 # or arm64
gh release download "$TAG" \
  --repo "$REPO" \
  -p "agent-oidc-gateway_${TAG}_linux_${ARCH}"
install -m 0755 "agent-oidc-gateway_${TAG}_linux_${ARCH}" /usr/local/bin/gateway
```

Or build from source (requires Go 1.27+ as specified in `go.mod`):

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /usr/local/bin/gateway ./cmd/gateway
```

## 2. Generate keys and client tokens

Run with `umask 077`.

**TLS certificates:** Both `listen` and `status_page` require ECDSA certificates (`prime256v1` / `secp384r1`) served over TLS 1.3 (`X25519MLKEM768`). Issue them from Tailscale, ACME, or a private CA; see [docs/design.md](design.md#tls-certificates) for `openssl` commands. Sending `SIGHUP` reloads certificate files from disk without restarting.

**Instance age key and unlock passphrase recipient:**

```sh
# Instance age key (seal to the host TPM with systemd-creds if available)
age-keygen -o instance.age
systemd-creds encrypt --name=instance.age instance.age /etc/gateway/instance.age.cred
rm -f instance.age

# Passphrase-derived sym recipient for browser unlock
go install github.com/rot256/age-plugin-sym@latest
openssl rand -base64 24 > /tmp/unlock.pass
AGE_PLUGIN_SYM_PASSPHRASE_FILE=/tmp/unlock.pass age-plugin-sym recipient
```

Record both the `age1...` public key and the `age1sym1...` recipient string for `.sops.yaml` and `-allowed-recipients`. Store the passphrase in your password manager and delete `/tmp/unlock.pass` after encryption.

**SSH host key, SSH CA key, and commit-signing key (all Ed25519):**

```sh
ssh-keygen -t ed25519 -N "" -C "gateway-host"    -f ssh_host_ed25519_key
ssh-keygen -t ed25519 -N "" -C "gateway-ca"      -f ssh_ca_ed25519_key
ssh-keygen -t ed25519 -N "" -C "gateway-signing" -f signing_ed25519_key
```

- Paste the private keys into `ssh.host_key`, `ssh.ca_key`, and `signing.key` in `gateway.sops.yaml`, then remove the local key files.
- Pin `ssh_host_ed25519_key.pub` in agents' `known_hosts`.
- Register `signing_ed25519_key.pub` on GitHub as a Signing Key.
- Generate separate Ed25519 keys for `github.ssh_key` and each `boxes.<name>.accounts.<acct>.key`; collect target host keys with `ssh-keyscan -t ed25519 <host>`.

**MCP client bearer tokens (`gwc_`) and hashes (`sha256:`):**

Generate one token per harness client (`claude`, `codex`, etc.):

```sh
TOKEN="gwc_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
printf 'token: %s\nhash:  sha256:%s\n' \
  "$TOKEN" "$(printf %s "$TOKEN" | sha256sum | awk '{print $1}')"
```

Put the `sha256:...` digest in `clients.<name>.token_hash` and give the `gwc_...` token to the agent harness.

**OIDC client:** Register a public PKCE OIDC client at your IdP (see [docs/identity-providers.md](identity-providers.md)) with redirect URI `https://<status_page.base_url>/login/callback`, and set `idp.issuer` and `idp.client_id`.

## 3. Encrypt the config with SOPS

Copy [examples/gateway.yaml](../examples/gateway.yaml) to `gateway.sops.yaml` and [examples/.sops.yaml](../examples/.sops.yaml) to `.sops.yaml`, fill in your values and recipients, and encrypt:

```sh
AGE_PLUGIN_SYM_PASSPHRASE_FILE=/tmp/unlock.pass \
  sops --encrypt --in-place gateway.sops.yaml
rm -f /tmp/unlock.pass
```

Verify that only the bootstrap sections (`instance`, `listen`, `status_page`, `idp`, `unlock`) remain plaintext and all other sections (`clients`, `credential_groups`, `access`, `ssh`, `github`, `signing`, `boxes`, `secrets`, `lifetimes`, `limits`) contain `ENC[...]`. Install the encrypted file at `/etc/gateway/gateway.sops.yaml` (`0640`, owned by `root:gateway`).

To edit later with a 2-of-2 key policy, supply both the age identity (`SOPS_AGE_KEY_FILE`) and the `age-plugin-sym` passphrase (`AGE_PLUGIN_SYM_PASSPHRASE_FILE` or `AGE_PLUGIN_SYM_KEYCHAIN_SERVICE`) when running `sops gateway.sops.yaml`.

## 4. Command-line flags

| Flag | Default | Description |
|---|---|---|
| `-config` | *(required)* | Path to the SOPS-encrypted YAML config file |
| `-allowed-recipients` | *(required)* | Comma-separated SOPS recipients allowed in the file (`age1...`, `age1sym1...`) |
| `-allowed-key-types` | `age` | Comma-separated SOPS key backend types allowed in the file |
| `-age-key-file` | | Path to a plain age identity file (repeatable or comma-separated) |
| `-ui-age-recipients` | | Comma-separated `age1...` recipients accepted as a pasted secret key on `/unlock` |
| `-min-key-groups` | `0` | Minimum required SOPS key groups (`0` = no extra minimum) |
| `-min-shamir-threshold` | `0` | Minimum required SOPS `shamir_threshold` (`0` = no extra minimum) |
| `-status-addr` | | Override `status_page.addr` while locked |
| `-status-cert` | | Override `status_page.cert` while locked |
| `-status-key` | | Override `status_page.key` while locked |
| `-ui-client-id` | | Override `status_page.ui_client_id` / `idp.client_id` while locked |
| `-idp-issuer` | | Override `idp.issuer` while locked |
| `-unlock` | | Comma-separated principals (`user:<name>,idp:<group>`) allowed to unlock while locked |
| `-data-dir` | *(temp dir)* | Data directory for persistent gateway state such as git repository mirrors |

## 5. Run under systemd

Create a dedicated system user (`useradd --system --no-create-home --shell /usr/sbin/nologin gateway`) with read access to `/etc/gateway/gateway.sops.yaml` and the TLS certificate/key files under `/etc/gateway/tls/`.

Minimal `/etc/systemd/system/gateway.service`:

```ini
[Unit]
Description=Agent credential gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=gateway
Group=gateway
StateDirectory=gateway
LoadCredentialEncrypted=instance.age:/etc/gateway/instance.age.cred
ExecStart=/usr/local/bin/gateway \
  -config /etc/gateway/gateway.sops.yaml \
  -allowed-recipients age1REPLACE_ME_INSTANCE_AGE_PUBLIC_KEY,age1sym1REPLACE_ME_PASSPHRASE_SYM_RECIPIENT \
  -min-key-groups 2 \
  -min-shamir-threshold 2 \
  -age-key-file %d/instance.age \
  -data-dir /var/lib/gateway
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5
MemorySwapMax=0
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

If you do not use TPM-sealed credentials, replace `LoadCredentialEncrypted=` with `LoadCredential=instance.age:/etc/gateway/instance.age` (mode `0400`, root-owned). Enable and start the unit:

```sh
systemctl daemon-reload
systemctl enable --now gateway.service
journalctl -u gateway.service -f
```

## 6. Network reachability

| Source | Destination | Port / Protocol | Purpose |
|---|---|---|---|
| Agents | Gateway `listen.addr` | TCP `8443` (HTTPS, TLS 1.3) | `/mcp` and `/fwd/https/...` |
| Agents | Gateway `ssh.addr` | TCP `2222` (SSH) | Git transport (`git@`), box bastion (`<box>+<acct>@`), and commit signing (`sign@`) |
| Approvers / Operators | Gateway `status_page.addr` | TCP `8444` (HTTPS, TLS 1.3) | Web UI (`/`, `/unlock`, `/approve/<id>`, `/log`) |
| Approvers / Operators | IdP `idp.issuer` | TCP `443` (HTTPS) | Browser OIDC sign-in |
| Gateway | IdP `idp.issuer` | TCP `443` (HTTPS) | OIDC discovery, JWKS, and code exchange |
| Gateway | GitHub | TCP `443` (HTTPS), TCP `22` (SSH) | Typed GitHub REST tools and git transport |
| Gateway | Target boxes | `boxes.<name>.host:port` (SSH) | Bastion upstream connections |
| Gateway | Secret destinations | `secrets.<name>.destinations` (HTTPS) | Tokenized API forwarding |

Block agents from reaching `status_page.addr` and the IdP directly.

## 7. Unlock

When the SOPS file contains an `age1sym1...` recipient (or `-ui-age-recipients` is set) and the `-age-key-file` identities alone do not meet `shamir_threshold`, the gateway starts locked:

- `listen.addr` stays up and returns `503 locked` (after checking for a `gwc_` bearer token on `/mcp`).
- `ssh.addr` does not bind until unlock succeeds.
- `status_page.addr` serves only `/login` and `/unlock` to principals listed in `unlock:` (or `-unlock`).

To unlock:

1. Open `status_page.base_url` (for example `https://ui.example.internal`) in a browser.
2. Sign in through your OIDC provider as a principal listed under `unlock:`.
3. Submit the unlock passphrase (and/or pasted age secret key if `-ui-age-recipients` is configured).

Once decrypted, credentials load into memory, the SSH listener starts, and `/mcp`, `/fwd/https/...`, and the full web UI become active. If no interactive unlock provider is configured, the gateway decrypts at startup and exits on failure.

## 8. Agent usage: Hetzner Cloud and Cloudflare

**Hetzner Cloud (`hcloud`):** Hetzner Cloud API tokens are per project (read-only or read-write), so register one tokenized secret per project/role (e.g. `hcloud-staging`, `hcloud-prod`, `hcloud-prod-ro`) at `https://api.hetzner.cloud` with `inject: { header: "Authorization: Bearer {}" }` and separate `access:` rules. After requesting `token:use` for `<secret>@https://api.hetzner.cloud` via MCP, point `hcloud` at the gateway:

```sh
export HCLOUD_ENDPOINT="https://gateway.internal:8443/fwd/https/api.hetzner.cloud/v1"
export HCLOUD_TOKEN="gwt_..."
hcloud server list
```

**Cloudflare (`wrangler` and `curl`):** Configure the `cloudflare:` section instead of registering static Cloudflare secrets. The gateway then mints a short-lived token for each granted `cloudflare:<scope> <zone|account>` pair. That token is limited to the scope's permission groups, that one zone or the account, and the gateway's egress IPs, and it is deleted when the grant ends. [`internal/cloudflare/README.md`](../internal/cloudflare/README.md) explains how to create the minting token, the configuration, and the caveats. Never put permission groups that manage API tokens, members, SCIM, roles, users, billing or account settings into a scope; the gateway refuses them. After requesting `cloudflare:<scope>` via MCP:

```sh
export CLOUDFLARE_API_BASE_URL="https://gateway.internal:8443/fwd/https/api.cloudflare.com/client/v4"
export CLOUDFLARE_API_TOKEN="gwt_..."
export CLOUDFLARE_ACCOUNT_ID="<account-id>"
wrangler deploy
```

```sh
curl -H "Authorization: Bearer gwt_..." \
  "https://gateway.internal:8443/fwd/https/api.cloudflare.com/client/v4/zones?name=example.com"
```
