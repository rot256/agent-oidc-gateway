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

Check the installed build with `gateway -version`. It prints the version without reading configuration.

### Install the `gw` CLI and wrapper symlinks

The `gw` client builds and runs on Linux only (`linux/amd64` and `linux/arm64`). Install `gw` on Linux agent hosts from source or from a release:

```sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gw ./cmd/gw
install -m 0755 gw /usr/local/bin/gw
```

Or download a static Linux release binary:

```sh
gh release download "$TAG" \
  --repo "$REPO" \
  -p "gw_${TAG}_linux_${ARCH}"
install -m 0755 "gw_${TAG}_linux_${ARCH}" /usr/local/bin/gw
```

Check the installed build with `gw --version`.

When `gw` is invoked through a symlink whose basename is one of the wrapped tool subcommands (`aws`, `gh`, `git`, `hcloud`, or `ssh`), it behaves identically to `gw <tool> <args...>`. Create those links during global installation in a dedicated wrapper directory placed earlier in `PATH` than the native tool directories, using plain `ln -s` (without `-f`) so existing native binaries in `/usr/local/bin` or `/usr/bin` are never overwritten:

```sh
install -d -m 0755 /usr/local/lib/gw/bin
for tool in aws gh git hcloud ssh; do
  ln -s /usr/local/bin/gw "/usr/local/lib/gw/bin/$tool"
done
export PATH="/usr/local/lib/gw/bin:$PATH"
```

`gw` never creates these symlinks at runtime. When launching an underlying tool, `gw` skips any `PATH` entry that resolves to the running `gw` executable and caps wrapper handoff depth (`GW_WRAP_DEPTH`, max 16) so overlapping installations cannot loop. To run a native tool directly with your own credentials, invoke its native path (for example `/usr/bin/git`, `/usr/local/bin/aws`, or `/usr/bin/gh`) or omit `/usr/local/lib/gw/bin` from `PATH`; note that a native `git` started inside an already-wrapped `gw git` process still inherits transient `GIT_CONFIG_*` and `GIT_SSH_COMMAND` settings unless cleared.

#### Sandboxed agents

Set `GW_DIR` to an absolute path for a per-agent private directory outside the workspace so state cannot be seen by other agents or committed into a repository. When `GW_DIR` is set, `gw` uses that exact path—creating it with mode `0700` if its parent passes ownership and mode checks—never walks upward, and never falls back to a workspace `.gw`. State stored in a workspace `.gw` is not protected from being committed (and `gw` does not write `.gitignore` files or inspect Git repositories to choose a state path).

`gw` accepts files and directories on its trust paths (state ancestors, its own executable) only when root or the calling user owns them, and opens parent directories with `O_PATH` so sandboxes that hide a parent directory (for example a search-only `$HOME` with only allowed subpaths mounted beneath it) still pass ownership and writability checks. Inside sandboxes that run commands in a user namespace mapping only the caller, such as bubblewrap-based agent sandboxes, root-owned files appear owned by the overflow uid (usually 65534); `gw` treats that uid like root when it is not mapped in the namespace. Files of other host users look the same from inside such a sandbox, so run sandboxed agents on hosts without untrusted local users.

## 2. Generate keys and client tokens

Install OpenSSL, OpenSSH client tools, [age](https://github.com/FiloSottile/age) (for `age-keygen` and `age`), and [SOPS](https://github.com/getsops/sops/releases) (tested with 3.13.3).

Work in a private directory and run with `umask 077`. From the repository root, copy both examples before inserting keys or other settings.

```sh
umask 077
cp examples/gateway.yaml gateway.sops.yaml
cp examples/.sops.yaml .sops.yaml
```

**TLS certificates.** Use ECDSA certificates for both `listen` and `status_page` (for example `prime256v1` or `secp384r1`). Both listeners serve TLS 1.3 with `X25519MLKEM768`. The [TLS certificate instructions](design.md#tls-certificates) include Bash commands to issue both certificates with a private CA. Install that CA in the approvers' browser trust stores and provision the agent listener’s server leaf certificate as the agent pin. Sending `SIGHUP` reloads the certificate files from disk.

**Passphrase-protected age identity.** Generate a hybrid ML-KEM-768/X25519 age identity and armor it with passphrase encryption. The default `age-keygen` in age v1.4 produces this key type. The gateway also accepts classic X25519 keys generated with `age-keygen -pq=false`. The scrypt work-factor ceiling is 18, which matches the age CLI default. Run this in Bash so a failure in either command surfaces.

```bash
set -o pipefail
age-keygen | age -p -a > gateway.age.asc
```

Copy the public recipient (`age1pq1...` for a hybrid key or `age1...` for a classic key) printed by `age-keygen` into `.sops.yaml` and the gateway's `-allowed-recipients` flag. Paste the entire contents of `gateway.age.asc` into the `age_identity: |` block in your working YAML, indenting every line by two spaces. Store the passphrase in your password manager. The SOPS file contains this encrypted identity alongside the bootstrap settings.

**Client CA and namespace.** Generate the client CA offline and initialize one durable namespace per managed Git namespace. Run namespace initialization as the gateway user so it owns the state directory and snapshot files.

```sh
gateway init-ca --cert-out client-ca.pem --key-out client-ca-key.pem
gateway init-namespace --dir /var/lib/gateway/names
```

Put the CA PEMs in `agent_identity.ca_cert` and `agent_identity.ca_key` inside the SOPS config, keeping `# gateway-bootstrap` directly above `agent_identity.ca_cert` so the public CA certificate stays readable while locked and `agent_identity.ca_key` stays encrypted. Set `agent_identity.name_state_dir` to the absolute path and copy the printed `namespace_id` into `agent_identity.namespace_id`. Keep that namespace on durable local storage. To verify a final checkpoint and check snapshot fill, stop the gateway and run `gateway verify-namespace --dir /var/lib/gateway/names`. Record the namespace ID, revision, and SHA-256 outside the state volume.

The namespace snapshot is capped at 16 MiB (with 1/8 reserved for emergency cutoffs and client removals, holding roughly 36,000 live enrollment records at ~380 bytes each) and caps each active client to an equal share of the live enrollment byte budget so one bootstrap token cannot exhaust capacity for others. Distinct workspace slugs are capped at 2,048 live slugs per client (reclaimed as old enrollments expire and compact) and a permanent lifetime introduced-slug cap of `65,536 / active_clients` (not reclaimed by expiry or cutoff; reuse an existing slug with `gw init --name <slug>`). Per-client shares are admission caps rather than reservations: if a new client is added after an existing client has already consumed more than its new share, enrollment can be refused until old records expire or an operator advances an existing client's `identities_not_before` cutoff. During enrollment, records past `agent_identity.max_identity_age` or predating a client cutoff are automatically compacted into their slug's sequence counter without ever reissuing historical names. Lowering `agent_identity.max_identity_age` permanently retires identities older than the new value once compaction runs; raising it later does not restore compacted identities. Because compaction evaluates expiry against the gateway clock, keep the host clock synchronized—a forward clock jump can prematurely compact and retire live records. Do not replace an existing namespace with a fresh one while `agent/<name>/` branches or pull requests remain in managed repositories: resetting counters reissues earlier names and passes ownership of those branches and PRs to new enrollments.

**Git mirror storage.** When Git over SSH is enabled, pass `-data-dir` (for example `/var/lib/gateway/git`) on its own volume or filesystem quota separate from `agent_identity.name_state_dir`. Keeping bare mirrors, incoming push quarantine, and temporary clone directories off the namespace volume ensures mirror disk writes cannot exhaust space needed for durable namespace commits and fence enrollment. Configure aggregate, per-repository, and incoming pack byte limits under `limits` (`mirror_disk`, `mirror_repo_disk`, and `max_pack_size`; defaults `10GiB`, `2GiB`, and `256MiB`). Per-repository and aggregate mirror limits are soft bounds that refuse further growth rather than rolling back fetched upstream state: incoming push packs are capped by `max_pack_size` and refused in `pre-receive` when the mirror exceeds budget, while an upstream fetch that leaves a mirror over budget keeps the fetched state, runs `git gc` once, logs `git_mirror_over_budget`, and refuses further pushes to that repository (while continuing to serve reads of upstream refs whose objects the mirror already holds without downloading new upstream objects, and refusing initialization of new mirrors above `mirror_disk`) until upstream shrinks or `limits` is raised. Peak disk usage can transiently exceed the configured budgets during an initial or incremental upstream fetch, concurrent in-flight pushes (each up to `max_pack_size` plus thin-pack base expansion), and temporary `git gc` repack output. Raise `limits` before upgrading if existing mirrors exceed the `2GiB` or `10GiB` defaults. Mirrors are disposable caches of upstream GitHub repositories: to reclaim space when aggregate usage reaches `mirror_disk`, stop the gateway and delete unused `<repo_id>.git` directories (and any matching `<repo_id>.needs-prune` files) under `<data-dir>/mirrors-id/`.

**Recover a namespace.** Stop the gateway. Confirm that your independent final checkpoint covers the last writer and that there were no writes after it. Use the checkpoint values from outside the recovered volume.

```sh
gateway recover-namespace --dir /var/lib/gateway/names \
  --expect-namespace-id "$EXPECTED_NAMESPACE_ID" \
  --expect-revision "$EXPECTED_REVISION" \
  --expect-sha256 "$EXPECTED_SHA256"
```

The recovery command verifies all three values while holding the namespace writer lock. It clears the fence only on an exact match. Start the gateway after recovery succeeds.

**Bootstrap bearer.** Generate a separate token for each client. The token is 47 characters long, with the `gwc_` prefix followed by 32 random bytes encoded in unpadded base64url.

```sh
if TOKEN_B64=$(openssl rand -base64 32); then
  TOKEN="gwc_$(printf '%s' "$TOKEN_B64" | tr '+/' '-_' | tr -d '=')"
  unset TOKEN_B64
  printf 'token: %s\nhash:  sha256:%s\n' \
    "$TOKEN" "$(printf %s "$TOKEN" | sha256sum | awk '{print $1}')"
fi
```

Put the `sha256:...` digest in `clients.<name>.token_hash` and give the bootstrap bearer to the client for enrollment. Replace any bootstrap token that differs from this format before using it again.

**OIDC client.** Register a public PKCE client at your IdP with the redirect URI formed by appending `/login/callback` to `status_page.base_url`. For example, use `https://ui.example.internal:8444/login/callback` for direct access to the UI on port 8444. Set `idp.issuer` and `idp.client_id` and omit `idp.client_secret`. See [identity provider requirements](identity-providers.md).

## 3. Encrypt the config with SOPS

Fill in the copied examples with your deployment settings. Remove integrations you do not use and their corresponding `credential_groups` rules and `access` entries. Remove any unused example client entries.

**Git push branch rules.** Repo-wide `github:write` rules without `@<branch>` (such as `github:write acme/*` or `github:write *`) cover only the repository target and branches inside the requesting agent's own `agent/<name>/` prefix; they never authorize or auto-approve pushes to branches outside that prefix. To allow an agent to request push access to a non-agent branch (such as `main` or a release branch), add an explicit branch rule in `credential_groups` with human approvers under `access:`, for example:

```yaml
credential_groups:
  github-push-protected:
    - "github:write acme/widgets@main"
    - "github:write acme/*@release/*"
access:
  github-push-protected: ["user:alice"]
```

Repo names fold case (`acme/widgets`), while branch names match byte-exactly (case-sensitive) unless a `*` wildcard appears after `@` (`acme/widgets@*` matches non-agent branches and the requesting agent's own prefix on `acme/widgets`, and `acme/*@main` matches `main` on any `acme` repository). Branches under `agent/` outside the requesting agent's own `agent/<name>/` prefix are always rejected for `github:write`. Agents must request the exact branch (`gw request github:write=OWNER/REPO@BRANCH`); the approval page marks requests outside the agent prefix as Dangerous (and notes when the branch is the repository's default branch), and non-fast-forward updates, deletions, tags, and protected-path edits remain rejected.

**AWS source-IP binding (default on).** Every AWS template binds vended STS credentials to an agent-reported `source_ip` by default unless the operator explicitly sets `source_ip_from_agent: false`. When upgrading existing configs:

- Templates that omit `source_ip_from_agent` become agent-IP-bound. Configure `source_ips` as an operator ceiling if you want automatic (`access: none`) approval, require human approval, or set `source_ip_from_agent: false`.
- Agents running `gw request` for a bound template automatically query `https://checkip.amazonaws.com/` (honoring `HTTPS_PROXY`, `NO_PROXY`, and `GW_PROXY_CA_FILE`). Ensure agents can reach `checkip.amazonaws.com` or pass `--source-ip <ip>` explicitly. `gw` versions before this release do not look the address up themselves: with them, agents must pass `--source-ip auto` or `--source-ip <ip>` for bound templates, or upgrade `gw`.
- Templates whose `session_policy` exceeds AWS STS's 2,048-character inline policy limit fail config load and reload with an error naming the template; shorten the policy. A worst-case grant policy that exceeds the limit only because of the source-IP deny statements can also be fixed by setting `source_ip_from_agent: false`.

Keep the standalone `# gateway-bootstrap` comment immediately above each top-level bootstrap section (`instance`, `listen`, `status_page`, `idp`, `unlock`, and `age_identity`) and directly above `agent_identity.ca_cert`. Put the marker directly above `ca_cert`, never above `agent_identity:` or any non-bootstrap section: SOPS applies a matching comment to everything beneath that key.

**Encrypted config rule.** The gateway checks the resulting SOPS file on startup, unattended load, locked bootstrap, and reload. Only the `sops` metadata block and the documented bootstrap paths may remain in cleartext: `instance`, `listen` (with external file paths for `cert` and `key`; inline PEM material must be encrypted), `status_page` (external file paths for `cert` and `key`), `idp` except `idp.client_secret`, `unlock`, `age_identity` (passphrase-encrypted armored age ciphertext only, never a plaintext `AGE-SECRET-KEY-`), and `agent_identity.ca_cert`. Every other non-empty, non-null scalar—including strings, booleans, and numbers in non-bootstrap sections such as `agent_identity.ca_key`, `agent_identity.name_state_dir`, `secrets`, `github`, `clients`, `aws`, `hetzner`, `cloudflare`, `boxes`, `ssh`, `signing`, `credential_groups`, `access`, `lifetimes`, `limits`, and `agent`—must actually be SOPS-encrypted (`ENC[...]`). YAML anchors, aliases, and merge keys (`<<`) are also refused anywhere in the file. Do not leave commented-out secrets (for example `# client_secret: ...`) inside `# gateway-bootstrap` sections: SOPS encrypts comments only outside unencrypted bootstrap sections. If the gateway refuses a config, read the offending YAML path in the error, remove any misplaced `# gateway-bootstrap` comment (or adjust custom SOPS rules such as `encrypted_regex`, `unencrypted_regex`, `unencrypted_suffix`, or `encrypted_comment_regex` so everything outside the bootstrap paths is encrypted, and keep `idp.client_secret` and any inline PEM encrypted), and re-encrypt the file with SOPS.

To upgrade an existing SOPS config for locked startup, place `# gateway-bootstrap` directly above `ca_cert:` under `agent_identity:` and re-encrypt with SOPS. If you previously placed `# gateway-bootstrap` above `idp:` with a cleartext `idp.client_secret`, that config previously worked for locked UI login and now fails config load: passphrase/UI unlock requires a public PKCE client (omit `idp.client_secret`). For unattended deployments that keep `idp.client_secret`, remove `# gateway-bootstrap` from above `idp:` and place `# gateway-bootstrap` directly above individual non-secret `idp` fields (`issuer`, `client_id`, `groups_claim`, `groups_scope`, `username_claim`, `username_claim_unique`) so `idp.client_secret` stays encrypted, then re-encrypt. If you previously used a narrow custom `encrypted_regex` that left non-bootstrap fields in cleartext, switch to the `unencrypted_comment_regex` rule in [examples/.sops.yaml](../examples/.sops.yaml) (or ensure your custom SOPS rule encrypts every non-bootstrap value) and re-encrypt. When `agent_identity` is configured, locked startup fails if `agent_identity.ca_cert` is missing or still encrypted. Gateways that omit `agent_identity` (no enrolled agents) start locked with an empty client CA pool.

```sh
sops --encrypt --in-place gateway.sops.yaml
```

Inspect the encrypted file for unexpected plaintext and verify that `age_identity` still holds the armored ciphertext. To verify decryption with stock SOPS, run this in Bash and enter the passphrase when age prompts.

```bash
SOPS_AGE_KEY_FILE=<(age --decrypt gateway.age.asc) sops --decrypt gateway.sops.yaml >/dev/null
```

Anyone with the public recipient and a new plaintext config can encrypt a replacement with stock SOPS. Editing an existing encrypted file with `sops edit` also requires a decryption identity. You can use `SOPS_AGE_KEY_FILE=<(age --decrypt gateway.age.asc) sops edit gateway.sops.yaml` in Bash or use a separately authorized maintenance identity if your key policy permits one.

Install the verified file at `/etc/gateway/gateway.sops.yaml` (mode `0640`, owned by `root:gateway`). Remove any temporary plaintext files containing private credentials. To deploy an update, stage the replacement next to the live file, then rename it over the live file. The unlocked gateway detects the change automatically. `systemctl reload gateway` forces an attempt and also reloads file-backed TLS certificates. The owner sessions page shows the time and result of the last attempt. A rejected reload keeps the previous configuration and retries the candidate with backoff capped at 15 seconds. A refused or uncertain namespace write locks enrollment and retires its live authority. If the namespace is fenced, recover it from an independent checkpoint before restarting. The candidate must preserve the bootstrap fields needed by its startup mode. Listener settings, TLS key and cert settings, instance name, OIDC settings, unlock principals, the `age_identity` blob, and the namespace path and ID require a restart. File-backed certificate contents can rotate at the configured paths.

For deployments using `age-plugin-sym`, keep the plugin on the operator's SOPS `PATH` and keep the `age1sym1...` recipient in your SOPS rule and allowlist. Omit `age_identity` if you only use that mode. With a file identity, pass its path via `-age-key-file`. To combine an embedded age identity with a TPM-sealed instance identity, use one SOPS key group for each public recipient, set `shamir_threshold: 2`, allow both recipients, and set both CLI minimums to 2.

## 4. Command-line flags

| Flag | Default | Description |
|---|---|---|
| `-version` | `false` | Print the build version and exit without reading configuration |
| `-config` | *(required)* | Path to the SOPS-encrypted YAML config file |
| `-data-dir` | `/var/lib/gateway` | Persistent directory for bare Git mirrors and hooks (must not be empty; mount `-data-dir` or `agent_identity.name_state_dir` on a separate volume when Git mirroring is enabled so mirror growth cannot block namespace writes) |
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

## 5. Run under systemd

Create a dedicated system user (`useradd --system --no-create-home --shell /usr/sbin/nologin gateway`) with read access to `/etc/gateway/gateway.sops.yaml` and the TLS certificate/key files under `/etc/gateway/tls/` (owned by `root:gateway`, mode `0640`).

Install [examples/systemd/gateway.service](../examples/systemd/gateway.service) as `/etc/systemd/system/gateway.service` and replace the `REPLACE_ME_*` recipients in `ExecStart=`. The unit:

- runs as `gateway` with no capabilities, keeps durable state and Git mirrors in `/var/lib/gateway` (`StateDirectory=gateway` and `-data-dir /var/lib/gateway`), and prompts through the owner UI for the passphrase;
- makes system paths read-only, hides home directories, gives the gateway a private `/tmp` and minimal `/dev`, and sets `MemorySwapMax=0` and `LimitCORE=0`;
- limits socket address families to Unix, IPv4, and IPv6, filters system calls to `@system-service` without `@privileged` and `@resources`, and denies writable executable memory.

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
| Agents | Gateway `listen.addr` | TCP `8443` (example; HTTPS, TLS 1.3) | Enrollment, grant control plane, GitHub/AWS/Cloudflare/Hetzner/secret APIs |
| Agents | Gateway `ssh.addr` | TCP `2222` (example; SSH, ML-KEM-768; disabled when `ssh.addr` is empty) | Git transport (`git@`), SSH bastion exec (`<box>+<account>@`), and commit signing (`sign@`) |
| Agents | `checkip.amazonaws.com` | TCP `443` (HTTPS, optional if `--source-ip <ip>` is passed) | Automatic public IPv4 lookup for default source-IP-bound AWS requests |
| Approvers / Operators | Gateway `status_page.addr` | TCP `8444` (example; HTTPS, TLS 1.3) | Web UI (`/`, `/unlock`, `/approve/<id>`, `/log`) |
| Approvers / Operators | IdP `idp.issuer` | TCP `443` (HTTPS) | Browser OIDC sign-in |
| Gateway | IdP `idp.issuer` | TCP `443` (HTTPS) | OIDC discovery, JWKS, and code exchange |
| Gateway | GitHub (`api.github.com`, `github.com`) | TCP `443` (HTTPS), TCP `22` (SSH) | GitHub API operations and upstream Git mirror fetch/push |
| Gateway | AWS STS | TCP `443` (HTTPS) | `AssumeRole` and `GetScopedCredentials` vending |
| Gateway | Cloudflare API | TCP `443` (HTTPS) | Per-grant token minting and cleanup |
| Gateway | Hetzner API | TCP `443` (HTTPS) | Proxied Hetzner Cloud/Storage operations |
| Gateway | Configured `secrets.*.destinations` | TCP `443` (HTTPS) | Forwarded secret requests (`/fwd/`) |
| Gateway | Configured `boxes.*.host` | TCP `22` (or configured `port`, SSH) | Bastion `exec` sessions to target hosts |

Block agents from reaching `status_page.addr` and the IdP directly.

## 7. Unlock

When `age_identity`, an `age1sym1...` recipient, or `-ui-age-recipients` enables interactive unlock and the supplied file identities cannot decrypt the config, the gateway starts locked:

- When `agent_identity` is configured, the agent listener loads the cleartext `agent_identity.ca_cert` and completes mTLS handshakes for valid ML-DSA-65 client certificates (enforcing the same direct-chain and leaf profile checks; invalid or untrusted certificates are still rejected during the TLS handshake). When `agent_identity` is omitted, the agent listener uses an empty client CA pool.
- Without reading encrypted state, unknown routes return HTTP 404, wrong HTTP methods return HTTP 405, mTLS routes (control plane, GitHub operations, and `/gw/v1/renew`) return HTTP 401 without a client certificate and HTTP 503 with `{"error":{"code":"locked",...}}` when a valid client certificate is presented, and bootstrap enrollment (`/gw/v1/enroll`, `/gw/v1/enroll/check`) and bearer proxy routes (`/fwd/`, `/hcloud/`, `/hetzner/`) return HTTP 503 `locked` even without a client certificate, so `gw` commands report that the gateway is locked.
- Client revocation data (`clients` removal and `identities_not_before` cutoffs) lives in the encrypted config and is not consulted while locked; because nothing except HTTP 503 `locked` is served to authenticated agents, no access or state is exposed.
- If an unlocked gateway re-locks enrollment after a namespace write failure, live authority and the client CA private key are retired immediately while the public client CA certificate stays in the listener's pool so enrolled agents still complete mTLS handshakes and receive HTTP 503 `locked` (or HTTP 503 `store_fenced` when the namespace store is fenced pending operator recovery). Terminal shutdown empties the client CA pool permanently and returns HTTP 503 `shutting_down` to in-flight requests.
- The UI serves `/login` and `/login/callback`. Signed-in principals listed in `unlock:` (or `-unlock`) can open the unlock form at `/` or `/unlock`.

To unlock:

1. Open `status_page.base_url` (for example `https://ui.example.internal:8444`) in a browser.
2. Sign in through your OIDC provider as a principal listed under `unlock:`.
3. Submit the unlock passphrase (and/or pasted age secret key if `-ui-age-recipients` is configured).

After unlock, the gateway validates the client CA, opens the namespace, and accepts enrollments. If no interactive unlock provider is configured, the gateway decrypts at startup and exits on failure.

## 8. Verify enrollment

On an agent host, point `gw` at the gateway origin, the pinned server leaf certificate, and the client bootstrap token (`GW_CLIENT_TOKEN_FILE` or `GW_CLIENT_TOKEN`), then enroll a workspace and verify the identity:

```sh
export GW_ORIGIN="https://gateway.internal:8443"
export GW_SERVER_CERT="/etc/gateway/gateway.crt"
# Supply exactly one of GW_CLIENT_TOKEN_FILE or GW_CLIENT_TOKEN for init:
GW_CLIENT_TOKEN_FILE=/run/secrets/gw_token gw init
gw status
```

`gw` authenticates the gateway HTTPS listener using the leaf SPKI pin in `GW_SERVER_CERT` (set `GW_PROXY_CA_FILE` only for an outer HTTPS proxy). When running bearer-using tools through `gw hcloud` or `gw run`, also set `GW_CA_FILE` to the gateway service CA PEM path (or `system` if those tools already trust the gateway certificate).

`gw init` checks the origin and pinned server certificate (`POST /gw/v1/enroll/check`), generates a local ML-DSA-65 workspace keypair, enrolls via `POST /gw/v1/enroll`, and stores the resulting short-lived client certificate in `GW_DIR` (or `.gw/` when `GW_DIR` is unset). Subsequent commands authenticate over mTLS and renew automatically through `POST /gw/v1/renew`.

For the full agent-side setup (environment variables, wrapper symlinks, Git signing), see [setup.md](setup.md).

Rotating the bootstrap bearer affects new enrollment only. To retire existing enrollments for a client, advance `clients.<name>.identities_not_before` to at least its durable enrollment watermark. For a CA compromise, rotate to a fresh client CA key and keep the existing name store.

Agent-tokenized secrets are bounded to 64 MiB globally, with a per-client cap of `64 MiB / configured_clients` and a per-identity cap of 1 MiB and 64 secrets. Like namespace enrollment shares, per-client tokenized-secret shares are admission caps rather than reservations: if a new client is added while existing clients hold more than their new share, the new client may be refused until existing secrets are deleted, expire, or are revoked.

Per-client active session limits (`clients.<name>.max_sessions`, default 128) reserve at least half of each client's slots for identities with approved grants (capping pending-only identities at `max_sessions / 2`) and give zero-grant SSH-only identities a separate bounded pool of `max_sessions`. Once a session enters `max_sessions`, it keeps counting against `max_sessions` until it ends rather than moving into the SSH-only pool.
