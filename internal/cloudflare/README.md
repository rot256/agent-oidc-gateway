# Cloudflare: minted per-grant API tokens

This package lets agents call the Cloudflare API through the gateway without
ever holding a Cloudflare credential. Agent-facing usage is in
[`docs.md`](docs.md), served by the MCP `docs` tool as topic `cloudflare`.

## How it works

1. The operator configures a `cloudflare:` section with one *minting token* and
   named *scopes* (sets of Cloudflare permission groups).
2. An agent requests `cloudflare:<scope>` with target `<zone>` (for example
   `example.com`) or `account`. Approval goes through the normal `access:` list.
3. When the agent collects the grant (`request_access` for approval-free pairs,
   `access_status` after approval), the gateway creates an account-owned API
   token with exactly one policy:
   - the scope's permission groups;
   - one resource: `com.cloudflare.api.account.zone.<zone id>` for a zone
     target, or `com.cloudflare.api.account.<account id>` for `account`;
   - `condition.request_ip.in` set to `egress_ips`;
   - `not_before` now and `expires_on` the grant's end (the lease end for
     3d/7d grants);
   - name `gateway-<grant id>` (`gateway-gr_…`).

   The token value is kept only in memory. The agent gets a `gwt_` token for
   `https://api.cloudflare.com`; the `/fwd` proxy swaps it for the Cloudflare
   token on each request and redacts the value from responses.
4. Refreshing a grant moves the token's `expires_on` (`PUT …/tokens/{id}`). If
   that fails, the next request mints a replacement and deletes the old token.
5. When the grant ends (revoke, expiry, release, session end, gateway shutdown)
   the token is deleted, retrying with exponential backoff and logging each
   attempt.
6. At startup and every 15 minutes the gateway lists the account's tokens
   (including expired ones) and deletes every `gateway-gr_*` token it does not
   hold. The gateway keeps no state, so after a restart every such token is an
   orphan.

If creating the token fails, the call that would have returned the `gwt_`
token fails with an error naming the pair and the Cloudflare error, and the
grant is revoked.

Logs record the grant, scope, target and Cloudflare token ID (`cloudflare_id`)
for every mint, extend, delete and orphan cleanup. Token values never reach
the log.

## Configuration

```yaml
cloudflare:
  account_id: 0123456789abcdef0123456789abcdef
  api_token: REPLACE_ME_CLOUDFLARE_MINTING_TOKEN   # SOPS-encrypted
  egress_ips: [192.0.2.10, 2001:db8::/64]
  scopes:
    dns-edit:
      permission_groups: ["DNS Write", "Zone Read"]
      description: Read the zone and edit its DNS records.
    workers:
      permission_groups: ["Workers Scripts Write"]
      description: Deploy and edit Workers scripts in the account.

credential_groups:
  cf-dns: ["cloudflare:dns-edit example.com"]
  cf-workers: ["cloudflare:workers account"]
access:
  cf-dns: ["user:alice"]
  cf-workers: ["user:alice"]
```

- `permission_groups` take IDs (32 hex characters) or names. Names are resolved
  once through `GET /accounts/{id}/tokens/permission_groups` (case-insensitive);
  an unknown or ambiguous name fails every mint with an error naming it. To list
  the groups:

  ```sh
  curl -H "Authorization: Bearer $MINTING_TOKEN" \
    https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/tokens/permission_groups
  ```

- Permission groups apply to one resource type. Use zone-level groups (DNS,
  Cache Purge, Zone settings) in scopes meant for zone targets, and
  account-level groups (Workers, Pages, KV, D1) in scopes meant for `account`.
  Cloudflare refuses a mismatch when the token is created, and the agent gets
  that error.
- `egress_ips` must cover every address the gateway's outbound traffic to
  `api.cloudflare.com` can come from. A minted token used from anywhere else is
  refused by Cloudflare.

### Access rules

`cloudflare:<scope> <target>` rules in `credential_groups` match exactly:

- Zone names are compared case-insensitively (a trailing dot is ignored).
  `example.com` does not cover `sub.example.com` or the account.
- `cloudflare:*` matches every scope.
- Target `*` matches every zone but not `account`; write `account` explicitly.
- A rule needs a target. Agents can never request `*`.

## Creating the minting token

The minting token can create tokens with any permission in the account, so
treat it as account admin: SOPS-encrypt it, give it nothing else, and pin it to
the gateway's IPs.

1. In the Cloudflare dashboard, go to **Manage Account → Account API Tokens →
   Create Token → Create Custom Token**.
2. Permissions:
   - **Account → Account API Tokens → Edit** ("Account API Tokens Write" in the
     API), to create, update, list and delete account tokens;
   - **Zone → Zone → Read** on all zones of the account, to resolve zone names.
3. **Client IP Address Filtering:** the gateway's egress IPs.
4. Name it something that does **not** start with `gateway-gr_` (for example
   `agent-gateway-minter`); the orphan cleanup deletes tokens with that prefix.
5. Put the value in `cloudflare.api_token` and the account ID in
   `cloudflare.account_id`.

## Caveats

- **The minting token is effectively account admin.** Cloudflare does not
  document what bounds a token-minting token; a report on the Terraform
  provider (#7241, closed "not planned") says it can mint permissions beyond its
  own. Anyone who reads the decrypted config can mint anything.
- **500 account tokens per account.** Each granted Cloudflare pair uses one
  token while the grant lives. When the cap is hit, minting fails with
  Cloudflare's error.
- **One gateway per account.** The orphan cleanup deletes every `gateway-gr_*`
  token it did not mint, including another gateway's.
- **IP condition key.** The how-to guide spells it `request.ip`; the account
  token API reference spells it `request_ip`. The gateway sends `request_ip`
  as the API reference specifies. The tests check that against a fake API.
  Neither spelling has been tested against the live API.
- **Deletion latency is undocumented.** The gateway deletes the token, and
  the gateway stops accepting the `gwt_` token immediately. Community reports
  say a deleted token can keep working for a while, so a leaked minted token may
  outlive its grant briefly; the IP condition limits where it can be used.
  Use Audit Logs v2 (`actor.token_id`) to look for use after deletion.
- **Cloudflare enforces scope and target, not paths.** A zone DNS scope can
  rewrite every record in that zone; a Workers scope can bind any KV/R2/D1 in
  the account. Grant scopes accordingly.
- **Account-owned tokens** cannot call user endpoints (`/user`, `/memberships`)
  and some products need user tokens (see Cloudflare's account-owned tokens
  page).
- Cloudflare may deactivate a token on its own (for example after a public
  leak); requests then fail upstream. Revoke the grant and request it again.
