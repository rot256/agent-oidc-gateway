# Cloudflare: minted per-grant API tokens

This package lets agents call the Cloudflare API through the gateway without
ever holding a Cloudflare credential. Agent-facing usage is in
[`docs.md`](docs.md), served by the MCP `docs` tool as topic `cloudflare`.

## How it works

1. The operator configures a `cloudflare:` section with one *minting token* and
   named *scopes* (sets of Cloudflare permission groups).
2. After unlock, the gateway reads the permission groups from
   `GET /accounts/{id}/tokens/permission_groups`. It disables any scope that
   names an unknown group, a token or member management group, a group that
   applies to neither zones nor the account (user-level groups), or a mix of
   zone-level and account-level groups. A disabled scope is logged
   (`cloudflare_scope_refused`) and every request for it fails.
3. An agent requests `cloudflare:<scope>` with target `<zone>` (for example
   `example.com`) or `account`. A zone-level scope only accepts a zone, an
   account-level scope only `account`. The gateway checks this when the access
   is requested, before approval, and never sends a policy broader than the
   target. Approval goes through the normal `access:` list.
4. When the agent collects the grant (`request_access` for approval-free pairs,
   `access_status` after approval), the gateway creates an account-owned API
   token with exactly one policy:
   - the scope's permission groups;
   - one resource: `com.cloudflare.api.account.zone.<zone id>` for a zone
     target, or `com.cloudflare.api.account.<account id>` for `account`;
   - `condition.request_ip.in` set to `egress_ips`;
   - `not_before` now and `expires_on` the grant's access expiry, rounded
     down to the second (for 3d/7d grants: the current access window, not the
     lease end);
   - name `gateway-<instance>-<grant id>`, for example
     `gateway-main-gr_0123…`.

   The gateway refuses to use the token unless the create response echoes the
   same IP condition, and deletes it. The token value is kept only in memory.
   The agent gets a `gwt_` token for `https://api.cloudflare.com`; the `/fwd`
   proxy swaps it for the Cloudflare token on each request. It takes one
   authorization snapshot per request: the value it injects is the value it
   scrubs from the response (raw and base64), together with any value seen
   earlier in the same request. The proxy reads every `Content-Encoding`
   field before writing anything: no coding and `identity` pass, a single
   `gzip` is decoded before scrubbing, and anything else (stacked, mixed,
   unknown) is refused with 502 and no body. Upstream trailers are never
   forwarded.
5. Refreshing a grant (including the automatic renewal of 3d/7d grants) moves
   `expires_on` to the new access expiry (`PUT …/tokens/{id}`). If that fails,
   the next request mints a replacement and deletes the old token.
6. When the grant ends (revoke, expiry, release, session end, gateway
   shutdown) the token is deleted, retrying with exponential backoff and
   logging each attempt.
7. If Cloudflare answers 401 or 403 to a forwarded request, the gateway
   verifies the cached bearer itself (`GET …/tokens/verify`, at most every 30
   seconds per token). If Cloudflare no longer accepts it, or it names another
   or an inactive token (deleted or rolled out of band, or deactivated after a
   leak), the gateway deletes it and the next request mints a new one. A
   merely forbidden request leaves the token alone.
8. After unlock and then every 15 minutes, the gateway lists the account's
   tokens (including expired ones, paging until a short page) and deletes
   every token named `gateway-<instance>-gr_<64 hex>` that it does not hold.
   The gateway keeps no state, so after a restart every such token is an
   orphan. The minting token sits in the encrypted config, so no sweep runs
   while the gateway is locked.

Creating a token is retried with backoff on transport errors, HTTP 429 and
5xx. If it still fails, only that Cloudflare pair is dropped from its grant;
the grant's other pairs stay. The agent sees a message written by the gateway
that names the pair and gives the HTTP status and Cloudflare's numeric error
codes. Cloudflare's own error text is discarded as soon as it is received, so
it reaches neither agents nor the log; the log records the operation, the HTTP
status and numeric codes, or the class of a transport failure. As a second
layer, logged text is scrubbed of the minting token and of every minted value
whose token has not been deleted yet.

Logs record the grant, scope, target and Cloudflare token ID (`cloudflare_id`)
for every mint, extend, delete and orphan cleanup. Token values never reach
the log.

## Configuration

```yaml
instance: main          # part of every token name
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

- `permission_groups` take IDs (32 hex characters) or names (matched
  case-insensitively; an ambiguous name must be given as an ID). To list the
  groups:

  ```sh
  curl -H "Authorization: Bearer $MINTING_TOKEN" \
    https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/tokens/permission_groups
  ```

- A scope holds only zone-level groups (DNS, Cache Purge, zone settings), for
  zone targets, or only account-level groups (Workers, Pages, KV, D1), for
  `account`.
- **Never allowed in a scope:** groups that create, edit or read API tokens,
  manage members and their roles, or administer users, billing, the
  organization or account settings. A token holding one could mint, roll or
  read tokens through `/fwd` (values the gateway cannot scrub, which outlive
  the grant) or give someone lasting access to the account. An explicit list
  always misses one (`SCIM Provisioning`, which Cloudflare's account members
  API accepts for adding members with roles, was missed once), so a group is
  refused if it is on the list **or** its case-folded name matches the pattern.
  Names are refused when the config loads; groups given by ID are refused once
  the permission-groups API names them, and their scope is disabled.
  - List: `API Tokens Read/Write/Edit`, `Account API Tokens Read/Write/Edit`,
    `API Token Provisioning`, `Memberships Read/Write/Edit`,
    `Account Settings Read/Write/Edit`, `SCIM Provisioning`,
    `User Details Read/Write/Edit`, `Billing Read/Write/Edit`.
  - Pattern (whole words): `token(s)`, `member(s)`, `membership(s)`, `scim`,
    `role(s)`, `permission(s)`, `account settings`, `billing`, `user(s)`,
    `organization(s)`, `iam`, `seat(s)`. This also catches, for example,
    `Access: Service Tokens Write`, `Access: Organizations Edit` and
    `Zero Trust: Seats Write`.

  Sources: Cloudflare's API token permissions reference, the account members
  API, and the names returned by the permission-groups API. If a new
  administrative group appears whose name matches neither, it is not caught:
  review scopes against the permission-groups list when adding them.
- `egress_ips` must cover every address the gateway's outbound traffic to
  `api.cloudflare.com` can come from. These are ranges, not hosts: any other
  workload behind the same NAT or inside the same CIDR also satisfies the
  condition. `0.0.0.0/0` and `::/0` are accepted but switch IP pinning off; the
  gateway logs `cloudflare_egress_unrestricted` when it loads them.

### Access rules

`cloudflare:<scope> <target>` rules in `credential_groups` match exactly:

- Zone names are compared case-insensitively (a trailing dot is ignored).
  `example.com` does not cover `sub.example.com` or the account.
- `cloudflare:*` matches every scope. `cloudflare:* account` therefore allows
  every account-level scope on the account; zone-level scopes are still
  refused on `account` because of the level check above.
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
     API), to create, update, read, list and delete account tokens and to list
     permission groups;
   - **Zone → Zone → Read** on all zones of the account, to resolve zone names.
3. **Client IP Address Filtering:** the gateway's egress IPs.
4. Give it a name that does not have the form `gateway-<instance>-gr_<hex>`
   (for example `agent-gateway-minter`).
5. Put the value in `cloudflare.api_token` and the account ID in
   `cloudflare.account_id`.

## Before production: one live smoke test

Everything here was tested against a fake API only. Before relying on it,
check against the real account, with a throwaway scope:

- a minted token works on its zone from the gateway and is refused (403) from
  another address; use a protected call such as listing DNS records, not
  `/tokens/verify`, which is exempt from IP filtering;
- the create response echoes `condition.request_ip` (otherwise every mint
  fails with "did not confirm the IP condition");
- `PUT …/tokens/{id}` with the same body and a later `expires_on` succeeds;
- the list endpoint pages as expected;
- a deleted token stops working, and how long that takes.

## Caveats

- **The minting token is effectively account admin.** Cloudflare does not
  document what bounds a token-minting token; a report on the Terraform
  provider (#7241, closed "not planned") says it can mint permissions beyond its
  own. Anyone who reads the decrypted config can mint anything.
- **500 account tokens per account.** Each granted Cloudflare pair uses one
  token while its grant lives. Nothing limits how many approval-free pairs an
  agent requests, so an approval-free Cloudflare rule lets one agent use up the
  cap for everyone; keep Cloudflare rules approval-required, or narrow. When
  the cap is hit, minting fails.
- **Several gateways on one account** are fine as long as each has its own
  `instance` name: each sweeps only tokens named for its instance. Two
  processes with the same instance name (for example during a rolling upgrade)
  sweep each other's tokens; the older process's grants then fail upstream
  until its agents request access from the new one.
- **Revocation at the gateway versus at Cloudflare.** The gateway stops
  accepting the `gwt_` token as soon as the grant ends. Deleting the Cloudflare
  token is a separate API call whose effect is not documented to be
  immediate; community reports say a deleted token can keep working for a
  while. Until then a leaked minted token keeps working from the egress
  ranges, for at most its `expires_on` (the access expiry). Use Audit Logs v2
  (`actor.token_id`) to look for use after deletion.
- **IP condition key.** The how-to guide spells it `request.ip`; the account
  token API reference spells it `request_ip`. The gateway sends `request_ip`
  and requires the create response to echo it, so a mismatch fails closed.
- **Cloudflare enforces scope and target, not paths.** A zone DNS scope can
  rewrite every record in that zone; a Workers scope can bind any KV/R2/D1 in
  the account. Grant scopes accordingly.
- **What the agent creates outlives the grant.** Deployed Workers keep
  running, DNS changes stay, and some scopes can produce credentials that work
  outside the gateway. R2 temporary credentials die with their parent token.
  Tunnel tokens, Pages deploy hooks, Access service tokens and similar do not.
- **Account-owned tokens** cannot call user endpoints (`/user`,
  `/memberships`), and some products need user tokens (see Cloudflare's
  account-owned tokens page).
