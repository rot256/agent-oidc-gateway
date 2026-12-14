# Cloudflare account tokens

With Cloudflare configured, the enrollment gateway starts permission-group
validation and orphan cleanup after it acquires the namespace writer lock.
The agent listener serves enrollment, issuer checks and certificate renewal.
Cloudflare token issuance is available to in-process callers.

## Permission groups and cleanup

The operator configures a minting token and named scopes. The worker resolves
the permission groups for those scopes at startup. It disables scopes with
unknown, prohibited, user-level or mixed zone/account groups and logs
`cloudflare_scope_refused`.

At startup and every 15 minutes the worker lists account tokens, including
expired ones. It deletes tokens matching `gateway-<instance>-gr_<64 hex>` unless
this process holds the token or is minting one with the same name. The manager
keeps minted tokens in memory, so a new process treats matching tokens from
the previous run as orphans. The enrollment namespace is stored separately
on disk.

## Token policy and lifetime

The adapter checks the scope and target for each `cloudflare:<scope>` grant.
A zone scope accepts a zone name and an account scope accepts `account`.
Each token has one allow policy containing the scope's permission groups and
one resource, either `com.cloudflare.api.account.zone.<zone id>` or
`com.cloudflare.api.account.<account id>`. The token request sets
`condition.request_ip.in` to the configured egress IPs. The adapter requires
Cloudflare to echo this condition and schedules deletion if it differs.

Token validity starts at the current second and ends at the earlier of the
grant deadline and `now + cloudflare.token_lifetime` (default `10m`, allowed
`2m` to `12h`), rounded down to whole seconds. The manager reuses tokens for
the same grant, scope and target, extending a live token on demand once at most
half its lifetime remains (keeping the live token and retrying on later
requests if an extension fails) and minting a fresh token once it expires or
Cloudflare reports it gone. Shorter lifetimes make more Cloudflare API calls
but leave a smaller window for an orphaned token. Ending the grant context
triggers deletion with retry and backoff. Audit events identify the grant and
Cloudflare token ID. API errors retain the HTTP status and numeric error codes
and discard upstream error text.

## Configuration

```yaml
instance: main          # part of every token name
cloudflare:
  account_id: 0123456789abcdef0123456789abcdef
  api_token: REPLACE_ME_CLOUDFLARE_MINTING_TOKEN   # SOPS-encrypted
  egress_ips: [192.0.2.10, 2001:db8::/64]
  token_lifetime: 10m # optional (default 10m, allowed 2m..12h)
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
  read independent tokens or give someone lasting access to the account.
  An explicit list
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

## Verifying the token policy

The Go suite uses a fake Cloudflare API. To check upstream behavior in a test
account, use a throwaway scope and issue an account token directly through
the Cloudflare API with the policy, IP condition and expiry described above.

- Call a protected API such as listing DNS records from an allowed egress
  range and again from an address outside it. Check for success and 403
  respectively. The verification endpoint is exempt from IP filtering.
- Confirm that the create response echoes `condition.request_ip`.
- Check that `PUT …/tokens/{id}` accepts a later `expires_on` and that the
  list endpoint returns every page.
- Delete the test token and measure how long it takes for a protected API
  call to stop succeeding.

## Caveats

- **The minting token is effectively account admin.** Cloudflare does not
  document what bounds a token-minting token; a report on the Terraform
  provider (#7241, closed "not planned") says it can mint permissions beyond its
  own. Anyone who reads the decrypted config can mint anything.
- **Account token quota.** Each token minted by the adapter consumes one
  account-token slot. Allow capacity for other uses of the same account.
- **Several gateways on one account.** Give deployments with separate
  namespace stores distinct `instance` names. Each worker deletes matching
  tokens that its manager does not hold. A shared namespace store permits
  only one gateway writer at a time.
- **Upstream revocation.** Deleting an account token requires a Cloudflare
  API call. Deletion can take time to propagate. Until it takes effect, a
  leaked token can work from an allowed egress range until its `expires_on`.
  Use Audit Logs v2 (`actor.token_id`) to look for use after deletion.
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
