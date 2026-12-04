# Cloudflare

The gateway gives you a `gwt_` token for the Cloudflare API. For every grant it
creates its own short-lived Cloudflare API token, limited to one scope on one
zone (or the account) and to the gateway's IP addresses, and swaps it in for
your `gwt_` token on each request. You never see the Cloudflare token.

## Requesting access

- Permission `cloudflare:<scope>`. Scopes are listed below and in `capabilities()`.
- Target: a zone name such as `example.com`, or `account` for account-level
  scopes (Workers, Pages, KV and similar). A zone grant covers only that zone; it
  does not cover other zones or the account.
- Request every zone you need up front, one pair per zone. Wildcards are refused.

`request_access` (for approval-free pairs) or `access_status` (after approval)
returns one token per pair: `token (cloudflare:<scope> <target>@{{destination}}; shown once): gwt_...`.
If the gateway cannot create the Cloudflare token (for example the zone is not
in the account), the call fails with an error naming the pair and the grant is
revoked; fix the request and ask again.

The Cloudflare token expires with the grant and is deleted when the grant is
revoked, released, expires or the session ends. Refreshing the grant extends it.

## Using the token

Base URL: `{{forward_base}}`. Send the `gwt_` token as `Authorization: Bearer gwt_...`;
any other placement is refused.

```sh
curl -H "Authorization: Bearer gwt_..." \
  "{{forward_base}}/zones?name=example.com"
```

```sh
export CLOUDFLARE_API_BASE_URL="{{forward_base}}"
export CLOUDFLARE_API_TOKEN="gwt_..."
export CLOUDFLARE_ACCOUNT_ID="<account id>"
wrangler deploy
```

- Wrangler honours `CLOUDFLARE_API_BASE_URL` for its Cloudflare API calls. Set
  `CLOUDFLARE_ACCOUNT_ID` so it does not need user-level endpoints. If the
  gateway uses a private CA, also set `NODE_EXTRA_CA_CERTS` to that CA file.
- The token is account-owned, so user endpoints (`/user`, `/memberships`,
  `/user/tokens/verify`) are refused by Cloudflare; `wrangler whoami` may fail.
- Commands that talk to other hosts (for example `wrangler tail` or
  `wrangler dev --remote`) are not forwarded and will fail.
- Cloudflare enforces only the scope and target, not paths: a zone DNS scope can
  change every record in that zone.
