# Cloudflare

Each `cloudflare:<scope>` grant mints a Cloudflare API token limited to one
configured scope and one zone (or the account). You never see the token: `gw
run` gives your program a gateway bearer and a gateway URL for the Cloudflare
API.

## Examples

```sh
gw caps                                   # cloudflare: ... then one line per scope
gw add cloudflare:dns-edit=example.com    # needs approval
gw wait
CF_API_TOKEN=gwref:cloudflare/dns-edit@example.com gw run sh -c \
  'curl -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_GW_URL/zones"'
```

Account-level scope (for example Workers):

```sh
gw add cloudflare:workers=account         # needs approval
gw wait
CF_API_TOKEN=gwref:cloudflare/workers@account gw run ./deploy-worker.sh
```

## Reference

| Item | Value |
| --- | --- |
| Permission | `cloudflare:<scope>`, one per scope listed under `cloudflare:` in `gw caps` |
| Target | A zone name (`example.com`) for zone scopes, or `account` for account scopes. No wildcards. |
| Reference | `gwref:cloudflare/<scope>@<zone>` or `gwref:cloudflare/<scope>@account` in an environment variable for `gw run` |
| Program gets | `<NAME>` = bearer (send as `Authorization: Bearer`), `<NAME>_GW_URL` = gateway URL for the Cloudflare API base (`api_base_url`), `<NAME>_GW_CA_FILE` = CA bundle when `GW_CA_FILE` is a file |

- Point your client's API base URL at `<NAME>_GW_URL`; requests to
  `api.cloudflare.com` directly will not have the token.
- `GW_CA_FILE` must be set (gateway CA PEM path, or `system`).
- The minted token is deleted when the grant ends.
- Refusals from the forwarding proxy are listed in [secrets](secrets.md#forwarding-refusals).
- On a gateway without Cloudflare, `gw run` says `the gateway has no Cloudflare
  configured` (exit 1): no grant helps; tell the human.
