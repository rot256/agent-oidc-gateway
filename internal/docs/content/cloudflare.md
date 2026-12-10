# Cloudflare

Each `cloudflare:<scope>` grant mints a Cloudflare API token limited to one
configured scope and one zone (or the account). The token stays in the
gateway: Cloudflare's `cf` CLI, run through `gw cf` or a `cf` link to `gw`,
sends its API requests to the gateway with a gateway bearer, and the gateway
forwards them with the minted token.

```sh
gw caps                                 # cloudflare: ... then one line per scope
gw add cloudflare:dns=example.com
gw wait
gw cf zones list
gw cf dns records list --zone ZONE_ID
cf dns records list --zone ZONE_ID      # the same, through a cf link to gw
```

Set `GW_CA_FILE` to the absolute path of the gateway service CA PEM, or to
`system` if Node.js already trusts the gateway. With a CA file, `gw cf` sets
`NODE_EXTRA_CA_CERTS` to a bundle of the certificates in your own
`NODE_EXTRA_CA_CERTS` file, if set, and the gateway CA.

When exactly one Cloudflare grant is live, `gw cf` uses it. Set
`GW_CLOUDFLARE_GRANT=<scope>@<zone>` or `GW_CLOUDFLARE_GRANT=<scope>@account`
to choose among several. Without a matching grant, `gw cf` exits with status 4
and prints the `gw add` command to run.

`gw cf` runs the native `cf` with your environment and arguments unchanged,
except `CLOUDFLARE_API_TOKEN` (the gateway bearer) and
`CLOUDFLARE_API_BASE_URL` (the gateway URL for the Cloudflare API base). It
removes `CLOUDFLARE_API_HEADERS`, whose extra headers could replace the
bearer's `Authorization` header. The process environment takes precedence
over a project `.env` file.

Only cf commands that call the Cloudflare API contact the gateway: the API
commands of the pinned cf release (`cf schema --list`) and cf commands that
use the API, such as `cf deploy`. Help, `--version`, `--dry-run`, `--local`
and cf's local commands (`cf dev`, `cf build`, `cf init`, `cf migrate`,
`cf schema`, `cf auth list`) run the native `cf` unchanged, without a grant.

Account commands need the account ID. `cf` looks it up through the API; if the
lookup fails, set `CLOUDFLARE_ACCOUNT_ID`.

Commands that reach hosts other than the Cloudflare API do not go through the
gateway: `cf docs search` (public documentation search), `cf auth login`
(OAuth on dash.cloudflare.com), `cf containers push` (Cloudflare's image
registry) and `cf access` to applications behind Cloudflare Access. `cf dev`
runs locally. Everything else in `cf` uses the API base URL.

`cf` itself also contacts sparrow.cloudflare.com (usage telemetry),
registry.npmjs.org (its update check, which runs only when stderr is a
terminal and not under CI) and update.argotunnel.com (the cloudflared download
for `cf tunnels` and `cf access`). None of these requests carries the bearer.
`gw cf` sets `CF_SEND_TELEMETRY=false` for API commands unless you set
`CF_SEND_TELEMETRY` yourself; cf has no setting for the update check.

A bearer expires after the gateway's `derived_ttl` idle timeout without reuse,
or sooner if the grant, enrollment or client certificate ends. Each `gw cf`
run reuses the live bearer and extends that timeout, or mints a new one.

## Other programs

For other Cloudflare clients, use `gw run` with
`gwref:cloudflare/<scope>@<zone>` or `gwref:cloudflare/<scope>@account` (see
`gw docs run`):

```sh
CF_API_TOKEN=gwref:cloudflare/dns@example.com gw run sh -c \
  'curl -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_GW_URL/zones"'
```

## HTTP API

`gw cf` mints a forwarding bearer (`audience: "cloudflare/<scope>@<target>"`)
from `POST /gw/v1/bearers` and points `cf` at
`/fwd/https/<api host>/<api path>`, built from `api_base_url` in
`GET /gw/v1/capabilities`. The gateway replaces the bearer in
`Authorization: Bearer` with the minted token.
