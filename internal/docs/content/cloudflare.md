# Cloudflare

`bx cf` runs the installed Cloudflare CLI. Baxter checks the agent's access
and forwards each API request with a Cloudflare token limited to one
configured scope and one zone or account. The Cloudflare token stays in Baxter.

```sh
bx caps --full
BX_CLOUDFLARE_GRANT=dns@example.com bx cf dns records list --zone ZONE_ID
BX_CLOUDFLARE_GRANT=workers@account bx cf workers list
```

Use a scope listed in `bx caps --full`. With an approved intent, name the
scope and target on the command. Baxter evaluates the first API call under
that intent. Standing rules also apply. When human approval is required,
request the exact pair with `bx add cloudflare:dns=example.com` and use
`bx wait` before retrying.

Without an explicit selector, `bx cf` combines live grants and exact standing
rules. It uses the sole distinct scope and target if there is one. Set
`BX_CLOUDFLARE_GRANT=<scope>@<zone>` or `<scope>@account` to disambiguate,
select a zone under a wildcard rule, or request new access.

## What runs locally

The CLI receives a loopback HTTPS API base and a random local token valid
only for this invocation. `bx` removes `CLOUDFLARE_API_HEADERS` and sets
`NODE_EXTRA_CA_CERTS` to a sealed in-memory bundle with the relay CA and
any configured extra certificates. `BX_CA_FILE` is optional.

`bx` checks the selector syntax and reads capabilities before launching
`cf`. Local commands such as `--version`, help and dry runs require no
grant. An unavailable Baxter leaves these commands usable and points the
CLI at a reserved `.invalid` API host. The first API request checks the
selected zone or account, access and forwarding capacity.

Account commands need the account ID. `cf` looks it up through the API; if the
lookup fails, set `CLOUDFLARE_ACCOUNT_ID`. Without a grant, `cf` reports a
failed lookup only as `A request to the Cloudflare API (/accounts) failed.`,
without Baxter's answer.

Commands that reach hosts other than the Cloudflare API do not go through Baxter. These include
`cf docs search` (public documentation search), `cf auth login`
(OAuth on dash.cloudflare.com), `cf containers push` (Cloudflare's image
registry) and `cf access` to applications behind Cloudflare Access. `cf dev`
runs locally. Everything else in `cf` uses the API base URL.

`cf` itself also contacts sparrow.cloudflare.com (usage telemetry),
registry.npmjs.org (its update check, which runs only when stderr is a
terminal and not under CI) and update.argotunnel.com (the cloudflared download
for `cf tunnels` and `cf access`). None of these requests carries the bearer.
`bx cf` sets `CF_SEND_TELEMETRY=false` unless you set
`CF_SEND_TELEMETRY` yourself. The CLI has no setting for the update check.

Baxter limits the upstream token lifetime with `cloudflare.token-lifetime`
(default `10m`). It can renew or replace the token while the grant is live.

## Other programs

Use `bx run` with `bxref:cloudflare/<scope>@<zone>` or
`bxref:cloudflare/<scope>@account` for SDKs and other clients.

```sh
CF_API_TOKEN=bxref:cloudflare/dns@example.com bx run sh -c \
  'curl -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_BX_URL/zones"'
```

## HTTP API

`bx cf` verifies the local authorization value and removes it. It forwards
the API request over authenticated HTTP/3 with a `Baxter-Cloudflare-Grant`
header naming the scope and target. Baxter checks the enrolled identity,
consumes the header, and authorizes the request against the configured
Cloudflare origin. The SDK forwarding protocol still uses
`POST /gw/v1/bearers` through `bx run`.
