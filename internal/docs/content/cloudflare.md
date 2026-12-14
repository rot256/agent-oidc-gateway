# Cloudflare

Each `cloudflare:<scope>` grant mints a Cloudflare API token limited to one
configured scope and one zone (or the account). The token stays in the
Bastion: Cloudflare's `cf` CLI, run through `bx cf` or a `cf` link to `bx`,
sends its API requests to Bastion with a Bastion bearer, and Bastion
forwards them with the minted token.

```sh
bx caps --full                          # cloudflare: ... then one line per scope
bx add cloudflare:dns=example.com
bx wait
bx cf zones list
bx cf dns records list --zone ZONE_ID
cf dns records list --zone ZONE_ID      # the same, through a cf link to bx
```

Set `BX_CA_FILE` to the absolute path of Bastion service CA PEM, or to
`system` if Node.js already trusts Bastion. With a CA file, `bx cf` sets
`NODE_EXTRA_CA_CERTS` to a bundle of the certificates in your own
`NODE_EXTRA_CA_CERTS` file, if set, and Bastion CA.

`bx cf` runs the native `cf` with your environment and arguments unchanged,
except `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_API_BASE_URL` (Bastion URL
for the Cloudflare API base), for every cf command. It removes
`CLOUDFLARE_API_HEADERS`, whose extra headers could replace the bearer's
`Authorization` header. The process environment takes precedence over a
project `.env` file. Before starting `cf`, every `bx cf` invocation asks the
Bastion for its capabilities and, with a selectable grant or standing
access, for its bearer; `cf` itself contacts Bastion only for commands that call the API
(not for help, `--version`, `--dry-run`, `cf dev`, `cf build`, ...).

Standing access counts like a live grant: an approval-free
`cloudflare:<scope>` rule (listed under `standing` in `bx caps`) needs no
`bx add`. `bx cf` combines live grants and exact standing rules (those naming
a single scope and target) into one deduplicated candidate set. When that
combined set has exactly one entry, `CLOUDFLARE_API_TOKEN` is its Bastion
bearer. Set `BX_CLOUDFLARE_GRANT=<scope>@<zone>` or
`BX_CLOUDFLARE_GRANT=<scope>@account` when several distinct candidates exist
(including a live grant alongside standing access for another scope or
target), or to pick a zone covered by a standing rule for every zone (`*`). Without a selectable grant (none
live and no standing access, several without `BX_CLOUDFLARE_GRANT`, or a
selection that neither a live grant nor standing access covers), it is the
placeholder
`bx-no-cloudflare-grant`, which is not a credential. Bastion answers it,
and any unknown or expired bearer, with a Cloudflare API error (code 10000,
status 403) that `cf` prints:

```text
[10000] No Cloudflare grant for this request. Run "bx caps --full" to see the
Cloudflare scopes, then "bx add cloudflare:<scope>=<zone>" or
"bx add cloudflare:<scope>=account". With several Cloudflare grants, or when
"bx add" prints "standing" for the zone, set BX_CLOUDFLARE_GRANT=<scope>@<zone>.
```

Without a Bastion route for `cf` (not enrolled, `BX_CA_FILE` unset, or a
Bastion without Cloudflare access), or when Bastion cannot be used (it
cannot be reached, is locked, or the live bearer limit is reached), `bx cf`
prints why on stderr and still runs `cf`, with the placeholder token and an
API base under the reserved `.invalid` domain, so API calls fail without
reaching Cloudflare. It fails before starting `cf` only when
`BX_CLOUDFLARE_GRANT` is malformed, or names a zone or account that a standing
rule for every zone covers but Bastion refuses for that scope (no such
zone, or a scope that does not fit the target); both exit 2, the second with
Bastion's reason.

Account commands need the account ID. `cf` looks it up through the API; if the
lookup fails, set `CLOUDFLARE_ACCOUNT_ID`. Without a grant, `cf` reports a
failed lookup only as `A request to the Cloudflare API (/accounts) failed.`,
without Bastion's answer.

Commands that reach hosts other than the Cloudflare API do not go through the
Bastion: `cf docs search` (public documentation search), `cf auth login`
(OAuth on dash.cloudflare.com), `cf containers push` (Cloudflare's image
registry) and `cf access` to applications behind Cloudflare Access. `cf dev`
runs locally. Everything else in `cf` uses the API base URL.

`cf` itself also contacts sparrow.cloudflare.com (usage telemetry),
registry.npmjs.org (its update check, which runs only when stderr is a
terminal and not under CI) and update.argotunnel.com (the cloudflared download
for `cf tunnels` and `cf access`). None of these requests carries the bearer.
`bx cf` sets `CF_SEND_TELEMETRY=false` unless you set
`CF_SEND_TELEMETRY` yourself; cf has no setting for the update check.

A bearer is valid for Bastion's `derived-ttl` (default two hours) from
when bx last issued or reused it, or less if the grant, enrollment or client
certificate ends first; API calls made with it do not extend it. Each
`bx cf` run reuses the live bearer, which restarts that period, or mints a
new one. The upstream Cloudflare API token minted by Bastion is capped
separately by `cloudflare.token-lifetime` (default `10m`) and extended or
replaced transparently while the grant is live; shorter lifetimes make more
Cloudflare API calls but leave a smaller window for an orphaned token.

## Other programs

For other Cloudflare clients, use `bx run` with
`bxref:cloudflare/<scope>@<zone>` or `bxref:cloudflare/<scope>@account` (see
`bx docs run`):

```sh
CF_API_TOKEN=bxref:cloudflare/dns@example.com bx run sh -c \
  'curl -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_BX_URL/zones"'
```

## HTTP API

`bx cf` mints a forwarding bearer (`audience: "cloudflare/<scope>@<target>"`)
from `POST /gw/v1/bearers` and points `cf` at
`/fwd/https/<api host>/<api path>`, built from `api_base_url` in
`GET /gw/v1/capabilities`. Bastion replaces the bearer in
`Authorization: Bearer` with the minted token.
