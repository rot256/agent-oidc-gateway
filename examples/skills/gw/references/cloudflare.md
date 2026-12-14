# Cloudflare

Each `cloudflare:<scope>` grant mints a Cloudflare API token limited to one
configured scope and one zone (or the account). You never see the token:
`gw cf` runs Cloudflare's `cf` CLI with a gateway bearer and the gateway URL as
its API base, and the gateway forwards each request with the token. With
standing access (`cloudflare:<scope>` under `standing` in `gw caps`) no
`gw add` is needed.

## Examples

```sh
gw caps --full                            # cloudflare: ... then one line per scope
gw add cloudflare:dns-edit=example.com    # needs approval
gw wait
gw cf zones list
gw cf dns records list --zone <zone-id>
gw cf dns records create --zone <zone-id> \
  --body '{"type":"A","name":"www","content":"192.0.2.1"}'
```

If `cf` is a link to `gw` earlier in `PATH`, plain `cf ...` is the same as
`gw cf ...`.

Account-level scope (for example Workers):

```sh
gw add cloudflare:workers=account         # needs approval
gw wait
gw cf workers list
gw cf deploy
```

With several Cloudflare candidates (live grants or standing rules), choose one:

```sh
GW_CLOUDFLARE_GRANT=workers@account gw cf workers list
```

Other programs get the bearer and API base URL from `gw run`:

```sh
CF_API_TOKEN=gwref:cloudflare/dns-edit@example.com gw run sh -c \
  'curl -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_GW_URL/zones"'
```

## Reference

| Item | Value |
| --- | --- |
| Permission | `cloudflare:<scope>`, one per scope listed under `cloudflare:` in `gw caps --full` |
| Target | A zone name (`example.com`) for zone scopes, or `account` for account scopes. No wildcards. |
| `gw cf` | Picks the sole candidate when live Cloudflare grants and exact standing rules together name one `<scope>@<target>`, or `GW_CLOUDFLARE_GRANT=<scope>@<zone>` / `<scope>@account` (a live grant or standing access must cover it). Sets `CLOUDFLARE_API_TOKEN` (the grant's bearer, or the placeholder `gw-no-cloudflare-grant` without one), `CLOUDFLARE_API_BASE_URL` (gateway URL) and `NODE_EXTRA_CA_CERTS` (when `GW_CA_FILE` is a file: your own `NODE_EXTRA_CA_CERTS` certificates plus the gateway CA), removes `CLOUDFLARE_API_HEADERS`; everything else is passed to `cf` unchanged. |
| Reference | `gwref:cloudflare/<scope>@<zone>` or `gwref:cloudflare/<scope>@account` in an environment variable for `gw run` |
| Program gets | `<NAME>` = bearer (send as `Authorization: Bearer`), `<NAME>_GW_URL` = gateway URL for the Cloudflare API base (`api_base_url`), `<NAME>_GW_CA_FILE` = CA bundle when `GW_CA_FILE` is a file |

- Commands that do not call the API (help, `--version`, `--dry-run`,
  `cf dev`, `cf build`, ...) work without a grant.
- No selectable grant (none live and no standing access, several without
  `GW_CLOUDFLARE_GRANT`, or a selection neither covers): `cf` gets the
  placeholder token
  `gw-no-cloudflare-grant`, and API commands fail with
  `[10000] No Cloudflare grant for this request. Run "gw caps --full" ...`. Run
  `gw caps --full`, then `gw add cloudflare:<scope>=<zone>` (or `=account`), or set
  `GW_CLOUDFLARE_GRANT=<scope>@<zone>` (also when `gw add` prints `standing`:
  a rule for every zone covers it).
- Not enrolled, `GW_CA_FILE` unset, no Cloudflare on the gateway, or the
  gateway unreachable, locked or at its live bearer limit: `gw cf` says so on
  stderr and still runs `cf`; its API calls fail.
  `GW_CLOUDFLARE_GRANT` without the `<scope>@<target>` form exits 2, as does
  one the gateway refuses under a standing rule for every zone (no such zone,
  or a scope that does not fit the target; the reason is printed).
- Account commands need the account ID; if `cf` cannot look it up, set
  `CLOUDFLARE_ACCOUNT_ID`. Without a grant, that lookup prints only
  `A request to the Cloudflare API (/accounts) failed.`; check `gw caps --full`.
- These reach other hosts and do not go through the gateway: `cf docs search`,
  `cf auth login`, `cf containers push`, `cf access`. Do not log in with
  `cf auth login`; use a grant. `cf` also contacts sparrow.cloudflare.com
  (telemetry; `gw cf` sets `CF_SEND_TELEMETRY=false` unless you set it),
  registry.npmjs.org (update check, only in a terminal) and
  update.argotunnel.com (cloudflared download). None of these gets the bearer.
- A call outside the grant's zone or scope is refused by Cloudflare (403);
  `gw add` the scope and target you need.
- `GW_CA_FILE` must be set (gateway CA PEM path, or `system`).
- The minted token is deleted when the grant ends. The bearer is reused across
  runs and works only from the same egress IP.
- Refusals from the forwarding proxy are listed in [secrets](secrets.md#forwarding-refusals).
- On a gateway without Cloudflare, `gw run` says `the gateway has no Cloudflare
  configured` (exit 1), and `gw cf` prints the same note before running `cf`:
  no grant helps; tell the human.
