# Cloudflare

Each `cloudflare:<scope>` grant mints a Cloudflare API token limited to one
configured scope and one zone (or the account). You never see the token:
`bx cf` runs Cloudflare's `cf` CLI with a Bastion bearer and Bastion URL as
its API base, and Bastion forwards each request with the token. With
standing access (`cloudflare:<scope>` under `standing` in `bx caps`) no
`bx add` is needed.

## Examples

```sh
bx caps --full                            # cloudflare: ... then one line per scope
bx add cloudflare:dns-edit=example.com    # needs approval
bx wait
bx cf zones list
bx cf dns records list --zone <zone-id>
bx cf dns records create --zone <zone-id> \
  --body '{"type":"A","name":"www","content":"192.0.2.1"}'
```

If `cf` is a link to `bx` earlier in `PATH`, plain `cf ...` is the same as
`bx cf ...`.

Account-level scope (for example Workers):

```sh
bx add cloudflare:workers=account         # needs approval
bx wait
bx cf workers list
bx cf deploy
```

With several Cloudflare candidates (live grants or standing rules), choose one:

```sh
BX_CLOUDFLARE_GRANT=workers@account bx cf workers list
```

Other programs get the bearer and API base URL from `bx run`:

```sh
CF_API_TOKEN=bxref:cloudflare/dns-edit@example.com bx run sh -c \
  'curl -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_BX_URL/zones"'
```

## Reference

| Item | Value |
| --- | --- |
| Permission | `cloudflare:<scope>`, one per scope listed under `cloudflare:` in `bx caps --full` |
| Target | A zone name (`example.com`) for zone scopes, or `account` for account scopes. No wildcards. |
| `bx cf` | Picks the sole candidate when live Cloudflare grants and exact standing rules together name one `<scope>@<target>`, or `BX_CLOUDFLARE_GRANT=<scope>@<zone>` / `<scope>@account` (a live grant or standing access must cover it). Sets `CLOUDFLARE_API_TOKEN` (the grant's bearer, or the placeholder `bx-no-cloudflare-grant` without one), `CLOUDFLARE_API_BASE_URL` (Bastion URL) and `NODE_EXTRA_CA_CERTS` (when `BX_CA_FILE` is a file: your own `NODE_EXTRA_CA_CERTS` certificates plus Bastion CA), removes `CLOUDFLARE_API_HEADERS`; everything else is passed to `cf` unchanged. |
| Reference | `bxref:cloudflare/<scope>@<zone>` or `bxref:cloudflare/<scope>@account` in an environment variable for `bx run` |
| Program gets | `<NAME>` = bearer (send as `Authorization: Bearer`), `<NAME>_BX_URL` = Bastion URL for the Cloudflare API base (`api_base_url`), `<NAME>_BX_CA_FILE` = CA bundle when `BX_CA_FILE` is a file |

- Commands that do not call the API (help, `--version`, `--dry-run`,
  `cf dev`, `cf build`, ...) work without a grant.
- No selectable grant (none live and no standing access, several without
  `BX_CLOUDFLARE_GRANT`, or a selection neither covers): `cf` gets the
  placeholder token
  `bx-no-cloudflare-grant`, and API commands fail with
  `[10000] No Cloudflare grant for this request. Run "bx caps --full" ...`. Run
  `bx caps --full`, then `bx add cloudflare:<scope>=<zone>` (or `=account`), or set
  `BX_CLOUDFLARE_GRANT=<scope>@<zone>` (also when `bx add` prints `standing`:
  a rule for every zone covers it).
- Not enrolled, `BX_CA_FILE` unset, no Cloudflare on Bastion, or the
  Bastion unreachable, locked or at its live bearer limit: `bx cf` says so on
  stderr and still runs `cf`; its API calls fail.
  `BX_CLOUDFLARE_GRANT` without the `<scope>@<target>` form exits 2, as does
  one Bastion refuses under a standing rule for every zone (no such zone,
  or a scope that does not fit the target; the reason is printed).
- Account commands need the account ID; if `cf` cannot look it up, set
  `CLOUDFLARE_ACCOUNT_ID`. Without a grant, that lookup prints only
  `A request to the Cloudflare API (/accounts) failed.`; check `bx caps --full`.
- These reach other hosts and do not go through Bastion: `cf docs search`,
  `cf auth login`, `cf containers push`, `cf access`. Do not log in with
  `cf auth login`; use a grant. `cf` also contacts sparrow.cloudflare.com
  (telemetry; `bx cf` sets `CF_SEND_TELEMETRY=false` unless you set it),
  registry.npmjs.org (update check, only in a terminal) and
  update.argotunnel.com (cloudflared download). None of these gets the bearer.
- A call outside the grant's zone or scope is refused by Cloudflare (403);
  `bx add` the scope and target you need.
- `BX_CA_FILE` must be set (Bastion CA PEM path, or `system`).
- The minted token is deleted when the grant ends. The bearer is reused across
  runs and works only from the same egress IP.
- Refusals from the forwarding proxy are listed in [secrets](secrets.md#forwarding-refusals).
- When Cloudflare is not configured or this client has no Cloudflare scopes,
  `bx run` says `no Cloudflare scopes available to this client` (exit 1), and
  `bx cf` prints the same note before running `cf`: no grant helps; tell the
  human.
