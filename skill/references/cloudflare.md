# Cloudflare

Use the installed Cloudflare CLI through `bx cf`. Each scope covers a zone
or the account. With an approved intent, ask for a scope on first use.

```sh
BX_CLOUDFLARE_GRANT=dns-edit@example.com bx cf dns records list --zone <zone-id>
```

Baxter checks the selected scope and target on the first API request.
If a human grant is needed, request the pair shown below.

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

For other clients, `bx run` supplies a local token, URL and CA bundle.

```sh
CF_API_TOKEN=bxref:cloudflare/dns-edit@example.com bx run sh -c \
  'curl --cacert "$CF_API_TOKEN_BX_CA_FILE" -H "Authorization: Bearer $CF_API_TOKEN" "$CF_API_TOKEN_BX_URL/zones"'
```

## Reference

| Item | Value |
| --- | --- |
| Permission | `cloudflare:<scope>`, one per scope listed under `cloudflare:` in `bx caps --full` |
| Target | A zone name (`example.com`) for zone scopes, or `account` for account scopes. No wildcards. |
| `bx cf` | Selects access when live Cloudflare grants and exact standing rules together name one distinct scope and target. Otherwise set `BX_CLOUDFLARE_GRANT=<scope>@<zone>` or `<scope>@account`. |
| Reference | `bxref:cloudflare/<scope>@<zone>` or `bxref:cloudflare/<scope>@account` in an environment variable for `bx run` |
| Program gets | A per-invocation local token and loopback API URL. For SDKs, use `<NAME>_BX_URL` and trust `<NAME>_BX_CA_FILE`. |

- Help, version and dry runs need no grant. A malformed selector fails before launch.
- Baxter authenticates the agent over mutual TLS. The Cloudflare token stays
  on the server. `BX_CA_FILE` is optional.
- Account commands may need `CLOUDFLARE_ACCOUNT_ID` if `cf` cannot list accounts.
- Login, registry, documentation and Cloudflare Access traffic outside the
  API base bypasses the relay. Use the scoped API commands.
- When there are no configured scopes, `bx run` reports
  `no Cloudflare scopes available to this client` (exit 1).
  `bx cf` prints the same warning and local commands still work. Tell the operator.
