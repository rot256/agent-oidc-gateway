# Secrets and `gw run`

`gw run PROG [ARGS...]` starts a program with gateway access. Environment
variables whose whole value is a `gwref:` reference are replaced just before
the program starts; nothing is written to disk.

## Examples

Raw secret value in a program's environment (`token:raw`, only for secrets
`gw caps --full` marks `raw=true`). With standing access (`token:raw` under
`standing` in `gw caps`) just use the reference; a budget the operator set
makes `gw add` grant it at once; otherwise it needs approval:

```sh
gw caps --full                              # secrets: <raw-secret> raw=true ...
gw add token:raw=<raw-secret>               # standing
API_KEY=gwref:raw/<raw-secret> gw run ./deploy.sh
gw add token:raw=<secret> --max-redemptions 1   # refused (invalid_pairs)
```

Use a configured API token without ever seeing it (`token:use`, forwarded by
the gateway):

```sh
gw add token:use=<secret>@https://api.example.com   # needs approval
gw wait
# Send the bearer in the header configured for the secret (here Authorization).
EXAMPLE_TOKEN=gwref:token/<secret>@https://api.example.com gw run sh -c \
  'curl -H "Authorization: Bearer $EXAMPLE_TOKEN" "$EXAMPLE_TOKEN_GW_URL/v1/items"'
```

Keep a secret you produced out of files and logs. Storing it gives you a
`token:redeem` and a `token:delete` grant on it at once:

```sh
REF="$(openssl rand -hex 32 | gw tokenize --description "Staging DB password")"
DB_PASS="$REF" gw run ./migrate
gw tokenize --list
gw tokenize --delete "$REF"
```

Use a secret another agent stored (it gives you the reference; a human
approves), or your own after your grants on it ended:

```sh
gw add "token:redeem=gwref:stored/<id>"     # needs approval
gw wait
DB_PASS=gwref:stored/<id> gw run ./migrate
```

Shell syntax needs an explicit shell: `gw run sh -c '...'`.

## References

| Value | Needs | Program receives |
| --- | --- | --- |
| `gwref:raw/<secret>` | live `token:raw=<secret>` | The secret value. |
| `gwref:raw/<secret>#<grant_id>` | that grant | The secret value from that grant. |
| `gwref:stored/<id>` | live `token:redeem=gwref:stored/<id>` (you get one when you store it) | The stored value. Each use restarts the grant's idle timeout. |
| `gwref:token/<secret>@https://<host>[:<port>]` | live `token:use` | A bearer in the variable, the forwarding base URL in `<NAME>_GW_URL`, the CA bundle path in `<NAME>_GW_CA_FILE` when `GW_CA_FILE` is a file. Send the bearer in the secret's configured header to that URL. |
| `gwref:cloudflare/<scope>@<zone>\|account` | live `cloudflare:<scope>` | See [Cloudflare](cloudflare.md). |

- References inside arguments or inside longer values pass through literally.
- Leave `<NAME>_GW_URL` and `<NAME>_GW_CA_FILE` unset; `gw run` refuses to
  overwrite them.
- Each raw grant used spends one redemption per launch, even if the program
  then fails. A missing or exhausted grant aborts before anything is spent
  with `raw grant is missing or exhausted for "<VAR>"; run: gw add 'token:raw=<secret>'`
  (add `--max-redemptions <n>` if policy needs a budget);
  `GW_ALLOW_MISSING=1` drops those variables and runs anyway.
- Forwarded bearers need `GW_CA_FILE` (gateway CA PEM path, or `system`).
- `gw run` also wires AWS and Hetzner credentials (see [AWS](aws.md),
  [Hetzner](hetzner.md)). The program's exit status is `gw run`'s exit status;
  a missing grant exits 4 with the `gw add` to run.

## Permissions

| Permission | Target | Covers |
| --- | --- | --- |
| `token:raw` | `<secret>` (marked `raw=true` in `gw caps --full`) | Receive the value via `gwref:raw/`. `--max-redemptions <n>` sets a budget; omit for unlimited. |
| `token:use` | `<secret>@https://<host>[:<port>]` or `https://<host>[:<port>]` | Use the secret through the gateway's forwarding proxy for that destination. |
| `token:redeem` | `gwref:stored/<id>` | Receive a stored secret's value via `gw run`. Usually needs a human's approval (policy may grant it at once; never standing), except the grant you get when you store it. |
| `token:delete` | `gwref:stored/<id>` | Delete a stored secret. Same policy. Neither of the two implies the other. |

## `gw tokenize`

| Command | Effect |
| --- | --- |
| `gw tokenize [--description <text>]` | Read a secret from stdin (not a terminal; one trailing newline stripped; up to 64 KiB, no NUL), print `gwref:stored/<id>`, and give you `token:redeem` and `token:delete` on it. The description (up to 200 bytes, printable characters and spaces) is shown to the humans who approve access to it, marked as yours; it is never logged. |
| `gw tokenize --list` | List the stored secrets you stored or hold a grant on: reference, who stored it, description, size, dates, and each live grant with when it ends. Never values. |
| `gw tokenize --delete <ref>...` | Delete stored secrets by `gwref:stored/<id>`. Needs a live `token:delete` grant on each; without one it prints the `gw add` to run. |
| `gw tokenize --delete --all` | Delete every stored secret you hold a `token:delete` grant on. |

- The reference is the only handle; anyone who has it can ask for access, and
  gateway policy decides (usually a human).
- Your own grants have the gateway's `tokenize.lifetimes` terms (by default
  an idle timeout of 30 days, restarted by each use). When they end
  (expiry, `gw rm`, the human revoking them) the secret stays, and you ask
  again with `gw add token:redeem=<ref>` like anyone else.
- A stored secret stays until someone deletes it with a `token:delete` grant,
  the human deletes it on the gateway's Stored secrets page, or the gateway
  restarts or locks. Deleting it ends every grant on it. At most 64 secrets
  per identity that are not yet deleted.

## Forwarding refusals

`token:use` and Cloudflare bearers go through the gateway's forwarding proxy.
A locked, fenced or shutting-down gateway answers 503 with a JSON `locked`,
`store_fenced` or `shutting_down` code (see [requests](requests.md)). Other
refusals are an HTTP status with a plain-text message; anything else is the
destination's own response.

| Status | Message | What to do |
| --- | --- | --- |
| 400 | `invalid forward path`, `invalid query string`, `invalid upstream request` | Build URLs from `<NAME>_GW_URL` plus the API path. |
| 400 | `only WebSocket upgrades are supported`, `upgrade request must not have a body` | Only plain WebSocket upgrades are relayed. |
| 401 | `TLS peer required` | Connect over TLS with `<NAME>_GW_CA_FILE` or `GW_CA_FILE`. |
| 401 | `invalid token` | The bearer expired or its grant ended. Start the program again with `gw run`. |
| 403 | Cloudflare API error `[10000] No Cloudflare grant for this request ...` | On the Cloudflare API route, instead of `invalid token` or a missing bearer: no live Cloudflare bearer. Follow the message (`gw caps --full`, `gw add cloudflare:...`). |
| 401, 403 | `token placement rejected` | Send the bearer once, in the secret's configured header, and nowhere else. |
| 403 | `destination mismatch` | The bearer is for another destination. Use the URL from the same reference. |
| 403 | `access denied` | No live grant, or it ended mid-request. `gw add` the `token:use` (or `cloudflare:`) pair. |
| 403 | `upgrade not permitted` | This secret does not allow WebSocket upgrades. |
| 403 | `destination address is not public` | The destination resolves to a private address. Tell the human. |
| 405 | `method not allowed` | `TRACE` and `CONNECT` are not relayed. |
| 500 | `upstream configuration error`, `streaming unavailable` | Gateway-side problem. Tell the human. |
| 502 | `upstream request failed`, `upstream credential unavailable`, `unexpected protocol upgrade from upstream`, `invalid upstream upgrade response`, `upstream connection does not support upgrade`, `upgrade not supported` | The destination or credential minting failed. Retry; tell the human if it repeats. |
| 505 | `upgrade requires HTTP/1.1` | Send WebSocket upgrades over HTTP/1.1. |
