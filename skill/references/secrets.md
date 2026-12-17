# Secrets and `bx run`

`bx run PROG [ARGS...]` starts a program with Baxter access. Environment
variables whose whole value is a `bxref:` reference are replaced just before
the program starts; nothing is written to disk.

## Examples

Raw secret value in a program's environment (`token:raw`, only for secrets
`bx caps --full` marks `raw=true`). With standing access (`token:raw` under
`standing` in `bx caps`) just use the reference; a budget the operator set
makes `bx add` grant it at once; otherwise it needs approval:

```sh
bx caps --full                              # secrets: <raw-secret> raw=true ...
bx add token:raw=<raw-secret>               # standing
API_KEY=bxref:raw/<raw-secret> bx run ./deploy.sh
bx add token:raw=<secret> --max-redemptions 1   # refused (invalid_pairs)
```

Use a configured API token without ever seeing it (`token:use`, forwarded by
Baxter):

```sh
bx add token:use=<secret>@https://api.example.com   # needs approval
bx wait
# Send the bearer in the header configured for the secret (here Authorization).
EXAMPLE_TOKEN=bxref:token/<secret>@https://api.example.com bx run sh -c \
  'curl --cacert "$EXAMPLE_TOKEN_BX_CA_FILE" -H "Authorization: Bearer $EXAMPLE_TOKEN" "$EXAMPLE_TOKEN_BX_URL/v1/items"'
```

Keep a secret you produced out of files and logs. Storing it gives you a
`token:redeem` and a `token:delete` grant on it at once:

```sh
REF="$(openssl rand -hex 32 | bx tokenize --description "Staging DB password")"
DB_PASS="$REF" bx run ./migrate
bx tokenize --list
bx tokenize --delete "$REF"
```

Use a secret another agent stored (it gives you the reference; a human
approves), or your own after your grants on it ended:

```sh
bx add "token:redeem=bxref:stored/<id>"     # needs approval
bx wait
DB_PASS=bxref:stored/<id> bx run ./migrate
```

Shell syntax needs an explicit shell: `bx run sh -c '...'`.

## References

| Value | Needs | Program receives |
| --- | --- | --- |
| `bxref:raw/<secret>` | live `token:raw=<secret>` | The secret value. |
| `bxref:raw/<secret>#<grant_id>` | that grant | The secret value from that grant. |
| `bxref:stored/<id>` | live `token:redeem=bxref:stored/<id>` (you get one when you store it) | The stored value. Each use restarts the grant's idle timeout. |
| `bxref:token/<secret>@https://<host>[:<port>]` | live `token:use` | A local token in the variable, the forwarding URL in `<NAME>_BX_URL` and the CA bundle in `<NAME>_BX_CA_FILE`. Send the local token in the secret's configured header to that URL. |
| `bxref:cloudflare/<scope>@<zone>\|account` | live `cloudflare:<scope>` | See [Cloudflare](cloudflare.md). |

- References inside arguments or inside longer values pass through literally.
- Leave `<NAME>_BX_URL` and `<NAME>_BX_CA_FILE` unset; `bx run` refuses to
  overwrite them.
- Each raw grant used spends one redemption per launch, even if the program
  then fails. A missing or exhausted grant aborts before anything is spent
  with `raw grant is missing or exhausted for "<VAR>"; run: bx add 'token:raw=<secret>'`
  (add `--max-redemptions <n>` if policy needs a budget);
  `BX_ALLOW_MISSING=1` drops those variables and runs anyway.
- The relay supplies its CA bundle automatically. `BX_CA_FILE` is optional.
- `bx run` also connects AWS SDKs and Hetzner tools to their proxies (see [AWS](aws.md),
  [Hetzner](hetzner.md)). The program's exit status is `bx run`'s exit status;
  a missing grant exits 4 with the `bx add` to run.

## Permissions

| Permission | Target | Covers |
| --- | --- | --- |
| `token:raw` | `<secret>` (marked `raw=true` in `bx caps --full`) | Receive the value via `bxref:raw/`. `--max-redemptions <n>` sets a budget; omit for unlimited. |
| `token:use` | `<secret>@https://<host>[:<port>]` or `https://<host>[:<port>]` | Use the secret through Baxter's forwarding proxy for that destination. |
| `token:redeem` | `bxref:stored/<id>` | Receive a stored secret's value via `bx run`. Usually needs a human's approval (policy may grant it at once or via an approved `bx intent`; never standing), except the grant you get when you store it. |
| `token:delete` | `bxref:stored/<id>` | Delete a stored secret. Same policy. Neither of the two implies the other. |

## `bx tokenize`

| Command | Effect |
| --- | --- |
| `bx tokenize [--description <text>]` | Read a secret from stdin (not a terminal; one trailing newline stripped; up to 64 KiB, no NUL), print `bxref:stored/<id>`, and give you `token:redeem` and `token:delete` on it. The description (single line, up to 200 bytes, printable characters and ASCII spaces, no hidden/control/bidi/tag runes or padding) is shown to approvers and passed to automatic deciders as unverified data; it is never logged. |
| `bx tokenize --list` | List the stored secrets you stored or hold a grant on: reference, who stored it, description, size, dates, and each live grant with when it ends. Never values. |
| `bx tokenize --delete <ref>...` | Delete stored secrets by `bxref:stored/<id>`. Needs a live `token:delete` grant on each; without one it prints the `bx add` to run. |
| `bx tokenize --delete --all` | Delete every stored secret you hold a `token:delete` grant on. |

- The reference is the only handle; anyone who has it can ask for access, and
  Baxter policy decides (usually a human).
- Your own grants have Baxter's `tokenize.lifetimes` terms (by default
  an idle timeout of 30 days, restarted by each use). When they end
  (expiry, `bx rm`, the human revoking them) the secret stays, and you ask
  again with `bx add token:redeem=<ref>` like anyone else.
- The operator must set `tokenize.encryption-key` to enable storage. Encrypted
  values survive a lock or restart. Only unexpired human approvals can return.
  Ask for access again if your initial grants ended. An agent with
  `token:delete` or the human on the Credentials page can delete the secret.
  Deleting it ends every grant on it. Each identity can store up to 64 secrets.

## Forwarding refusals

`token:use` and Cloudflare bearers go through Baxter's forwarding proxy.
A locked, fenced or shutting-down Baxter answers 503 with a JSON `locked`,
`store_fenced` or `shutting_down` code (see [requests](requests.md)). Other
refusals are an HTTP status with a plain-text message; anything else is the
destination's own response.

| Status | Message | What to do |
| --- | --- | --- |
| 400 | `invalid forward path`, `invalid query string`, `invalid upstream request` | Build URLs from `<NAME>_BX_URL` plus the API path. |
| 400 | `only WebSocket upgrades are supported`, `upgrade request must not have a body` | Only plain WebSocket upgrades are relayed. |
| 401 | `TLS peer required` | Use the supplied `<NAME>_BX_URL` and `<NAME>_BX_CA_FILE` together. |
| 401 | `invalid token` | The bearer expired or its grant ended. Start the program again with `bx run`. |
| 403 | Cloudflare API error `[10000] No Cloudflare grant for this request ...` | On the Cloudflare API route, instead of `invalid token` or a missing bearer: no live Cloudflare bearer. Follow the message (`bx caps --full`, `bx add cloudflare:...`). |
| 401, 403 | `token placement rejected` | Send the bearer once, in the secret's configured header, and nowhere else. |
| 403 | `destination mismatch` | The bearer is for another destination. Use the URL from the same reference. |
| 403 | `access denied` | No live grant, or it ended mid-request. `bx add` the `token:use` (or `cloudflare:`) pair. |
| 403 | `upgrade not permitted` | This secret does not allow WebSocket upgrades. |
| 403 | `destination address is not public` | The destination resolves to a private address. Tell the human. |
| 405 | `method not allowed` | `TRACE` and `CONNECT` are not relayed. |
| 500 | `upstream configuration error`, `streaming unavailable` | Baxter could not complete the request. Tell the human. |
| 502 | `upstream request failed`, `upstream credential unavailable`, `unexpected protocol upgrade from upstream`, `invalid upstream upgrade response`, `upstream connection does not support upgrade`, `upgrade not supported` | The destination or credential minting failed. Retry; tell the human if it repeats. |
| 505 | `upgrade requires HTTP/1.1` | Send WebSocket upgrades over HTTP/1.1. |
