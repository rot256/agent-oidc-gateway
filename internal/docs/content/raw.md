# Raw secrets

A raw grant allows a secret value to leave the gateway and be placed into a
child process environment via `gw run`. Once delivered, the child process can
read or copy the bytes; releasing, revoking, or expiring the grant stops future
redemptions, not use of existing copies. Rotate the secret at its source to
invalidate copies.

## Request and run with `gw`

Check `gw caps --full` (or `GET /gw/v1/capabilities`) for secrets marked `raw=true`
(`raw: true` in JSON), request `token:raw=<secret>` with an optional redemption
budget, and pass `gwref:raw/<secret>` (or `gwref:raw/<secret>#<grant_id>`) to
`gw run`:

```sh
gw caps --full
gw add token:raw=deploy-key --max-redemptions 2
gw wait
DEPLOY_KEY=gwref:raw/deploy-key gw run ./deploy
```

Omit `--max-redemptions` to request unlimited redemptions, or specify an integer
from 1 to 2147483647. The gateway does not shrink a request to fit a policy cap.
An existing grant counts as `held` only if that single grant still meets all
requested terms, including remaining redemptions. Check `gw caps --full` or `gw status --full`
for `grant_id`, `max_redemptions`, and `remaining_redemptions` (unlimited grants
omit the two budget fields).

`gw run` redeems all raw references in one batch immediately before starting the
child program. Multiple environment variables resolving to the same grant spend
a single redemption for that launch. Once redeemed, the use is spent even if the
child exits nonzero; request any needed AWS or Hetzner grants before launching
programs that combine provider access with raw secrets. By default, an
unavailable raw grant aborts launch before spending any redemptions; set
`GW_ALLOW_MISSING=1` to omit unavailable variables and launch with the rest. See
[Run programs](/gw/v1/docs/run) for details.

## HTTP API

Request a raw grant through `POST /gw/v1/requests` (see
[requests](/gw/v1/docs/requests)):

```json
{"pairs":[{"permission":"token:raw","target":"deploy-key","max_redemptions":2}]}
```

Redeem a batch with the workspace client certificate via `POST /gw/v1/raw/redeem`
(send no `Authorization` header and no environment variable names; a `gwref:`
string itself carries no authority):

```json
{
  "items": [{"secret":"deploy-key","max_value_bytes":65536}],
  "allow_missing": false,
  "available_value_bytes": 65536
}
```

Include one item per consumer variable in order, setting `"grant"` only to pin a
specific grant ID (or `{"stored":"<id>","max_value_bytes":N}` for a secret stored
with [gw tokenize](/gw/v1/docs/tokenize), which needs a `token:redeem` grant on
it and restarts that grant's idle timeout). Unpinned items pick the earliest
expiring matching grant, then least remaining budget, then lowest grant ID.
Batches accept up to 128 items and 16 KiB of JSON; each value is at most 64 KiB
and the encoded response at most 1 MiB. Every delivered item counts against
`available_value_bytes`, while items resolving to the same grant spend one
redemption together.

The response returns `results` with zero-based `index` and `value` fields (or
per-item `error` objects when `allow_missing` is `true`; malformed requests or
size overflows still abort the entire batch). Never log or display redemption
responses, and do not retry a lost response automatically—check remaining budget
first.
