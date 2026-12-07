# Raw secrets

A raw grant allows the secret value to leave the gateway and be handed to the
agent’s process. The process can copy it or use it elsewhere. Releasing,
revoking or expiring a grant stops future redemptions, not use of existing
copies. Rotate the secret at its source to invalidate copies.

## Configure and request access

Enable `raw: true` for the named secret and give it an exact `token:raw SECRET`
rule. Wildcards and destination rules do not grant raw access. Omit
`destinations` and all forwarding settings for a raw-only secret. A secret
can support both access methods when configured for forwarding as well.

```yaml
credential_groups:
  deploy-raw: ["token:raw deploy-key"]
access:
  deploy-raw:
    approvers: ["user:ops"]
    max_redemptions: 2
```

Use `approvers: none` for automatic approval. An automatic path must have a
finite `max_redemptions` cap. A human approval path can be uncapped.

Request the exact pair through [requests](/gw/v1/docs/requests):

```json
{"pairs":[{"permission":"token:raw","target":"deploy-key","max_redemptions":2}]}
```

Omit `max_redemptions` to request unlimited redemptions. Otherwise specify
an integer from 1 to 2147483647. The gateway does not reduce your request to
fit a cap. An existing grant is held only if that one grant still meets
your terms, including remaining redemptions. Check `live_grants` for the
grant ID, approved limit and remaining redemptions. Unlimited grants omit
the two budget fields.

## Redeem a batch

Use the workspace client certificate with `POST /gw/v1/raw/redeem`. The two
parts of a reference such as `gwref:raw/deploy-key#gr_…` are the secret name
and the optional grant ID. The reference does not authorize the request.
Do not send an Authorization bearer or environment variable names.

```json
{
  "items": [{"secret":"deploy-key","max_value_bytes":65536}],
  "allow_missing":false,
  "available_value_bytes":65536
}
```

Put one item per consumer variable in order, and include `grant` only to
require a specific grant. An unpinned item picks the earliest expiring
matching grant, then the least remaining budget, then the lowest grant ID.
A batch accepts at most 128 items and 16 KiB of JSON. Both byte limits are
integers. The per-item limit must be positive and the combined limit can
be zero. Each value is limited to 64 KiB, and the encoded response to
1 MiB. Every delivered item counts against the byte limits. Entries that
resolve to the same grant spend just one redemption for the batch.

The response has a `results` array with zero-based `index` and `value` fields.
By default, one missing grant prevents every redemption in the batch.
With `allow_missing: true`, missing items return an `error` object instead
of a value. Invalid requests, invalid values and size overflows still
prevent all redemptions.

Never log or display the redemption response. A lost response can still
spend a redemption. Do not retry it automatically.
