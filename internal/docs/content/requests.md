# Request access

Start with `GET /gw/v1/capabilities`. Use a permission and target from that
gateway's catalog. The `approval_free` rules show which pairs may be granted
without a person. Requests that need human approval are not available yet.

Send one JSON object to `POST /gw/v1/requests`. For example, on a gateway with
an approval-free read policy for this repository:

```json
{"pairs":[{"permission":"github:read","target":"OWNER/REPO"}],"defaults":{"lifetime":"30m","refresh":false}}
```

Use the exact GitHub owner and repository spelling. GitHub results return
that spelling as `repo_full_name`, next to the normalized target and the
verified `repo_id`. A pair can override the batch defaults for `lifetime`, `refresh`, and `source_ip`. A lifetime is
`default`, `never`, or a positive duration such as `30m` or `2d` (up to
365 days). Finite grants refresh on admitted use unless you set `refresh` to
false. Use `source_ip` only with an AWS template that requires it. Raw grants
are not available. The optional `reason` is an explanation for a reviewer.
Use at most 500 UTF-8 bytes and do not put credentials in it.

Submit at most 128 pairs. If any pair is rejected, the gateway grants nothing
from the batch. The error lists rejected pairs by their zero-based index
with usage and a suggestion. The gateway reports each accepted canonical pair
as `held`, `new`, or `extension`. A held grant is not refreshed by requesting
it. An extension grants the requested terms without removing the older grant.

`GET /gw/v1/requests` lists this identity's pending and recent terminal
requests, newest first. Pass `limit` (1–100) and use the returned `next_cursor`
as `cursor` to continue. `GET /gw/v1/requests/{id}?wait=60` waits up to 60
seconds for an existing pending request to change. At most two calls can
wait at once for an identity. Automatic grants do not create request records. Find them in `live_grants` in capabilities.

Send `POST /gw/v1/release` with exactly one selector form:

- `{"pairs":[{"permission":"github:read","target":"OWNER/REPO"}]}` releases
  all grants for that exact pair. On an AWS pair, `source_ip` limits release
  to one IP binding.
- `{"grant_ids":["gr_…"]}` releases the listed live grants only.
- `{"all":true}` releases all active access for this identity.

The response contains `released_grant_ids`, `canceled_request_ids`, and
`remaining` grants. A pair selector leaves broader grants in place and
reports only remaining coverage for the selected pairs. Pair and all release cancel entire matching pending requests.
Releasing by ID does not cancel requests. Release does not revoke the client
certificate.
