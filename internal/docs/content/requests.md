# Request access

Start with `gw caps` to inspect this gateway's permission catalog,
`approval_free` rules, and your current `live_grants`:

```sh
gw caps
```

Request one or more `permission[=target]` pairs with `gw request`:

```sh
gw request github:read=OWNER/REPO --lifetime 30m --refresh=false
gw request github:write=OWNER/REPO github:pr=OWNER/REPO --reason "push fix and open PR" --wait
gw request github:write=OWNER/REPO@BRANCH --reason "push fast-forward update to branch" --wait
gw request aws:assume=readonly --wait
gw request token:raw=deploy-key --max-redemptions 2 --wait
```

A repo-wide `github:write=OWNER/REPO` grant covers only branches inside your
`branch_prefix` (`agent/<name>/`). Pushing to a non-agent branch requires an
exact `github:write=OWNER/REPO@BRANCH` grant; branches under `agent/` outside
your `branch_prefix` cannot be requested or pushed.

Check live grants and pending or recent requests with `gw status`, and release
grants or cancel pending requests with `gw release`:

```sh
gw status
gw status <request_id> --wait
gw release github:read=OWNER/REPO
gw release --grant <grant_id>
gw release --all
```

While the gateway is locked, every `gw` command that contacts it fails with
"the gateway is locked; an operator must unlock it before agents can use it".

Use the exact GitHub owner and repository spelling. A request can set
`--lifetime` (`default`, `never`, or a positive duration such as `30m` or `2d`
up to 365 days), `--refresh[=bool]` (finite grants refresh on admitted use
unless set to `false`), `--source-ip <ip|auto>` (AWS source IP binding;
defaults to `auto` via `checkip.amazonaws.com` for bound templates, which is
the default unless an operator sets `source_ip_from_agent: false`),
`--max-redemptions <n>` (for [raw grants](/gw/v1/docs/raw)),
and `--reason <text>` (at most 500 UTF-8 bytes for human review; never include
credentials). For per-pair options in one batch, pass `--json <file|->`.

Submit at most 128 pairs per batch. Each identity can hold up to 512 live
grants, 64 pending requests, and four submissions in progress (you can still
request pairs you already hold at the live grant limit). Batches are atomic: if
any pair is rejected, nothing is created and the error identifies rejected
pairs by zero-based index with usage and a suggestion. Accepted pairs report
`held` (an existing single grant already satisfies all requested terms without
refreshing it), `new`, or `extension` (adds a grant with the new terms alongside
the older grant).

Releasing by pair cancels any whole pending request containing that pair (use
`--source-ip` to narrow an AWS pair release to one IP binding) while leaving
broader grants intact. Releasing by `--grant` removes only the named grant IDs
without canceling pending requests. `gw release --all` releases all active
grants and cancels all pending requests without revoking the workspace client
certificate. For token forwarding targets, pass `NAME@https://HOST` unless the
origin selects a single configured secret.

## HTTP API

`GET /gw/v1/state` returns `{"state":"locked"}` or `{"state":"unlocked"}`
without a client certificate or bearer token.

`POST /gw/v1/requests` accepts a JSON batch:

```json
{"pairs":[{"permission":"github:read","target":"OWNER/REPO"}],"defaults":{"lifetime":"30m","refresh":false},"reason":"optional"}
```

GitHub pair results include `repo_full_name` and verified `repo_id` alongside
the normalized target. Automatic grants appear immediately in `live_grants`
from `GET /gw/v1/capabilities` without creating a request record; batches
needing human review return `status: "pending"`, `request_id`, and
`approval_url`.

`GET /gw/v1/requests` lists pending and recent terminal requests newest first
(pass `limit` 1–100 and `cursor` from `next_cursor`).
`GET /gw/v1/requests/{id}?wait=60` long-polls up to 60 seconds for a pending
request to change (at most two concurrent waits per identity). Terminal records
report a machine-readable `terminal_reason` separate from `reason`.

`POST /gw/v1/release` accepts exactly one selector form:

- `{"pairs":[{"permission":"github:read","target":"OWNER/REPO"}]}` (with optional `"source_ip"` on AWS pairs)
- `{"grant_ids":["gr_…"]}`
- `{"all":true}`

The response returns `released_grant_ids`, `canceled_request_ids`, and
`remaining` coverage for released pair selectors (checked by `repo_id` for
GitHub pairs; inspect `GET /gw/v1/capabilities` when no `repo_id` was known).
