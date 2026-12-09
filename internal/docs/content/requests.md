# Request access

Start with `gw caps` to inspect this gateway's permission catalog,
`approval_free` rules, and your current `live_grants`:

```sh
gw caps
```

Request one or more `permission[=target]` pairs with `gw request`:

```sh
gw request github:read=OWNER/REPO --lifetime 30m --refresh=false
gw request 'github:contents:write=OWNER/REPO@agent/<your-name>/*' github:pull-requests:write=OWNER/REPO --reason "push fix and open PR" --wait
gw request 'github:contents:write=OWNER/REPO@tag:v* update' --reason "move release tag" --wait
gw request aws:assume=readonly --wait
gw request token:raw=deploy-key --max-redemptions 2 --wait
```

`github:read=OWNER/REPO` is a shorthand that expands to all four GitHub read
permissions (`github:contents:read`, `github:pull-requests:read`,
`github:issues:read`, and `github:actions:read`). For `github:contents:write`,
targets specify a branch pattern (`OWNER/REPO@BRANCH`, with an optional trailing
`*`) or a tag pattern (`OWNER/REPO@tag:PATTERN`), optionally followed by
`delete` (branches and tags) and/or `update` (tags only). A bare
`github:contents:write=OWNER/REPO` request expands to
`OWNER/REPO@agent/<your-name>/*`. Branch and tag scope is controlled by gateway
policy rules (`{agent}` in gateway config matches your allocated name); the
approval page shows the explicit pattern, flags patterns that can reach the
default branch, names the owning agent for another agent's `agent/<other>/...`
branch, and flags `delete`/`update` options.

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

`POST /gw/v1/requests` accepts a JSON batch:

```json
{"pairs":[{"permission":"github:read","target":"OWNER/REPO"}],"defaults":{"lifetime":"30m","refresh":false},"reason":"optional"}
```

GitHub pair results include `repo_full_name` and verified `repo_id` alongside
the normalized target. Automatic grants appear immediately in `live_grants`
from `GET /gw/v1/capabilities` without creating a request record; batches
needing human review return `status: "pending"`, an 8-character lowercase
base32 `request_id` (`[a-z2-7]`), and `approval_url`.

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
