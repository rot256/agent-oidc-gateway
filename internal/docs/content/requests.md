# Request access

Start with `gw caps` to inspect this gateway's permission catalog,
`approval_free` rules, and your current `live_grants`:

```sh
gw caps
```

Add one or more `permission[=target]` pairs with `gw add`:

```sh
gw add github:read=OWNER/REPO --lifetime 30m --refresh=false
gw add 'github:contents:write=OWNER/REPO@agent/<your-name>/*' github:pull-requests:write=OWNER/REPO sign:commit
gw add 'github:contents:write=OWNER/REPO@tag:v* update'
gw add aws:assume=readonly
gw add token:raw=deploy-key --max-redemptions 2
```

Each identity has at most one pending request at a time; processes sharing one
enrollment share that pending request. Calling `gw add` creates a pending
request when none is pending, or appends new pairs to the current pending
request and prints the same approval link. An open approval page must refresh
before approving when new pairs are added. Pairs matching an `approval_free`
rule are granted immediately (exit 0); pairs needing human approval return the
approval link and exit 10. Once the pending request is decided (approved,
declined, expired, or cleared), the next `gw add` starts a new request with a
new link.

Wait for the pending request with `gw wait`, cancel it without touching active
grants with `gw clear`, check grants and requests with `gw status`, and release
active grants with `gw rm`:

```sh
gw wait
gw clear
gw status
gw rm github:read=OWNER/REPO
gw rm --grant <grant_id>
gw rm --all
```

`github:read=OWNER/REPO` is a shorthand that expands to all four GitHub read
permissions (`github:contents:read`, `github:pull-requests:read`,
`github:issues:read`, and `github:actions:read`). For `github:contents:write`,
targets specify a branch pattern (`OWNER/REPO@BRANCH`, with an optional trailing
`*`), bare `OWNER/REPO` (covering any branch `OWNER/REPO@*`, never tags), or a
tag pattern (`OWNER/REPO@tag:PATTERN`), optionally followed by
`delete` (branches and tags) and/or `update` (tags only). Branch and tag scope
is controlled by gateway
policy rules (`{agent}` in gateway config matches your allocated name); the
approval page shows the explicit pattern, flags patterns that can reach the
default branch, names the owning agent for another agent's `agent/<other>/...`
branch, and flags `delete`/`update` options.

While the gateway is locked, every `gw` command that contacts it fails with
"the gateway is locked; an operator must unlock it before agents can use it".

Use the exact GitHub owner and repository spelling. `gw add` accepts
`--lifetime` (`default`, `never`, or a positive duration such as `30m` or `2d`
up to 365 days), `--refresh[=bool]` (finite grants refresh on admitted use
unless set to `false`), `--source-ip <ip|auto>` (AWS source IP binding;
defaults to `auto` via `checkip.amazonaws.com` for bound templates, which is
the default unless an operator sets `source_ip_from_agent: false`), and
`--max-redemptions <n>` (for [raw grants](/gw/v1/docs/raw)). For per-pair
options in one batch, pass `--json <file|->`.

Submit at most 128 pairs per request. Each identity can hold up to 512 live
grants and four submissions in progress (you can still request pairs you already
hold at the live grant limit). Additions are atomic: if any pair is rejected,
nothing is changed and the error identifies rejected pairs by zero-based index
with usage and a suggestion. Accepted pairs report `held` (an existing single
grant already satisfies all requested terms without refreshing it), `new`, or
`extension` (adds a grant with the new terms alongside the older grant).

`gw wait` blocks until the pending request is decided—or, if nothing is pending,
reports the outcome of the identity's most recent request—and exits 0 when
approved, 11 when declined, 12 when expired, and 1 when canceled, when no
request exists, or on operational error. `gw clear` cancels the pending request
while leaving active grants untouched. `gw rm` removes grants only and never touches any pending request (use `gw clear`
for that). `gw rm <pair>...` releases matching grants (use `--source-ip` to
narrow an AWS pair release to one IP binding) while leaving broader grants
intact. `gw rm --grant <id>` removes only the named grant IDs. `gw rm --all`
releases all active grants without revoking the workspace client certificate.
For token forwarding targets, pass `NAME@https://HOST` unless the origin selects
a single configured secret.

## HTTP API

`POST /gw/v1/requests` accepts a JSON batch:

```json
{"pairs":[{"permission":"github:read","target":"OWNER/REPO"}],"defaults":{"lifetime":"30m","refresh":false}}
```

GitHub pair results include `repo_full_name` and verified `repo_id` alongside
the normalized target. Automatic grants appear immediately in `live_grants`
from `GET /gw/v1/capabilities` and are not added to any pending request; when
nothing is pending, an automatic or held-only submission still records an
already-approved request so `gw wait` reports the most recent outcome. Pairs
needing human review create a pending request—or append atomically to the
identity's existing pending request, changing its approval terms digest while
keeping the same 8-character lowercase base32 `request_id` (`[a-z2-7]`) and
`approval_url`.

`GET /gw/v1/requests` lists the pending request and recent terminal requests
newest first (pass `limit` 1–100 and `cursor` from `next_cursor`).
`GET /gw/v1/requests/{id}?wait=60` long-polls up to 60 seconds for a pending
request to change (at most two concurrent waits per identity).
`DELETE /gw/v1/requests` cancels the identity's pending request without touching
active grants and returns `{"canceled_request_ids":[...]}`.

`POST /gw/v1/release` accepts exactly one selector form:

- `{"pairs":[{"permission":"github:read","target":"OWNER/REPO"}]}` (with optional `"source_ip"` on AWS pairs)
- `{"grant_ids":["gr_…"]}`
- `{"all":true}`

The response returns `released_grant_ids` and `remaining` coverage for released
pair selectors (checked by `repo_id` for GitHub pairs; inspect
`GET /gw/v1/capabilities` when no `repo_id` was known).
