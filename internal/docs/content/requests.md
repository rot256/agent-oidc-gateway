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
enrollment share that pending request. Every `gw add` records a request entry
with its own `request_id` and sequence number:

- **Auto-only or held-only adds** (every pair matches an `approval_free` rule
  or is already held) grant or confirm access immediately, record their own
  `approved` request entry with a new `request_id`, and exit 0—without touching
  any older pending manual request.
- **Manual-only adds** create the single pending request when none is pending,
  or append new manual pairs to the current pending request, advance its
  sequence number so it is the newest add, print the same `request_id` and
  `approval_url`, and exit 10. An open approval page must refresh before
  approving when new pairs are added.
- **Mixed adds** (auto-approved or already-held pairs together with manual
  pairs) grant the auto-approved pairs immediately (usable right away without
  waiting), put only the manual pairs into the single pending request (creating
  or appending to it and advancing its sequence number), return `pending` with
  that pending request's `request_id`, `approval_url`, and outcomes for both
  the immediate grants and the pending manual pairs, and exit 10.

Once the pending request is decided (approved, declined, expired, or cleared),
the next manual `gw add` starts a new request with a new link.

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

`gw wait` checks the identity's newest request by sequence. If the latest `gw add`
is pending (including a mixed add, where `gw wait` waits on the pending manual
pairs while the auto-approved pairs are already live), `gw wait` blocks until
that pending request is decided. If the latest `gw add` is already decided—such
as an auto-only or held-only add (even when an older manual request is still
pending), or a manual request decided before `gw wait` ran—`gw wait` reports
that newest request immediately. It exits 0 when approved, 11 when declined,
12 when expired, and 1 when canceled, when no request exists, or on operational
error. `gw clear` cancels the pending request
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
the normalized target. Every `POST /gw/v1/requests` returns its `request_id`
and records an entry in request history ordered by monotonic sequence.
Automatic grants appear immediately in `live_grants` from
`GET /gw/v1/capabilities` and are never added to any pending request; an
auto-only or held-only submission records its own already-approved entry and
returns `status: "approved"` with its new `request_id` even when an older
manual request is still pending. Pairs needing human review create a pending
request—or append atomically to the identity's existing pending request,
advancing its sequence number and changing its approval terms digest while
keeping the same 8-character lowercase base32 `request_id` (`[a-z2-7]`) and
`approval_url`. A mixed submission returns `status: "pending"` with that
pending request's `request_id` and `approval_url` plus outcomes for both the
immediate grants and the pending manual pairs, and `gw wait` waits on that
pending request.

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
