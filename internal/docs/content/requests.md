# Request access

Start with `bx caps` to inspect the named capabilities configured for your
client, your live grants, and your `standing` rules. Run `bx caps --full` to
see the full permission catalog, configured resources, `instant` rules, and the
individual pairs each capability and grant expands to. Prefer a configured
capability from `bx caps` when one fits the task.

Standing access needs no request: a pair covered by a `standing` rule is
checked against Bxtion's policy each time you use it, and the audit log
records the rule that allowed it. It is not a grant, so it never appears in
`live_grants` and `bx rm` does not remove it. It ends at once when the operator
changes the rule, revokes your identity, or your identity expires. Pairs that
need terms only a request can supply (a raw secret budget the operator set, a
label the rule leaves open, a lifetime) are not standing access: a pair
matching an `instant` rule is granted at once by `bx add`.

```sh
bx caps
bx caps --full
```

Add one or more `capability[=target]` names (from `bx caps`) or
`permission[=target]` pairs with `bx add`:

```sh
bx add github-read=OWNER/REPO
bx add github:pull-requests:write=OWNER/REPO sign:commit
bx add 'github:contents:write=OWNER/REPO@tag:v* update'
bx add aws:assume=readonly
bx add token:raw=deploy-key --max-redemptions 2
```

Every `bx add` creates its own immutable history record with its own
`request_id` and a sequence number assigned once (never changed). That record
stores exactly that add's pairs and, for each, its add-time classification
(`disposition`: `standing`, `granted_now`, `held`, or `sent_for_approval`)
alongside its add-time outcome (`standing`, `new`, `extension`, or `held`). Each identity has at most one pending request at a
time—the approval unit holding the set of manual pairs awaiting a human;
processes sharing one enrollment share that pending request.

- **Standing pairs** (covered by a `standing` rule, added without `--lifetime`
  or `--refresh`) are reported as `standing` and create no grant: there is
  nothing to request. Adding them is never needed.
- **Instant-only or held-only adds** (every pair is standing, matches an
  `instant` rule, is a standing pair added with `--lifetime` or `--refresh`,
  or is already held) grant or confirm access immediately, create an approved
  history record with its own `request_id`, and exit 0—without touching any
  pending manual request.
- **Manual-only adds** create the single pending request when none is pending,
  or append new manual pairs to the current pending request. Every manual add
  creates its own history record with its own `request_id` linked to that
  pending request, prints its own `request_id`, the pending unit's `pending_id`,
  `approval_url` and `expires_at` (the same ID, link and expiry while that
  request remains pending), and this add's pairs, and exits 10. The status of those manual pairs is read
  from the linked pending request (`pending`, `approved`, `declined`, `expired`,
  or `canceled`). An open approval page must refresh before approving when new
  pairs are added.
- **Mixed adds** (instant or already-held pairs together with manual
  pairs) grant the instant pairs immediately (usable right away without
  waiting), put only the manual pairs into the single pending request, create a
  history record with its own `request_id` linked to that pending request
  showing both the immediate outcomes and the linked pending pairs, print the
  pending unit's `pending_id`, `approval_url` and `expires_at`, and exit 10.

A pending request expires undecided at `expires_at`: the operator's approval
window (`requests.expiry`, 24h unless configured) after the request was
created. Adding pairs to it does not move that time. Once the pending request
is decided (approved, declined, expired, or cleared), the next manual `bx add`
starts a new pending request with a new link.

## Asking the human to approve

Send one message per pending request as soon as `bx add` prints an
`approval_url` (exit 10).

```text
Please approve <approval_url>
```

Replace `approval_url` with the full URL exactly as `bx` printed it. Keep the
angle brackets so the human sees the full address as a Markdown autolink.
Then run `bx wait` in the same turn. Do not retry the operation or work around
the request while it is pending. If the human declines, report it and stop.
Ask for the same access again only when there is new information.

Wait for the pending request with `bx wait`, cancel it without touching active
grants with `bx clear`, check grants and requests with `bx status`, and release
active grants with `bx rm`:

```sh
bx wait
bx clear
bx status
bx status --full
bx rm github-read=OWNER/REPO
bx rm --grant <grant_id>
bx rm --all
```

Named capabilities expand on Bxtion into ordinary pairs (`{repo}` is
filled from the target and `{agent}` from your allocated name), and every
expanded pair is checked against normal policy rules. If any pair is refused,
the whole request is refused with details naming the capability and each
refused pair. `bx rm <capability>[=<target>]` releases every pair the
capability expands to. For `github:contents:write`,
targets specify a branch pattern (`OWNER/REPO@BRANCH`, with an optional trailing
`*`), bare `OWNER/REPO` (covering any branch `OWNER/REPO@*`, never tags), or a
tag pattern (`OWNER/REPO@tag:PATTERN`), optionally followed by
`delete` (branches and tags) and/or `update` (tags only). Branch and tag scope
is controlled by Bxtion
policy rules (`{agent}` in Bxtion config matches your allocated name); the
approval page shows the explicit pattern, flags patterns that can reach the
default branch, names the owning agent for another agent's `agent/<other>/...`
branch, and flags `delete`/`update` options.

While Bxtion is locked, every `bx` command that contacts it fails with
"the Bxtion server is locked; an operator must unlock it before agents can use it".

Use the exact GitHub owner and repository spelling. `bx add` accepts
`--source-ip <ip|auto>` (AWS source IP binding; defaults to `auto` via
`checkip.amazonaws.com` for bound templates, which is the default unless an
operator sets `source-ip-from-agent: false`), `--max-redemptions <n>` (for
[raw grants](/gw/v1/docs/raw)), and the lifetime options below. For per-pair
options in one batch, pass `--json <file|->`.

## Grant lifetimes

You normally pass no lifetime: the operator configures how long grants last.
A grant has an idle timeout (it ends after that long without use; each use
restarts it), a maximum lifetime (it ends that long after approval at the
latest, however it is used), or both; with only a maximum it is fixed to it.
`bx caps --full` shows Bxtion-wide `lifetimes: idle=... max=...` (`fixed max=...`
without an idle timeout) and, under `rule_lifetimes`, the rules that set
their own. A rule's values replace Bxtion-wide ones for the pairs it
covers; when several rules cover a pair, the smallest maximum applies with
that rule's idle timeout, and an idle timeout reaching the maximum makes the
grant fixed (`refresh=false`). Pair lines show the terms: `lifetime=default`, `duration=` (the idle
timeout, or the fixed lifetime), `refresh=`, `max_lifetime=` and, on a live
grant, `deadline=` when it differs from `expires_at`. When the deadline
passes, `bx add` the pair again.

For unusual cases `bx add` takes `--lifetime` (`default`, `never`, or a
positive duration such as `30m` or `2d`, within the pair's maximum lifetime
and at most 365 days) and `--refresh[=bool]` (by default a grant restarts its
lifetime on each admitted use when an idle timeout applies). A lifetime may
be longer than the idle timeout; one at the maximum is fixed. A standing pair added with either becomes a grant. A
lifetime longer than the pair's maximum lifetime, or `never` when a maximum
applies, is refused with `lifetime_exceeds_maximum`; the error names the
maximum and gives the `bx add` without `--lifetime`. Bxtion never
shortens a requested lifetime to fit.

Submit at most 128 pairs per request. Each identity can hold up to 512 live
grants and four submissions in progress (you can still request pairs you already
hold at the live grant limit). Additions are atomic: if any pair is rejected,
nothing is changed and the error identifies rejected pairs by zero-based index
with usage and a suggestion. A pair Bxtion policy refuses (`permission_denied`)
may carry an `alternative` pair that policy allows for the same purpose, such
as `github:contents:write OWNER/REPO@agent/<name>/*` instead of another branch.
A `grant_missing` error from any route names the exact missing pairs in `need`
(`permission`, `target`, `source_ip` for AWS, `max_redemptions` for a raw
secret whose access rule sets a redemption cap); `bx` prints the `bx add` command for them. A pair policy would refuse
carries `refused` (and an allowed `alternative` when one exists): `bx` prints
no `bx add` command for it, says to ask the human, and prints the
alternative's command. Accepted pairs report `held` (an existing single
grant already satisfies all requested terms without refreshing it), `new`, or
`extension` (adds a grant with the new terms alongside the older grant).

`bx wait` asks for the identity's newest add record (tracked separately from
the bounded add-history FIFO, so later history eviction never loses it). If
that add sent pairs for approval and its linked pending unit is still pending
(including a mixed add, whose instant pairs are already live), `bx wait`
blocks on the pending unit until it is decided.
Otherwise—if the newest add was auto-only or held-only (even when an older
manual request is still pending), or its linked pending unit was already
decided—`bx wait` reports that newest record immediately. It exits 0 when
approved, 11 when declined, 12 when expired, 13 when the selected request is
no longer available, and 1 when canceled, when no request exists, or on error. `bx clear` cancels the pending request
while leaving active grants untouched. `bx rm` removes grants only and never touches any pending request (use `bx clear`
for that). `bx rm <pair>...` releases matching grants (use `--source-ip` to
narrow an AWS pair release to one IP binding) while leaving broader grants
intact. `bx rm --grant <id>` removes only the named grant IDs. `bx rm --all`
releases all active grants without revoking the workspace client certificate.
For token forwarding targets, pass `NAME@https://HOST` unless the origin selects
a single configured secret.

## Intents and automatic decisions

When Bxtion is configured with `deciders:` and access rules whose `approvers:`
include `auto`, you can submit an intent describing your task either alongside
concrete pairs with `bx add --intent` / `--intent-file` or as an intent-only
shorthand with `bx intent`:

```sh
# intent alongside concrete pairs in one request (approved or declined together):
bx add --intent "Fix unit tests in OWNER/REPO" github:issues:read=OWNER/REPO
# or read the intent from a file or stdin ("-"):
bx add --intent-file plan.md github:issues:read=OWNER/REPO
# intent-only shorthand:
bx intent --lifetime 2h "Fix unit tests in OWNER/REPO"
# fixed lifetime (disable idle extension on use):
bx intent --lifetime 2h --refresh=false "Fix unit tests in OWNER/REPO"
# or read a UTF-8 plan document (at most 16 KiB) from stdin:
bx intent < plan.md
bx wait
bx intent list
bx intent rm <intent_id>
```

Each agent has at most one pending request at a time, which may hold an intent
(at most one) together with any concrete pairs, and at most one active approved
intent at a time. Submitting a new intent while one is already active creates a
replacement request: the approval page shows the current approved text next to
the proposed text with line-level differences highlighted. Approving activates
the new intent with a fresh lifetime and empty decision cache and ends the old
intent (`intent_replaced`), while grants already issued under the old intent
keep running until their own expiry (bounded by the old intent's hard maximum);
declining leaves the current intent unchanged. When a `bx add` includes a new
pending intent alongside pairs, auto-decidable pairs in that same request are
not auto-decided (the intent is not approved yet) and go to the human together
with the intent. The approval page shows the intent at the top above any
requested permissions, and approving or declining applies to the whole request.
When no `auto` access rules apply to your client (`has_auto_rules` is false in
capabilities), `bx intent` (and `bx add --intent`) still submits but prints a
notice that the intent will not grant anything automatically and that `bx add`
is needed for each permission. For an intent-first workflow (submitting an
intent at the start of a task, running `bx wait`, and then using tools directly),
install the alternative skill with `bx skill install --intent-first <dir>`.

Intents use the same lifetime model as grants: a fixed lifetime, or an idle
lifetime that extends each time the intent is used (an automatic decision,
cache hit, or grant issued under it) up to its hard maximum (`never` is not
allowed). Effective bounds are the tightest `lifetimes:` among the `auto` rules
available to the client, falling back to Bxtion-wide `lifetimes:`. Once an
intent is approved, requests (`bx add` or implicit wrapper calls) whose
policy rule includes `auto` are evaluated automatically within the snapshotted
rule ceiling against the approved intent, minimal structured request (permission,
target, requesting `agent_id`, Hetzner/Cloudflare resource qualifiers, and any
credential description; Bxtion enforces lifetimes, refresh, redemption budgets,
and AWS source-IP bindings itself). Auto-issued grants never outlive the intent's
current expiry or hard maximum (no `never`, no refresh past intent expiry). Approved decisions are cached per
intent by `(permission, target, description, qualifiers)` (for the intent's
lifetime by default, or the decider's configured `approval-cache` duration), and
grants issued from cache still receive Bxtion's clamped terms; denied decisions
are cached per intent (for the intent's lifetime by default, or the decider's
configured `denial-cache` duration). On `bx add`, denied, low-confidence, rate-limited, or failed decisions
escalate to normal human approval only when the rule lists human approvers and
`auto-fallback` is `escalate`; rules with `approvers: auto` alone or
`auto-fallback: refuse` refuse immediately. On `bx add`, Bxtion's 25s request
budget caps the effective decider timeout and batch call budget; timed-out or
budget-exhausted pairs still audit and apply `auto-fallback`. Implicit wrapper
calls (`bx gh`, `bx git`, etc.) that are not auto-approved fail closed with a
missing-access error without creating a pending request; run `bx add` to request
human approval. Commit and tag signing (`sign:commit`, `sign:tag`) and stored secrets (`token:redeem`, `token:delete`) are decided
like any other permission under an approved intent (both on `bx add` and
implicitly on `git commit -S`, `git tag -s`, `bx run`, or `bx tokenize --delete`). `bx add` still works
normally without an intent.

## HTTP API

`POST /gw/v1/requests` accepts a JSON batch:

```json
{"pairs":[{"permission":"github:contents:read","target":"OWNER/REPO"}]}
```

Each pair and the optional batch-wide `defaults` object may set `lifetime`,
`refresh`, `source_ip` and `max_redemptions`; a pair's own value wins. Pair
results report `lifetime`, `access_duration`, `max_lifetime` and `refresh`,
and live grants also `expires_at` and `deadline`.

GitHub pair results include `repo_full_name` and verified `repo_id` alongside
the normalized target. Every `POST /gw/v1/requests` creates its own immutable
history record with its own 8-character lowercase base32 `request_id`
(`[a-z2-7]`) and a monotonic sequence number assigned once (never changed),
storing exactly that submission's pairs and add-time outcomes. Automatic grants
appear immediately in `live_grants` from `GET /gw/v1/capabilities` and are never
added to any pending request; an auto-only or held-only submission records its
own approved history entry and returns `status: "approved"` with its own
`request_id` even when an older manual request is still pending. Pairs needing
human review create the identity's single pending request—or append atomically
to it, changing its approval terms digest while keeping the same `approval_url`.
The submission's history record links to that pending request so the status of
its manual pairs is read from the pending request, and `POST /gw/v1/requests`
returns `status: "pending"` with the record's own `request_id`, the pending
unit's `pending_id`, `approval_url` and `expires_at` (when the pending request
expires undecided), and outcomes for this submission's pairs (both immediate
grants and linked pending pairs).

Add history is retained in a strict FIFO capped at 128 records per identity and
16,384 globally, while each identity's newest add record and pending approval
unit are tracked separately so FIFO eviction never loses them; revoking an
identity or expiring its enrollment removes its history, newest add, and
pending unit.

`GET /gw/v1/requests` lists recent add history records newest first ordered by
immutable sequence, so cursor pagination (`limit` 1–100 and `cursor` from
`next_cursor`) remains stable across appends.
`GET /gw/v1/requests/{id}?wait=60` returns one history record (or pending unit
by `pending_id`) and long-polls up to 60 seconds when pending.
`GET /gw/v1/requests/pending/{id}?generation=GENERATION&wait=60` long-polls a
pending approval unit using the selected record’s `pending_id` and
`pending_generation`. Bxtion returns HTTP 410 (`pending_request_gone`)
when that unit is unavailable. At most two waits per identity can run at once.
`DELETE /gw/v1/requests` cancels the identity's pending request without touching
active grants and returns `{"canceled_request_ids":[...]}`.

`POST /gw/v1/release` accepts exactly one selector form:

- `{"pairs":[{"permission":"github:contents:read","target":"OWNER/REPO"}]}` (or a configured capability name; with optional `"source_ip"` on AWS pairs)
- `{"grant_ids":["gr_…"]}`
- `{"all":true}`

The response returns `released_grant_ids` and `remaining` coverage for released
pair selectors (checked by `repo_id` for GitHub pairs; inspect
`GET /gw/v1/capabilities` when no `repo_id` was known).
