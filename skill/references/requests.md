# Requests and refusals

## Examples

Ask for everything up front and follow
[Asking the human to approve](../SKILL.md#asking-the-human-to-approve)
when `bx add` prints a link.

```sh
bx add 'github:contents:write=OWNER/REPO@feat/*' sign:commit   # needs approval
# status: pending, approval_url: https://..., expires_at: ...  (exit 10)
# Send "Please approve <approval_url>" with the exact URL inside angle brackets.
bx wait                                   # exit 0 approved, 11 declined, 12 expired
```

Send the approval message once and run `bx wait` in the same turn. Do not
retry the operation or work around a pending request. If `bx wait` exits
`11` (`declined`), report the decline and stop. Ask for the same access again
only when there is new information.

Raw-secret budgets, AWS source IP:

```sh
bx add token:raw=<secret> --max-redemptions 1   # refused (invalid_pairs)
bx add aws:assume=<template> --source-ip <ip>   # standing
```

Inspect, cancel, release:

```sh
bx caps                       # capabilities for your client, live grants, standing access
bx caps --full                # full permission catalog, resources, expanded pairs
bx status                     # live grants (grouped by capability) and recent requests
bx status --full              # live grants with individual pairs and recent requests
bx status <request_id>        # one request; exit 0/10/11/12/1 like bx wait
bx clear                      # cancel the pending request; grants stay
bx rm github:contents:read=OWNER/REPO
bx rm --grant <grant_id>
bx rm --all                   # release every grant
```

## Approval flow

- Each identity has at most one pending access request, which may contain an
  intent (at most one) and/or concrete pairs. `bx add` (with pairs and/or
  `--intent` / `--intent-file`) or `bx intent` creates it or updates it and
  prints `status: pending`, `request_id`, `pending_id`, `approval_url`,
  `expires_at`, `intent_id` (if an intent is included), and one line per pair;
  exit 10. The request expires undecided at `expires_at`, the operator's approval
  window (24h unless configured) after it was created; appending pairs or
  attaching an intent does not move it. Everything in the pending request is
  approved or declined together, and `bx wait` follows that single pending
  request.
- Pairs that are standing access (`standing` in `bx caps`) need no grant:
  `bx add` prints them as `standing <permission> <target>` and creates
  nothing. They stay usable after `bx rm`; Bxtion checks them on each use.
- Pairs matching an `instant` rule, standing pairs given `--lifetime` or
  `--refresh`, and pairs already held are granted at once, even in the same
  `bx add` as pending pairs; exit 0 when nothing is left pending.
- Grants last as the operator configured; you pick nothing. A grant ends
  after its idle timeout without use (each use restarts it) and at its
  maximum lifetime after approval however it is used. `bx caps --full` shows
  `lifetimes: idle=<d> max=<m>` (`fixed max=<m>` without an idle timeout) and,
  under `rule_lifetimes:`, rules with their own (when several cover a pair,
  the smallest maximum applies with that rule's idle timeout; an idle
  timeout reaching the maximum makes the grant fixed, `refresh=false`). Pair lines
  show `max_lifetime=` and, on a live grant, `deadline=`; when it passes,
  `bx add` the pair again. `--lifetime` and `--refresh` (Commands below) are
  for unusual cases only. Pair lines
  show the outcome (`new`, `extension`, `held`) and `disposition=`
  `granted_now`, `held` or `sent_for_approval`.
- Approval, decline, expiry or `bx clear` ends the pending request. The next
  `bx add` that needs a human starts a new request with a new link.
- `bx wait` waits on the newest `bx add`: if it sent pairs for approval and
  they are still pending it blocks until decided, otherwise it reports at once.
- A rejected `bx add` changes nothing. The error lists `pair[<index>] (<code>)`
  with a suggestion and the expected usage. A pair policy refuses may add
  `alternative: run: bx add ...`: an allowed pair for the same purpose (your
  own `agent/<name>/*` branches instead of another branch), or
  `alternative: <pair> (standing access: no bx add needed)` when standing
  access covers it: just use it.
- Limits: 128 pairs per `bx add`, 512 live grants per identity, standing
  access to 512 targets at a time (a new target replaces the least recently
  used one not in use; a target is in use while an operation runs under it or
  a bearer from `bx run` or `bx hcloud` uses it; `limit_reached` only when all 512 are in
  use).
- **Intents (optional):** when the operator configures automatic decision rules
  (`approvers` containing `auto`), include a task intent in `bx add` via
  `--intent "<text>"` or `--intent-file <file|->` (alone or alongside concrete
  pairs), or use `bx intent "<text>"` (shorthand for an intent-only request, or
  a UTF-8 document on stdin up to 16 KiB, plain text without hidden/control
  characters). When a `bx add` submits a new pending intent alongside pairs,
  auto-decidable pairs in that same request are not auto-decided (the intent is
  not approved yet) and go to the human together with the intent. The approval
  page shows the intent at the top above any requested permissions and approves
  or declines them together; wait with `bx wait`. Once approved, pairs matching
  an `auto` rule can be granted automatically when the decider finds they fit
  the intent (clamped to the intent's expiry). On `bx add`, unapproved
  decisions escalate to human approval only when the rule has human approvers
  and `auto-fallback: escalate`; rules with `approvers: auto` alone or
  `auto-fallback: refuse` refuse immediately, and implicit wrapper calls
  (`bx gh`, `bx git`, etc.) fail closed with a missing-access error without
  creating a pending request (run `bx add` to ask the human). Commit and tag
  signing (`sign:commit`, `sign:tag`) are decided like any other permission
  under an approved intent (both on `bx add` and implicitly on `git commit -S`
  or `git tag -s`). Each agent has at most one active intent at a time: if your
  task changes or expands, submit a new `bx intent` (or `bx add --intent`) with
  the whole updated task; approving it replaces the current intent (ending the
  old one with a fresh lifetime and cleared decision cache while keeping already
  issued grants alive until their own expiry), and declining leaves the current
  intent unchanged. `bx add` still works normally without an intent.

## Terminal reasons

A request that ended without approval shows why in `bx status`
(`terminal_reason=<reason>` in the list, `terminal_reason: <reason>` for one
request).

| Reason | Status | What happened and what to do |
| --- | --- | --- |
| `request_declined` | declined | Report the decline and stop. Ask for the same access again only when there is new information. |
| `request_expired` | expired | Nobody decided in time. If you still need access, use `bx add` and send the approval message for the new request. |
| `cleared_by_identity` | canceled | You ran `bx clear`. |
| `config_changed` | expired | a Bxtion config reload left no approver for the pairs or changed what they refer to. Check `bx caps`, then `bx add` again. |
| `internal_error` | expired | Bxtion failed while approving. `bx add` again; tell the human if it repeats. |
| `identity_authority_ended` | expired | Your session had ended when the human approved. `bx add` again. |
| `identity_authority_expired` | expired | Your certificate or enrollment ran out. Run any `bx` command; if it reports an enrollment error, run `bx init` (you get a new name and no grants). |
| `identity_retired` | expired | A config reload ended your enrollment (client removed or disabled, or enrolled before its cutoff). Ask the human. |
| `released_by_identity` | expired | Your identity released all its access. `bx add` again. |
| `revoked_by_owner` | expired | A human revoked your access. Ask them before adding pairs again. |
| `enrollment_locked` | expired | Bxtion was locked. Retry once the operator unlocks it. |
| `gateway_shutdown` | expired | Bxtion shut down. `bx add` again once it is back. |
| `no_active_authority` | | Ends a session that holds no grant and no pending request; never shown on a request. |

## Commands

| Command | Flags | Notes |
| --- | --- | --- |
| `bx init [--replace]` | `--replace` | Optional: any command that needs Bxtion enrolls on its own. Needs `BX_ORIGIN`, `BX_SERVER_CERT`, `BX_CLIENT_TOKEN` or `BX_CLIENT_TOKEN_FILE`. Bxtion chooses the name. Prints `status: enrolled`, `unchanged` (Bxtion accepts the existing identity; nothing changes) or `replaced` (Bxtion rejected it). `--replace` also replaces an enrollment for another origin, or a rejected one in a parent directory: only when the human says so. |
| `bx migrate-workspace` | | Atomically renames a legacy `.gw` workspace to `.bx` under the workspace lock when no `.bx` exists. |
| `bx add [--intent <text>\|--intent-file <file\|->] [<permission>[=<target>]...]` | `--intent <text>` (include a task intent in the request), `--intent-file <file\|->` (read intent text from file or stdin), `--intent-lifetime <default\|duration>` (rarely needed; intent lifetime), `--intent-refresh[=<bool>]` (rarely needed; restart intent lifetime on use), `--lifetime <default\|never\|duration>` (rarely needed; e.g. `30m`, `2h`, within the pair's maximum lifetime, shown by bx caps --full, at most 365d), `--refresh[=<bool>]` (rarely needed; defaults on only where an idle timeout applies), `--source-ip <ip\|auto>` (AWS), `--max-redemptions <n>` (`token:raw`, 1 to 2147483647), `--json <file\|->` (exact JSON batch instead of pairs, intent flags, and term flags) | Each positional argument splits at the first `=`. Also accepts `<capability>[=<target>]` from `bx caps`, which expands to ordinary pairs checked together. Quote targets containing `*`, `[`, spaces. |
| `bx intent <text> \| list \| rm <id>` | `--lifetime <default\|duration>` (rarely needed; within the effective maximum lifetime, at most `365d`; `never` is not allowed), `--refresh[=<bool>]` (rarely needed; defaults on when an idle timeout applies) | Shorthand for an intent-only access request (argument or UTF-8 stdin, at most 16 KiB) for automatic-decision rules, list active/pending intents, or revoke/cancel one. Prints a notice when no automatic rules apply to this client (use `bx add` instead). Idle intents extend on use up to their hard maximum. `bx add` still works without an intent. |
| `bx wait` | | Waits for the newest request to be decided. |
| `bx clear` | | Cancels the pending request; prints `canceled: <id>` or `no pending request`. |
| `bx rm <permission>[=<target>]...` | `--grant <grant_id>` (repeatable), `--all`, `--source-ip <ip>` (with pairs, AWS only) | Exactly one selector form. Also accepts `<capability>[=<target>]` to release every pair it expands to. Never touches the pending request. |
| `bx status [<request_id>]` | `--full` | Without an ID: live grants (grouped by capability; `--full` lists individual pairs) and recent requests. |
| `bx caps` | `--full`, `--json` | Without `--full`: user-defined capabilities for your client, grouped live grants and standing access. With `--full`: also `branch_prefix`, `commit_identity`, grant lifetimes (`lifetimes`, `rule_lifetimes`), full permission catalog, configured boxes, secrets, AWS templates, Hetzner projects (with `standing` pairs), Cloudflare scopes, `instant` rules, and every expanded pair. |
| `bx docs [<topic>]` | | Long-form docs: `overview`, `enrollment`, `requests`, `github`, `git`, `ssh`, `aws`, `hcloud`, `cloudflare`, `bearers`, `raw`, `tokenize`, `run`, `logs`. |
| `bx tokenize` | `--description <text>`, `--list`, `--delete`, `--all` | See [secrets](secrets.md). |
| `bx run PROG [ARGS...]` | | See [secrets](secrets.md). |
| `bx git`, `bx gh` | native | See [GitHub and git](github.md). |
| `bx ssh` | `-4`, `-6`, `-T`, `-p`, `-o SendEnv=GIT_PROTOCOL` | See [SSH](ssh.md). |
| `bx aws` | native | See [AWS](aws.md). |
| `bx cf` | native | See [Cloudflare](cloudflare.md). |
| `bx hcloud` | native | See [Hetzner](hetzner.md). |
| `bx --version`, `bx --help`, `bx help <command>` | | |

`bx help <command>` prints any command's usage. bx's own commands also take `-h`/`--help`, except `bx run`, where `--help` would be taken as the program name: use `bx help run`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, or request approved |
| 1 | Error, policy refusal, rejected `bx add`, canceled or no request |
| 2 | Invalid command or flags; `bx gh` canceled (interrupted, or stdin closed while it reads a body) |
| 3 | `bx gh` aimed at a host other than github.com |
| 4 | Missing provider grant (`bx run`, `bx aws`, `bx hcloud`); authentication needed (`bx gh`) |
| 8 | `bx gh pr checks`: checks still pending |
| 10 | Request pending human approval |
| 11 | Request declined |
| 12 | Request expired |
| 13 | `bx wait`: the pending request it was waiting on is gone; run `bx wait` again |
| 255 | `bx ssh`: invocation not allowed through Bxtion (nothing was sent) |

Wrapped tools (`bx git`, `bx gh`, `bx run ...`) otherwise exit with the tool's own status.

## Refusal codes

Bxtion errors print as `Bxtion error (<status> <code>): <text>`; rejected
pairs print as `pair[<index>] (<code>): <text>`, then `capability:` and `pair:`
(when the input named a capability), `suggestion:`, `usage:` and, for a refused
pair with an allowed alternative, `alternative: run: bx add ...` (or the pair
and `(standing access: no bx add needed)`).

A missing grant names the exact pair (the error's `need` field) and ends with
`run: bx add ...`. Run it and follow the approval flow if it needs a human.
Retry the operation once the grant is available. The command carries the
terms the pair needs, including `--source-ip '<ip>'` for AWS and
`--max-redemptions <n>` for a raw secret whose access rule sets a
redemption cap (`<n>` is that cap). When a pair is reachable only through an
`approvers: auto` rule and no approved intent covers it (`requires_intent` in
`need`), the message says
`submit an intent with bx intent "..." first, then run: bx add ...`. When policy would refuse that pair
(`refused` in `need`), there is no `bx add` command: the message says
`Bxtion policy does not allow ...: ask the human`, and names an allowed
`alternative` with its `bx add` command when one exists:
`or use ... instead (run: bx add ...)`. An alternative that standing access
covers (`standing` in the alternative) needs no `bx add`:
`or use ... instead (standing access: no bx add needed)`. This holds for
every area: GitHub,
git push and fetch, SSH, signing, raw secrets, forwarded tokens, Cloudflare,
AWS and Hetzner (where `hcloud` prints the message), including the checks bx
makes before contacting Bxtion (signing, AWS and Hetzner use the
refusal marks `bx caps --full` prints: `sign_commit_refused: true`,
`sign_tag_refused: true`; `refused=true`
and `allowed_targets=` on an AWS template; `refused=` with the permissions
refused on a whole Hetzner project and `allowed=` with the narrower grants
policy allows there). When Bxtion names no pair, bx prints no
command rather than guess one. Examples:

- `Bxtion: access denied: missing github:contents:write OWNER/REPO@main; Bxtion policy does not allow it: ask the human, or use github:contents:write OWNER/REPO@agent/<name>/* instead (standing access: no bx add needed)`
- `raw grant is missing or exhausted for "DEPLOY_TOKEN"; run: bx add 'token:raw=deploy' --max-redemptions 5`

### Rejected pairs (`bx add`, `bx rm`, raw references)

| Code | What to do |
| --- | --- |
| `invalid_pair` | Permission or target does not match the catalog. Fix the spelling from `bx caps --full`. |
| `permission_denied` | Policy does not allow this pair (or signing is not configured). Use the printed `alternative` if there is one; otherwise ask the human. |
| `repo_not_found` | GitHub does not show this repository to Bxtion's GitHub credential: it does not exist (check `OWNER/REPO`), or it is private and the credential has no access (ask the human). |
| `upstream_unavailable` | Bxtion could not verify the target with GitHub or Cloudflare. Retry. |
| `conflicting_repo` | Same repository spelled two ways. Use one exact spelling. |
| `conflicting_pair` | Same pair with different terms, here or in the pending request. Match the terms or `bx clear`. |
| `conflicting_scope` | A Hetzner `dangerous` pair does not overlap its `write` scope. Use the same project and label. |
| `no_batch_approver` | No single approver can approve every pair. Split the request or `bx clear` first. |
| `invalid_lifetime` | Use `default`, `never` or a positive duration up to `365d`. |
| `lifetime_exceeds_maximum` | `--lifetime` (or `never`) is longer than the pair's maximum lifetime, which the message names. Run the printed `alternative: run: bx add ...`: it drops `--lifetime` and gets the configured terms. |
| `invalid_max_redemptions` | Only `token:raw` takes it; 1 to 2147483647. |
| `source_ip_required` | AWS template binds a source IP. Pass `--source-ip <ip>` (or `auto`). `bx aws` and `bx run` answer it themselves for standing access. |
| `invalid_source_ip` | Source IP not allowed for this template, or given for a non-AWS pair. |
| `unresolved_destination` | `token:use` origin matches several secrets. Use `NAME@https://HOST`. |
| `invalid_raw_selector` | Malformed `bxref:raw/...` or `bxref:stored/...` value in `bx run`. |

### Bxtion errors

| Code | What to do |
| --- | --- |
| `grant_missing` | Run the printed `bx add` hint, then `bx wait`. If it says policy does not allow the pair, ask the human or use the named alternative. |
| `permission_denied` | Policy refuses this. The text after the description says what to do instead (for example `bx gh pr comment` for a pull request, or the allowed PR bases); otherwise ask the human. Do not retry. |
| `pending_request_gone` | The request `bx wait` was on was replaced or removed. Run `bx wait` again. |
| `request_not_found` | Unknown request ID. Check `bx status`. Pending requests do not survive a Bxtion restart: when `bx wait` says Bxtion no longer has the request, run `bx add` again. |
| `grant_not_found` | No live grant with that ID. Check `bx status`. |
| `intent_not_found` | No active or pending intent with that ID. Check `bx intent list`. |
| `invalid_pairs`, `too_many_pairs` | Fix the pairs; at most 128 per request. |
| `locked` | Bxtion is locked. Ask the operator to unlock it, then retry. |
| `unauthorized`, `certificate_invalid` | Workspace is not enrolled or the certificate is wrong. Ask the human; `bx init` if told to. |
| `certificate_expired`, `issuer_changed`, `client_disabled`, `enrollment_expired`, `invalid_key` | Enrollment ended or its key is not one Bxtion accepts. Run `bx init`: it replaces the identity, and you get a new name and no grants. (A 503 `certificate_expired` is a Bxtion instance hiccup: retry.) |
| `identity_inactive` | Access for this identity was ended. Ask the human. |
| `cutoff_active` | The Bxtion clock is behind. Retry later. |
| `quota_exceeded` | Bxtion cannot enroll more agents for now. Tell the human. |
| `issuer_mismatch`, `config_changed`, `access_changed`, `request_interrupted` | Changed mid-request. Retry. |
| `repository_identity_changed` | The repository name now leads to a different repository than the one granted (deleted and recreated, or another repository took the name). `bx rm` its grants, then `bx add` again. |
| `pending_repository_identity_changed` | The repository name now leads to a different repository than the one the pending request named. `bx clear`, then `bx add` again. |
| `repo_not_found` | `bx gh`: GitHub does not show this repository to Bxtion's GitHub credential. Check `OWNER/REPO`; for a private repository, ask the human. (`bx git` prints GitHub's own `ERROR: Repository not found.`) |
| `repository_moved` | GitHub redirects the repository: it was renamed or transferred. Find its current name (ask the human if needed) and `bx add` that name; grants for the old name do not carry over. |
| `rate_limited`, `limit_reached` | Wait (honour `retry after`; for GitHub it is the wait GitHub asked for, until its quota resets or its secondary limit lifts) or release unused grants with `bx rm`. For standing access (`standing access limit reached`), wait for one of your running operations to end or a bearer to expire, then retry. |
| `grant_expiring` | AWS grant ends too soon to mint credentials. Request a longer grant. |
| `aws_target_required` | Several live AWS grants could serve the call. Pick one with `BX_AWS_TARGET=<template>` (and `BX_AWS_SOURCE_IP=<ip>`); the error lists the choices. |
| `aws_policy_too_large` | The live AWS grants combined exceed the STS policy size. Pick one with `BX_AWS_TARGET`, or `bx rm` grants you no longer need. |
| `invalid_target` | Unknown AWS template or malformed resource ARN (check `aws_templates` in `bx caps --full`), or a Cloudflare zone or account target the scope does not fit (check the scope in `bx caps --full`). |
| `bearer_limit` | 64 live bearers. Wait for some to expire. |
| `bearer_not_found` | A bearer `bx` reused has expired or its grant ended. Run the command again. |
| `invalid_input`, `invalid_json`, `invalid_query`, `invalid_request`, `body_too_large` | Bad input. Check the command and its arguments. |
| `label_not_found`, `labels_refused` | Issue or PR label does not exist or GitHub refused it. Use existing labels. |
| `project_owner_unknown`, `project_resource_not_found`, `project_item_not_found`, `project_draft_not_found`, `project_id_not_found` | The project owner, issue or pull request URL, item ID, draft issue ID or project ID does not resolve on GitHub. `bx gh` prints gh's own message for each. Check the value. |
| `org_project_not_found`, `user_project_not_found` | GitHub has no project with this number for the organization (user), or none Bxtion's GitHub credential can see. `bx gh` prints gh's own message for it. Check the owner and number with the human. |
| `project_not_found` | A `--project` title matches no open project linked to the repository or owned by its organization. Check the title (`bx gh project list --owner OWNER`). |
| `upstream_rejected` | GitHub rejected the call (e.g. approving your own PR). Check the target and fields. |
| `checks_forbidden` | Bxtion's GitHub credential cannot read checks (`bx gh pr view`, `bx gh pr view -c`, `bx gh pr checks`, and `--json statusCheckRollup`). Use `--json` without `statusCheckRollup` for PR metadata; ask the human if you need the checks. |
| `upstream_forbidden` | GitHub refused the request. When the message reports that Bxtion's GitHub token lacks an OAuth scope (whether or not it names a specific scope such as `read:org` or `read:project`), retrying will not help: omit the affected field (for example use `--json` without `reviewRequests` or `projectItems`) or ask the human to update Bxtion's token. Otherwise, Bxtion cannot tell why: Bxtion's GitHub credential may lack the permission, GitHub may not allow this action on the target (for example re-running a workflow run more than 30 days old), or GitHub may be applying a secondary rate limit it signals without rate limit headers (with them, the refusal is `rate_limited`). Retrying immediately will not help: wait a few minutes and retry once; if GitHub refuses again, ask the human. |
| `head_changed` | PR head moved. Review the new tip, then merge with `--match-head-commit <sha>`. |
| `base_changed` | PR base changed. Check the target branch and retry. |
| `merge_queue` | Repository uses a merge queue. Ask the human to merge on GitHub. |
| `merge_refused` | GitHub refused the merge (checks, reviews, conflicts). Check `bx gh pr view`. |
| `pr_closed` | The PR is closed. |
| `pr_revision_changed` | PR changed while loading. Retry. |
| `issues_disabled` | Issues are off for this repository. |
| `issue_transferred` | The issue was moved to another repository. Find it there (ask the human if needed); acting on it needs a grant for that repository. |
| `workflow_ambiguous` | Several workflows match `--workflow`. Use the ID or file name. |
| `run_in_progress`, `job_in_progress` | Logs come when the run or job finishes. Use `bx gh run watch`. |
| `upstream_gone` | GitHub no longer has the CI logs, e.g. they are past their retention period. Retrying will not help. |
| `too_many_job_logs` | More than 25 jobs' logs are missing from the run's log archive. Select one job with `--job`. |
| `result_too_large` | Result exceeds Bxtion limit. Narrow it (`--limit`, `--json` fields, `--job` for run logs). |
| `not_found` | Route or GitHub target not found. Check `OWNER/REPO` and the number. |
| `github_proxy_host` | Use a supported GitHub HTTPS host. |
| `github_proxy_operation` | Use a supported GitHub operation. |
| `github_not_configured`, `ssh_not_configured` | Not available on this Bxtion. |
| `topic_not_found` | Unknown `bx docs` topic. |
| `stored_missing` | No stored secret has this reference (deleted, or Bxtion restarted). Ask whoever stored it, or store it again with `bx tokenize`. |
| `tokenize_limit`, `tokenize_capacity` | Too many stored secrets. `bx tokenize --delete` unused ones. |
| `value_too_large` | Secret over 64 KiB. |
| `raw_size_limit` | Raw values too large for the environment or response. Use fewer at once. |
| `invalid_raw_value` | The raw secret cannot be an environment value. Ask the human. |
| `invalid_public_key` | Bxtion refused the SSH key. Retry; report if it repeats. |
| `origin_mismatch`, `invalid_csr`, `method_not_allowed`, `invalid_audience` | Client and Bxtion disagree. Check `BX_ORIGIN` and upgrade `bx`. |
| `invalid_peer` | Bxtion could not read the connection's address. Retry; tell the human if it repeats. |
| `upstream_error` | `bx hcloud` DNS call that Hetzner failed without an error code of its own. Retry. |
| `shutting_down`, `store_fenced`, `store_unavailable`, `issuer_unavailable`, `clock_not_advanced`, `internal_error` | Bxtion could not complete the request. Retry later; tell the human if it persists. |

A `bx` older than Bxtion accepts gets no code: Bxtion answers HTTP
426, and the command fails with exit 1 and a line such as "bx add: bx v0.2.3 is
too old. Upgrade bx to v0.4.0 or later." (your version and the minimum). Ask
the human to upgrade `bx`.

### During `bx init`

| Code | What to do |
| --- | --- |
| `invalid_origin` | `BX_ORIGIN` is not a valid `https://host[:port]` origin. Ask the human for the right value. |
| `client_cert_forbidden` | `bx init` presented a client certificate, which enrollment refuses. Upgrade `bx`. |
| `invalid_issuer_spki` | `bx` sent a malformed issuer pin. Upgrade `bx`. |
| `signing_failed`, `reservation_failed` | Bxtion could not issue the certificate or reserve the name. Retry later; tell the human if it persists. |
