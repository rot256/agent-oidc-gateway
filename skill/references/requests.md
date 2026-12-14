# Requests and refusals

## Examples

Ask for everything up front, show the link immediately, and wait in the same turn:

```sh
gw add 'github:contents:write=OWNER/REPO@feat/*' sign:commit   # needs approval
# status: pending, approval_url: https://..., expires_at: ...  (exit 10)
# Show approval_url to the human immediately, then run gw wait in the same turn
# (do not end your turn waiting for a reply; use a generous timeout, e.g. 60s+):
gw wait                                   # exit 0 approved, 11 declined, 12 expired
```

If `gw wait` exits `11` (`declined`), report the decline and stop—do not
re-request the same permission or try workarounds.

Add a forgotten permission while the request is still pending (same link; an
open approval page must be refreshed before approving):

```sh
gw add github:actions:write=OWNER/REPO   # needs approval
gw wait
```

Raw-secret budgets, AWS source IP:

```sh
gw add token:raw=<secret> --max-redemptions 1   # refused (invalid_pairs)
gw add aws:assume=<template> --source-ip <ip>   # standing
```

Inspect, cancel, release:

```sh
gw caps                       # capabilities for your client, live grants, standing access
gw caps --full                # full permission catalog, resources, expanded pairs
gw status                     # live grants (grouped by capability) and recent requests
gw status --full              # live grants with individual pairs and recent requests
gw status <request_id>        # one request; exit 0/10/11/12/1 like gw wait
gw clear                      # cancel the pending request; grants stay
gw rm github:contents:read=OWNER/REPO
gw rm --grant <grant_id>
gw rm --all                   # release every grant (do this when done)
```

## Approval flow

- Each identity has at most one pending request. `gw add` with pairs that need
  a human creates it or appends to it and prints `status: pending`,
  `request_id`, `pending_id`, `approval_url`, `expires_at`, and one line per
  pair; exit 10. The request expires undecided at `expires_at`, the operator's
  approval window (24h unless configured) after it was created; appending
  pairs does not move it.
- Pairs that are standing access (`standing` in `gw caps`) need no grant:
  `gw add` prints them as `standing <permission> <target>` and creates
  nothing. They stay usable after `gw rm`; the gateway checks them on each use.
- Pairs matching an `instant` rule, standing pairs given `--lifetime` or
  `--refresh`, and pairs already held are granted at once, even in the same
  `gw add` as pending pairs; exit 0 when nothing is left pending.
- Grants last as the operator configured; you pick nothing. A grant ends
  after its idle timeout without use (each use restarts it) and at its
  maximum lifetime after approval however it is used. `gw caps --full` shows
  `lifetimes: idle=<d> max=<m>` (`fixed max=<m>` without an idle timeout) and,
  under `rule_lifetimes:`, rules with their own (when several cover a pair,
  the smallest maximum applies with that rule's idle timeout; an idle
  timeout reaching the maximum makes the grant fixed, `refresh=false`). Pair lines
  show `max_lifetime=` and, on a live grant, `deadline=`; when it passes,
  `gw add` the pair again. `--lifetime` and `--refresh` (Commands below) are
  for unusual cases only. Pair lines
  show the outcome (`new`, `extension`, `held`) and `disposition=`
  `granted_now`, `held` or `sent_for_approval`.
- Approval, decline, expiry or `gw clear` ends the pending request. The next
  `gw add` that needs a human starts a new request with a new link.
- `gw wait` waits on the newest `gw add`: if it sent pairs for approval and
  they are still pending it blocks until decided, otherwise it reports at once.
- A rejected `gw add` changes nothing. The error lists `pair[<index>] (<code>)`
  with a suggestion and the expected usage. A pair policy refuses may add
  `alternative: run: gw add ...`: an allowed pair for the same purpose (your
  own `agent/<name>/*` branches instead of another branch), or
  `alternative: <pair> (standing access: no gw add needed)` when standing
  access covers it: just use it.
- Limits: 128 pairs per `gw add`, 512 live grants per identity, standing
  access to 512 targets at a time (a new target replaces the least recently
  used one not in use; a target is in use while an operation runs under it or
  a bearer from `gw run` or `gw hcloud` uses it; `limit_reached` only when all 512 are in
  use).

## Terminal reasons

A request that ended without approval shows why in `gw status`
(`terminal_reason=<reason>` in the list, `terminal_reason: <reason>` for one
request).

| Reason | Status | What happened and what to do |
| --- | --- | --- |
| `request_declined` | declined | The human declined. Ask them before adding the same pairs again. |
| `request_expired` | expired | Nobody decided in time. `gw add` again and pass the new link. |
| `cleared_by_identity` | canceled | You ran `gw clear`. |
| `config_changed` | expired | A gateway config reload left no approver for the pairs or changed what they refer to. Check `gw caps`, then `gw add` again. |
| `internal_error` | expired | The gateway failed while approving. `gw add` again; tell the human if it repeats. |
| `identity_authority_ended` | expired | Your session had ended when the human approved. `gw add` again. |
| `identity_authority_expired` | expired | Your certificate or enrollment ran out. Run any `gw` command; if it reports an enrollment error, run `gw init` (you get a new name and no grants). |
| `identity_retired` | expired | A config reload ended your enrollment (client removed or disabled, or enrolled before its cutoff). Ask the human. |
| `released_by_identity` | expired | Your identity released all its access. `gw add` again. |
| `revoked_by_owner` | expired | A human revoked your access. Ask them before adding pairs again. |
| `enrollment_locked` | expired | The gateway was locked. Retry once the operator unlocks it. |
| `gateway_shutdown` | expired | The gateway shut down. `gw add` again once it is back. |
| `no_active_authority` | | Ends a session that holds no grant and no pending request; never shown on a request. |

## Commands

| Command | Flags | Notes |
| --- | --- | --- |
| `gw init [--replace]` | `--replace` | Optional: any command that needs the gateway enrolls on its own. Needs `GW_ORIGIN`, `GW_SERVER_CERT`, `GW_CLIENT_TOKEN` or `GW_CLIENT_TOKEN_FILE`. The gateway chooses the name. Prints `status: enrolled`, `unchanged` (the gateway accepts the existing identity; nothing changes) or `replaced` (the gateway rejected it). `--replace` also replaces an enrollment for another origin, or a rejected one in a parent directory: only when the human says so. |
| `gw add <permission>[=<target>]...` | `--lifetime <default\|never\|duration>` (rarely needed; e.g. `30m`, `2h`, within the pair's maximum lifetime, shown by gw caps --full, at most 365d), `--refresh[=<bool>]` (rarely needed; defaults on only where an idle timeout applies), `--source-ip <ip\|auto>` (AWS), `--max-redemptions <n>` (`token:raw`, 1 to 2147483647), `--json <file\|->` (exact JSON batch instead of pairs and flags) | Each argument splits at the first `=`. Also accepts `<capability>[=<target>]` from `gw caps`, which expands to ordinary pairs checked together. Quote targets containing `*`, `[`, spaces. |
| `gw wait` | | Waits for the newest request to be decided. |
| `gw clear` | | Cancels the pending request; prints `canceled: <id>` or `no pending request`. |
| `gw rm <permission>[=<target>]...` | `--grant <grant_id>` (repeatable), `--all`, `--source-ip <ip>` (with pairs, AWS only) | Exactly one selector form. Also accepts `<capability>[=<target>]` to release every pair it expands to. Never touches the pending request. |
| `gw status [<request_id>]` | `--full` | Without an ID: live grants (grouped by capability; `--full` lists individual pairs) and recent requests. |
| `gw caps` | `--full`, `--json` | Without `--full`: user-defined capabilities for your client, grouped live grants and standing access. With `--full`: also `branch_prefix`, `commit_identity`, grant lifetimes (`lifetimes`, `rule_lifetimes`), full permission catalog, configured boxes, secrets, AWS templates, Hetzner projects (with `standing` pairs), Cloudflare scopes, `instant` rules, and every expanded pair. |
| `gw docs [<topic>]` | | Long-form docs: `overview`, `enrollment`, `requests`, `github`, `git`, `ssh`, `aws`, `hcloud`, `cloudflare`, `bearers`, `raw`, `tokenize`, `run`, `logs`. |
| `gw tokenize` | `--description <text>`, `--list`, `--delete`, `--all` | See [secrets](secrets.md). |
| `gw run PROG [ARGS...]` | | See [secrets](secrets.md). |
| `gw git`, `gw gh` | native | See [GitHub and git](github.md). |
| `gw ssh` | `-4`, `-6`, `-T`, `-p`, `-o SendEnv=GIT_PROTOCOL` | See [SSH](ssh.md). |
| `gw aws` | native | See [AWS](aws.md). |
| `gw cf` | native | See [Cloudflare](cloudflare.md). |
| `gw hcloud` | native | See [Hetzner](hetzner.md). |
| `gw --version`, `gw --help`, `gw help <command>` | | |

`gw help <command>` prints any command's usage; gw's own commands also take `-h`/`--help`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, or request approved |
| 1 | Error, policy refusal, rejected `gw add`, canceled or no request |
| 2 | Invalid command or flags; `gw gh` canceled (interrupted, or stdin closed while it reads a body) |
| 3 | `gw gh` aimed at a host other than github.com |
| 4 | Missing provider grant (`gw run`, `gw aws`, `gw hcloud`); authentication needed (`gw gh`) |
| 8 | `gw gh pr checks`: checks still pending |
| 10 | Request pending human approval |
| 11 | Request declined |
| 12 | Request expired |
| 13 | `gw wait`: the pending request it was waiting on is gone; run `gw wait` again |
| 255 | `gw ssh`: invocation not allowed through the gateway (nothing was sent) |

Wrapped tools (`gw git`, `gw gh`, `gw run ...`) otherwise exit with the tool's own status.

## Refusal codes

Gateway errors print as `gateway error (<status> <code>): <text>`; rejected
pairs print as `pair[<index>] (<code>): <text>`, then `capability:` and `pair:`
(when the input named a capability), `suggestion:`, `usage:` and, for a refused
pair with an allowed alternative, `alternative: run: gw add ...` (or the pair
and `(standing access: no gw add needed)`).

A missing grant names the exact pair (the error's `need` field) and ends with
`run: gw add ...`: run it, pass the new link, `gw wait`, retry. The command
carries the terms the pair needs: `--source-ip '<ip>'` for AWS, and
`--max-redemptions <n>` for a raw secret whose access rule sets a
redemption cap (`<n>` is that cap). When policy would refuse that pair
(`refused` in `need`), there is no `gw add` command: the message says
`gateway policy does not allow ...: ask the human`, and names an allowed
`alternative` with its `gw add` command when one exists:
`or use ... instead (run: gw add ...)`. An alternative that standing access
covers (`standing` in the alternative) needs no `gw add`:
`or use ... instead (standing access: no gw add needed)`. This holds for
every area: GitHub,
git push and fetch, SSH, signing, raw secrets, forwarded tokens, Cloudflare,
AWS and Hetzner (where `hcloud` prints the message), including the checks gw
makes before contacting the gateway (signing, AWS and Hetzner use the
refusal marks `gw caps --full` prints: `sign_commit_refused: true`,
`sign_tag_refused: true`; `refused=true`
and `allowed_targets=` on an AWS template; `refused=` with the permissions
refused on a whole Hetzner project and `allowed=` with the narrower grants
policy allows there). When the gateway names no pair, gw prints no
command rather than guess one. Examples:

- `gateway: access denied: missing github:contents:write OWNER/REPO@main; gateway policy does not allow it: ask the human, or use github:contents:write OWNER/REPO@agent/<name>/* instead (standing access: no gw add needed)`
- `raw grant is missing or exhausted for "DEPLOY_TOKEN"; run: gw add 'token:raw=deploy' --max-redemptions 5`

### Rejected pairs (`gw add`, `gw rm`, raw references)

| Code | What to do |
| --- | --- |
| `invalid_pair` | Permission or target does not match the catalog. Fix the spelling from `gw caps --full`. |
| `permission_denied` | Policy does not allow this pair (or signing is not configured). Use the printed `alternative` if there is one; otherwise ask the human. |
| `repo_not_found` | GitHub does not show this repository to the gateway's GitHub credential: it does not exist (check `OWNER/REPO`), or it is private and the credential has no access (ask the human). |
| `upstream_unavailable` | Gateway could not verify the target with GitHub or Cloudflare. Retry. |
| `conflicting_repo` | Same repository spelled two ways. Use one exact spelling. |
| `conflicting_pair` | Same pair with different terms, here or in the pending request. Match the terms or `gw clear`. |
| `conflicting_scope` | A Hetzner `dangerous` pair does not overlap its `write` scope. Use the same project and label. |
| `no_batch_approver` | No single approver can approve every pair. Split the request or `gw clear` first. |
| `invalid_lifetime` | Use `default`, `never` or a positive duration up to `365d`. |
| `lifetime_exceeds_maximum` | `--lifetime` (or `never`) is longer than the pair's maximum lifetime, which the message names. Run the printed `alternative: run: gw add ...`: it drops `--lifetime` and gets the configured terms. |
| `invalid_max_redemptions` | Only `token:raw` takes it; 1 to 2147483647. |
| `source_ip_required` | AWS template binds a source IP. Pass `--source-ip <ip>` (or `auto`). `gw aws` and `gw run` answer it themselves for standing access. |
| `invalid_source_ip` | Source IP not allowed for this template, or given for a non-AWS pair. |
| `unresolved_destination` | `token:use` origin matches several secrets. Use `NAME@https://HOST`. |
| `invalid_raw_selector` | Malformed `gwref:raw/...` or `gwref:stored/...` value in `gw run`. |

### Gateway errors

| Code | What to do |
| --- | --- |
| `grant_missing` | Run the printed `gw add` hint, then `gw wait`. If it says policy does not allow the pair, ask the human or use the named alternative. |
| `permission_denied` | Policy refuses this. The text after the description says what to do instead (for example `gw gh pr comment` for a pull request, or the allowed PR bases); otherwise ask the human. Do not retry. |
| `pending_request_gone` | The request `gw wait` was on was replaced or removed. Run `gw wait` again. |
| `request_not_found` | Unknown request ID. Check `gw status`. Pending requests do not survive a gateway restart: when `gw wait` says the gateway no longer has the request, run `gw add` again. |
| `grant_not_found` | No live grant with that ID. Check `gw status`. |
| `invalid_pairs`, `too_many_pairs` | Fix the pairs; at most 128 per request. |
| `locked` | Gateway is locked. Ask the operator to unlock it, then retry. |
| `unauthorized`, `certificate_invalid` | Workspace is not enrolled or the certificate is wrong. Ask the human; `gw init` if told to. |
| `certificate_expired`, `issuer_changed`, `client_disabled`, `enrollment_expired`, `invalid_key` | Enrollment ended or its key is not one the gateway accepts. Run `gw init`: it replaces the identity, and you get a new name and no grants. (A 503 `certificate_expired` is a gateway hiccup: retry.) |
| `identity_inactive` | Access for this identity was ended. Ask the human. |
| `cutoff_active` | Gateway clock is behind. Retry later. |
| `quota_exceeded` | The gateway cannot enroll more agents for now. Tell the human. |
| `issuer_mismatch`, `config_changed`, `access_changed`, `request_interrupted` | Changed mid-request. Retry. |
| `repository_identity_changed` | The repository name now leads to a different repository than the one granted (deleted and recreated, or another repository took the name). `gw rm` its grants, then `gw add` again. |
| `pending_repository_identity_changed` | The repository name now leads to a different repository than the one the pending request named. `gw clear`, then `gw add` again. |
| `repo_not_found` | `gw gh`: GitHub does not show this repository to the gateway's GitHub credential. Check `OWNER/REPO`; for a private repository, ask the human. (`gw git` prints GitHub's own `ERROR: Repository not found.`) |
| `repository_moved` | GitHub redirects the repository: it was renamed or transferred. Find its current name (ask the human if needed) and `gw add` that name; grants for the old name do not carry over. |
| `rate_limited`, `limit_reached` | Wait (honour `retry after`; for GitHub it is the wait GitHub asked for, until its quota resets or its secondary limit lifts) or release unused grants with `gw rm`. For standing access (`standing access limit reached`), wait for one of your running operations to end or a bearer to expire, then retry. |
| `grant_expiring` | AWS grant ends too soon to mint credentials. Request a longer grant. |
| `aws_target_required` | Several live AWS grants could serve the call. Pick one with `GW_AWS_TARGET=<template>` (and `GW_AWS_SOURCE_IP=<ip>`); the error lists the choices. |
| `aws_policy_too_large` | The live AWS grants combined exceed the STS policy size. Pick one with `GW_AWS_TARGET`, or `gw rm` grants you no longer need. |
| `invalid_target` | Unknown AWS template or malformed resource ARN (check `aws_templates` in `gw caps --full`), or a Cloudflare zone or account target the scope does not fit (check the scope in `gw caps --full`). |
| `bearer_limit` | 64 live bearers. Wait for some to expire. |
| `bearer_not_found` | A bearer `gw` reused has expired or its grant ended. Run the command again. |
| `invalid_input`, `invalid_json`, `invalid_query`, `invalid_request`, `body_too_large` | Bad input. Check the command and its arguments. |
| `label_not_found`, `labels_refused` | Issue or PR label does not exist or GitHub refused it. Use existing labels. |
| `project_owner_unknown`, `project_resource_not_found`, `project_item_not_found`, `project_draft_not_found`, `project_id_not_found` | The project owner, issue or pull request URL, item ID, draft issue ID or project ID does not resolve on GitHub. `gw gh` prints gh's own message for each. Check the value. |
| `org_project_not_found`, `user_project_not_found` | GitHub has no project with this number for the organization (user), or none the gateway's GitHub credential can see. `gw gh` prints gh's own message for it. Check the owner and number with the human. |
| `project_not_found` | A `--project` title matches no open project linked to the repository or owned by its organization. Check the title (`gw gh project list --owner OWNER`). |
| `upstream_rejected` | GitHub rejected the call (e.g. approving your own PR). Check the target and fields. |
| `checks_forbidden` | The gateway's GitHub credential cannot read checks (`gw gh pr view`, `gw gh pr view -c`, `gw gh pr checks`, and `--json statusCheckRollup`). Use `--json` without `statusCheckRollup` for PR metadata; ask the human if you need the checks. |
| `upstream_forbidden` | GitHub refused the request. When the message reports that the gateway's GitHub token lacks an OAuth scope (whether or not it names a specific scope such as `read:org` or `read:project`), retrying will not help: omit the affected field (for example use `--json` without `reviewRequests` or `projectItems`) or ask the human to update the gateway's token. Otherwise, the gateway cannot tell why: the gateway's GitHub credential may lack the permission, GitHub may not allow this action on the target (for example re-running a workflow run more than 30 days old), or GitHub may be applying a secondary rate limit it signals without rate limit headers (with them, the refusal is `rate_limited`). Retrying immediately will not help: wait a few minutes and retry once; if GitHub refuses again, ask the human. |
| `head_changed` | PR head moved. Review the new tip, then merge with `--match-head-commit <sha>`. |
| `base_changed` | PR base changed. Check the target branch and retry. |
| `merge_queue` | Repository uses a merge queue. Ask the human to merge on GitHub. |
| `merge_refused` | GitHub refused the merge (checks, reviews, conflicts). Check `gw gh pr view`. |
| `pr_closed` | The PR is closed. |
| `pr_revision_changed` | PR changed while loading. Retry. |
| `issues_disabled` | Issues are off for this repository. |
| `issue_transferred` | The issue was moved to another repository. Find it there (ask the human if needed); acting on it needs a grant for that repository. |
| `workflow_ambiguous` | Several workflows match `--workflow`. Use the ID or file name. |
| `run_in_progress`, `job_in_progress` | Logs come when the run or job finishes. Use `gw gh run watch`. |
| `upstream_gone` | GitHub no longer has the CI logs, e.g. they are past their retention period. Retrying will not help. |
| `too_many_job_logs` | More than 25 jobs' logs are missing from the run's log archive. Select one job with `--job`. |
| `result_too_large` | Result exceeds the gateway limit. Narrow it (`--limit`, `--json` fields, `--job` for run logs). |
| `not_found` | Route or GitHub target not found. Check `OWNER/REPO` and the number. |
| `github_proxy_host` | Use a supported GitHub HTTPS host. |
| `github_proxy_operation` | Use a supported GitHub operation. |
| `github_not_configured`, `ssh_not_configured` | Not available on this gateway. |
| `topic_not_found` | Unknown `gw docs` topic. |
| `stored_missing` | No stored secret has this reference (deleted, or the gateway restarted). Ask whoever stored it, or store it again with `gw tokenize`. |
| `tokenize_limit`, `tokenize_capacity` | Too many stored secrets. `gw tokenize --delete` unused ones. |
| `value_too_large` | Secret over 64 KiB. |
| `raw_size_limit` | Raw values too large for the environment or response. Use fewer at once. |
| `invalid_raw_value` | The raw secret cannot be an environment value. Ask the human. |
| `invalid_public_key` | Gateway refused the SSH key. Retry; report if it repeats. |
| `origin_mismatch`, `invalid_csr`, `method_not_allowed`, `invalid_audience` | Client and gateway disagree. Check `GW_ORIGIN` and upgrade `gw`. |
| `invalid_peer` | The gateway could not read the connection's address. Retry; tell the human if it repeats. |
| `upstream_error` | `gw hcloud` DNS call that Hetzner failed without an error code of its own. Retry. |
| `shutting_down`, `store_fenced`, `store_unavailable`, `issuer_unavailable`, `clock_not_advanced`, `internal_error` | Gateway-side problem. Retry later; tell the human if it persists. |

A `gw` older than the gateway accepts gets no code: the gateway answers HTTP
426, and the command fails with exit 1 and a line such as "gw add: gw v0.2.3 is
too old. Upgrade gw to v0.3.0 or later." (your version and the minimum). Ask
the human to upgrade `gw`.

### During `gw init`

| Code | What to do |
| --- | --- |
| `invalid_origin` | `GW_ORIGIN` is not a valid `https://host[:port]` origin. Ask the human for the right value. |
| `client_cert_forbidden` | `gw init` presented a client certificate, which enrollment refuses. Upgrade `gw`. |
| `invalid_issuer_spki` | `gw` sent a malformed issuer pin. Upgrade `gw`. |
| `signing_failed`, `reservation_failed` | Gateway could not issue the certificate or reserve the name. Retry later; tell the human if it persists. |
