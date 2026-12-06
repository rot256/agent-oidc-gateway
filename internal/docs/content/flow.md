# Approval and Refresh Flow

## Request Everything Up Front

Call `capabilities()` before `request_access` to see what this instance can grant (permission classes, target formats, approval-free rules, configured repo policies, boxes, registered secrets, lifetimes, and the `agent` connection facts: HTTPS origin, SSH host and port, known_hosts and CA certificate paths). `docs(topic="recipes")` has worked examples with exact pairs.
Owner descriptions for configured secrets and boxes are included in `capabilities()` and under `docs(topic="secret:<name>")` / `docs(topic="box:<name>")`, and are worth reading before requesting so you know what each credential is for and how to use it.
Plan your task first and request every `(permission, target)` pair you expect to need in one `request_access` call using exact targets (no wildcards such as `acme/*`). This produces one approval for the owner instead of repeated interruptions.
Pairs already covered by live grants with sufficient lifetime and refresh settings are subtracted automatically. Reuse the same session key to add or change permissions. Keep the existing gateway token when a resource in that session is approved again.

## Approval-Free Pairs

If the instance's access list marks a credential group `none`, `capabilities()` lists those approval-free rules under `approval_free`. A rule such as `github:read *` is a pattern describing what the owner pre-approved (here: read access to any repository); you still request an exact pair, for example `github:read acme/widgets`, because wildcards are never accepted in a request.
In a mixed `request_access` call, pairs covered by an approval-free rule are granted immediately. `auto_granted_pairs` lists those pairs; any one-time tokens they produce (for example `token:use` or `aws:assume`) come in the same response in `tokens` (and `reused_tokens` for tokens you already hold). Save them right away: they are not repeated when you wait for the rest. An auto-granted pair is an ordinary live grant: it allows exactly what the permission and target allow, with the same `lifetime` and `refresh` rules, and you can use it at once while the rest still waits. It does not depend on the other pairs: if the owner later declines the rest, the auto-granted pairs stay live (until they expire or you call `release_access`). Only the remaining pairs wait for human approval via `approve_url`.

## Approval Is All-or-Nothing

The owner approves or declines a whole request. They cannot approve some of its pairs and decline others, and if any pair is one they are not allowed to approve, the entire request cannot be approved. If you need a different set, ask for a new `request_access` with the pairs you now want. To avoid blocking a safe pair behind a risky one, put pairs that need different approvers into separate requests; pairs you are unsure about are best requested separately from the ones you must have.

## Approve by Link

1. Call `request_access`. For pairs that require approval, it returns `{request_id, approve_url, status}` (`session_key` on first use only, `branch_prefix` on every call once you have a session).
2. Pass `approve_url` to the owner verbatim and ask them to approve. Do not try to fetch or open the link yourself.
3. Wait for the outcome with `access_status(session_key, request_id, wait_seconds)`. The `request_id` argument takes the `request_id` value from step 1; `request` is accepted as an alias.

## Decline and Expiry

Unapproved requests expire after 15 minutes. If `access_status` returns `declined` or `expired`, do not retry automatically in a loop; check with the owner or adjust the requested pairs before calling `request_access` again.

## Refresh

Set `lifetime` and `refresh` per pair or use request-level defaults. A grant's lifetime is independent of any credential derived from it: for AWS, each set of STS credentials lasts at most 15 minutes however long the grant is, and an SSH certificate lasts for the session idle timeout (see `limits`). Idle-based grants extend on authorized use. Finite grants with refresh disabled expire at their original deadline. A `never` grant stays live until revocation, policy removal, session termination, or gateway restart. The gateway rechecks policy once per minute and on approver re-login.
