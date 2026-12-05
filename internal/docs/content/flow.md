# Approval and Refresh Flow

## Request Everything Up Front

Call `capabilities()` before `request_access` to see what this instance can grant (permission classes, target formats, approval-free rules, configured repo policies, boxes, registered secrets, and lifetimes).
Owner descriptions for configured secrets and boxes are included in `capabilities()` and under `docs(topic="secret:<name>")` / `docs(topic="box:<name>")`, and are worth reading before requesting so you know what each credential is for and how to use it.
Plan your task first and request every `(permission, target)` pair you expect to need in one `request_access` call using exact targets (no wildcards such as `acme/*`). This produces one approval for the owner instead of repeated interruptions.
Pairs already covered by live grants with sufficient lifetime and refresh settings are subtracted automatically. Reuse the same session key to add or change permissions. Keep the existing gateway token when a resource in that session is approved again.

## Approval-Free Pairs

If the instance's access list marks a credential group `none`, `capabilities()` lists those approval-free rules under `approval_free`.
In a mixed `request_access` call, pairs covered by an approval-free rule are granted immediately and returned in `request_access` (including any `token:use` tokens); only the remaining pairs wait for human approval via `approve_url`.

## Approve by Link

1. Call `request_access`. For pairs that require approval, it returns `{request_id, approve_url, status}` (and `session_key` on first use).
2. Pass `approve_url` to the owner verbatim and ask them to approve. Do not try to fetch or open the link yourself.
3. Wait for the outcome with `access_status(session_key, request, wait_seconds)`.

## Decline and Expiry

Unapproved requests expire after 15 minutes. If `access_status` returns `declined` or `expired`, do not retry automatically in a loop; check with the owner or adjust the requested pairs before calling `request_access` again.

## Refresh

Set `lifetime` and `refresh` per pair or use request-level defaults. Idle-based grants extend on authorized use. Finite grants with refresh disabled expire at their original deadline. A `never` grant stays live until revocation, policy removal, session termination, or gateway restart. The gateway rechecks policy once per minute and on approver re-login.
