# Approval and Refresh Flow

## Request Everything Up Front

Call `capabilities()` before `request_access` to see what this instance can grant (permission classes, target formats, configured repo policies, boxes, registered secrets, and lifetimes).
Owner descriptions for configured secrets and boxes are included in `capabilities()` and under `docs(topic="secret:<name>")` / `docs(topic="box:<name>")`, and are worth reading before requesting so you know what each credential is for and how to use it.
Plan your task first and request every `(permission, target)` pair you expect to need in one `request_access` call. This produces one approval for the owner instead of repeated interruptions.
Pairs your session already holds are subtracted automatically; if nothing is new, no approval is started.

## Approve by Link

1. Call `request_access`. It returns `{request_id, approve_url, status}` (and `session_key` on first use).
2. Pass `approve_url` to the owner verbatim and ask them to approve. Do not try to fetch or open the link yourself.
3. Wait for the outcome with `access_status(session_key, request, wait_seconds)`.

## Decline and Expiry

Unapproved requests expire after 15 minutes. If `access_status` returns `declined` or `expired`, do not retry automatically in a loop; check with the owner or adjust the requested pairs before calling `request_access` again.

## Refresh

Grants request `gateway:refresh` by default. Call `refresh_access(session_key)` within the refresh window (24h after access expiry) to renew for another access period.
