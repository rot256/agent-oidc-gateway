# Errors

- `locked`: The gateway has not yet been unlocked by the owner after a restart. Wait for the owner to unlock it through the owner UI, then retry.
- `invalid or expired session key`: The session key is unknown or its idle timeout elapsed after all grants ended. Omit `session_key` on `request_access` to start a new session.
- `request not found`: The `request_id` does not belong to this session. Use the `request_id` that `request_access` returned, with the same `session_key`.
- `request_declined`: The owner declined the pending approval request. Check with the owner before requesting again.
- `request_expired`: The pending approval request expired (after 15 minutes) without approval. Check with the owner before requesting again.
- `access denied`: Your session lacks a live grant covering the requested `(permission, target)` pair. Call `request_access` for the missing pair.
- `upstream_error`: An upstream service call failed. Retry briefly; if the error persists, inform the owner.
- `too many concurrent access_status polls`: Two `access_status` long polls are already running for this session. Wait for one to return.
