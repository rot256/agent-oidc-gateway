# Errors

- `locked`: The gateway has not yet been unlocked by the owner after a restart. Wait for the owner to unlock it, then retry.
- `invalid or expired session key`: The session key is unknown or its idle timeout elapsed after all grants ended. Omit `session_key` on `request_access` to start a new session.
- `request not found`: The request handle does not belong to this session.
- `request_declined`: The owner declined the pending approval request. Check with the owner before requesting again.
- `request_expired`: The pending approval request expired (after 15 minutes) without approval. Check with the owner before requesting again.
- `access denied`: Your session lacks a live grant covering the requested `(permission, target)` pair, or token introspection failed. Call `request_access` for the missing pair (or `refresh_access` if your grant is within its refresh window).
- `no refreshable grants`: No grants in this session are eligible for refresh. Request fresh access if needed.
- `refresh_failed`: Refreshing your grant with the identity provider failed. Retry once or call `request_access` to obtain fresh approval.
- `upstream_error`: An upstream identity provider call failed. Retry briefly; if the error persists, inform the owner.
- `too many concurrent access_status polls`: Another `access_status` long-poll is already running for this session. Wait for it to return before starting another.
