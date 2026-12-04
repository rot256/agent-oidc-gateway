# Limits

- Approval request lifetime: 15 minutes (fixed).
- Default grant access lifetime: 12 hours after approval.
- Multi-day leases: `3d` (72 hours) or `7d` (168 hours) when requested and approved.
- Refresh window: 24 hours after access expiry for grants with `gateway:refresh`.
- Session idle timeout: 60 minutes once a session has no live grants and no grants within their refresh window.
- `access_status` maximum `wait_seconds`: 900 seconds (15 minutes).
- Commit signing (`sign@`) maximum payload size: 1 MiB.
- All session and grant state lives in memory only; a gateway restart ends all sessions and grants.
