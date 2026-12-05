# Limits

- Approval request lifetime: 15 minutes (fixed).
- Default grant access lifetime and refresh window are instance settings shown by `capabilities()`. A registered secret can override the default lifetime when the request omits `lifetime`.
- Multi-day leases: `3d` (72 hours) or `7d` (168 hours) when requested and approved.
- Session idle timeout: 60 minutes by default, measured from last use and checked when no grants are live or within their refresh window.
- `request_access` accepts up to 128 pairs per request.
- `access_status` accepts up to 900 seconds (15 minutes) of waiting and two concurrent long polls per session.
- Commit signing (`sign@`) maximum payload size: 1 MiB.
- All session and grant state lives in memory only; a gateway restart ends all sessions and grants.
