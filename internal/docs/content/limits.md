# Limits

- Approval request lifetime: 15 minutes (fixed).
- Default duration and the 365-day maximum finite duration are shown by `capabilities()`. Each pair can choose a duration or `never`.
- Session idle timeout: 60 minutes by default, measured from last use and checked when no grants are live.
- Each MCP client can hold up to 128 valid sessions by default, including sessions with pending approval or never-expiring grants. Operators can override the limit.
- Certificate issuance, approval requests, and keeping a connection open do not extend an idle grant.
- `request_access` accepts up to 128 pairs per request.
- `access_status` accepts up to 900 seconds (15 minutes) of waiting and two concurrent long polls per session.
- Commit signing (`sign@`) maximum payload size: 1 MiB.
- All session and grant state lives in memory only; a gateway restart ends all sessions and grants.
