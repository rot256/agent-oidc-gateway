# Limits

- Approval request lifetime: 15 minutes (fixed).
- Default duration and the 365-day maximum finite duration are shown by `capabilities()`. Each pair can choose a duration or `never`.
- Session idle timeout: 60 minutes by default, measured from last use and checked when no grants are live.
- Each MCP client can hold up to 128 valid sessions by default, including sessions with pending approval or never-expiring grants. Operators can override the limit.
- SSH certificate lifetime: a certificate from `ssh_certificate` is valid from issuance for your session's idle timeout, which is fixed when the session is created (60 minutes by default, `capabilities(session_key).ssh_certificate_lifetime`). `valid_before` in the response is the exact deadline, and open SSH connections close then.
- Grant lifetime and derived credentials are independent. A grant can last up to 365 days or `never`; each AWS STS credential set it vends lasts at most 15 minutes (never beyond the grant deadline) and is re-fetched automatically, and each SSH certificate lasts as above.
- Certificate issuance, approval requests, and keeping a connection open do not extend an idle grant.
- `request_access` accepts up to 128 pairs per request.
- `access_status` accepts up to 900 seconds (15 minutes) of waiting and two concurrent long polls per session.
- Commit signing (`sign@`) maximum payload size: 1 MiB.
- All session and grant state lives in memory only; a gateway restart ends all sessions and grants.
