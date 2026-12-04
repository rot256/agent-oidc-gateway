# MCP Tools

Every acting tool authenticates solely with `session_key`. Never pass session IDs or grant IDs.

- `capabilities(session_key?)`
  Callable without a grant (`session_key` is optional). Call this before `request_access` to see every grantable permission class and target format, GitHub repo policies, configured boxes and accounts, registered tokenized secrets (names, destinations, profiles), lifetimes, and—when `session_key` is provided—your own live grants.

- `request_access(pairs, lifetime?, refresh?, session_key?)`
  Requests a list of `{permission, target}` pairs. Omit `session_key` on your first call to create a new session; pass your `session_key` on later calls to add pairs.
  `lifetime` may be `"default"` (12h), `"3d"`, or `"7d"`. `refresh` defaults to `true`.
  Returns `{request_id, approve_url, status}` and `session_key` on first use. Pass `approve_url` to the owner verbatim.

- `access_status(session_key, request, wait_seconds?)`
  Long-polls an approval request up to `wait_seconds` (max 900s / 15 min).
  Returns immediately when the request becomes `approved`, `declined`, or `expired`, or returns `pending` if `wait_seconds` elapses first.

- `refresh_access(session_key)`
  Renews refreshable grants in the session that are within their refresh window.

- `release_access(session_key)`
  Immediately ends all grants and pending requests for the session. Call this when your task finishes.

- `docs(topic?)`
  Returns static gateway documentation for the named topic (or the index when omitted).
