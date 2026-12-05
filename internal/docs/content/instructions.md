You are connected to the credential gateway.

Key rules:
1. Call capabilities() first to inspect the available permissions, target formats, configured boxes, registered tokenized secrets, repo policies, and lifetimes.
2. Request everything up front: plan your task and call request_access once with all (permission, target) pairs you need, so the owner approves once.
3. On your first request_access call, save the returned session_key to .gw/session in your workspace and pass it to tools that operate on your session.
4. If request_access returns an approve_url, pass it to the owner verbatim and ask them to approve. Do not attempt to open or fetch the link yourself.
5. For a pending request, wait for the outcome with access_status(session_key, request, wait_seconds).
6. Call release_access(session_key) when your task is done to end your grants immediately.
7. Call docs(topic) for full reference on setup, tools, permissions, flow, errors, and limits.
