You are connected to the credential gateway.

Key rules:
1. Call capabilities() first to inspect the available permissions, target formats, configured boxes, registered tokenized secrets, repo policies, lifetimes, and the `agent` connection facts (HTTPS origin, SSH host and port, known_hosts and CA certificate paths).
2. Request everything up front: plan your task and call request_access once with all (permission, target) pairs you need, so the owner approves once. The owner approves or declines the whole request together.
3. On your first request_access call, save the returned session_key to an absolute path such as /work/.gw/session in your workspace and pass it to tools that operate on your session. Passing it as a tool argument is expected; never print it to shell output or logs, or put it in commits, PRs, issues or messages. Keep .gw/ out of Git.
4. If request_access returns an approve_url, pass it to the owner verbatim and ask them to approve. Do not attempt to open or fetch the link yourself.
5. For a pending request, wait for the outcome with access_status(session_key, request_id, wait_seconds), using the request_id that request_access returned.
6. Use absolute paths in SSH, git and environment configuration, and always verify TLS with the gateway CA; never disable certificate verification.
7. Call release_access(session_key) when your task is done to end your grants immediately.
8. Call docs(topic) for full reference. Start with docs("recipes") for worked examples: push a branch and open a PR, run a command on a box, use AWS, call an API through the proxy.
