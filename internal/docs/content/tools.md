# MCP Tools

MCP requests use the configured `gwc_` client bearer. Session-bound tools also require the `session_key` issued to that client. Never pass session IDs or grant IDs.

- `capabilities(session_key?)`
  Callable without a grant (`session_key` is optional). Call this before `request_access` to see every grantable permission class and target format, GitHub repo policies, configured boxes and accounts, registered tokenized secrets (names, destinations, upgrade support), the commit signing public key (when configured), lifetimes, and—when `session_key` is provided—your own live grants.

- `request_access(pairs, lifetime?, refresh?, session_key?)`
  Requests a list of `{permission, target, lifetime?, refresh?, source_ip?}` pairs (`source_ip` is used only for `aws:assume` templates with `source_ip_from_agent: true`). Omit `session_key` on your first call to create a new session; pass your `session_key` on later calls to add pairs.
  Pair options override request-level defaults. Use a positive duration such as `"1h30m"` or `"3d"`, `"default"` for the configured duration, or `"never"`. Finite grants can last up to 365 days. With `refresh: true` (the default), authorized use resets the idle deadline. With `refresh: false`, the deadline is measured from approval. `never` ignores refresh.
  Returns `session_key` when creating a session and `{request_id, approve_url, status}` when approval is pending. Pass `approve_url` to the owner verbatim.

- `access_status(session_key, request, wait_seconds?)`
  Long-polls an approval request up to `wait_seconds` (max 900s / 15 min).
  Returns immediately when the request becomes `approved`, `declined`, or `expired`, or returns `pending` if `wait_seconds` elapses first. A pending result’s expiry is the approval deadline. An approved result reports the earliest grant deadline at approval, or `never` if every approved pair is unbounded.

- `rotate_token(session_key, permission, target, source_ip?)`
  Returns a replacement gateway token for a live pair and invalidates the old token, and cancels in-flight work using it. The grants retain their deadlines. For Hetzner this rotates the shared project token. For `aws:assume` templates with `source_ip_from_agent: true`, `source_ip` is required to select the exact bound handle. Covered requests and reapprovals report existing tokens under `reused_tokens`.

- `release_access(session_key)`
  Immediately ends all grants and pending requests for the session. Call this when your task finishes.

- `ssh_certificate(session_key, public_key)`
  Signs an OpenSSH public key with the gateway's SSH CA and returns a short-lived user certificate bound to your live session with a `valid_before` timestamp. Open SSH connections close at that deadline.

- `docs(topic?)`
  Returns static gateway documentation for the named topic (or the index when omitted).

## GitHub Tools

All GitHub tools take `session_key` and `repo` (`owner/repo`). Numeric IDs (`number`, `run_id`, `job_id`) must be positive integers. Use the repository's exact GitHub spelling. Issue and pull request results include author information.

| Tool | Permission | Notes |
|---|---|---|
| `issue_view(session_key, repo, number, include_comments?)` | `github:read` | Read an issue and optionally its comments. |
| `pr_view(session_key, repo, number, include_comments?)` | `github:read` | Read a pull request and optionally its comments. |
| `ci_runs(session_key, repo, branch?, event?, status?, per_page?)` | `github:read` | List workflow runs for a repository. |
| `ci_log(session_key, repo, run_id \| job_id)` | `github:read` | Fetch a bounded failed-job excerpt of a run or job log. |
| `issue_comment(session_key, repo, number, body)` | `github:comment` | Comment on an issue (refuses pull requests). |
| `issue_create(session_key, repo, title, body?, labels?)` | `github:issue` | Create a new issue. |
| `issue_set_state(session_key, repo, number, state, state_reason?)` | `github:issue` | Set an issue's state (`open` or `closed`; refuses pull requests). |
| `pr_create(session_key, repo, title, head, base?, body?, draft?)` | `github:pr` | `head` must be under your session's `branch_prefix` (`agent/<session-id>/...`); `base` must be the repo's default branch and is optional. The default branch must be in `allowed_bases` when the operator sets a nonempty list. |
| `pr_edit(session_key, repo, number, title?, body?, state?)` | `github:pr` | Edit only pull requests created by this session. |
| `pr_comment(session_key, repo, number, body)` | `github:pr` | Comment only on pull requests created by this session. |
| `pr_merge(session_key, repo, number, method, expected_head_sha)` | `github:merge` | Merge within the granted target (`owner/repo`, `@branch` for base, or `#number`); fails if the head SHA moved. |
| `ci_rerun(session_key, repo, run_id)` | `github:ci-rerun` | Allows `pull_request`, `pull_request_target`, and `push` runs only. Push runs must name a branch under the calling session’s `agent/<session>/` prefix and have no same-named tag. |
