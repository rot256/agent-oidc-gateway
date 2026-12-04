# MCP Tools

Every acting tool authenticates solely with `session_key`. Never pass session IDs or grant IDs.

- `capabilities(session_key?)`
  Callable without a grant (`session_key` is optional). Call this before `request_access` to see every grantable permission class and target format, GitHub repo policies, configured boxes and accounts, registered tokenized secrets (names, destinations, upgrade support), the commit signing public key (when configured), lifetimes, and—when `session_key` is provided—your own live grants.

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

- `ssh_certificate(session_key, public_key)`
  Signs an OpenSSH public key with the gateway's SSH CA and returns a short-lived user certificate bound to your live session (valid at most until the session's idle timeout).

- `docs(topic?)`
  Returns static gateway documentation for the named topic (or the index when omitted).

## GitHub Tools

All GitHub tools take `session_key` and `repo` (`owner/repo`). Numeric IDs (`number`, `run_id`, `job_id`) must be positive integers. Read tools return `author` and `author_association` on every item.

| Tool | Permission | Notes |
|---|---|---|
| `issue_view(session_key, repo, number, include_comments?)` | `github:read` | Read an issue and optionally its comments. |
| `pr_view(session_key, repo, number, include_comments?)` | `github:read` | Read a pull request and optionally its comments. |
| `ci_runs(session_key, repo, branch?, event?, status?, per_page?)` | `github:read` | List workflow runs for a repository. |
| `ci_log(session_key, repo, run_id \| job_id)` | `github:read` | Fetch a bounded failed-job excerpt of a run or job log. |
| `issue_comment(session_key, repo, number, body)` | `github:comment` | Comment on an issue (refuses pull requests). |
| `issue_create(session_key, repo, title, body?, labels?)` | `github:issue` | Create a new issue. |
| `issue_set_state(session_key, repo, number, state, state_reason?)` | `github:issue` | Set an issue's state (`open` or `closed`; refuses pull requests). |
| `pr_create(session_key, repo, title, head, base?, body?, draft?)` | `github:pr` | `head` must be under your session's `branch_prefix` (`agent/<session-id>/...`); `base` must be the repo's default branch. |
| `pr_edit(session_key, repo, number, title?, body?, state?)` | `github:pr` | Edit only pull requests created by this session. |
| `pr_comment(session_key, repo, number, body)` | `github:pr` | Comment only on pull requests created by this session. |
| `pr_merge(session_key, repo, number, method, expected_head_sha)` | `github:merge` | Merge within the granted target (`owner/repo`, `@branch` for base, or `#number`); fails if the head SHA moved. |
| `ci_rerun(session_key, repo, run_id)` | `github:ci-rerun` | Re-run a run whose head branch or PR is within the target; never re-runs `workflow_dispatch`, `schedule`, `release`, or tag runs. |
