# Permissions and Targets

Grants hold exact `(permission, target)` pairs rather than a Cartesian product.

## Target Matching

- `owner/repo` covers every branch and pull request of that repository.
- `owner/repo@branch` covers that branch only (and, for `github:merge` and `github:ci-rerun`, pull requests whose base branch is that branch).
- `owner/repo#123` covers pull request `#123` only.
- `owner` and `repo` are case-insensitive; branch names are exact and case-sensitive.
- **Exact targets only (no wildcards):** `request_access` requires concrete targets and rejects wildcards (for example, you cannot request `acme/*` or `acme/app@*`).

## GitHub Permissions

Targets must be one of `owner/name`, `owner/name@branch`, or `owner/name#123`:
- `github:read`: fetch and read PRs, issues, CI runs, and CI logs.
- `github:write`: push to your session branch prefix (`agent/<session-id>/...`).
- `github:pr`: create PRs from your session branches, and edit/comment on PRs you created.
- `github:comment`: comment on issues.
- `github:merge`: merge PRs within the granted target (repo, base branch, or PR number).
- `github:ci-rerun`: re-run workflow runs within the granted target (repo, base branch, or PR number).
- `github:issue`: create issues and update issue state.

## Other Permissions

- `sign:commit` (target must be empty `""`): sign git commits as the owner.
- `token:use` (target `https://host[:port]` or `<secret>@https://host[:port]`): use a registered tokenized API secret bound to that exact destination.
- `ssh:<box>:<account>`, `ssh:<box>:<account>:exec`, `ssh:<box>:<account>:sftp` (target `<box>`): SSH access to a configured box as that account.
- `cloudflare:<scope>` (target a zone name such as `example.com`, or `account`), when Cloudflare is configured: call the Cloudflare API with a token the gateway mints for that one zone or the account. See the `cloudflare` docs topic.
