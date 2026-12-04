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

## Hetzner Cloud Permissions

Configured projects appear in `capabilities()` under `hetzner_projects`.

- `hcloud:read` (target `<project>`): all read (`GET`) operations in the project.
- `hcloud:write` (target `<project>` or `<project>[<label>=<value>]`):
  - `<project>`: read, create, modify, delete, and run non-dangerous actions across all core Cloud resources in the project.
  - `<project>[<label>=<value>]`: reads plus create, modify, delete, and non-dangerous actions only on resources carrying `<label>=<value>`. Created resources have the label injected (or must already carry it), and the label cannot be removed or changed. Cross-resource actions require every referenced resource (and any label selector) to be proven within scope.
- `hcloud:dangerous` (target `<project>` or `<project>[<label>=<value>]`): allows dangerous actions (`reset_password`, `request_console`, `enable_rescue`, `attach_iso`, `rebuild`, `disable_backup`, and `change_protection`) project-wide or on resources carrying `<label>=<value>`.

## Other Permissions

- `sign:commit` (target must be empty `""`): sign git commits as the owner.
- `token:use` (target `https://host[:port]` or `<secret>@https://host[:port]`): use a registered tokenized API secret bound to that exact destination.
- `ssh:<box>:<account>`, `ssh:<box>:<account>:exec`, `ssh:<box>:<account>:sftp` (target `<box>`): SSH access to a configured box as that account.
- `cloudflare:<scope>` (target a zone name such as `example.com`, or `account`), when Cloudflare is configured: call the Cloudflare API with a token the gateway mints for that one zone or the account. See the `cloudflare` docs topic.
