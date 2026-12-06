# Permissions and Targets

Grants hold exact `(permission, target)` pairs rather than a Cartesian product.

## Target Matching

- `owner/repo` covers every branch and pull request of that repository.
- `owner/repo@branch` covers that branch only (and, for `github:merge` and `github:ci-rerun`, pull requests whose base branch is that branch).
- `owner/repo#123` covers pull request `#123` only.
- Use GitHub's exact `owner/repo` spelling for requests and operations. GitHub grants pin the repository's numeric ID, so a repository created under the same name needs a fresh grant. Branch names are case-sensitive.
- **Exact targets only (no wildcards):** `request_access` requires concrete targets and rejects wildcards (for example, you cannot request `acme/*` or `acme/app@*`).

## GitHub Permissions

Targets must be one of `owner/name`, `owner/name@branch`, or `owner/name#123`:
- `github:read` (target `owner/repo`): fetch and read PRs, issues, CI runs, and CI logs. SSH fetch requires repo-wide read because it serves the entire mirror.
- `github:write` (target `owner/repo` or `owner/repo@branch` for SSH pushes): push to branches under your session prefix. The prefix is `branch_prefix` from `request_access` or `capabilities(session_key)` (`agent/<session-id>/`); use it verbatim, for example `agent/3f9c.../fix-typo`. Every updated branch needs a covering grant (a repo-wide `owner/repo` grant covers them all).
- `github:pr`: create PRs from your session branches, and edit/comment on PRs you created.
- `github:comment`: comment on issues.
- `github:merge`: merge PRs within the granted target (repo, base branch, or PR number).
- `github:ci-rerun`: re-run workflow runs within the granted target (repo, base branch, or PR number).
- `github:issue`: create issues and update issue state.

## Hetzner Cloud Permissions

Configured projects appear in `capabilities()` under `hetzner_projects`.

- `hcloud:read` (target `<project>`): all read (`GET`) operations in the project.
- `hcloud:write` (target `<project>` or `<project>[<label>=<value>]`):
  - `<project>`: read, create, modify, delete, and run non-dangerous actions across all core Cloud resources in the project. Managed certificates require a covering `hcloud:dns` grant; Robot vSwitch binding (`vswitch_id` / `expose_routes_to_vswitch`) requires an unscoped `hcloud:dangerous` grant.
  - `<project>[<label>=<value>]`: reads plus create, modify, delete, and non-dangerous actions only on resources carrying `<label>=<value>`. Created resources have the label injected (or must already carry it), and the agent may set only the ownership label plus keys configured in `hetzner.projects.<name>.agent_label_keys` (default empty), preventing enrollment into foreign label-selector pools. Pre-existing non-allowed labels and the ownership label cannot be removed or changed. Cross-resource actions verify every referenced resource (including disk images, SSH keys, Primary IPs, and attached consumers), refuse direct-IP load-balancer targets, and refuse label selectors that cannot be proven within scope. Deleting a server requires everything attached to it to be in scope. A scoped grant must use a key declared in the project's `scope_label_keys`. Only a matching scoped create can set a reserved label. All updates must preserve reserved labels, including under project-wide grants.
  - Volume contents: `hcloud:write` can detach a volume and attach it to another server it controls, which gives access to the volume's contents without `hcloud:dangerous`. With a project-wide write grant this covers every volume in the project.
- `hcloud:dangerous` (target `<project>` or `<project>[<label>=<value>]`): allows dangerous actions (`reset_password`, `request_console`, `enable_rescue`, `attach_iso`, `rebuild`, `create_image`, `enable_backup`, `disable_backup`, `change_protection`, creating a server from a snapshot or backup image, deleting a server with backups or a backup image, unscoped Robot vSwitch coupling, zone create/delete, and `import_zonefile`) project-wide or on resources carrying `<label>=<value>`. Snapshots and backups hold server disk contents, so `hcloud:write` alone cannot create, enable, or boot from them. When paired with a label-scoped `hcloud:write` grant, `hcloud:dangerous` is intersected with that write grant's label scope and is never broader. Note that credentials, SSH keys, and disk snapshots created in Hetzner outlive the gateway grant and are not revoked automatically when the grant ends.
- `hcloud:dns` (target `<project>/<zone>` or `<project>/<zone>/<record-name>`): allows DNS zone and RRSet changes limited to `<zone>`, or RRSet-only changes limited to `<record-name>` inside `<zone>`, enforced from both URL paths and request bodies (numeric zone IDs are resolved to canonical zone names before forwarding). Record-scoped grants cannot create, change, or delete `NS`, `SOA`, or `DS` records, receive minimal zone metadata, and cannot read project-wide `/actions/{id}` endpoints (which require `hcloud:read`). Creating or deleting a zone, `change_protection`, and `import_zonefile` require both a covering `hcloud:dns` grant and `hcloud:dangerous`. Secondary zone TSIG keys are redacted from every zone response. `hcloud:dns` never changes zone labels; changing them requires `hcloud:write` and follows its label rules. Managed TLS certificates require `hcloud:dns` covering every domain in `domain_names`, judged on the most specific zone in the project that hosts each name; a wildcard also needs coverage of the apex of each hosted zone directly below it. Record-scoped grants read only minimal zone metadata and their own RRSets.
- `hetzner:storage:read` (target `<project>`): all read (`GET`) operations for Storage Boxes, snapshots, subaccounts, and folders on `/hetzner/<project>/v1/...`.
- `hetzner:storage:write` (target `<project>` or `<project>[<label>=<value>]`): reads plus non-dangerous modifications, deletes, snapshots, snapshot plan updates, and type changes on Storage Boxes (when label-scoped, gated by the Storage Box's labels with ownership-label injection, `agent_label_keys` allowlist, and immutability; label updates on snapshots and subaccounts also keep the child's own existing labels). Snapshot and subaccount operations must name a child of the box in the path; `rollback_snapshot` takes the snapshot's numeric ID.
- `hetzner:storage:dangerous` (target `<project>` or `<project>[<label>=<value>]`): allows creating Storage Boxes and subaccounts, password resets, access-settings changes, home-directory changes, snapshot rollbacks, and protection changes (`POST /storage_boxes`, `POST /storage_boxes/{id}/subaccounts`, `reset_password`, `update_access_settings`, `rollback_snapshot`, `change_protection`, `change_home_directory`, `reset_subaccount_password`). Intersected with any accompanying label-scoped `hetzner:storage:write` grant. File-access credentials (Storage Box passwords, SSH keys, and subaccounts) outlive the gateway grant and are not revoked automatically when the grant ends. Inference token endpoints on `api.hetzner.com` are always refused.

## Approval-Free Rules Versus Targets

`approval_free` in `capabilities()` lists rules the owner pre-approved. They may contain wildcards (`github:read *`) that you cannot put in a request. Request the exact pair (`github:read acme/widgets`); if a rule covers it, it is granted immediately and returned in `auto_granted_pairs`. See `flow`.

## Other Permissions

- `sign:commit` (target must be empty `""`): sign Git commits that match the configured author and committer identity.
- `token:use` (target `https://host[:port]` or `<secret>@https://host[:port]`): use a registered tokenized API secret bound to that exact destination.
- `ssh:<box>:<account>`, `ssh:<box>:<account>:exec`, `ssh:<box>:<account>:sftp` (target always the bare `<box>`, for example permission `ssh:box1:agent` with target `box1`): SSH access to a configured box as that account. The permission without a mode suffix covers both `exec` and `sftp`; the suffixed forms narrow it to one mode. The SSH user name is `<box>+<account>`.
- `aws:assume` (target `<template>` or `<template>@<exact-resource-arn>`), when AWS is configured. Obtain temporary AWS credentials. Templates with `source_ip_from_agent` require a single public IPv4 or IPv6 `source_ip` field on the pair. Use the template's `aws:<template>` docs topic for setup, the credentials URI, Region and trust (`AWS_CA_BUNDLE`) settings, and credential lifetimes.
- `cloudflare:<scope>` (target a zone name such as `example.com`, or `account`), when Cloudflare is configured: call the Cloudflare API with a token the gateway mints for that one zone or the account. See the `cloudflare` docs topic.
