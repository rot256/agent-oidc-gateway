# Real-GitHub end-to-end verification

`.github/workflows/real-github.yml` runs `TestRealGitHubE2E` against live
`github.com` (SSH and HTTPS REST/GraphQL) through an ephemeral Baxter process
and the compiled `bx` binary. It is a final sanity check before merging
`dev` into `main` and before publishing a release tag (called from
`.github/workflows/release.yml`), not a debugging loop. When a real-GitHub run
fails, reproduce the behaviour locally in the fakes and oracles first, add a
lower-layer test, fix the issue, and only then re-run against GitHub.

All callers (the `dev` -> `main` pull request, manual dispatch, and release
tags) share a single serial concurrency group (`real-github-e2e-serial`,
`cancel-in-progress: false`) so runs never collide on shared canary fixtures
and in-progress writes are never cancelled before cleanup runs. Every workflow
step has an explicit `timeout-minutes` bound (setup steps total 11 min, test
step 22 min with `go test -timeout 20m`, `if: always()` cleanup step 5 min, and
`if: always()` manifest artifact upload step 2 min), totaling 40 min inside the
45-minute job timeout so slow setup can never exhaust the cleanup or artifact
upload window.

## What the suite covers

Run the native proxy tests locally with a provisioned GitHub CLI before live verification.

```sh
GW_GH_ORACLE="$PWD/.oracle-gh/bin/gh" GW_REQUIRE_GH_ORACLE=1 \
  go test -v -race -count=1 -tags=e2e -run '^TestNativeGitHub' ./e2e
```

The local tests run native gh against simulated GitHub endpoints. They check
scoped reads and writes, denied requests, repository identity, response filtering and
the broader proxy grant. Verbose output pairs native `gh` requests with
`upstream` requests. It shows paths, query keys, GraphQL operations and
variable names. Headers, query values and request bodies are omitted.
For example, use `-run '^TestNativeGitHubScopedCommands/pr_create'` to inspect
the lookups and mutation for PR creation.

The [shared scenario](../e2e/github_scoped_scenario_test.go) runs the same
native commands locally and on the live canary. It checks each scoped
operation against the policy inventory and reads back the results of writes.

| Area | Operations |
|---|---|
| Repository | View metadata, branch README and draft release |
| Issues and pull requests | Create, list, view and comment on each |
| Workflows | List, view and dispatch an exact workflow, ref and input set |
| Runs | List, view, list jobs, view one job, read annotations and artifacts, rerun and verify the second attempt |

The live suite runs the complete scenario once with the classic token that
can read Checks. The agent has repository grants and never receives a GitHub
token or `github:full`. All three token profiles also exercise private repo
metadata, a signed push and the heartbeat README. Git checks cover fetch,
fast-forward pull, shallow and partial clones, submodules, signed tags,
collaborator repositories, refused pushes and deletion of disposable refs.

The test runner installs two reusable fixtures on the private canary if
absent. It places [the dispatch-only workflow](../e2e/testdata/baxter-canary.yml)
on the [default branch required by GitHub](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)
and creates the unpublished draft `baxter-e2e-draft`. It refuses to overwrite
conflicting fixtures. The workflow has no repository permissions and emits
one annotation without checking out code. The run name includes a unique
marker. Only that run can be selected for the rerun.

Each run records its temporary branch, issue and PR before creating them.
Cleanup verifies ownership, closes the PR and issue, and deletes the branch
only at the recorded commit. Closed discussions and Actions history stay
visible on GitHub. Review submissions, approvals, close and reopen are
checked locally as unsupported scoped commands.

## Required secrets and variables

All five secrets and `GW_E2E_GITHUB_COLLAB_REPO` are required. Missing any of
them fails the workflow immediately rather than skipping.

| Kind | Name | Value / scope |
| --- | --- | --- |
| Secret | `GW_E2E_GITHUB_SSH_KEY` | Unencrypted SSH private key registered as an **account-level authentication key** on `gw-test-user` (migrated from the earlier single-repo `gw-e2e-deploy` deploy key on `gw-test-user/GW-Canary` so one key can push/clone both `gw-test-user/GW-Canary` and `canary-owner/GW-Canary-Private`). |
| Secret | `GW_E2E_SIGNING_KEY` | Unencrypted SSH private key registered as a **signing key** on `gw-test-user`. |
| Secret | `GW_E2E_GITHUB_TOKEN` | Fine-grained PAT on `gw-test-user`, scoped only to `gw-test-user/GW-Canary`, with read/write on Actions, Contents, Issues, and Pull requests. |
| Secret | `GW_E2E_GITHUB_PAT` | Classic PAT on `gw-test-user` with `repo`, `workflow`, `project` (write), and `read:org`. |
| Secret | `GW_E2E_GITHUB_PAT_NOPROJECT` | Classic PAT on `gw-test-user` with exact scopes `repo` and `workflow` only (no project scopes, no org scopes, no extra scopes). |
| Variable | `GW_E2E_GITHUB_COLLAB_REPO` | Private repository owned by another account where `gw-test-user` is a push collaborator: `canary-owner/GW-Canary-Private`. No default. |
| Variable (optional) | `GW_E2E_GITHUB_REPO` | Canary repository slug. Defaults to `gw-test-user/GW-Canary`. |

## Setting up from scratch

1. **Create the dedicated test account** (`gw-test-user`) with 2FA enabled and
   no access to production repositories.
2. **Create the private canary repository** `gw-test-user/GW-Canary` (mixed
   case on purpose so case-insensitive repository handling stays exercised)
   with an initial commit on `main`, Issues and GitHub Actions enabled,
   and permission for the canary account to create the workflow on `main`.
3. **Create the private collaborator repository** `canary-owner/GW-Canary-Private`
   under a different account (replace `canary-owner` throughout with that account).
   For an empty repository with default branch `main`, preflight creates a
   permanent initial README commit. Existing repositories must have a valid
   default branch. The test never force-pushes the default branch.
   Invite `gw-test-user` as a collaborator with Write/Push access, and accept
   the invitation as `gw-test-user`.
4. **Generate two unencrypted Ed25519 SSH keypairs** (one for Git transport,
   one for commit signing):
   ```sh
   ssh-keygen -t ed25519 -N "" -f gw-e2e-ssh -C "gw-e2e-ssh"
   ssh-keygen -t ed25519 -N "" -f gw-e2e-signing -C "gw-e2e-signing"
   ```
   On `gw-test-user` (Settings -> SSH and GPG keys):
   - Add `gw-e2e-ssh.pub` as an **Authentication Key** (replacing any earlier
     single-repo deploy key `gw-e2e-deploy` on `gw-test-user/GW-Canary`,
     because GitHub forbids reusing a deploy key on `canary-owner/GW-Canary-Private`;
     remove the old deploy key first if reusing the same keypair).
   - Add `gw-e2e-signing.pub` as a **Signing Key**.
5. **Create the three GitHub tokens** as `gw-test-user`:
   - Fine-grained PAT (`GW_E2E_GITHUB_TOKEN`): repository access = only
     `gw-test-user/GW-Canary`; permissions = Actions (R/W), Contents (R/W),
     Issues (R/W), Pull requests (R/W).
   - Classic PAT (`GW_E2E_GITHUB_PAT`): scopes = `repo`, `workflow`,
     `project`, `read:org`.
   - Classic PAT (`GW_E2E_GITHUB_PAT_NOPROJECT`): scopes = `repo`, `workflow`
     only.
6. **Configure Actions secrets and variables** on the gateway repository:
   - Secrets: `GW_E2E_GITHUB_SSH_KEY` (`gw-e2e-ssh`), `GW_E2E_SIGNING_KEY`
     (`gw-e2e-signing`), `GW_E2E_GITHUB_TOKEN`, `GW_E2E_GITHUB_PAT`,
     `GW_E2E_GITHUB_PAT_NOPROJECT`.
   - Repository variable: `GW_E2E_GITHUB_COLLAB_REPO=canary-owner/GW-Canary-Private`.

## Running locally

Provision the pinned `gh` binary first, then run `TestRealGitHubE2E`:

```sh
python3 scripts/provision-oracle-tools.py \
  --manifest scripts/oracle-tools.json \
  --tool gh \
  --dest "$PWD/.oracle-gh"

GW_E2E_REAL_GITHUB=1 \
GW_GH_ORACLE="$PWD/.oracle-gh/bin/gh" \
GW_E2E_GITHUB_COLLAB_REPO="canary-owner/GW-Canary-Private" \
GW_E2E_GITHUB_SSH_KEY="$(cat /path/to/gw-e2e-ssh)" \
GW_E2E_SIGNING_KEY="$(cat /path/to/gw-e2e-signing)" \
GW_E2E_GITHUB_TOKEN="github_pat_..." \
GW_E2E_GITHUB_PAT="ghp_..." \
GW_E2E_GITHUB_PAT_NOPROJECT="ghp_..." \
go test -race -v -count=1 -tags=e2e -run '^TestRealGitHubE2E$' -timeout 20m ./e2e
```
