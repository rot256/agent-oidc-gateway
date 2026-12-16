# Real-GitHub end-to-end verification

`.github/workflows/real-github.yml` runs `TestRealGitHubE2E` against live
`github.com` (SSH and HTTPS REST/GraphQL) through an ephemeral Bxtion process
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

The release smoke test uses native gh through
Bxtion with repository grants. It checks private repository metadata and
reads the heartbeat README after pushing a signed commit. It also checks
GitHub signature verification, collaborator repositories, Git transport
variants, refused pushes and cleanup of disposable refs. The test never
gives the native CLI a provider token. Typed API operations are tested
independently of the CLI.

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
   with an initial commit on `main` and GitHub Actions enabled.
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
