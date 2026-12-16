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

1. **Side-by-side comparison against pinned `gh 2.107.0`.** The workflow
   provisions the pinned `gh` binary from `scripts/oracle-tools.json` with
   SHA-256 verification (`scripts/provision-oracle-tools.py --tool gh`). For
   every `bx gh` read command (`repo view`, `issue list/view`, `pr
   list/view/diff/checks` and `statusCheckRollup` JSON, `run list/view`
   including `--verbose`, `--job`, `--log`, and `--log-failed`), the test runs
   both `bx gh` (through the ephemeral Bxtion) and native `gh 2.107.0` (with
   the exact same GitHub token, isolated environment, and telemetry disabled)
   and diffs exit code, stdout, and stderr byte for byte in text, `--json`,
   and TTY modes where Bxtion-routed. The harness tracks and asserts the
   exact inventory of required read commands per token and target repository
   (5 token/repository combinations total: primary repository on all three
   tokens, plus collaborator repository on the two classic tokens).
2. **Sequential token matrix with strict up-front slot validation.** Before
   any write, the test verifies all three tokens are distinct, rejects an
   empty default-branch SHA, distinguishes GitHub rate-limit 403/429 responses
   from missing access via `githubpolicy.RateLimitWait`, and validates each
   token's live profile and collaborator repository preflight:
   - `GW_E2E_GITHUB_TOKEN`: fine-grained personal access token scoped only to
     `gw-test-user/GW-Canary` (`Actions`, `Contents`, `Issues`, `Pull requests`
     read/write). Must send no `X-OAuth-Scopes` header and must be denied
     check-run reads (`HTTP 403`). Plain `pr view`, `pr view -c`, `pr checks`,
     `pr view --json statusCheckRollup`, and `pr list --json statusCheckRollup`
     all assert `bx gh`'s exact `502 checks_forbidden` refusal alongside
     native `gh`'s personal-access-token checks refusal; `pr view --json`
     omitting `statusCheckRollup` succeeds with byte-for-byte parity. Primary
     repository only (fine-grained PATs cannot target another user's personal
     repository).
   - `GW_E2E_GITHUB_PAT`: broad classic PAT on `gw-test-user` with `repo`,
     `workflow`, `project` (write), and `read:org` (or `write:org`/`admin:org`),
     and check-run read access. Exercises full side-by-side parity including
     `pr view` text/`-c`, `reviewRequests`, `projectItems`, and
     `statusCheckRollup`.
   - `GW_E2E_GITHUB_PAT_NOPROJECT`: classic PAT on `gw-test-user` with exact
     normalized scopes `repo` and `workflow` only (no project scopes, no org
     scopes, no extra scopes, matching a production Bxtion token) and
     check-run read access. Exercises:
     - scope fallback succeeding with full parity for `issue view` (text and
       `--json projectItems`), `pr view --json` without `reviewRequests`
       (including `projectItems` and `statusCheckRollup`), and `pr checks`;
     - the exact typed Bxtion `403 upstream_forbidden` refusal naming
       `read:org` for `pr view` text, `pr view -c`, and `pr view --json` with
       `reviewRequests`, while verifying native `gh` fails with GitHub's
       `read:org` scope error.
3. **Rule 97 unsupported-command refusal.** A stub `gh` first on `PATH` acts
   strictly as a tripwire that fails the test if `bx gh` ever delegates to
   native `gh`. `bx gh api` must exit 1 with empty stdout and the exact
   Bxtion unsupported-command refusal message.
4. **Write commands on throwaway objects with exact-inventory cleanup.** Each
   token pass allocates a per-run, per-token namespace
   (`agent/canary/write-run-<runID>-<token>-<nonce>-*` and
   `canary-probe/run-<runID>-<token>-<nonce>`). The branch prefix is literal
   because Bxtion assigns a fresh agent name at enrollment. Each pass
   records its disposable remote objects in a per-run, per-attempt cleanup
   inventory before creating them:
   - Pull requests: throwaway head and base branches (verified absent before
     creation and tracked with their expected commit SHAs), force push, `pr
     create --draft`, `pr edit`, `pr comment`, `pr review` (comment succeeds;
     self-approval, request-changes on own PR, and blank comment return `422
     upstream_rejected`, with read-only state verification and no diagnostic
     retry POST), `pr ready`, `pr close`, `pr reopen`, stale-head merge
     refusal, `pr merge --squash --match-head-commit`, a second throwaway
     `pr merge --squash` without `--match-head-commit` (head-SHA lookup path),
     and deletion of all throwaway branches.
   - Issues: `issue create` (with unique run marker in the body), `issue
     comment`, `issue close --reason "not planned"`, `issue reopen`, and
     `issue close` (leaving the throwaway issue closed; the dedicated read
     canary issue stays open and reused after verifying its title, body,
     author, and non-PR type).
   - Actions: `run rerun` and `run watch --exit-status` on the canary probe
     workflow.
   - Git shapes (first pass): `pull --ff-only`, shallow clone/deepen/unshallow,
     partial clone (`--filter=blob:none`), signed annotated tag verification,
     push and leased deletion by tag object SHA, submodule clone,
     and policy refusals against unique disposable out-of-grant refs (verified
     absent before attempt, with emergency cleanup on unexpected success) plus
     an unconfigured repository.
   - **Exact-inventory cleanup only:** No age- or prefix-based live sweep runs
     during `TestRealGitHubE2E`. Coordinated `t.Cleanup` (with a live context
     independent of `t.Context()`) and the `if: always()` workflow step
     (`scripts/cleanup-real-github-e2e.py --manifest "$GW_E2E_CLEANUP_MANIFEST"`)
     touch ONLY unretired entries from that run's own manifest:
     - owned PRs are explicitly closed and verified BEFORE deleting refs,
       matching exact head branch, recorded base branch, author, and title
       prefix, rechecking full identity immediately before closing and again
       when confirming closure; if a PR lookup (including HTTP 404 on a
       recorded PR), close, verification, or unnumbered lookup with an
       ambiguous open PR or malformed/missing PR number on the exact head
       branch fails, both linked refs are kept pending while unrelated fixtures
       continue to be cleaned;
     - a `merge_commit_sha` expands the linked base ref's allowed tips ONLY
       when the matching PR reports `merged: true` into that base, and is
       persisted onto the linked base ref in the manifest before retiring the
       PR so retries never lose the expected merge tip;
     - refs are deleted ONLY when `absent_before_create` was confirmed and ONLY
       via lease-checked `git push --force-with-lease=refs/<ref>:<sha> origin
       :refs/<ref>` on EVERY path (normal writes, in-process `t.Cleanup`,
       emergency refusal cleanup, and external `cleanup-real-github-e2e.py`),
       never falling back to unconditional REST `DELETE`; if the tip changed or
       lease-checked deletion is not possible, the entry stays pending for
       manual action;
     - issues are verified by exact title, marker, author, and non-PR type,
       collecting candidates from a stable listing before mutating and failing
       on incomplete pagination;
     - each manifest path is reserved exclusively (`O_CREATE|O_EXCL`), and
       retirement state is persisted atomically after each completed cleanup
       step;
     - any unretired GitHub Project draft entry in the manifest causes the
       external fallback script to exit non-zero rather than dropping the
       record;
     - on cleanup failure, the secret-free manifest is kept on disk and
       uploaded as a workflow artifact (`retention-days: 7`) so an operator can
       inspect pending records or rerun `scripts/cleanup-real-github-e2e.py`.
   - **Manual orphan removal (crashed runner):** Because canary fixtures live
     in disposable test repositories, an orphan left behind if a runner is lost
     before uploading its manifest is harmless and can be removed manually
     after checking every identity field (never act on a wildcard listing
     alone):
     1. Confirm in GitHub Actions that workflow run `<runID>` attempt
        `<attempt>` is `completed` and no longer running.
     2. Verify the full exact identity of every candidate fixture for the tuple
        `(<runID>a<attempt>, <token>, <nonce>)`:
        - **Pull requests:** exact head branch and exact paired base branch
          (`agent/canary/write-run-<runID>a<attempt>-<token>-<nonce>-head` ->
          `...-base`, or `...-mergehead` -> `...-mergebase`), exact author
          (`gw-test-user`), and exact title prefix
          (`gw-canary write probe [run:<runID>a<attempt> token:<token> id:<nonce>]`,
          with ` merge-no-sha` appended for the no-SHA merge pair).
        - **Branches:** exact full branch name with one of the generated roles
          (`head`, `base`, `mergehead`, `mergebase`, `collab`) under
          `agent/canary/write-run-<runID>a<attempt>-<token>-<nonce>-<role>`,
          and inspect the current remote tip commit SHA to confirm it belongs
          to that run before deleting.
        - **Tags:** exact tag name
          `canary-probe/run-<runID>a<attempt>-<token>-<nonce>` and expected
          target commit SHA.
        - **Issues:** confirm non-PR issue type (`pull_request` absent), exact
          author (`gw-test-user`), exact title
          `gw-canary write probe [run:<runID>a<attempt> token:<token> id:<nonce>]`,
          and exact body marker
          `gw-canary-owner: run=<runID>a<attempt> token=<token> id=<nonce>`.
        - **Projects drafts:** exact title
          `bx canary draft [run:<runID>a<attempt> token:<token> id:<nonce>]`
          and recorded item ID (if present in the uploaded manifest).
     3. Close matching open pull requests first and re-read each PR to confirm
        `state: closed` with matching identity before deleting either its head
        or base branch. Delete each branch or tag with a lease-checked push
        (`git push --force-with-lease=refs/<ref>:<observedSHA> origin :refs/<ref>`),
        then close any matching open non-PR issue. **Stop immediately and leave
        fixtures untouched if any identity check is uncertain, a current tip
        SHA is unexpected, or a PR closure cannot be verified.**
5. **Collaborator repository.** Both classic tokens run a focused read subset
   (`repo view` text/JSON/lowercase, `issue list`, `pr list`, optional `pr
   checks` comparing legitimate matching nonzero exits 0/1/8 when a PR is
   open, and `run list` in JSON, pipe, and TTY modes) plus a signed run-owned
   throwaway branch push, `repo view --branch`, signature verification, and
   branch delete against a private repository owned by another account
   (`GW_E2E_GITHUB_COLLAB_REPO`, value `canary-owner/GW-Canary-Private`) where
   `gw-test-user` is a push collaborator. Preflight verifies the collaborator
   repository is private and owned by a distinct account before writes begin.
   The fine-grained token skips this repository explicitly (primary-only).
6. **GitHub Projects hook.** The token-matrix harness exposes
   `realGitHubProjectsExtraRules` and `realGitHubProjectsHook` (plus
   `runRealGitHubProjectsReads` and `runRealGitHubProjectsWrites`) so Projects
   coverage plugs into the same per-token Bxtion and side-by-side `gh` oracle
   with disposable per-run draft items recorded in the cleanup inventory before
   every creation attempt (both broad and unscoped), pre-checked membership,
   specific refusal assertions on unscoped tokens, and explicit-context
   recovery.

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

## Output comparison and normalization

`ghResultsMatch` in `e2e/real_github_oracle_test.go` compares **stderr**,
**JSON**, **diffs**, **run logs**, **`repo view`**, **`issue view`**,
**`pr view`**, **`pr checks`**, **non-TTY list tables**, and all **completed
job/run durations** raw byte for byte with zero normalization.

Because `bx gh` always runs immediately before native `gh 2.107.0`, only
**forward** progression across one adjacent `ghFuzzyAgo` bucket boundary is
permitted (matching `cmd/bx/gh_render_extra.go`: switches at 60s, 60m, 24h,
30d where `29 days -> 1 month`, and 365d where `12 months -> 1 year`; backward
transitions and non-adjacent jumps such as `28 days -> 1 month`,
`11 months -> 1 year`, or `2 days -> 7 years` fail), and only in two exact
positions:

1. `ghCompareRunViewText` (`run view`, `run view --verbose`, `run view --job`):
   ONLY line index 2 (`Triggered via <event> <relative_time>`, anchored after
   the leading blank line on index 0 and run title header on index 1, followed
   by a blank line on index 3); every other line and every completed job
   duration is compared raw byte for byte.
2. `ghCompareTTYListTable` (TTY `issue list`, `pr list`, `run list`): ONLY the
   trailing dim relative-time column on each data row; all other columns,
   titles, IDs, and durations are compared raw byte for byte.

For `run view --log`, `compareRunLogStable` samples the archive's per-step log
availability before and after both raw commands, retries once if GitHub drops
per-step log files mid-pair, and requires exact byte-for-byte equality on
stable samples. For `run view --log-failed` on the passing probe run, a single
exact byte-for-byte comparison runs and requires empty stdout. Failure
diagnostics never print raw secrets, URL query strings, or unbounded private
log output.

## Expected API request count

Running the three tokens sequentially makes roughly **650 GitHub API requests**
per steady-state CI run (~190 on `GW_E2E_GITHUB_TOKEN`, ~230 on
`GW_E2E_GITHUB_PAT`, and ~230 on `GW_E2E_GITHUB_PAT_NOPROJECT`; ~700 once the
Projects hook is wired in), including up-front slot and collaborator preflight,
two merge paths, and exact-inventory verified ref/PR/issue cleanup. That stays
around 4.5% of GitHub's 5,000-request hourly limit per token (~13% combined
under `gw-test-user`).
