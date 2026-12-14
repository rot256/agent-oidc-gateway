#!/usr/bin/env python3
"""Manual orphan recovery for abandoned real-GitHub e2e fixtures.

This script is NEVER invoked automatically by TestRealGitHubE2E or CI.
Run it manually if a CI runner was lost before writing or uploading its
cleanup manifest.

Safety guarantees:
  - Matches ONLY strictly generated CI fixture names with allowed roles and
    full identity (numeric Actions run ID + attempt + token kind + 16-hex
    nonce + allowed role/marker). Local runs and lookalike names are skipped.
  - Queries the GitHub Actions API for each candidate run attempt on
    --workflow-repo and acts ONLY on runs confirmed `status == "completed"`
    with `updated_at` older than --min-age-hours (default 2 hours). Unknown,
    in-progress, queued, or unreadable runs are always skipped.
  - Collects all candidates from stable listings before mutating anything and
    reports incomplete pagination as an error (non-zero exit) instead of
    silently succeeding.
  - Closes owned PRs before deleting their branches; if PR lookup or closure
    fails, skips the associated branch ref and continues cleaning unrelated
    orphans.
  - Defaults to --dry-run; pass --apply to perform deletions/closures.
"""

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_ROLES = (
    "head|base|mergehead|mergebase|collab|"
    "refusal-default|refusal-foreign|refusal-tag"
)
TOKEN_KINDS = "fine-grained|classic-broad|classic-noproject"

RE_ORPHAN_BRANCH = re.compile(
    rf"^refs/heads/agent/canary/write-run-(\d+)a(\d+)-({TOKEN_KINDS})-([0-9a-f]{{16}})-({ALLOWED_ROLES})$"
)
RE_ORPHAN_TAG = re.compile(
    rf"^refs/tags/canary-probe/run-(\d+)a(\d+)-({TOKEN_KINDS})-([0-9a-f]{{16}})$"
)
RE_ORPHAN_ISSUE = re.compile(
    rf"^gw-canary write probe \[run:(\d+)a(\d+) token:({TOKEN_KINDS}) id:([0-9a-f]{{16}})\]$"
)

MAX_PAGES = 20
REQUEST_TIMEOUT = 15


def api_request(
    api_base: str,
    token: str,
    method: str,
    path: str,
    payload: dict | None = None,
) -> tuple[int, dict | list | None]:
    url = api_base.rstrip("/") + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "agent-oidc-gateway-e2e-orphan-recovery",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            raw = resp.read(1 << 20)
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        try:
            exc.read(1 << 16)
        except Exception:
            pass
        return exc.code, None


def repo_path(repo_slug: str) -> str:
    owner, repo = repo_slug.split("/", 1)
    return f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}"


def parse_rfc3339(ts: str) -> dt.datetime | None:
    if not ts:
        return None
    try:
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(ts)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def is_run_completed_and_old(
    api_base: str,
    workflow_token: str,
    workflow_repo: str,
    run_id: str,
    attempt: str,
    now: dt.datetime,
    min_age: dt.timedelta,
    cache: dict[tuple[str, str], tuple[bool, str]],
) -> tuple[bool, str]:
    key = (run_id, attempt)
    if key in cache:
        return cache[key]
    status, body = api_request(
        api_base,
        workflow_token,
        "GET",
        f"{repo_path(workflow_repo)}/actions/runs/{run_id}/attempts/{attempt}",
    )
    if status != 200 or not isinstance(body, dict):
        res = (False, f"unknown or unreadable Actions run {run_id} attempt {attempt} (HTTP {status})")
        cache[key] = res
        return res
    if body.get("status") != "completed":
        res = (False, f"Actions run {run_id} attempt {attempt} status={body.get('status')!r}")
        cache[key] = res
        return res
    completed_at = parse_rfc3339(str(body.get("updated_at") or ""))
    if completed_at is None:
        res = (False, f"Actions run {run_id} attempt {attempt} missing valid updated_at")
        cache[key] = res
        return res
    age = now - completed_at
    if age < min_age:
        res = (False, f"Actions run {run_id} attempt {attempt} completed only {age} ago (< {min_age})")
        cache[key] = res
        return res
    res = (True, f"completed {age} ago")
    cache[key] = res
    return res


def full_pr_prefix(run_id: str, attempt: str, token_kind: str, nonce: str) -> str:
    return f"gw-canary write probe [run:{run_id}a{attempt} token:{token_kind} id:{nonce}]"


def full_issue_marker(run_id: str, attempt: str, token_kind: str, nonce: str) -> str:
    return f"gw-canary-owner: run={run_id}a{attempt} token={token_kind} id={nonce}"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Manually recover orphaned real-GitHub e2e fixtures from completed CI runs."
    )
    parser.add_argument("--canary-repo", required=True, help="Canary repository slug (OWNER/REPO)")
    parser.add_argument("--workflow-repo", required=True, help="Workflow repository slug for Actions API lookup (OWNER/REPO)")
    parser.add_argument("--author", help="Expected author login (defaults to canary repo owner)")
    parser.add_argument("--min-age-hours", type=float, default=2.0, help="Minimum hours since Actions run completion (default: 2.0)")
    parser.add_argument("--api-base", default="https://api.github.com", help="GitHub API base URL")
    parser.add_argument("--now", help="Override current UTC timestamp (RFC3339, for testing)")
    parser.add_argument("--apply", action="store_true", help="Perform mutations (default is dry-run)")
    args = parser.parse_args()

    canary_token = os.environ.get("GW_E2E_GITHUB_PAT", "").strip()
    if not canary_token:
        print("ERROR: GW_E2E_GITHUB_PAT environment variable is required", file=sys.stderr)
        return 2
    workflow_token = os.environ.get("GITHUB_TOKEN", "").strip() or canary_token
    author = (args.author or args.canary_repo.split("/", 1)[0]).strip()
    now = parse_rfc3339(args.now) if args.now else dt.datetime.now(dt.timezone.utc)
    if now is None:
        print(f"ERROR: invalid --now timestamp {args.now!r}", file=sys.stderr)
        return 2
    min_age = dt.timedelta(hours=args.min_age_hours)

    run_cache: dict[tuple[str, str], tuple[bool, str]] = {}
    errors: list[str] = []
    actions: list[str] = []

    # 1. Collect candidate branches and tags from stable listings first.
    ref_candidates: list[dict] = []
    for prefix, pattern, is_branch in (
        ("heads/agent/canary/write-run-", RE_ORPHAN_BRANCH, True),
        ("tags/canary-probe/run-", RE_ORPHAN_TAG, False),
    ):
        status, refs = api_request(
            args.api_base, canary_token, "GET", f"{repo_path(args.canary_repo)}/git/matching-refs/{prefix}"
        )
        if status != 200 or not isinstance(refs, list):
            errors.append(f"list matching-refs {prefix}: HTTP {status}")
            continue
        for item in refs:
            full_ref = item.get("ref") or ""
            m = pattern.match(full_ref)
            if not m:
                continue
            run_id, attempt, token_kind, nonce = m.group(1), m.group(2), m.group(3), m.group(4)
            ok, reason = is_run_completed_and_old(
                args.api_base, workflow_token, args.workflow_repo, run_id, attempt, now, min_age, run_cache
            )
            if not ok:
                print(f"skip {full_ref}: {reason}")
                continue
            ref_candidates.append(
                {
                    "full_ref": full_ref,
                    "trimmed_ref": full_ref.removeprefix("refs/"),
                    "is_branch": is_branch,
                    "branch": full_ref.removeprefix("refs/heads/") if is_branch else "",
                    "run_id": run_id,
                    "attempt": attempt,
                    "token_kind": token_kind,
                    "nonce": nonce,
                    "pr_prefix": full_pr_prefix(run_id, attempt, token_kind, nonce),
                }
            )

    # 2. Collect ALL candidate open issues from a stable paginated listing
    #    BEFORE closing anything; report incomplete pagination as an error.
    issue_candidates: list[dict] = []
    seen_issues: set[int] = set()
    issues_complete = False
    for page in range(1, MAX_PAGES + 1):
        status, items = api_request(
            args.api_base,
            canary_token,
            "GET",
            f"{repo_path(args.canary_repo)}/issues?state=open&per_page=100&page={page}",
        )
        if status != 200 or not isinstance(items, list):
            errors.append(f"list open issues page {page}: HTTP {status}")
            break
        for item in items:
            if item.get("pull_request") is not None:
                continue
            user_login = (item.get("user") or {}).get("login", "")
            if user_login.lower() != author.lower():
                continue
            title = item.get("title") or ""
            m = RE_ORPHAN_ISSUE.match(title)
            if not m:
                continue
            run_id, attempt, token_kind, nonce = m.group(1), m.group(2), m.group(3), m.group(4)
            marker = full_issue_marker(run_id, attempt, token_kind, nonce)
            if marker not in (item.get("body") or ""):
                continue
            num = item.get("number")
            if not isinstance(num, int) or num in seen_issues:
                continue
            ok, reason = is_run_completed_and_old(
                args.api_base, workflow_token, args.workflow_repo, run_id, attempt, now, min_age, run_cache
            )
            if not ok:
                print(f"skip issue #{num}: {reason}")
                continue
            seen_issues.add(num)
            issue_candidates.append(
                {
                    "number": num,
                    "title": title,
                    "marker": marker,
                }
            )
        if len(items) < 100:
            issues_complete = True
            break
    if not issues_complete and not any("list open issues" in e for e in errors):
        errors.append(
            f"incomplete issue pagination on {args.canary_repo}: reached {MAX_PAGES} full pages"
        )

    # 3. Apply (or print dry-run): close owned PRs before deleting refs; skip a
    #    ref if its PR lookup/close fails.
    canary_owner, _ = args.canary_repo.split("/", 1)
    for rc in ref_candidates:
        pr_blocked = False
        if rc["is_branch"]:
            head_q = urllib.parse.quote(f"{canary_owner}:{rc['branch']}", safe="")
            pr_nums: list[int] = []
            pr_complete = False
            for page in range(1, MAX_PAGES + 1):
                status, prs = api_request(
                    args.api_base,
                    canary_token,
                    "GET",
                    f"{repo_path(args.canary_repo)}/pulls?state=open&head={head_q}&per_page=100&page={page}",
                )
                if status != 200 or not isinstance(prs, list):
                    errors.append(f"list open PRs for {rc['branch']}: HTTP {status}")
                    pr_blocked = True
                    break
                for pr in prs:
                    pr_head = (pr.get("head") or {}).get("ref", "")
                    pr_user = (pr.get("user") or {}).get("login", "")
                    pr_title = pr.get("title") or ""
                    num = pr.get("number")
                    if (
                        isinstance(num, int)
                        and pr_head == rc["branch"]
                        and pr_user.lower() == author.lower()
                        and pr_title.startswith(rc["pr_prefix"])
                    ):
                        pr_nums.append(num)
                if len(prs) < 100:
                    pr_complete = True
                    break
            if not pr_blocked and not pr_complete:
                errors.append(f"incomplete PR pagination for {rc['branch']}")
                pr_blocked = True

            if not pr_blocked:
                for num in pr_nums:
                    if not args.apply:
                        actions.append(f"dry-run: close PR {args.canary_repo}#{num} ({rc['branch']})")
                        continue
                    ps, _ = api_request(
                        args.api_base,
                        canary_token,
                        "PATCH",
                        f"{repo_path(args.canary_repo)}/pulls/{num}",
                        {"state": "closed"},
                    )
                    if ps != 200:
                        errors.append(f"close PR {args.canary_repo}#{num}: HTTP {ps}")
                        pr_blocked = True
                        break
                    vs, verified = api_request(
                        args.api_base,
                        canary_token,
                        "GET",
                        f"{repo_path(args.canary_repo)}/pulls/{num}",
                    )
                    if vs != 200 or not isinstance(verified, dict) or verified.get("state") != "closed":
                        errors.append(f"verify PR {args.canary_repo}#{num} closed: HTTP {vs}")
                        pr_blocked = True
                        break
                    actions.append(f"closed PR {args.canary_repo}#{num} ({rc['branch']})")

        if pr_blocked:
            errors.append(f"skipped ref {rc['full_ref']}: PR cleanup failed")
            continue
        if not args.apply:
            actions.append(f"dry-run: delete {rc['full_ref']}")
            continue
        ds, _ = api_request(
            args.api_base,
            canary_token,
            "DELETE",
            f"{repo_path(args.canary_repo)}/git/refs/{rc['trimmed_ref']}",
        )
        if ds == 204:
            actions.append(f"deleted {rc['full_ref']}")
        elif ds in (404, 422):
            gs, _ = api_request(
                args.api_base,
                canary_token,
                "GET",
                f"{repo_path(args.canary_repo)}/git/ref/{rc['trimmed_ref']}",
            )
            if gs == 404:
                actions.append(f"already absent {rc['full_ref']}")
            else:
                errors.append(f"DELETE {rc['full_ref']} returned HTTP {ds} and ref still exists (GET {gs})")
        else:
            errors.append(f"DELETE {rc['full_ref']}: HTTP {ds}")

    # 4. Close collected candidate issues, re-verifying identity at mutation time.
    for ic in issue_candidates:
        num = ic["number"]
        if not args.apply:
            actions.append(f"dry-run: close issue {args.canary_repo}#{num} ({ic['title']})")
            continue
        gs, item = api_request(
            args.api_base, canary_token, "GET", f"{repo_path(args.canary_repo)}/issues/{num}"
        )
        if gs == 404:
            continue
        if gs != 200 or not isinstance(item, dict):
            errors.append(f"recheck issue {args.canary_repo}#{num}: HTTP {gs}")
            continue
        if (
            item.get("pull_request") is not None
            or item.get("title") != ic["title"]
            or ic["marker"] not in (item.get("body") or "")
            or ((item.get("user") or {}).get("login", "").lower() != author.lower())
        ):
            errors.append(f"refusing to close issue {args.canary_repo}#{num}: identity mismatch")
            continue
        if item.get("state") != "open":
            continue
        ps, _ = api_request(
            args.api_base,
            canary_token,
            "PATCH",
            f"{repo_path(args.canary_repo)}/issues/{num}",
            {"state": "closed"},
        )
        if ps != 200:
            errors.append(f"close issue {args.canary_repo}#{num}: HTTP {ps}")
            continue
        actions.append(f"closed issue {args.canary_repo}#{num}")

    for act in actions:
        print(act)
    if errors:
        print("orphan recovery errors:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
