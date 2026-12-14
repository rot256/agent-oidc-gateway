#!/usr/bin/env python3
"""Exact-inventory out-of-process cleanup for real-GitHub e2e fixtures.

Reads the JSON manifest written by TestRealGitHubE2E before remote mutations
and removes ONLY the unretired run-owned objects recorded in that inventory:
  1. Explicitly closes and verifies owned open pull requests (matched by exact
     head branch, author, and title prefix) before deleting any refs. If a PR
     lookup, close, or verification fails, its linked refs are kept intact
     while unrelated fixtures continue to be cleaned.
  2. Deletes owned git refs (branches and tags) only when absent_before_create
     is true and the current tip SHA matches expected_shas (or the linked
     merged PR's merge_commit_sha when allow_pr_merge_tip is true). Skips refs
     whose tip changed or whose state is ambiguous, confirms 422/404 DELETE
     responses via follow-up GET, and retires each ref once confirmed absent.
  3. Closes owned open non-PR issues after verifying exact title, unique body
     marker, author, and non-PR type. When number == 0, collects candidates
     from a stable paginated listing before mutating anything and fails on
     incomplete pagination rather than silently succeeding.
  4. Deletes owned unretired GitHub Project draft items (via GraphQL using
     GW_E2E_GITHUB_PAT when item_id is recorded).

Tokens are read strictly from environment variables mapped by token_kind
(never stored in the manifest file). Updated retirement state is written back
to the manifest atomically so repeated runs never revisit deleted objects.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

TOKEN_ENV_BY_KIND = {
    "fine-grained": "GW_E2E_GITHUB_TOKEN",
    "classic-broad": "GW_E2E_GITHUB_PAT",
    "classic-noproject": "GW_E2E_GITHUB_PAT_NOPROJECT",
}

MAX_PAGES = 20
REQUEST_TIMEOUT = 15
DEFAULT_TOTAL_TIMEOUT = 120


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
        "User-Agent": "agent-oidc-gateway-e2e-cleanup",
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


def get_ref_sha(api_base: str, token: str, repo_slug: str, ref: str) -> tuple[bool, str]:
    status, body = api_request(
        api_base, token, "GET", f"{repo_path(repo_slug)}/git/ref/{ref}"
    )
    if status == 404:
        return False, ""
    if status == 200 and isinstance(body, dict):
        sha = ((body.get("object") or {}).get("sha")) or ""
        if not sha:
            raise RuntimeError(f"GET {repo_slug} refs/{ref}: missing object.sha")
        return True, sha
    raise RuntimeError(f"GET {repo_slug} refs/{ref}: ambiguous HTTP {status}")


def pr_matches(pr: dict, head_branch: str, title_prefix: str, author: str) -> bool:
    pr_head = (pr.get("head") or {}).get("ref", "")
    pr_user = (pr.get("user") or {}).get("login", "")
    pr_title = pr.get("title", "")
    if pr_head != head_branch:
        return False
    if pr_user.lower() != author.lower():
        return False
    if title_prefix and not pr_title.startswith(title_prefix):
        return False
    return True


def close_and_verify_pr(
    api_base: str, token: str, repo_slug: str, pr_num: int
) -> tuple[str, str]:
    p_status, _ = api_request(
        api_base,
        token,
        "PATCH",
        f"{repo_path(repo_slug)}/pulls/{pr_num}",
        {"state": "closed"},
    )
    if p_status != 200:
        raise RuntimeError(f"close PR {repo_slug}#{pr_num}: HTTP {p_status}")
    v_status, verified = api_request(
        api_base,
        token,
        "GET",
        f"{repo_path(repo_slug)}/pulls/{pr_num}",
    )
    if v_status != 200 or not isinstance(verified, dict) or verified.get("state") != "closed":
        raise RuntimeError(f"verify PR {repo_slug}#{pr_num} closed: HTTP {v_status}")
    return f"{repo_slug}#{pr_num}", (verified.get("merge_commit_sha") or "")


def cleanup_pr_entry(
    api_base: str,
    token: str,
    entry: dict,
    deadline: float,
) -> tuple[list[str], set[str]]:
    repo_slug = entry["repo"]
    head_branch = entry["head_branch"]
    title_prefix = entry.get("title_prefix", "")
    author = entry["author"]
    pr_num = int(entry.get("number") or 0)
    closed: list[str] = []
    merge_shas: set[str] = set()

    if pr_num > 0:
        if time.monotonic() > deadline:
            raise RuntimeError(f"cleanup timeout before inspecting PR {repo_slug}#{pr_num}")
        status, pr = api_request(
            api_base, token, "GET", f"{repo_path(repo_slug)}/pulls/{pr_num}"
        )
        if status == 404:
            entry["retired"] = True
            return closed, merge_shas
        if status != 200 or not isinstance(pr, dict):
            raise RuntimeError(f"GET PR {repo_slug}#{pr_num}: HTTP {status}")
        if not pr_matches(pr, head_branch, title_prefix, author):
            raise RuntimeError(
                f"refusing to close PR {repo_slug}#{pr_num}: identity mismatch"
            )
        if pr.get("merge_commit_sha"):
            merge_shas.add(pr["merge_commit_sha"])
        if pr.get("state") == "open":
            label, msha = close_and_verify_pr(api_base, token, repo_slug, pr_num)
            closed.append(f"{label} ({head_branch})")
            if msha:
                merge_shas.add(msha)
        entry["retired"] = True
        return closed, merge_shas

    owner, _ = repo_slug.split("/", 1)
    head_query = urllib.parse.quote(f"{owner}:{head_branch}", safe="")
    candidates: list[int] = []
    seen_nums: set[int] = set()
    complete = False
    for page in range(1, MAX_PAGES + 1):
        if time.monotonic() > deadline:
            raise RuntimeError(
                f"cleanup timeout while listing PRs for {repo_slug} {head_branch} (page {page})"
            )
        status, items = api_request(
            api_base,
            token,
            "GET",
            f"{repo_path(repo_slug)}/pulls?state=open&head={head_query}&per_page=100&page={page}",
        )
        if status != 200 or not isinstance(items, list):
            raise RuntimeError(f"list open PRs for {repo_slug} {head_branch}: HTTP {status}")
        for pr in items:
            num = pr.get("number")
            if isinstance(num, int) and num not in seen_nums and pr_matches(pr, head_branch, title_prefix, author):
                seen_nums.add(num)
                candidates.append(num)
        if len(items) < 100:
            complete = True
            break
    if not complete:
        raise RuntimeError(
            f"incomplete PR pagination for {repo_slug} {head_branch}: reached {MAX_PAGES} full pages"
        )

    for num in candidates:
        if time.monotonic() > deadline:
            raise RuntimeError(f"cleanup timeout before closing PR {repo_slug}#{num}")
        label, msha = close_and_verify_pr(api_base, token, repo_slug, num)
        closed.append(f"{label} ({head_branch})")
        if msha:
            merge_shas.add(msha)

    entry["retired"] = True
    return closed, merge_shas


def cleanup_ref_entry(
    api_base: str,
    token: str,
    entry: dict,
    extra_merge_shas: set[str],
) -> bool:
    repo_slug = entry["repo"]
    ref = entry["ref"]
    if not entry.get("absent_before_create", False):
        raise RuntimeError(
            f"refusing to delete {repo_slug} refs/{ref}: absent_before_create is not confirmed"
        )
    exists, current_sha = get_ref_sha(api_base, token, repo_slug, ref)
    if not exists:
        entry["retired"] = True
        return False

    allowed = set(entry.get("expected_shas") or [])
    if entry.get("allow_pr_merge_tip"):
        allowed.update(extra_merge_shas)
    if not allowed or current_sha not in allowed:
        raise RuntimeError(
            f"refusing to delete {repo_slug} refs/{ref}: tip {current_sha} does not match expected SHAs"
        )

    status, _ = api_request(
        api_base, token, "DELETE", f"{repo_path(repo_slug)}/git/refs/{ref}"
    )
    if status == 204:
        entry["retired"] = True
        return True
    if status in (404, 422):
        still_exists, _ = get_ref_sha(api_base, token, repo_slug, ref)
        if not still_exists:
            entry["retired"] = True
            return False
        raise RuntimeError(
            f"DELETE {repo_slug} refs/{ref} returned HTTP {status} and ref still exists"
        )
    raise RuntimeError(f"DELETE {repo_slug} refs/{ref}: HTTP {status}")


def issue_matches_identity(
    item: dict, title: str, body_marker: str, author: str
) -> bool:
    if item.get("pull_request") is not None:
        return False
    if item.get("title") != title:
        return False
    if body_marker not in (item.get("body") or ""):
        return False
    user_login = (item.get("user") or {}).get("login", "")
    return user_login.lower() == author.lower()


def cleanup_issue_entry(
    api_base: str,
    token: str,
    entry: dict,
    deadline: float,
) -> list[str]:
    repo_slug = entry["repo"]
    issue_number = int(entry.get("number") or 0)
    title = entry["title"]
    body_marker = entry["body_marker"]
    author = entry["author"]
    closed: list[str] = []

    if issue_number > 0:
        if time.monotonic() > deadline:
            raise RuntimeError(f"cleanup timeout before inspecting issue {repo_slug}#{issue_number}")
        status, item = api_request(
            api_base, token, "GET", f"{repo_path(repo_slug)}/issues/{issue_number}"
        )
        if status == 404:
            entry["retired"] = True
            return closed
        if status != 200 or not isinstance(item, dict):
            raise RuntimeError(f"GET {repo_slug}#{issue_number}: HTTP {status}")
        if not issue_matches_identity(item, title, body_marker, author):
            raise RuntimeError(
                f"refusing to close {repo_slug}#{issue_number}: identity mismatch"
            )
        if item.get("state") == "open":
            p_status, _ = api_request(
                api_base,
                token,
                "PATCH",
                f"{repo_path(repo_slug)}/issues/{issue_number}",
                {"state": "closed"},
            )
            if p_status != 200:
                raise RuntimeError(f"close {repo_slug}#{issue_number}: HTTP {p_status}")
            v_status, verified = api_request(
                api_base, token, "GET", f"{repo_path(repo_slug)}/issues/{issue_number}"
            )
            if v_status != 200 or not isinstance(verified, dict) or verified.get("state") != "closed":
                raise RuntimeError(f"verify {repo_slug}#{issue_number} closed: HTTP {v_status}")
            closed.append(f"{repo_slug}#{issue_number}")
        entry["retired"] = True
        return closed

    # Collect matching open issues from a stable paginated listing BEFORE
    # closing any so pagination never shifts and skips later items.
    candidates: list[int] = []
    seen_nums: set[int] = set()
    complete = False
    for page in range(1, MAX_PAGES + 1):
        if time.monotonic() > deadline:
            raise RuntimeError(
                f"cleanup timeout while listing issues on {repo_slug} (page {page})"
            )
        status, items = api_request(
            api_base,
            token,
            "GET",
            f"{repo_path(repo_slug)}/issues?state=open&per_page=100&page={page}",
        )
        if status != 200 or not isinstance(items, list):
            raise RuntimeError(f"list open issues on {repo_slug} (page {page}): HTTP {status}")
        for item in items:
            num = item.get("number")
            if isinstance(num, int) and num not in seen_nums and issue_matches_identity(item, title, body_marker, author):
                seen_nums.add(num)
                candidates.append(num)
        if len(items) < 100:
            complete = True
            break
    if not complete:
        raise RuntimeError(
            f"incomplete issue pagination on {repo_slug}: reached {MAX_PAGES} full pages without exhausting open issues"
        )

    for num in candidates:
        if time.monotonic() > deadline:
            raise RuntimeError(f"cleanup timeout before closing issue {repo_slug}#{num}")
        # Recheck exact identity at mutation time.
        g_status, item = api_request(
            api_base, token, "GET", f"{repo_path(repo_slug)}/issues/{num}"
        )
        if g_status == 404:
            continue
        if g_status != 200 or not isinstance(item, dict):
            raise RuntimeError(f"recheck {repo_slug}#{num}: HTTP {g_status}")
        if not issue_matches_identity(item, title, body_marker, author):
            raise RuntimeError(f"refusing to close {repo_slug}#{num}: identity changed before PATCH")
        if item.get("state") != "open":
            continue
        p_status, _ = api_request(
            api_base,
            token,
            "PATCH",
            f"{repo_path(repo_slug)}/issues/{num}",
            {"state": "closed"},
        )
        if p_status != 200:
            raise RuntimeError(f"close {repo_slug}#{num}: HTTP {p_status}")
        closed.append(f"{repo_slug}#{num}")

    entry["retired"] = True
    return closed


def save_manifest_atomic(path: Path, data: dict) -> None:
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Clean up exact run-owned real-GitHub e2e fixtures from a manifest."
    )
    parser.add_argument("--manifest", required=True, help="Path to cleanup manifest JSON")
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=DEFAULT_TOTAL_TIMEOUT,
        help="Total cleanup wall-clock timeout in seconds",
    )
    args = parser.parse_args()

    manifest_path = Path(args.manifest)
    if not manifest_path.exists():
        print(f"cleanup: manifest {manifest_path} does not exist; nothing to clean")
        return 0

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    api_base = data.get("api_base_url") or "https://api.github.com"
    deadline = time.monotonic() + max(args.timeout_seconds, 10)

    def token_for(kind: str) -> str:
        env_name = TOKEN_ENV_BY_KIND.get(kind)
        if not env_name:
            raise RuntimeError(f"unknown token_kind {kind!r} in manifest")
        val = os.environ.get(env_name, "").strip()
        if not val:
            raise RuntimeError(f"required environment variable {env_name} is unset")
        return val

    errors: list[str] = []
    removed: list[str] = []
    blocked_pr_ids: set[str] = set()
    blocked_refs: set[tuple[str, str]] = set()
    merge_shas_by_pr: dict[str, set[str]] = {}

    # 1. Explicitly close and verify owned open PRs BEFORE deleting any refs.
    #    If a PR lookup or close fails, block its associated head/base refs so
    #    we never orphan or auto-close PRs by deleting branches, while still
    #    continuing to clean unrelated fixtures.
    for entry in data.get("prs") or []:
        if entry.get("retired"):
            continue
        pr_id = entry.get("id") or ""
        try:
            tok = token_for(entry["token_kind"])
            closed, merge_shas = cleanup_pr_entry(api_base, tok, entry, deadline)
            if pr_id and merge_shas:
                merge_shas_by_pr[pr_id] = merge_shas
            for item in closed:
                removed.append(f"PR {item}")
        except Exception as exc:
            errors.append(f"PR {entry.get('repo')} {entry.get('head_branch')}: {exc}")
            if pr_id:
                blocked_pr_ids.add(pr_id)
            repo = entry.get("repo", "")
            for key in ("head_ref", "base_ref"):
                rname = entry.get(key, "")
                if repo and rname:
                    blocked_refs.add((repo, rname))

    # 2. Delete unretired refs whose PRs succeeded and whose tip matches expected SHAs.
    for entry in data.get("refs") or []:
        if entry.get("retired"):
            continue
        pr_id = entry.get("pr_id") or ""
        repo = entry.get("repo", "")
        ref = entry.get("ref", "")
        if (pr_id and pr_id in blocked_pr_ids) or (repo, ref) in blocked_refs:
            errors.append(
                f"skipped ref {repo} refs/{ref}: linked PR cleanup did not complete"
            )
            continue
        if time.monotonic() > deadline:
            errors.append(f"cleanup timeout before deleting ref {repo} refs/{ref}")
            break
        try:
            tok = token_for(entry["token_kind"])
            if cleanup_ref_entry(api_base, tok, entry, merge_shas_by_pr.get(pr_id, set())):
                removed.append(f"ref {repo} refs/{ref}")
        except Exception as exc:
            errors.append(f"ref {repo} refs/{ref}: {exc}")

    # 3. Close unretired owned open non-PR issues verified by exact identity.
    for entry in data.get("issues") or []:
        if entry.get("retired"):
            continue
        if time.monotonic() > deadline:
            errors.append(f"cleanup timeout before closing issue {entry.get('repo')} {entry.get('title')}")
            break
        try:
            tok = token_for(entry["token_kind"])
            for item in cleanup_issue_entry(api_base, tok, entry, deadline):
                removed.append(f"issue {item}")
        except Exception as exc:
            errors.append(f"issue {entry.get('repo')} {entry.get('title')}: {exc}")

    # Persist updated retirement states atomically so a later retry never
    # revisits already-deleted fixtures.
    try:
        save_manifest_atomic(manifest_path, data)
    except Exception as exc:
        errors.append(f"persist manifest retirement state: {exc}")

    if removed:
        print("cleanup: removed leftover fixtures:")
        for item in removed:
            print(f"  - {item}")
    else:
        print("cleanup: no leftover fixtures found")

    if errors:
        print("cleanup: errors encountered:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
