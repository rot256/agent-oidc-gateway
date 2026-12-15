#!/usr/bin/env python3
"""Exact-inventory out-of-process cleanup for real-GitHub e2e fixtures.

Reads the JSON manifest written by TestRealGitHubE2E before remote mutations
and removes ONLY the unretired run-owned objects recorded in that inventory:
  1. Explicitly closes and verifies owned open pull requests (matched by exact
     head branch, recorded base branch, author, and title prefix — rechecking
     identity immediately before closing and again when confirming closure)
     before deleting any refs. If a PR lookup, close, verification, or
     unnumbered candidate check fails (including wrong base, missing/invalid
     number, or recorded 404), both linked refs are kept pending while
     unrelated fixtures continue to be cleaned.
  2. Deletes owned git refs (branches and tags) ONLY via lease-checked
     `git push --force-with-lease=refs/<ref>:<sha> origin :refs/<ref>` when
     absent_before_create is true and the current tip SHA matches expected_shas
     (plus the linked PR's merge_commit_sha ONLY when merged=true and
     allow_pr_merge_tip is true). Never falls back to unconditional REST
     DELETE; if the tip changed or a lease-checked delete is not possible,
     keeps the entry pending for manual action.
  3. Closes owned open non-PR issues after verifying exact title, unique body
     marker, author, and non-PR type. When number == 0, collects candidates
     from a stable paginated listing before mutating anything and fails on
     incomplete pagination rather than silently succeeding.
  4. Refuses to exit cleanly if any recorded GitHub Project draft item remains
     unretired, preserving the manifest for artifact upload and manual removal.

Tokens are read strictly from environment variables mapped by token_kind
(never stored in the manifest file). Updated merge tips and retirement states
are written back to the manifest atomically after each completed step so
interruption or repeated runs never lose verified tips or revisit deleted objects.
"""

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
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
    deadline: float | None = None,
) -> tuple[int, dict | list | None]:
    timeout: float = REQUEST_TIMEOUT
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(f"cleanup timeout before {method} {path}")
        timeout = min(float(REQUEST_TIMEOUT), remaining)
    url = api_base.rstrip("/") + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "bastion-e2e-cleanup",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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


# Unified strict validators for cleanup API responses (identical rules in
# Python here and Go in e2e/real_github_oracle_test.go). Every API object read
# to make a cleanup decision MUST pass its object validator before any field is
# used (PATCH calls check HTTP 200, and the independent post-PATCH numbered GET
# readback confirms identity and closure). Any validation failure is treated as
# ambiguous, keeping the object and any linked refs pending.


def is_valid_git_sha(value) -> bool:
    if not isinstance(value, str) or len(value) != 40:
        return False
    return all(("0" <= c <= "9") or ("a" <= c <= "f") for c in value)


def is_valid_branch_name(value) -> bool:
    """Enforce the same branch-name rules as `git check-ref-format --branch`
    plus no leading or trailing whitespace."""
    if not isinstance(value, str) or not value or value.strip() != value:
        return False
    if value in ("@", "HEAD"):
        return False
    if (
        value.startswith(("/", "-", "."))
        or value.endswith(("/", ".", ".lock"))
        or "//" in value
        or ".." in value
        or "@{" in value
        or "/." in value
        or ".lock/" in value
    ):
        return False
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch.isspace() or ch in "~^:?*[\\":
            return False
    for seg in value.split("/"):
        if not seg or seg.startswith(".") or seg.endswith((".", ".lock")):
            return False
    return True


def is_valid_state(value) -> bool:
    return isinstance(value, str) and value in ("open", "closed")


def is_valid_login(value) -> bool:
    return isinstance(value, str) and bool(value) and value.strip() == value


def valid_positive_int(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def validate_ref_response(body, expected_ref: str = "") -> str:
    if not isinstance(body, dict):
        raise RuntimeError("malformed ref payload: expected JSON object")
    ref_field = body.get("ref")
    if ref_field is not None:
        if not isinstance(ref_field, str):
            raise RuntimeError("malformed ref.ref field: expected string")
        if expected_ref and ref_field != f"refs/{expected_ref}":
            raise RuntimeError(
                f"ref payload mismatch: got {ref_field!r}, want {f'refs/{expected_ref}'!r}"
            )
    obj = body.get("object")
    if not isinstance(obj, dict):
        raise RuntimeError("malformed ref.object: expected JSON object")
    sha = obj.get("sha")
    if not is_valid_git_sha(sha):
        raise RuntimeError("malformed ref object.sha")
    return sha


def validate_pr_response(
    body, expected_num: int = 0, require_merged: bool = False
) -> dict:
    if not isinstance(body, dict):
        raise RuntimeError("malformed PR payload: expected JSON object")
    num = valid_positive_int(body.get("number"))
    if num is None:
        raise RuntimeError("malformed PR: missing or nonpositive number")
    if expected_num > 0 and num != expected_num:
        raise RuntimeError(f"PR number mismatch: got {num}, want {expected_num}")
    state = body.get("state")
    if not is_valid_state(state):
        raise RuntimeError("malformed PR: state must be open or closed")
    title = body.get("title")
    if not isinstance(title, str):
        raise RuntimeError("malformed PR: missing title")
    head = body.get("head")
    if not isinstance(head, dict) or not is_valid_branch_name(head.get("ref")):
        raise RuntimeError("malformed PR: invalid head.ref")
    base = body.get("base")
    if not isinstance(base, dict) or not is_valid_branch_name(base.get("ref")):
        raise RuntimeError("malformed PR: invalid base.ref")
    user = body.get("user")
    if not isinstance(user, dict) or not is_valid_login(user.get("login")):
        raise RuntimeError("malformed PR: invalid user.login")

    merged_raw = body.get("merged")
    if require_merged:
        if not isinstance(merged_raw, bool):
            raise RuntimeError("malformed PR: missing or non-boolean merged")
        merged = merged_raw
    elif merged_raw is not None:
        if not isinstance(merged_raw, bool):
            raise RuntimeError("malformed PR: merged must be boolean")
        merged = merged_raw
    else:
        merged = False

    merge_sha_raw = body.get("merge_commit_sha")
    merge_sha = ""
    if merge_sha_raw is not None:
        if not isinstance(merge_sha_raw, str):
            raise RuntimeError("malformed PR: merge_commit_sha must be string or null")
        if merge_sha_raw != "" and not is_valid_git_sha(merge_sha_raw):
            raise RuntimeError(f"malformed PR: invalid merge_commit_sha {merge_sha_raw!r}")
        merge_sha = merge_sha_raw
    if merged and not is_valid_git_sha(merge_sha):
        raise RuntimeError(
            "malformed PR: merged=true requires valid 40-char lowercase hex merge_commit_sha"
        )

    return {
        "number": num,
        "state": state,
        "title": title,
        "merged": merged,
        "merge_commit_sha": merge_sha,
        "head_ref": head["ref"],
        "base_ref": base["ref"],
        "user_login": user["login"],
    }


def validate_issue_response(body, expected_num: int = 0) -> dict:
    if not isinstance(body, dict):
        raise RuntimeError("malformed issue payload: expected JSON object")
    num = valid_positive_int(body.get("number"))
    if num is None:
        raise RuntimeError("malformed issue: missing or nonpositive number")
    if expected_num > 0 and num != expected_num:
        raise RuntimeError(f"issue number mismatch: got {num}, want {expected_num}")
    state = body.get("state")
    if not is_valid_state(state):
        raise RuntimeError("malformed issue: state must be open or closed")
    title = body.get("title")
    if not isinstance(title, str):
        raise RuntimeError("malformed issue: missing title")
    raw_body = body.get("body")
    if raw_body is None:
        issue_body = ""
    elif isinstance(raw_body, str):
        issue_body = raw_body
    else:
        raise RuntimeError("malformed issue: body must be string or null")
    user = body.get("user")
    if not isinstance(user, dict) or not is_valid_login(user.get("login")):
        raise RuntimeError("malformed issue: invalid user.login")
    pr_raw = body.get("pull_request")
    if pr_raw is None:
        is_pr = False
    elif isinstance(pr_raw, dict):
        is_pr = True
    else:
        raise RuntimeError("malformed issue: pull_request must be object or null")

    return {
        "number": num,
        "state": state,
        "title": title,
        "body": issue_body,
        "is_pull_request": is_pr,
        "user_login": user["login"],
    }


def validate_project_draft_entry(entry) -> tuple[str, int, str, str]:
    if not isinstance(entry, dict):
        raise RuntimeError("malformed project draft: expected JSON object")
    owner = entry.get("owner")
    if not is_valid_login(owner):
        raise RuntimeError(f"malformed project draft: invalid owner {owner!r}")
    proj_num = valid_positive_int(entry.get("project_number"))
    if proj_num is None:
        raise RuntimeError(
            f"malformed project draft: nonpositive project_number {entry.get('project_number')!r}"
        )
    draft_title = entry.get("draft_title")
    if not isinstance(draft_title, str) or not draft_title or draft_title.strip() != draft_title:
        raise RuntimeError(f"malformed project draft: invalid draft_title {draft_title!r}")
    item_id = entry.get("item_id")
    if item_id is None:
        item_id_str = ""
    elif isinstance(item_id, str) and (item_id == "" or item_id.strip() == item_id):
        item_id_str = item_id
    else:
        raise RuntimeError(f"malformed project draft: invalid item_id {item_id!r}")
    return owner, proj_num, draft_title, item_id_str


def get_ref_sha(
    api_base: str,
    token: str,
    repo_slug: str,
    ref: str,
    deadline: float | None = None,
) -> tuple[bool, str]:
    status, body = api_request(
        api_base, token, "GET", f"{repo_path(repo_slug)}/git/ref/{ref}", deadline=deadline
    )
    if status == 404:
        return False, ""
    if status == 200:
        return True, validate_ref_response(body, ref)
    raise RuntimeError(f"GET {repo_slug} refs/{ref}: ambiguous HTTP {status}")


def pr_matches(
    pr: dict, head_branch: str, base_branch: str, title_prefix: str, author: str
) -> bool:
    if pr["head_ref"] != head_branch or not base_branch or pr["base_ref"] != base_branch:
        return False
    if pr["user_login"].lower() != author.lower():
        return False
    if not title_prefix or not pr["title"].startswith(title_prefix):
        return False
    return True


def pr_matches_numbered(
    pr: dict,
    expected_num: int,
    head_branch: str,
    base_branch: str,
    title_prefix: str,
    author: str,
) -> bool:
    return (
        expected_num > 0
        and pr["number"] == expected_num
        and pr_matches(pr, head_branch, base_branch, title_prefix, author)
    )


def close_and_verify_pr(
    api_base: str,
    token: str,
    repo_slug: str,
    pr_num: int,
    head_branch: str,
    base_branch: str,
    title_prefix: str,
    author: str,
    deadline: float,
) -> tuple[bool, str, str]:
    # Recheck full PR identity (including exact positive number) immediately before mutating.
    g_status, raw_current = api_request(
        api_base, token, "GET", f"{repo_path(repo_slug)}/pulls/{pr_num}", deadline=deadline
    )
    if g_status == 404:
        raise RuntimeError(
            f"recheck PR {repo_slug}#{pr_num} before close returned HTTP 404; keeping linked refs pending"
        )
    if g_status != 200:
        raise RuntimeError(f"recheck PR {repo_slug}#{pr_num} before close: HTTP {g_status}")
    current = validate_pr_response(raw_current, expected_num=pr_num, require_merged=True)
    if not pr_matches_numbered(current, pr_num, head_branch, base_branch, title_prefix, author):
        raise RuntimeError(
            f"refusing to close PR {repo_slug}#{pr_num}: identity mismatch before PATCH "
            f"(number={current['number']!r} head={current['head_ref']!r} "
            f"base={current['base_ref']!r})"
        )
    if current["state"] == "closed":
        msha = current["merge_commit_sha"] if current["merged"] else ""
        return False, f"{repo_slug}#{pr_num}", msha

    p_status, _ = api_request(
        api_base,
        token,
        "PATCH",
        f"{repo_path(repo_slug)}/pulls/{pr_num}",
        {"state": "closed"},
        deadline=deadline,
    )
    if p_status != 200:
        raise RuntimeError(f"close PR {repo_slug}#{pr_num}: HTTP {p_status}")
    v_status, raw_verified = api_request(
        api_base,
        token,
        "GET",
        f"{repo_path(repo_slug)}/pulls/{pr_num}",
        deadline=deadline,
    )
    if v_status != 200:
        raise RuntimeError(f"verify PR {repo_slug}#{pr_num} closed: HTTP {v_status}")
    verified = validate_pr_response(raw_verified, expected_num=pr_num, require_merged=True)
    if verified["state"] != "closed":
        raise RuntimeError(
            f"PR {repo_slug}#{pr_num} still state={verified['state']!r} after PATCH closed"
        )
    if not pr_matches_numbered(verified, pr_num, head_branch, base_branch, title_prefix, author):
        raise RuntimeError(
            f"PR {repo_slug}#{pr_num} identity mismatch when verifying closure "
            f"(number={verified['number']!r} head={verified['head_ref']!r} "
            f"base={verified['base_ref']!r})"
        )
    msha = verified["merge_commit_sha"] if verified["merged"] else ""
    return True, f"{repo_slug}#{pr_num}", msha


def cleanup_pr_entry(
    api_base: str,
    token: str,
    entry: dict,
    deadline: float,
) -> tuple[list[str], set[str]]:
    repo_slug = entry["repo"]
    head_branch = entry.get("head_branch") or ""
    base_branch = entry.get("base_branch") or ""
    title_prefix = entry.get("title_prefix", "")
    author = entry["author"]
    if not is_valid_branch_name(head_branch):
        raise RuntimeError(
            f"PR {repo_slug} {head_branch!r} has invalid recorded head_branch; keeping linked refs pending"
        )
    if not is_valid_branch_name(base_branch):
        raise RuntimeError(
            f"PR {repo_slug} {head_branch} has invalid or empty recorded base_branch {base_branch!r}; keeping linked refs pending"
        )
    raw_num = entry.get("number")
    pr_num = 0
    if raw_num is not None:
        if isinstance(raw_num, bool) or not isinstance(raw_num, int) or raw_num < 0:
            raise RuntimeError(
                f"PR {repo_slug} {head_branch} has invalid recorded number {raw_num!r}; keeping linked refs pending"
            )
        pr_num = raw_num
    closed: list[str] = []
    merge_shas: set[str] = set()

    if pr_num > 0:
        status, raw_pr = api_request(
            api_base, token, "GET", f"{repo_path(repo_slug)}/pulls/{pr_num}", deadline=deadline
        )
        if status == 404:
            raise RuntimeError(
                f"recorded PR {repo_slug}#{pr_num} returned HTTP 404; keeping linked refs pending"
            )
        if status != 200:
            raise RuntimeError(f"GET PR {repo_slug}#{pr_num}: HTTP {status}")
        pr = validate_pr_response(raw_pr, expected_num=pr_num, require_merged=True)
        if not pr_matches_numbered(pr, pr_num, head_branch, base_branch, title_prefix, author):
            raise RuntimeError(
                f"refusing to close PR {repo_slug}#{pr_num}: identity mismatch "
                f"(number={pr['number']!r} head={pr['head_ref']!r} "
                f"base={pr['base_ref']!r} want_base={base_branch!r})"
            )
        if pr["merged"]:
            merge_shas.add(pr["merge_commit_sha"])
        if pr["state"] == "open":
            did_close, label, msha = close_and_verify_pr(
                api_base,
                token,
                repo_slug,
                pr_num,
                head_branch,
                base_branch,
                title_prefix,
                author,
                deadline,
            )
            if did_close:
                closed.append(f"{label} ({head_branch})")
            if msha:
                merge_shas.add(msha)
        return closed, merge_shas

    owner, _ = repo_slug.split("/", 1)
    head_query = urllib.parse.quote(f"{owner}:{head_branch}", safe="")
    candidates: list[int] = []
    seen_nums: set[int] = set()
    complete = False
    for page in range(1, MAX_PAGES + 1):
        status, items = api_request(
            api_base,
            token,
            "GET",
            f"{repo_path(repo_slug)}/pulls?state=open&head={head_query}&per_page=100&page={page}",
            deadline=deadline,
        )
        if status != 200 or not isinstance(items, list):
            raise RuntimeError(f"list open PRs for {repo_slug} {head_branch}: HTTP {status}")
        for raw_pr in items:
            pr = validate_pr_response(raw_pr, expected_num=0, require_merged=False)
            if pr["head_ref"] != head_branch:
                continue
            if not pr_matches(pr, head_branch, base_branch, title_prefix, author):
                raise RuntimeError(
                    f"ambiguous open PR {repo_slug}#{pr['number']!r} on exact head {head_branch!r} "
                    f"(base={pr['base_ref']!r} want_base={base_branch!r} "
                    f"title={pr['title']!r} author={pr['user_login']!r}); keeping linked refs pending"
                )
            num = pr["number"]
            if num not in seen_nums:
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
        did_close, label, msha = close_and_verify_pr(
            api_base,
            token,
            repo_slug,
            num,
            head_branch,
            base_branch,
            title_prefix,
            author,
            deadline,
        )
        if did_close:
            closed.append(f"{label} ({head_branch})")
        if msha:
            merge_shas.add(msha)

    return closed, merge_shas


def git_delete_ref_with_lease(
    git_base: str,
    token: str,
    repo_slug: str,
    ref: str,
    expected_sha: str,
    deadline: float,
) -> None:
    if not git_base:
        raise RuntimeError(
            f"cannot perform lease-checked delete for {repo_slug} refs/{ref}: "
            f"git_base_url is not configured; keeping entry pending for manual action"
        )
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError(
            f"cannot perform lease-checked delete for {repo_slug} refs/{ref}: "
            f"git binary unavailable; keeping entry pending for manual action"
        )
    owner, repo = repo_slug.split("/", 1)
    if git_base.startswith(("http://", "https://")):
        remote_url = (
            f"{git_base.rstrip('/')}/"
            f"{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}.git"
        )
    else:
        remote_url = f"{git_base.rstrip('/')}/{owner}/{repo}.git"

    full_ref = f"refs/{ref}"

    def remaining_timeout(stage: str) -> float:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise RuntimeError(
                f"lease-checked delete {repo_slug} {full_ref}@{expected_sha} timed out before stage {stage}; keeping entry pending"
            )
        return min(30.0, rem)

    def run_git_stage(stage: str, cmd: list[str], cwd: str, env: dict[str, str]) -> None:
        timeout = remaining_timeout(stage)
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"lease-checked delete {repo_slug} {full_ref}@{expected_sha} timed out at stage {stage}; keeping entry pending"
            ) from None
        if proc.returncode != 0:
            raise RuntimeError(
                f"lease-checked delete {repo_slug} {full_ref}@{expected_sha} failed at stage {stage} (exit={proc.returncode})"
            )

    with tempfile.TemporaryDirectory(prefix="gw-lease-del-") as tmpdir:
        base_env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": tmpdir,
            "TMPDIR": tmpdir,
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"):
            if os.environ.get(key):
                base_env[key] = os.environ[key]

        run_git_stage("git-init", [git_bin, "init", "--bare", "-q"], tmpdir, base_env)
        run_git_stage("git-remote-add", [git_bin, "remote", "add", "origin", remote_url], tmpdir, base_env)

        push_env = dict(base_env)
        if remote_url.startswith(("http://", "https://")):
            basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
            push_env["GIT_CONFIG_COUNT"] = "1"
            push_env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
            push_env["GIT_CONFIG_VALUE_0"] = f"Authorization: Basic {basic}"

        run_git_stage(
            "git-push",
            [git_bin, "push", f"--force-with-lease={full_ref}:{expected_sha}", "origin", f":{full_ref}"],
            tmpdir,
            push_env,
        )


def cleanup_ref_entry(
    api_base: str,
    git_base: str,
    token: str,
    entry: dict,
    extra_merge_shas: set[str],
    deadline: float,
) -> bool:
    repo_slug = entry["repo"]
    ref = entry["ref"]
    if not entry.get("absent_before_create", False):
        raise RuntimeError(
            f"refusing to delete {repo_slug} refs/{ref}: absent_before_create is not confirmed"
        )
    exists, current_sha = get_ref_sha(api_base, token, repo_slug, ref, deadline=deadline)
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
    if not git_base:
        raise RuntimeError(
            f"cannot perform lease-checked delete for {repo_slug} refs/{ref}: "
            f"git_base_url is not configured; keeping entry pending for manual action"
        )

    try:
        git_delete_ref_with_lease(git_base, token, repo_slug, ref, current_sha, deadline)
    except Exception as push_exc:
        if time.monotonic() >= deadline:
            raise push_exc
        try:
            still_exists, now_sha = get_ref_sha(api_base, token, repo_slug, ref, deadline=deadline)
        except Exception:
            raise push_exc
        if not still_exists:
            entry["retired"] = True
            return False
        raise RuntimeError(f"{push_exc} (ref still exists at {now_sha}; keeping pending)") from push_exc

    entry["retired"] = True
    return True


def issue_matches_identity(
    item: dict, title: str, body_marker: str, author: str
) -> bool:
    if item["is_pull_request"]:
        return False
    if not title or not body_marker or item["title"] != title or body_marker not in item["body"]:
        return False
    return item["user_login"].lower() == author.lower()


def patch_and_verify_issue(
    api_base: str,
    token: str,
    repo_slug: str,
    issue_number: int,
    title: str,
    body_marker: str,
    author: str,
    deadline: float,
) -> None:
    p_status, _ = api_request(
        api_base,
        token,
        "PATCH",
        f"{repo_path(repo_slug)}/issues/{issue_number}",
        {"state": "closed"},
        deadline=deadline,
    )
    if p_status != 200:
        raise RuntimeError(f"close {repo_slug}#{issue_number}: HTTP {p_status}")
    v_status, raw_verified = api_request(
        api_base,
        token,
        "GET",
        f"{repo_path(repo_slug)}/issues/{issue_number}",
        deadline=deadline,
    )
    if v_status != 200:
        raise RuntimeError(f"verify {repo_slug}#{issue_number} closed: HTTP {v_status}")
    verified = validate_issue_response(raw_verified, expected_num=issue_number)
    if verified["state"] != "closed":
        raise RuntimeError(
            f"issue {repo_slug}#{issue_number} still state={verified['state']!r} after PATCH closed"
        )
    if not issue_matches_identity(verified, title, body_marker, author):
        raise RuntimeError(
            f"issue {repo_slug}#{issue_number} identity mismatch when verifying closure"
        )


def cleanup_issue_entry(
    api_base: str,
    token: str,
    entry: dict,
    deadline: float,
) -> list[str]:
    repo_slug = entry["repo"]
    raw_num = entry.get("number")
    issue_number = 0
    if raw_num is not None:
        if isinstance(raw_num, bool) or not isinstance(raw_num, int) or raw_num < 0:
            raise RuntimeError(
                f"issue {repo_slug} {entry.get('title')!r} has invalid recorded number {raw_num!r}; keeping pending"
            )
        issue_number = raw_num
    title = entry.get("title") or ""
    body_marker = entry.get("body_marker") or ""
    author = entry.get("author") or ""
    if not title or not body_marker or not is_valid_login(author):
        raise RuntimeError(
            f"issue {repo_slug} {title!r} has incomplete recorded identity; keeping pending"
        )
    closed: list[str] = []

    if issue_number > 0:
        status, raw_item = api_request(
            api_base, token, "GET", f"{repo_path(repo_slug)}/issues/{issue_number}", deadline=deadline
        )
        if status == 404:
            entry["retired"] = True
            return closed
        if status != 200:
            raise RuntimeError(f"GET {repo_slug}#{issue_number}: HTTP {status}")
        item = validate_issue_response(raw_item, expected_num=issue_number)
        if not issue_matches_identity(item, title, body_marker, author):
            raise RuntimeError(
                f"refusing to close {repo_slug}#{issue_number}: identity mismatch"
            )
        if item["state"] == "open":
            patch_and_verify_issue(
                api_base, token, repo_slug, issue_number, title, body_marker, author, deadline
            )
            closed.append(f"{repo_slug}#{issue_number}")
        entry["retired"] = True
        return closed

    # Collect matching open issues from a stable paginated listing BEFORE
    # closing any so pagination never shifts and skips later items.
    candidates: list[int] = []
    seen_nums: set[int] = set()
    complete = False
    for page in range(1, MAX_PAGES + 1):
        status, items = api_request(
            api_base,
            token,
            "GET",
            f"{repo_path(repo_slug)}/issues?state=open&per_page=100&page={page}",
            deadline=deadline,
        )
        if status != 200 or not isinstance(items, list):
            raise RuntimeError(f"list open issues on {repo_slug} (page {page}): HTTP {status}")
        for raw_item in items:
            item = validate_issue_response(raw_item, expected_num=0)
            num = item["number"]
            if num not in seen_nums and issue_matches_identity(item, title, body_marker, author):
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
        # Recheck exact identity (including positive number and state) at mutation time.
        g_status, raw_item = api_request(
            api_base, token, "GET", f"{repo_path(repo_slug)}/issues/{num}", deadline=deadline
        )
        if g_status == 404:
            continue
        if g_status != 200:
            raise RuntimeError(f"recheck {repo_slug}#{num}: HTTP {g_status}")
        item = validate_issue_response(raw_item, expected_num=num)
        if not issue_matches_identity(item, title, body_marker, author):
            raise RuntimeError(f"refusing to close {repo_slug}#{num}: identity changed before PATCH")
        if item["state"] != "open":
            continue
        patch_and_verify_issue(
            api_base, token, repo_slug, num, title, body_marker, author, deadline
        )
        closed.append(f"{repo_slug}#{num}")

    entry["retired"] = True
    return closed


def persist_merge_tips_for_pr(data: dict, repo_slug: str, pr_id: str, merge_shas: set[str]) -> bool:
    if not pr_id or not merge_shas:
        return False
    for sha in merge_shas:
        if not is_valid_git_sha(sha):
            raise RuntimeError(f"refusing to persist invalid merge SHA {sha!r} for PR {pr_id}")
    changed = False
    for ref_entry in data.get("refs") or []:
        if (
            ref_entry.get("repo") == repo_slug
            and ref_entry.get("pr_id") == pr_id
            and ref_entry.get("allow_pr_merge_tip")
        ):
            expected = list(ref_entry.get("expected_shas") or [])
            for sha in sorted(merge_shas):
                if sha not in expected:
                    expected.append(sha)
                    changed = True
            ref_entry["expected_shas"] = expected
    return changed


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
    # Never infer a default git remote when git_base_url is missing or blank:
    # recovery entries must stay pending unless a destination was recorded.
    git_base = (data.get("git_base_url") or "").strip()
    deadline = time.monotonic() + max(args.timeout_seconds, 1)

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
    #    continuing to clean unrelated fixtures. Persist any observed
    #    merge_commit_sha onto linked base refs BEFORE retiring the PR so a
    #    subsequent retry never loses the only known merge tip.
    for entry in data.get("prs") or []:
        if entry.get("retired"):
            continue
        pr_id = entry.get("id") or ""
        try:
            tok = token_for(entry["token_kind"])
            closed, merge_shas = cleanup_pr_entry(api_base, tok, entry, deadline)
            if pr_id and merge_shas:
                merge_shas_by_pr[pr_id] = merge_shas
                if persist_merge_tips_for_pr(data, entry["repo"], pr_id, merge_shas):
                    save_manifest_atomic(manifest_path, data)
            entry["retired"] = True
            save_manifest_atomic(manifest_path, data)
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
        if time.monotonic() >= deadline:
            errors.append(f"cleanup timeout before deleting ref {repo} refs/{ref}")
            break
        try:
            tok = token_for(entry["token_kind"])
            deleted = cleanup_ref_entry(
                api_base, git_base, tok, entry, merge_shas_by_pr.get(pr_id, set()), deadline
            )
            save_manifest_atomic(manifest_path, data)
            if deleted:
                removed.append(f"ref {repo} refs/{ref}")
        except Exception as exc:
            errors.append(f"ref {repo} refs/{ref}: {exc}")

    # 3. Close unretired owned open non-PR issues verified by exact identity.
    for entry in data.get("issues") or []:
        if entry.get("retired"):
            continue
        if time.monotonic() >= deadline:
            errors.append(f"cleanup timeout before closing issue {entry.get('repo')} {entry.get('title')}")
            break
        try:
            tok = token_for(entry["token_kind"])
            closed_issues = cleanup_issue_entry(api_base, tok, entry, deadline)
            save_manifest_atomic(manifest_path, data)
            for item in closed_issues:
                removed.append(f"issue {item}")
        except Exception as exc:
            errors.append(f"issue {entry.get('repo')} {entry.get('title')}: {exc}")

    # 4. Never silently drop unretired GitHub Project draft records: this REST
    #    fallback does not delete ProjectV2 draft items, so any unretired draft
    #    (valid or malformed) MUST fail the cleanup step and keep the manifest
    #    intact for artifact upload.
    for entry in data.get("project_drafts") or []:
        if isinstance(entry, dict) and entry.get("retired"):
            continue
        try:
            owner, proj_num, title, item_id = validate_project_draft_entry(entry)
        except Exception as exc:
            errors.append(f"project draft: {exc}; preserving manifest")
            continue
        item_label = item_id or "<unknown-id>"
        errors.append(
            f"pending unretired project draft {owner}/projects/{proj_num} "
            f"{title!r} (item_id={item_label}): not confirmed deleted; preserving manifest"
        )

    # Final atomic save ensures the manifest reflects every completed retirement.
    try:
        save_manifest_atomic(manifest_path, data)
    except Exception as exc:
        errors.append(f"persist manifest retirement state: {exc}")

    if removed:
        print("cleanup: removed leftover fixtures:")
        for item in removed:
            print(f"  - {item}")
    elif not errors:
        print("cleanup: no leftover fixtures found")

    if errors:
        print("cleanup: errors encountered:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
