#!/usr/bin/env python3
"""Fail if deployment-specific names appear in tracked repository files.

Reads newline-separated case-insensitive regular expressions from the
BANNED_NAMES environment variable. Fails if BANNED_NAMES is empty when running
on the canonical repository, and skips with a notice elsewhere (such as forks).
"""

import os
import re
import subprocess
import sys

ALLOWED_MODULE_PATHS = (
    "github.com/rot256/agent-oidc-gateway",
    "github.com/rot256/age-plugin-sym",
)

SKIP_FILES = {"go.sum"}
SKIP_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".ico", ".pdf", ".zip"}


def tracked_files() -> list[str]:
    out = subprocess.check_output(["git", "ls-files", "-z"])
    return [p.decode("utf-8") for p in out.split(b"\0") if p]


def main() -> int:
    raw = os.environ.get("BANNED_NAMES", "")
    patterns = [line.strip() for line in raw.splitlines() if line.strip()]
    if not patterns:
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        if repo and f"github.com/{repo}" == ALLOWED_MODULE_PATHS[0]:
            print(
                "Neutral-name check failed: BANNED_NAMES is empty on the canonical repository",
                file=sys.stderr,
            )
            return 1
        print("Notice: BANNED_NAMES is not set; skipping neutral-name check.")
        return 0

    pattern = re.compile("|".join(patterns), re.IGNORECASE)

    failures: list[str] = []
    for path in tracked_files():
        if os.path.basename(path) in SKIP_FILES:
            continue
        if os.path.splitext(path)[1].lower() in SKIP_EXTS:
            continue
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except UnicodeDecodeError:
            continue

        for lineno, line in enumerate(lines, 1):
            scrubbed = line
            for allowed in ALLOWED_MODULE_PATHS:
                scrubbed = scrubbed.replace(allowed, "")
            if pattern.search(scrubbed):
                failures.append(f"{path}:{lineno}: deployment-specific name found")

    if failures:
        print("Neutral-name check failed:", file=sys.stderr)
        for item in failures:
            print(f"  {item}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
