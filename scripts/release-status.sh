#!/usr/bin/env bash
set -euo pipefail

# Prints the state of a release for this tag, or nothing if it doesn't exist.
# Listing also finds drafts when the caller can see them.
gh api --paginate "repos/${GITHUB_REPOSITORY:?}/releases?per_page=100" |
  jq -r --arg tag "${1:?release tag required}" \
    '.[] | select(.tag_name == $tag) | if .draft then "draft" else "published" end'
