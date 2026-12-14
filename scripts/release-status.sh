#!/usr/bin/env bash
set -euo pipefail

# Prints the live release state for a tag, or nothing if it doesn't exist.
# With --draft, print true or false for an existing release and fail if absent.
draft_required=false
if [[ "${1:-}" == --draft ]]; then
  draft_required=true
  shift
fi
tag="${1:?release tag required}"

status="$(gh api --paginate "repos/${GITHUB_REPOSITORY:?}/releases?per_page=100" |
  jq -sr --arg tag "$tag" '
    if length == 0 then error("no release list returned")
    elif any(.[]; type != "array") then error("each release list page must be an array")
    elif any(.[][];
      type != "object" or
      (.tag_name | type != "string" or length == 0 or test("[[:space:][:cntrl:]]")) or
      (.draft | type != "boolean"))
    then error("release rows need a nonempty tag name without whitespace or control characters and a boolean draft status")
    else
      [ .[][] | select(.tag_name == $tag) ]
      | if length == 0 then ""
        elif length != 1 then error("multiple releases for tag \($tag)")
        elif .[0].draft then "draft"
        else "published"
        end
    end')"

if [[ "$draft_required" == false ]]; then
  echo "$status"
else
  case "$status" in
    draft)
      echo true
      ;;
    published)
      echo "Release ${tag} is already published." >&2
      echo false
      ;;
    *)
      echo "No draft release exists for ${tag}. Re-run the full Release workflow on this tag." >&2
      exit 1
      ;;
  esac
fi
