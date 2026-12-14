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
    [ .[][] | select(.tag_name == $tag) ]
    | if length == 0 then ""
      elif length != 1 then error("multiple releases for tag \($tag)")
      elif .[0].draft == true then "draft"
      elif .[0].draft == false then "published"
      else error("invalid draft status for tag \($tag)")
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
