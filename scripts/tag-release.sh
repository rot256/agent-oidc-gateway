#!/usr/bin/env bash
set -euo pipefail

# Run by CI after a main push passes its checks, in a full checkout (with
# tags) of GITHUB_SHA. The push's before-to-after diff records release intent.
# GITHUB_TOKEN creates the unsigned annotated tag without a push event, so
# dispatch release.yml on that tag to use its Sigstore signing identity.

: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${BEFORE_SHA:?}" "${GH_TOKEN:?}"

if [[ "$(git rev-parse HEAD)" != "$GITHUB_SHA" ]]; then
  echo "The checkout does not match the main push at ${GITHUB_SHA}." >&2
  exit 1
fi

tag="$(go run ./internal/releasenotes/cmd push "$BEFORE_SHA")"
if [[ -z "$tag" ]]; then
  echo "This push added no release notes."
  exit 0
fi

ref="refs/tags/${tag}"
if git show-ref --verify --quiet "$ref"; then
  target="$(git rev-parse --verify "${ref}^{commit}")"
  if [[ "$target" != "$GITHUB_SHA" ]]; then
    echo "Tag ${tag} points to ${target}, expected ${GITHUB_SHA}." >&2
    exit 1
  fi
else
  tag_object="$(gh api "repos/${GITHUB_REPOSITORY}/git/tags" \
    -f tag="$tag" -f message="$tag" -f object="$GITHUB_SHA" -f type=commit --jq .sha)"
  gh api "repos/${GITHUB_REPOSITORY}/git/refs" -f ref="$ref" -f sha="$tag_object" >/dev/null
  echo "Tagged ${GITHUB_SHA} as ${tag} (unsigned annotated tag)."
fi

release="$(./scripts/release-status.sh "$tag")"
case "$release" in
  published)
    echo "Release ${tag} is published."
    exit 0
    ;;
  draft)
    echo "Release ${tag} is a draft. If release.yml failed, re-run it on this tag."
    exit 0
    ;;
esac

running="$(gh run list --repo "$GITHUB_REPOSITORY" --workflow release.yml --branch "$tag" --limit 100 \
  --json status --jq '[.[] | select(.status != "completed")] | length')"
if [[ "$running" != 0 ]]; then
  echo "release.yml is already running for ${tag}."
  exit 0
fi

gh workflow run release.yml --repo "$GITHUB_REPOSITORY" --ref "$tag"
echo "Started release.yml on ${tag}."
