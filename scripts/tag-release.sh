#!/usr/bin/env bash
set -euo pipefail

# Run by CI after a main push passes its checks, in a full checkout (with
# tags) of GITHUB_SHA. The push's before-to-after diff records release intent.
# GITHUB_TOKEN creates the unsigned annotated tag without a push event, so
# dispatch release.yml on that tag to use its Sigstore signing identity.

: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${BEFORE_SHA:?}" "${PUSH_FORCED:?}" "${GH_TOKEN:?}"

if [[ "$(git rev-parse HEAD)" != "$GITHUB_SHA" ]]; then
  echo "The checkout does not match the main push at ${GITHUB_SHA}." >&2
  exit 1
fi

if [[ "$BEFORE_SHA" =~ ^0+$ ]]; then
  echo "Release on merge requires an existing main branch. Open a release PR that adds a new notes file to main." >&2
  exit 1
fi

if [[ "$PUSH_FORCED" != false ]] || ! git merge-base --is-ancestor "$BEFORE_SHA" "$GITHUB_SHA" 2>/dev/null; then
  echo "Release on merge requires a fast-forward push to main with both commits available." >&2
  echo "Restore the intended main history, then merge a release PR that adds a new notes file." >&2
  exit 1
fi

tag="$(go run ./internal/releasenotes/cmd push "$BEFORE_SHA")"
if [[ -z "$tag" ]]; then
  echo "This push added no release notes."
  exit 0
fi

# Checkout initializes origin/main at the event SHA on a retry. Fetch the
# live branch into FETCH_HEAD without changing any local branches or tags.
if ! git fetch --no-tags --refmap= origin refs/heads/main; then
  echo "Could not read the live main branch. Re-run the original job once main is available." >&2
  exit 1
fi
if ! git merge-base --is-ancestor "$GITHUB_SHA" FETCH_HEAD; then
  echo "${GITHUB_SHA} is no longer on main. Merge a new release PR with a new notes file on main." >&2
  exit 1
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
