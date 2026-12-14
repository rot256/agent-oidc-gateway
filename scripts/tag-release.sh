#!/usr/bin/env bash
set -euo pipefail

# Release on merge: run by ci.yml on a push to main after every other CI
# job passed, in a full checkout (tags included) of that commit.
#
# If release-notes/ calls for a release that has no tag yet, tag this commit
# with an unsigned annotated tag (the release assets carry the Sigstore
# signatures). Then, unless the release exists or release.yml is already
# running for the tag, start release.yml on the tag. A tag created with the
# workflow's token starts no workflow by itself; a workflow_dispatch event
# does, and running release.yml on the tag keeps its Sigstore identity
# release.yml@refs/tags/<tag>.
#
# Re-running is safe: an existing tag is kept, wherever it points, and a
# release that exists or is being built is not started again.
#
# Needs GITHUB_REPOSITORY, GITHUB_SHA and GH_TOKEN (contents: write,
# actions: write).

: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${GH_TOKEN:?}"

state="$(go run ./internal/releasenotes/cmd current)"
if [[ -z "$state" ]]; then
  echo "No release notes in release-notes/; nothing to release."
  exit 0
fi
read -r tag tagged <<<"$state"

if [[ "$tagged" == "untagged" ]]; then
  ./scripts/build-release.sh --check-tag --tag "$tag"
  tag_object="$(gh api "repos/${GITHUB_REPOSITORY}/git/tags" \
    -f tag="$tag" -f message="$tag" -f object="$GITHUB_SHA" -f type=commit --jq .sha)"
  gh api "repos/${GITHUB_REPOSITORY}/git/refs" -f ref="refs/tags/${tag}" -f sha="$tag_object" >/dev/null
  echo "Tagged ${GITHUB_SHA} as ${tag} (unsigned annotated tag)."
fi

release="$(gh release list --repo "$GITHUB_REPOSITORY" --limit 1000 --json tagName,isDraft \
  --jq ".[] | select(.tagName == \"${tag}\") | if .isDraft then \"draft\" else \"published\" end")"
case "$release" in
  published)
    echo "Release ${tag} is published; nothing to do."
    exit 0
    ;;
  draft)
    echo "Release ${tag} is a draft: release.yml is running for it, or a run failed."
    echo "If no run is in progress, delete the draft release and re-run this job."
    exit 0
    ;;
esac

running="$(gh run list --repo "$GITHUB_REPOSITORY" --workflow release.yml --branch "$tag" --limit 100 \
  --json status --jq '[.[] | select(.status != "completed")] | length')"
if [[ "$running" != 0 ]]; then
  echo "release.yml is already running for ${tag}; not starting it again."
  exit 0
fi

gh workflow run release.yml --repo "$GITHUB_REPOSITORY" --ref "$tag"
echo "Started release.yml on ${tag}."
